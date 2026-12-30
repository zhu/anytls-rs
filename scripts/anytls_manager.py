"""Coordinate systemd-owned AnyTLS listeners and workers; acceptor-role changes hold lock(root)."""
from __future__ import annotations

from contextlib import nullcontext

import argparse
import errno
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import uuid

GROUP = "anytls-managed.service"
SOCKET = "anytls-managed.socket"
RUN = Path("/run/anytls-managed")
ID = re.compile(r"[a-f0-9]{32}")
ROLES = {"prepared", "paused", "trial", "active", "retired"}
SOCKET_STOP_TIMEOUT = 4


class HandshakeProbeError(RuntimeError):
    """The configured listener did not pass a new TLS handshake probe."""


def lock(root):
    import anytls_versions
    return anytls_versions.installation_lock(root)


def ctl(*args, timeout=None):
    if timeout is None:
        timeout = None if "stop" in args else 120
    return subprocess.run(["systemctl", "--no-pager", *args], check=True, text=True, stdout=subprocess.PIPE,
                          timeout=timeout).stdout.strip()


def property_of(unit, name):
    return ctl("show", "--property=" + name, "--value", unit)


def live_ids():
    units = ctl("list-units", "--all", "--plain", "--no-legend", "--full",
                "anytls-worker@*.service")
    result = set()
    for line in units.splitlines():
        unit, load, active, *_ = line.split()
        if active in ("inactive", "failed"):
            continue
        match = re.fullmatch(r"anytls-worker@([a-f0-9]{32})\.service", unit)
        if load != "loaded" or not match:
            raise RuntimeError(f"unrecognized worker: {line}")
        result.add(match[1])
    return result


def duration(value):
    if value == "infinity":
        return value
    match = re.fullmatch(r"([1-9][0-9]{0,11})([smhd]?)", value)
    if match:
        n, unit = match.groups()
        seconds = int(n) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        if seconds <= 2**63 // 1000:
            return str(seconds)
    raise argparse.ArgumentTypeError("expected a positive duration such as 4h or infinity")


def wait_for_address(listen):
    # FreeBind queues connections before the interface is configured. Do not
    # run the local TLS probe against a remote route during that interval.
    host = listen.rsplit(":", 1)[0].strip("[]")
    address = ipaddress.ip_address(host)
    if address.is_unspecified or address.is_loopback:
        return
    deadline = time.monotonic() + 60
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    while True:
        try:
            with socket.socket(family) as probe:
                probe.bind((host, 0))
            return
        except OSError as error:
            if error.errno != errno.EADDRNOTAVAIL:
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"listening address {host} not assigned after 60s") from error
            time.sleep(0.25)


class Worker:
    """Validate the peer against the systemd main process and the pinned release."""
    def __init__(self, root, instance, uid):
        if not ID.fullmatch(instance):
            raise ValueError("invalid instance ID")
        self.id = instance
        self.unit = f"anytls-worker@{instance}.service"
        self.uid = uid
        self.pid = int(property_of(self.unit, "MainPID"))
        release = (RUN / instance).readlink()
        if release.parent != root / "releases" or self.pid <= 0:
            raise RuntimeError(f"invalid running instance: {instance}")
        self.version = release.name
        import anytls_versions
        anytls_versions.verify_worker_image(root, self.version, Path(f"/proc/{self.pid}/exe"))
        self.command("status")

    def read(self, name, request=b""):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(15 if request == b"reload" else 3)
            sock.connect(f"/run/anytls-{self.id}/{name}.sock")
            pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if (pid, uid) != (self.pid, self.uid):
                raise RuntimeError(f"{self.unit}: incorrect {name} peer credentials")
            if request:
                sock.sendall(request + b"\n")
            with sock.makefile("rb") as stream:
                data = stream.readline(16385) if request else stream.read(16385)
            if not data or len(data) > 16384 or not data.endswith(b"\n" if request else b"\n\n"):
                raise RuntimeError(f"{self.unit}: incomplete {name} response")
            return data

    def command(self, request):
        try:
            response = json.loads(self.read("control", request.encode("ascii")))
        except (OSError, ValueError, RuntimeError):
            # A worker with no remaining connections may already have exited.
            if request == "retire" and self.id not in live_ids():
                self.state = "retired"
                return
            raise
        expected = {"pause": "paused", "trial": "trial", "activate": "active",
                    "resume": "active", "retire": "retired", "reload": "active"}.get(request.split()[0])
        if (not isinstance(response, dict) or response.get("protocol") != 1 or response.get("pid") != self.pid
                or response.get("version") != self.version or response.get("state") not in ROLES
                or (expected and response["state"] != expected)):
            raise RuntimeError(f"{self.unit}: unexpected reply to {request}")
        if request == "reload" and response.get("reloaded") is not True:
            raise RuntimeError(f"{self.unit}: certificate reload not confirmed; check journalctl -u {self.unit}")
        self.status = response
        self.state = response["state"]

    def metrics(self):
        return {key: int(value) for key, value in
                (line.split() for line in self.read("metrics").decode("ascii").strip().splitlines())}

    def stop(self):
        ctl("stop", self.unit)


class Coordinator:
    def __init__(self, root):
        self.root = root

    def current(self):
        import anytls_versions
        return anytls_versions.pointer(self.root)

    def config(self):
        import anytls_install
        return anytls_install.config(self.root)

    def workers(self):
        uid = pwd.getpwnam(self.config()["user"]).pw_uid
        workers = []
        ids = live_ids()
        for instance in sorted(ids):
            try:
                workers.append(Worker(self.root, instance, uid))
            except (OSError, ValueError, RuntimeError):
                if instance in live_ids():
                    raise
        return workers

    def spawn(self, version, *, check_compatibility=False):
        import anytls_versions
        anytls_versions.verify_runtime(self.root, version)
        release = self.root / "releases" / version
        if check_compatibility:
            # Exercise the destination manager against all survivors before pausing.
            reply = subprocess.check_output(
                [release / "anytls-server-systemd", "--install-dir", self.root, "_compatible"],
                text=True, timeout=30,
            )
            if reply.strip() != "1":
                raise RuntimeError("destination manager does not support the running workers")
        instance = uuid.uuid4().hex
        unit = f"anytls-worker@{instance}.service"
        RUN.mkdir(mode=0o755, exist_ok=True)
        (RUN / instance).symlink_to(release)
        try:
            # Sockets= pulls in the socket. Never replace a pending group stop
            # if it raced the last ActiveState check in a recovery job.
            ctl("--job-mode=fail", "start", unit)
            uid = pwd.getpwnam(self.config()["user"]).pw_uid
            end = time.monotonic() + 20
            while True:
                try:
                    worker = Worker(self.root, instance, uid)
                    if worker.state != "prepared" or worker.version != version:
                        raise RuntimeError(f"{unit}: expected prepared worker for {version}")
                    worker.metrics()
                    return worker
                except (FileNotFoundError, ConnectionRefusedError):
                    if instance not in live_ids() or time.monotonic() >= end:
                        raise RuntimeError(f"{unit}: startup failed, check journalctl -u {unit}")
                    time.sleep(0.1)
        except Exception:
            ctl("stop", unit)
            raise

    def probe(self, worker):
        config = self.config()
        host, port = config["listen"].rsplit(":", 1)
        host = host.strip("[]")
        host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
        expected = None
        if config["cert"]:
            import anytls_install
            expected = anytls_install.certificate_leaf(config)
        before = worker.metrics()["connections_total"]
        # Verify the exact configured leaf, including self-signed deployments.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, int(port)), timeout=4) as raw:
                with context.wrap_socket(raw, server_hostname="localhost") as tls:
                    if expected and tls.getpeercert(binary_form=True) != expected:
                        raise HandshakeProbeError("new TLS handshake returned a different certificate")
        except OSError as error:
            raise HandshakeProbeError(f"TLS handshake probe failed: {error}") from error
        if worker.metrics()["connections_total"] <= before:
            raise HandshakeProbeError(f"{worker.unit}: TLS probe was not accepted here")

    def check_trial(self, worker):
        self.probe(worker)
        time.sleep(1)
        worker.command("status")
        if worker.state != "trial" or int(property_of(worker.unit, "MainPID")) != worker.pid:
            raise RuntimeError(f"{worker.unit}: trial process changed before commit")

    def confirm_failed_trial(self, failed, current):
        if property_of(GROUP, "ActiveState") != "active" or self.current() != current:
            raise RuntimeError(f"{failed.unit}: running intent or committed version changed after probe failure")
        workers = self.workers()
        matching = [worker for worker in workers if worker.id == failed.id]
        if (len(matching) != 1 or matching[0].pid != failed.pid or matching[0].version != failed.version
                or matching[0].state != "trial"
                or any(worker.id != failed.id and worker.state in {"trial", "active"} for worker in workers)):
            raise RuntimeError(f"{failed.unit}: trial identity or role changed after probe failure")

    def prepare_current(self, current, automatic):
        if automatic:
            limit_recovery_starts()
        return self.spawn(current)

    def activate_prepared(self, worker):
        worker.command("trial 3600")
        self.check_trial(worker)
        worker.command("activate")
        return worker

    def recover(self, *, automatic=False):
        """Reconcile observable roles, never guessing after a lost acknowledgement."""
        current = self.current()
        workers = self.workers()
        live = [w for w in workers if w.state in {"active", "trial"}]
        paused = [w for w in workers if w.state == "paused"]
        if (len(live) > 1 or len(paused) > 1 or any(w.state not in ROLES for w in workers)
                or (live and live[0].state == "active" and live[0].version != current)):
            raise RuntimeError("ambiguous worker state; inspect status before switching")
        for worker in workers:
            if worker.state == "prepared":
                worker.stop()
        old = paused[0] if paused else None
        serving = live[0] if live else None
        prepared = None
        if serving and serving.state == "trial":
            if serving.version != current or (old and old.version == current):
                serving.command("retire")
                serving = None
            else:
                try:
                    self.check_trial(serving)
                except HandshakeProbeError:
                    failed = serving
                    self.confirm_failed_trial(failed, current)
                    prepared = self.prepare_current(current, automatic)
                    failed.command("retire")
                    serving = None
                else:
                    serving.command("activate")
        if not serving and old and old.version == current:
            old.command("resume")
            print("Resumed previous worker. Saved settings and password may not be active.", file=sys.stderr)
            return old
        if not serving:
            if prepared is None:
                prepared = self.prepare_current(current, automatic)
            serving = self.activate_prepared(prepared)
        if old:
            old.command("retire")
        return serving

    def reconcile(self, *, automatic=False):
        import anytls_versions
        worker = self.recover(automatic=automatic)
        anytls_versions.record(self.root, worker.version)
        return worker

    def handover(self, old, version, timeout):
        import anytls_versions
        new = self.spawn(version, check_compatibility=True)
        if old:
            old.command("pause " + timeout)
        new.command("trial " + timeout)
        self.check_trial(new)
        if not old or version != old.version:
            anytls_versions.switch(self.root, version)
        new.command("activate")
        if old:
            old.command("retire")
        anytls_versions.record(self.root, version)
        previous = f", {old.id} retiring (timeout {timeout})" if old else ""
        print(f"{new.id} active ({version}){previous}")

    def rollback_target(self):
        import anytls_versions
        if property_of(GROUP, "ActiveState") != "active":
            raise RuntimeError("service stopping or inactive; no rollback started")
        # Never revive a retired worker. With no acceptor or pending handover,
        # require valid history but do not try to boot the broken current release.
        old = None
        if any(w.state != "retired" for w in self.workers()):
            old = self.reconcile()
        return old, anytls_versions.rollback(self.root)

    def change(self, action, timeout, download, *, rollback_source=None):
        import anytls_versions
        if action == "rollback":
            old, version = self.rollback_target()
            if rollback_source is not None and self.root / "releases" / version != rollback_source:
                raise RuntimeError("rollback target changed while waiting; retry rollback")
        else:
            old = self.reconcile()
            version = old.version
            if action == "update":
                version = anytls_versions.publish_update(self.root, *download)
                if version == old.version:
                    print("Already up to date")
                    return
        if property_of(GROUP, "ActiveState") != "active":
            raise RuntimeError("service stopping; no handover started")
        try:
            self.handover(old, version, timeout)
        except Exception:
            # Re-read both the commit point and live roles after an ambiguous reply.
            if property_of(GROUP, "ActiveState") == "active":
                result = self.reconcile()
                print(f"Handover interrupted. Serving instance {result.id} ({result.version}).",
                      file=sys.stderr)
            raise
        if action == "update":
            try:
                self.prune(3, True)
            except Exception as error:
                print(f"Upgrade succeeded, cleanup skipped or incomplete: {error}", file=sys.stderr)

    def prune(self, keep, apply):
        import anytls_versions
        workers = self.workers()
        if any(w.state not in ("active", "retired") for w in workers):
            raise RuntimeError("unresolved handover; skipping cleanup")
        active = [w.version for w in workers if w.state == "active"]
        state = property_of(GROUP, "ActiveState")
        if not ((state == "active" and active == [self.current()])
                or (state == "inactive" and not workers)):
            raise RuntimeError("cannot confirm running release; skipping cleanup")
        anytls_versions.prune(self.root, {w.version for w in workers}, keep=keep, apply=apply)

    def reload(self):
        worker, = [w for w in self.workers() if w.state == "active"]
        worker.command("reload")
        self.probe(worker)
        print(f"{worker.id}: certificate reloaded and verified by a new TLS handshake")

    def status(self, metrics):
        print(f"{GROUP} {property_of(GROUP, 'ActiveState')} current={self.current()}")
        for worker in self.workers():
            values = worker.metrics()
            print(f"{worker.id} {worker.state} pid={worker.pid} version={worker.version}"
                  f" connections={values['connections_active']} streams={values['streams_active']}")
            if worker.state == "retired":
                print("  " + json.dumps(worker.status, sort_keys=True))
            if metrics:
                for name, value in sorted(values.items()):
                    print(f"  {name} {value}")


def limit_recovery_starts():
    # Every worker gets a new unit name, so systemd's per-unit rate limit alone
    # cannot bound a sequence of early crashes across independent recovery jobs.
    RUN.mkdir(mode=0o755, exist_ok=True)
    path = RUN / "recovery-starts"
    now = time.monotonic()
    starts = [float(value) for value in path.read_text().split()] if path.exists() else []
    recent = [t for t in starts if now - t < 60]
    if len(recent) >= 5:
        raise RuntimeError("five automatic starts in one minute; inspect log and restart manually")
    path.write_text("\n".join(map(str, [*recent, now])))


def stop_workers():
    units = [f"anytls-worker@{i}.service" for i in live_ids()]
    if units:
        ctl("stop", *units)
    if live_ids():
        raise RuntimeError("worker processes still running")


def stop_group_workers():
    try:
        jobs = ctl("list-jobs", "--no-legend", timeout=SOCKET_STOP_TIMEOUT)
        if any(line.split()[1:3] == [SOCKET, "stop"] for line in jobs.splitlines()):
            # Merge only an existing stop to release the listener before worker drain.
            # Applying this mode to restart would replace its queued socket start.
            ctl("--job-mode=ignore-dependencies", "stop", SOCKET, timeout=SOCKET_STOP_TIMEOUT)
    finally:
        stop_workers()


def terminate(root, instance):
    if not ID.fullmatch(instance):
        raise RuntimeError("no matching retired instance")
    with lock(root):
        matches = [worker for worker in Coordinator(root).workers()
                   if worker.id == instance and worker.state == "retired"]
        if len(matches) != 1:
            raise RuntimeError("no matching retired instance")
        worker = matches[0]
    try:
        worker.stop()
    except subprocess.CalledProcessError:
        if instance in live_ids() and property_of(worker.unit, "MainPID") != "0":
            raise


def remove_stale_pins():
    if RUN.is_dir():
        live = live_ids()
        for path in RUN.iterdir():
            if ID.fullmatch(path.name) and path.name not in live and path.is_symlink():
                path.unlink()


def frontend_rollback_target(root, source):
    import anytls_versions
    manager = Coordinator(root)

    def select_target(workers):
        if any(worker.state not in ROLES for worker in workers):
            raise RuntimeError("ambiguous worker state; inspect status before rollback")
        active = [worker for worker in workers if worker.state == "active"]
        if active:
            current = manager.current()
            if len(active) != 1 or active[0].version != current:
                raise RuntimeError("ambiguous worker state; inspect status before rollback")
            anytls_versions.record(root, current)
        return anytls_versions.rollback(root)

    def snapshot_target():
        if property_of(GROUP, "ActiveState") != "active":
            raise RuntimeError("service stopping or inactive; no rollback started")
        workers = manager.workers()
        if any(worker.state in {"prepared", "paused", "trial"} for worker in workers):
            return None
        return select_target(workers)

    with lock(root):
        target = snapshot_target()
        if target is not None:
            return target

        release = Path(source)
        if release.parent != root / "releases":
            raise RuntimeError(f"cannot verify calling release path: {release}")
        version = release.name
        anytls_versions.verify_runtime(root, version)

    ctl("start", f"anytls-rollback-recover@{version}.service")

    with lock(root):
        target = snapshot_target()
        if target is None:
            raise RuntimeError("worker handover remains unresolved; inspect status and retry rollback")
        return target


def background(root, action, timeout, *, source=None):
    # Keep the job and both recovery triggers alive after the SSH client leaves.
    token = uuid.uuid4().hex
    unit = f"anytls-change-{token}.service"
    executable = root / "anytls-server-systemd"
    recover = f"anytls-recover@{token}.service"
    if action == "rollback":
        version = frontend_rollback_target(root, source)
        executable = root / "releases" / version / "anytls-server-systemd"
        recover = f"anytls-rollback-recover@{version}.service"
    print(f"Running {unit}", flush=True)
    result = subprocess.run([
        "systemd-run", "--quiet", "--wait", "--collect", "--service-type=exec",
        "--unit=" + unit, "--property=OnFailure=" + recover, "--property=OnSuccess=" + recover,
        executable, "_change", action, timeout,
    ])
    subprocess.run(["journalctl", "--no-pager", "--output=cat", "-u", unit])
    result.check_returncode()


def arguments():
    import anytls_install
    parser = argparse.ArgumentParser(description="Manage a portable AnyTLS systemd installation")
    parser.add_argument("--install-dir", type=Path, help="installation root (default: beside the launcher)")
    commands = parser.add_subparsers(dest="command", required=True)
    anytls_install.add_commands(commands)
    commands.add_parser("reload", help="check access and reload the active certificate").set_defaults(
        command="cert", cert=None, key=None, grant_acl=False, reload=True,
    )
    for name in ("start", "stop", "enable", "disable", "status", "metric"):
        commands.add_parser(name)
    for name in ("restart", "update", "rollback"):
        commands.add_parser(name).add_argument("--timeout", type=duration, default="1h",
                                               help="retirement deadline, e.g. 1h, 4h or infinity")
    prune = commands.add_parser("prune", help="preview cleanup, protecting current, rollback and live versions")
    prune.add_argument("--keep", type=int, default=3)
    prune.add_argument("--apply", action="store_true")
    commands.add_parser("terminate").add_argument("instance", help="retired instance ID from status")
    log = commands.add_parser("log")
    log.add_argument("-f", "--follow", action="store_true")
    log.add_argument("-n", "--lines", type=int, default=100)
    return parser


def internal(root, args, source=None):
    action, *params = args
    manager = Coordinator(root)
    if action == "_compatible" and not params:
        import anytls_install
        anytls_install.checked_units(root)
        manager.workers()
        print("1")
        return
    preparation = nullcontext()
    if action == "_change" and params[:1] == ["update"]:
        import anytls_versions
        if property_of(GROUP, "ActiveState") != "active":
            raise RuntimeError("start the service before switching")
        preparation = anytls_versions.download_update(root)
    with preparation as download, lock(root):
        if action == "_stop" and not params:
            stop_group_workers()
        elif action == "_boot" and not params:
            try:
                wait_for_address(manager.config()["listen"])
                manager.reconcile()
            except Exception:
                stop_workers()
                raise
        elif action == "_recover_rollback" and len(params) == 1:
            import anytls_versions
            if source != root / "releases" / params[0]:
                raise RuntimeError("incorrect rollback recovery tool")
            if property_of(GROUP, "ActiveState") == "active":
                anytls_versions.verify_runtime(root, params[0])
                manager.reconcile(automatic=True)
        elif action == "_recover" and len(params) == 1 and ID.fullmatch(params[0]):
            if property_of(GROUP, "ActiveState") == "active":
                manager.reconcile(automatic=True)
        elif action == "_change" and len(params) == 2 and params[0] in {"restart", "update", "rollback"}:
            if property_of(GROUP, "ActiveState") != "active":
                raise RuntimeError("start the service before switching")
            if params[0] == "rollback":
                manager.change("rollback", duration(params[1]), download, rollback_source=source)
            else:
                manager.change(params[0], duration(params[1]), download)
        else:
            raise ValueError("invalid systemd job")
        remove_stale_pins()


def main(source, default_root):
    import anytls_install
    parser = arguments()
    argv = sys.argv[1:]
    prefix = 2 if argv[:1] == ["--install-dir"] else 0
    job = argv[prefix:prefix+1]
    private = job and job[0].startswith("_")
    if private:
        root = Path(argv[1]) if prefix else default_root
    else:
        args = parser.parse_args(argv)
        root = args.install_dir or default_root
    if sys.platform != "linux" or os.geteuid() != 0:
        raise RuntimeError("run on Linux as root")
    root = root.resolve()
    if not private and args.command in {"install", "check", "adopt", "password", "uninstall", "cert"}:
        exit_status = anytls_install.run(root, source, args)
        if exit_status:
            raise SystemExit(exit_status)
        return
    checked_by_compatible = private and job[0] == "_compatible"
    if not checked_by_compatible:
        fixed = Path("/etc/systemd/system") / GROUP
        expected = anytls_install.render_units(root, anytls_install.config(root))[GROUP]
        if fixed.read_text() != expected:
            raise RuntimeError(f"{GROUP} does not match {root}; run check")
    if private:
        internal(root, argv[prefix:], source)
        return
    action = args.command
    manager = Coordinator(root)
    if action in {"start", "enable", "disable"}:
        ctl(action, GROUP)
    elif action == "stop":
        ctl("--job-mode=replace-irreversibly", "stop", GROUP, SOCKET)
        with lock(root):
            if property_of(GROUP, "ActiveState") != "active":
                stop_workers()
                remove_stale_pins()
    elif action == "log":
        os.execvp("journalctl", ["journalctl", "--no-pager", "-n", str(args.lines),
                                 "-u", "anytls-*.service", *(["-f"] if args.follow else [])])
    elif action in {"restart", "update", "rollback"}:
        background(root, action, args.timeout, source=source)
    elif action == "terminate":
        terminate(root, args.instance)
    else:
        with lock(root):
            if action in {"status", "metric"}:
                manager.status(action == "metric")
            elif action == "prune":
                manager.prune(args.keep, args.apply)
