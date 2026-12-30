"""Run only in a disposable VM after installing a fresh local test service (see docs/SYSTEMD.md)."""
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import subprocess
import sys
import time


def run(*args):
    return subprocess.check_output([manager, *args], text=True, timeout=120)


def instances():
    result = run("metric")
    workers = {}
    for line in result.splitlines():
        match = re.match(r"^([a-f0-9]{32}) (\w+) pid=(\d+)", line)
        if match:
            instance, state, pid = match.groups()
            assert instance not in workers, result
            row = workers[instance] = {"state": state, "pid": int(pid)}
        elif line.startswith("  connections_total "):
            row["total"] = int(line.split()[1])
        elif line.startswith("  {"):
            retired = json.loads(line)
            row["remaining"] = retired["remaining"]
            row["timeout"] = retired["timeout"]
    print(workers, flush=True)
    return workers


def sole_active(workers):
    assert all(w["state"] in {"active", "retired"} for w in workers.values()), workers
    active, = [key for key, row in workers.items() if row["state"] == "active"]
    return active


def frame(command, stream, data=b""):
    return struct.pack(">BIH", command, stream, len(data)) + data


def read(tls):
    def exact(length):
        result = b""
        while len(result) < length:
            data = tls.recv(length - len(result))
            if not data:
                raise EOFError
            result += data
        return result
    command, stream, length = struct.unpack(">BIH", exact(7))
    return command, stream, exact(length)


def tls_connection():
    raw = socket.create_connection(("127.0.0.1", 18443), timeout=10)
    return ssl._create_unverified_context().wrap_socket(raw, server_hostname="localhost")


def authenticate(tls, password):
    tls.sendall(hashlib.sha256(password).digest() + b"\0\0" + frame(4, 0, b"v=2"))
    assert read(tls)[0] == 10


def connect():
    tls = tls_connection()
    authenticate(tls, b"vm-test")
    return tls


def exchange(tls, target):
    tls.sendall(frame(2, 1, b"outgoing"))
    assert target.recv(8, socket.MSG_WAITALL) == b"outgoing"
    target.sendall(b"return")
    assert read(tls) == (2, 1, b"return")


@contextmanager
def connected_stream():
    with connect() as old, socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(10)
        addr = b"\1" + socket.inet_aton("127.0.0.1") + struct.pack(">H", listener.getsockname()[1])
        old.sendall(frame(1, 1) + frame(2, 1, addr))
        assert read(old) == (7, 1, b"")
        with listener.accept()[0] as target:
            target.settimeout(10)
            exchange(old, target)
            yield old, target


def check_routing(before, retired, old, target):
    active = sole_active(before)
    assert before[retired]["state"] == "retired"
    assert before[retired]["timeout"] is None
    with connect():
        exchange(old, target)
        after = instances()
        assert sole_active(after) == active
        assert after[active]["total"] == before[active]["total"] + 1
        assert after[retired]["total"] == before[retired]["total"]
    return active


def check_stop(command):
    with connected_stream() as (old, target):
        stopping = subprocess.Popen(command)
        deadline = time.monotonic() + 10
        while True:
            with socket.socket() as client:
                client.settimeout(2)
                if client.connect_ex(("127.0.0.1", 18443)) == errno.ECONNREFUSED:
                    break
            assert time.monotonic() < deadline, "listener stayed open during drain"
            time.sleep(.2)
        assert stopping.poll() is None, "stop returned with an open stream"
        exchange(old, target)
    assert stopping.wait(timeout=45) == 0
    assert not instances()


def check_password_rotation():
    subprocess.run([manager, "password", "--stdin"], input=b"vm-next\n", check=True)
    with tls_connection() as inflight:
        run("restart")
        authenticate(inflight, b"vm-test")
    with tls_connection() as fresh:
        authenticate(fresh, b"vm-next")
    with tls_connection() as rejected:
        try:
            authenticate(rejected, b"vm-test")
        except (EOFError, ConnectionResetError):
            return
        raise AssertionError("a fresh connection accepted the old password")


def exercise():
    print(run("start"), flush=True)
    initial = sole_active(instances())
    with connected_stream() as (old, target):
        print(run("restart", "--timeout", "infinity"), flush=True)
        killed = check_routing(instances(), initial, old, target)
        subprocess.run(["systemctl", "kill", "--signal=KILL",
                        f"anytls-worker@{killed}.service"], check=True)
        end = time.monotonic() + 45
        while time.monotonic() < end:
            time.sleep(1)
            workers = instances()
            if killed not in workers and any(w["state"] == "active" for w in workers.values()):
                break
        else:
            raise AssertionError("no automatic recovery with an older worker still draining")
        recovered = check_routing(workers, initial, old, target)

    with connected_stream() as (timed, target):
        print(run("restart", "--timeout", "12s"), flush=True)
        start = time.monotonic()
        workers = instances()
        sampled = time.monotonic()
        assert sole_active(workers) != recovered
        assert workers[recovered]["timeout"] == 12
        remaining = workers[recovered]["remaining"]
        assert 1 < remaining <= 12, workers
        exchange(timed, target)
        # The worker rounds the remaining duration up to whole seconds.
        timed.settimeout(remaining + 5)
        assert not timed.recv(1)
        closed = time.monotonic()
        assert start + remaining - 1 <= closed <= sampled + remaining + 5, "unexpected retirement time"
    check_stop([manager, "stop"])
    run("start")
    subprocess.run(["systemctl", "restart", "anytls-managed.service"], check=True, timeout=120)
    check_stop(["systemctl", "stop", "anytls-managed.service"])
    run("start")
    check_password_rotation()
    run("stop")
    assert not instances()
    with socket.socket() as client:
        client.settimeout(3)
        assert client.connect_ex(("127.0.0.1", 18443)) != 0
    print("systemd smoke passed", flush=True)


if __name__ == "__main__":
    if not __debug__:
        sys.exit("this test requires Python assertions")
    if sys.argv[1:] != ["--disposable-vm"] or os.geteuid():
        sys.exit("requires --disposable-vm in a dedicated root test VM")
    manager = Path("/data/anytls/anytls-server-systemd")
    exercise()
