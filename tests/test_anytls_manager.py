"""Exercise the real handover decisions, replacing systemd and the wire only."""
from contextlib import contextmanager, nullcontext
import errno
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import anytls_manager as manager
import anytls_versions as versions


class Process:
    def __init__(self, fleet, version, state):
        self.fleet, self.version, self.state = fleet, version, state
        self.id = str(len(fleet))
        self.unit = f"worker@{self.id}.service"
        self.pid = 100 + len(fleet)
        self.deadline = None
        self.timeout = None
        fleet.append(self)

    def command(self, request):
        action, *args = request.split()
        if action in {"resume", "trial"}:
            assert not any(w.state in ("trial", "active") for w in self.fleet), "two acceptors"
        if action in {"pause", "trial"}:
            self.timeout, = args
        if action == "retire":
            assert self.deadline is None
            self.deadline = self.timeout
        self.state = {"pause": "paused", "trial": "trial", "resume": "active",
                      "activate": "active", "retire": "retired"}[action]

    def stop(self):
        self.fleet.remove(self)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fleet = []
        self.current = "A"
        self.old = Process(self.fleet, "A", "active")
        self.manager = manager.Coordinator(Path("/unused"))
        self.manager.workers = lambda: self.fleet.copy()
        self.manager.current = lambda: self.current
        self.manager.spawn = lambda version: Process(self.fleet, version, "prepared")
        self.manager.check_trial = lambda worker: None

    def test_recovery_before_commit_retires_trial_before_resuming_old(self):
        self.old.command("pause 14400")
        trial = Process(self.fleet, "A", "prepared")
        trial.command("trial 14400")
        self.manager.recover()
        self.assertEqual((self.old.state, trial.state, trial.deadline), ("active", "retired", "14400"))

    def test_lost_activation_ack_does_not_reopen_old_or_reset_infinite_timeout(self):
        self.old.command("pause infinity")
        new = Process(self.fleet, "A", "active")
        self.manager.spawn = Mock(side_effect=AssertionError("active worker must not be replaced"))
        self.manager.recover()
        self.manager.recover()
        self.assertEqual((self.old.state, self.old.deadline, new.state), ("retired", "infinity", "active"))
        self.manager.spawn.assert_not_called()

    def test_activation_ack_loss_does_not_replace_worker_on_next_recovery(self):
        self.old.command("pause 3600")
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        original_command = trial.command

        def lose_activation_ack(request):
            if request == "activate":
                trial.state = "active"
                raise RuntimeError("activation acknowledgement lost")
            original_command(request)

        trial.command = lose_activation_ack
        self.manager.spawn = Mock(side_effect=AssertionError("active worker must not be replaced"))
        with self.assertRaisesRegex(RuntimeError, "acknowledgement lost"):
            self.manager.recover()
        self.manager.recover()

        self.manager.spawn.assert_not_called()
        self.assertEqual((trial.state, self.old.state), ("active", "retired"))

    def test_committed_link_wins_even_before_activation_ack(self):
        self.old.command("pause 14400")
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        self.manager.recover()
        self.assertEqual((self.old.deadline, trial.state), ("14400", "active"))

    def test_active_crash_with_old_draining_rebuilds_committed_release(self):
        self.old.command("pause infinity")
        self.old.command("retire")
        self.current = "B"
        self.manager.recover()
        self.manager.recover()
        self.assertEqual([(p.version, p.state) for p in self.fleet], [("A", "retired"), ("B", "active")])

    def test_rollback_can_rescue_unstartable_current_without_reactivating_retired(self):
        self.old.command("pause infinity")
        self.old.command("retire")
        self.current = "B"

        def spawn(version, *, check_compatibility):
            if version == "B":
                raise RuntimeError("broken current cannot start")
            return Process(self.fleet, version, "prepared")

        self.manager.spawn = spawn
        with (patch.object(manager, "property_of", return_value="active"),
              patch.object(versions, "rollback", return_value="A"),
              patch.object(versions, "switch", side_effect=lambda root, v: setattr(self, "current", v)),
              patch.object(versions, "record") as record):
            self.manager.change("rollback", "3600", None)
        self.assertEqual(self.current, "A")
        self.assertEqual([(w.version, w.state) for w in self.fleet], [("A", "retired"), ("A", "active")])
        self.assertEqual(self.old.deadline, "infinity")
        record.assert_called_once_with(self.manager.root, "A")

    def test_interrupted_rollback_uses_previous_tools_to_resume_paused_worker(self):
        self.old.command("pause 3600")
        Process(self.fleet, "B", "prepared")
        root = self.manager.root

        def verify(root, version):
            if version == "A":
                raise RuntimeError("current manager is corrupt")

        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "Coordinator", return_value=self.manager),
              patch.object(manager, "remove_stale_pins"),
              patch.object(versions, "verify_runtime", side_effect=verify),
              patch.object(versions, "record")):
            manager.internal(root, ["_recover_rollback", "B"], root / "releases/B")
        self.assertEqual(self.fleet, [self.old])
        self.assertEqual(self.old.state, "active")

    def test_queued_rollback_cannot_switch_to_a_different_target(self):
        self.manager.handover = Mock()
        with (patch.object(manager, "property_of", return_value="active"),
              patch.object(versions, "rollback", return_value="C"),
              patch.object(versions, "record"),
              self.assertRaisesRegex(RuntimeError, "target changed")):
            self.manager.change("rollback", "3600", None, rollback_source=self.manager.root / "releases/B")
        self.manager.handover.assert_not_called()
        self.assertEqual(self.old.state, "active")

    def test_rollback_refuses_to_start_a_worker_while_stopping(self):
        self.fleet.clear()
        self.manager.spawn = Mock(side_effect=AssertionError("unexpected start"))
        with (patch.object(manager, "property_of", return_value="deactivating"),
              patch.object(versions, "rollback", return_value="A"),
              self.assertRaisesRegex(RuntimeError, "stopping")):
            self.manager.change("rollback", "3600", None)

    def test_failed_reload_cannot_be_confirmed_by_a_handshake_with_the_old_leaf(self):
        self.old.unit = "worker.service"
        self.old.command = Mock(side_effect=RuntimeError("reload failed"))
        self.manager.probe = Mock()
        with patch.object(manager, "ctl"), self.assertRaisesRegex(RuntimeError, "reload failed"):
            self.manager.reload()
        self.manager.probe.assert_not_called()

    def test_prepared_is_not_an_acceptor_and_cannot_replace_live_worker(self):
        Process(self.fleet, "B", "prepared")
        self.manager.recover()
        self.assertEqual(self.fleet, [self.old])
        self.assertEqual(self.old.state, "active")

    def test_committed_trial_is_replaced_after_failed_probe_and_identity_recheck(self):
        self.fleet.clear()
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        replacement = None

        def spawn(version):
            nonlocal replacement
            replacement = Process(self.fleet, version, "prepared")
            return replacement

        def check_trial(worker):
            if worker is trial:
                raise manager.HandshakeProbeError("temporary TLS handshake failure")

        self.manager.spawn = spawn
        self.manager.check_trial = check_trial
        with patch.object(manager, "property_of", return_value="active"):
            self.assertIs(self.manager.recover(), replacement)

        self.assertEqual((trial.state, replacement.state), ("retired", "active"))

    def test_persistent_probe_failure_makes_one_limited_replacement_attempt(self):
        self.fleet.clear()
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        self.manager.spawn = lambda version: Process(self.fleet, version, "prepared")
        self.manager.check_trial = Mock(side_effect=manager.HandshakeProbeError("TLS handshake failed"))

        with (patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "limit_recovery_starts") as limit_starts,
              self.assertRaises(manager.HandshakeProbeError)):
            self.manager.recover(automatic=True)

        replacement = self.fleet[-1]
        limit_starts.assert_called_once_with()
        self.assertEqual((trial.state, replacement.state), ("retired", "trial"))
        self.assertEqual(self.manager.check_trial.call_count, 2)

    def test_failed_replacement_preparation_preserves_committed_trial(self):
        self.fleet.clear()
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        self.manager.spawn = Mock(side_effect=RuntimeError("replacement preparation failed"))
        self.manager.check_trial = Mock(side_effect=manager.HandshakeProbeError("TLS handshake failed"))

        with (patch.object(manager, "property_of", return_value="active"),
              self.assertRaisesRegex(RuntimeError, "replacement preparation failed")):
            self.manager.recover()

        self.manager.spawn.assert_called_once_with("B")
        self.assertEqual(trial.state, "trial")

    def test_committed_trial_is_not_replaced_for_non_handshake_error(self):
        self.fleet.clear()
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        self.manager.spawn = Mock(side_effect=AssertionError("unexpected replacement"))
        self.manager.check_trial = Mock(side_effect=RuntimeError("status identity failed"))

        with self.assertRaisesRegex(RuntimeError, "status identity failed"):
            self.manager.recover()

        self.manager.spawn.assert_not_called()
        self.assertEqual(trial.state, "trial")

    def test_committed_trial_is_not_replaced_when_identity_recheck_fails(self):
        self.fleet.clear()
        trial = Process(self.fleet, "B", "trial")
        self.current = "B"
        self.manager.spawn = Mock(side_effect=AssertionError("unexpected replacement"))
        probe_error = manager.HandshakeProbeError("TLS handshake failed")

        def fail_after_role_change(worker):
            worker.state = "active"
            raise probe_error

        self.manager.check_trial = fail_after_role_change
        with patch.object(manager, "property_of", return_value="active"), \
                self.assertRaisesRegex(RuntimeError, "changed"):
            self.manager.recover()

        self.manager.spawn.assert_not_called()
        self.assertEqual(trial.state, "active")

    def test_unknown_or_ambiguous_state_fails_closed(self):
        other = Process(self.fleet, "A", "active")
        with self.assertRaises(RuntimeError):
            self.manager.recover()
        self.assertEqual((self.old.state, other.state), ("active", "active"))


class PortableEntryTests(unittest.TestCase):
    def test_waiting_manager_pins_its_own_modules_across_link_switch(self):
        import fcntl
        import os
        import shutil
        import subprocess
        import tempfile

        launcher = Path(manager.__file__).with_name("anytls-server-systemd")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "releases" / "1.0.0"
            new = old.with_name("1.0.1")
            for release in (old, new):
                (release / "scripts").mkdir(parents=True)
                shutil.copy(launcher, release)
                (release / "scripts" / "anytls_manager.py").write_text(
                    "def main(source, root):\n"
                    "    print(root, flush=True)\n"
                    "    input()\n"
                    "    import dependency\n"
                    "    print(dependency.version)\n"
                )
                (release / "scripts" / "dependency.py").write_text(f"version = {release.name!r}\n")
            (root / "current").symlink_to(old)
            entry = root / launcher.name
            entry.symlink_to("current/" + launcher.name)
            with subprocess.Popen([sys.executable, "-I", entry], text=True, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as process:
                try:
                    self.assertEqual(process.stdout.readline().strip(), str(root.resolve()))
                    (root / "current").unlink()
                    (root / "current").symlink_to(new)
                    directory_fd = os.open(old, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        self.assertEqual(process.communicate("\n", timeout=5)[0].strip(), "1.0.0")
                        fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(directory_fd)
                finally:
                    process.kill()


@contextmanager
def recording_lock(events):
    events.append("lock")
    try:
        yield
    finally:
        events.append("unlock")


class JobTests(unittest.TestCase):
    def test_address_wait_only_retries_an_unassigned_specific_ip(self):
        with (patch.object(manager.socket, "socket") as sock,
              patch.object(manager.time, "sleep") as sleep):
            bind = sock.return_value.__enter__.return_value.bind
            manager.wait_for_address("[::]:443")
            manager.wait_for_address("127.0.0.1:443")
            bind.assert_not_called()
            bind.side_effect = [OSError(errno.EADDRNOTAVAIL, "pending"), None]
            manager.wait_for_address("192.0.2.4:443")
            self.assertEqual(bind.call_count, 2)
            sleep.assert_called_once()
            bind.side_effect = OSError(errno.EADDRNOTAVAIL, "pending")
            with (patch.object(manager.time, "monotonic", side_effect=[0, 60]),
                  self.assertRaisesRegex(RuntimeError, "192.0.2.4")):
                manager.wait_for_address("192.0.2.4:443")
            bind.side_effect = PermissionError("permission denied")
            with self.assertRaises(PermissionError):
                manager.wait_for_address("[2001:db8::1]:443")

    def test_rollback_job_and_recovery_use_previous_manager(self):
        root = Path("/data/anytls")
        source = root / "releases" / "2.0.0"
        with (patch.object(manager, "frontend_rollback_target", return_value="1.2.3-custom.4") as select_target,
              patch.object(manager.subprocess, "run") as run):
            manager.background(root, "rollback", "3600", source=source)
        job = run.call_args_list[0].args[0]
        select_target.assert_called_once_with(root, source)
        self.assertIn(root / "releases/1.2.3-custom.4/anytls-server-systemd", job)
        self.assertIn("--property=OnFailure=anytls-rollback-recover@1.2.3-custom.4.service", job)

    def test_front_rollback_recovers_pending_role_before_selecting_target(self):
        root = Path("/data/anytls")
        source = root / "releases" / "2.0.0"
        events = []
        pending = Mock(state="paused")
        active = Mock(state="active", version="2.0.0")
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(side_effect=[[pending], [active]])
        coordinator.current = Mock(return_value="2.0.0")

        def ctl(*args, **kwargs):
            events.append(("ctl", args, kwargs))
            return ""

        with (patch.object(manager, "lock", side_effect=lambda _root: recording_lock(events)),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "ctl", side_effect=ctl),
              patch.object(versions, "verify_runtime", side_effect=lambda _root, version:
                           events.append(("verify", version)) or version) as verify,
              patch.object(versions, "record", side_effect=lambda *_args: events.append("record")),
              patch.object(versions, "rollback", side_effect=lambda _root:
                           events.append("rollback") or "1.0.0")):
            target = manager.frontend_rollback_target(root, source)

        self.assertEqual(target, "1.0.0")
        self.assertEqual(coordinator.workers.call_count, 2)
        verify.assert_called_once_with(root, source.name)
        start = ("ctl", ("start", f"anytls-rollback-recover@{source.name}.service"), {})
        start_index = events.index(start)
        self.assertLess(events.index(("verify", source.name)), events.index("unlock"))
        self.assertEqual(events[start_index - 1], "unlock")
        self.assertEqual(events[start_index + 1], "lock")
        self.assertEqual(events.count("lock"), 2)
        self.assertEqual(events.count("unlock"), 2)

    def test_front_rollback_records_one_stable_active_snapshot_without_recovery(self):
        root = Path("/data/anytls")
        active = Mock(state="active", version="2.0.0")
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(return_value=[active])
        coordinator.current = Mock(return_value="2.0.0")
        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "ctl") as ctl,
              patch.object(versions, "record") as record,
              patch.object(versions, "rollback", return_value="1.0.0")):
            self.assertEqual(manager.frontend_rollback_target(root, Path("/unused")), "1.0.0")

        coordinator.workers.assert_called_once_with()
        record.assert_called_once_with(root, "2.0.0")
        ctl.assert_not_called()

    def test_front_rollback_preserves_history_rescue_without_an_acceptor(self):
        root = Path("/data/anytls")
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(return_value=[Mock(state="retired")])
        coordinator.current = Mock(side_effect=AssertionError("no active release to inspect"))
        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "ctl") as ctl,
              patch.object(versions, "record") as record,
              patch.object(versions, "rollback", return_value="1.0.0")):
            self.assertEqual(manager.frontend_rollback_target(root, Path("/unused")), "1.0.0")

        coordinator.workers.assert_called_once_with()
        record.assert_not_called()
        ctl.assert_not_called()

    def test_front_rollback_rejects_unverified_recovery_source(self):
        root = Path("/data/anytls")
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(return_value=[Mock(state="trial")])
        with (patch.object(manager, "lock", side_effect=lambda _root: nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(manager, "ctl") as ctl,
              self.assertRaisesRegex(RuntimeError, "release")):
            manager.frontend_rollback_target(root, root / "not-a-release")

        ctl.assert_not_called()
        coordinator.workers.assert_called_once_with()

    def test_front_rollback_reports_recovery_failure_without_second_snapshot(self):
        root = Path("/data/anytls")
        source = root / "releases" / "2.0.0"
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(return_value=[Mock(state="trial")])
        with (patch.object(manager, "lock", side_effect=lambda _root: nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(versions, "verify_runtime", return_value=source.name),
              patch.object(manager, "ctl", side_effect=manager.subprocess.CalledProcessError(1, "systemctl")),
              self.assertRaises(manager.subprocess.CalledProcessError)):
            manager.frontend_rollback_target(root, source)

        coordinator.workers.assert_called_once_with()

    def test_front_rollback_fails_if_recovery_leaves_pending_role(self):
        root = Path("/data/anytls")
        source = root / "releases" / "2.0.0"
        coordinator = manager.Coordinator(root)
        coordinator.workers = Mock(side_effect=[[Mock(state="paused")], [Mock(state="trial")]])
        with (patch.object(manager, "lock", side_effect=lambda _root: nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "property_of", return_value="active"),
              patch.object(versions, "verify_runtime", return_value=source.name),
              patch.object(manager, "ctl") as ctl,
              self.assertRaisesRegex(RuntimeError, "retry")):
            manager.frontend_rollback_target(root, source)

        ctl.assert_called_once_with("start", f"anytls-rollback-recover@{source.name}.service")
        self.assertEqual(coordinator.workers.call_count, 2)

    def test_compatible_checks_all_units_before_worker_protocols(self):
        import anytls_install
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "install"
            root.mkdir()
            unit_dir = Path(directory) / "units"
            unit_dir.mkdir()
            settings = {"listen": "127.0.0.1:18443"}
            expected = anytls_install.render_units(root, settings)
            for name, content in expected.items():
                (unit_dir / name).write_text(content)
            worker_unit = unit_dir / anytls_install.WORKER_SERVICE
            worker_unit.write_text(worker_unit.read_text() + "# comment differs\n")

            with (patch.object(anytls_install, "UNIT_DIR", unit_dir),
                  patch.object(anytls_install, "config", return_value=settings),
                  patch.object(manager.Coordinator, "workers") as workers,
                  self.assertRaisesRegex(anytls_install.InstallError, "anytls-worker@.service")):
                manager.internal(root, ["_compatible"])

            workers.assert_not_called()

    def test_stop_job_merges_only_queued_socket_stop_while_locked(self):
        events = []

        def ctl(*args, **kwargs):
            events.append((args, kwargs))
            if args[0] == "list-jobs":
                return "123 anytls-managed.socket stop waiting"

        with (patch.object(manager, "lock", return_value=recording_lock(events)),
              patch.object(manager, "ctl", side_effect=ctl),
              patch.object(manager, "stop_workers", side_effect=lambda: events.append("workers")),
              patch.object(manager, "remove_stale_pins")):
            manager.internal(Path("/data/anytls"), ["_stop"])

        self.assertEqual(events[0], "lock")
        self.assertEqual(events[1][0][0], "list-jobs")
        self.assertEqual(events[2][0], ("--job-mode=ignore-dependencies", "stop", manager.SOCKET))
        self.assertLess(sum(options["timeout"] for _, options in events[1:3]), 10)
        self.assertEqual(events[3:], ["workers", "unlock"])

    def test_stop_job_does_not_replace_a_queued_socket_restart(self):
        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "ctl", return_value="123 anytls-managed.socket restart waiting") as ctl,
              patch.object(manager, "stop_workers") as stop_workers,
              patch.object(manager, "remove_stale_pins")):
            manager.internal(Path("/data/anytls"), ["_stop"])

        self.assertFalse(any("stop" in call.args for call in ctl.call_args_list))
        stop_workers.assert_called_once_with()

    def test_stop_job_cleans_workers_after_list_jobs_failure(self):
        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "ctl", side_effect=TimeoutError("list-jobs timed out")),
              patch.object(manager, "stop_workers") as stop_workers,
              patch.object(manager, "remove_stale_pins"),
              self.assertRaisesRegex(TimeoutError, "list-jobs timed out")):
            manager.internal(Path("/data/anytls"), ["_stop"])

        stop_workers.assert_called_once_with()

    def test_ctl_passes_explicit_timeout_to_systemctl(self):
        with patch.object(manager.subprocess, "run", return_value=Mock(stdout="ok\n")) as run:
            self.assertEqual(manager.ctl("stop", manager.SOCKET, timeout=4), "ok")

        self.assertEqual(run.call_args.args[0], ["systemctl", "--no-pager", "stop", manager.SOCKET])
        self.assertEqual(run.call_args.kwargs["timeout"], 4)

    def test_terminate_releases_installation_lock_before_waiting(self):
        events = []
        instance = "0123456789abcdef0123456789abcdef"

        worker = Mock(id=instance, state="retired")
        worker.stop.side_effect = lambda: events.append("stop")

        def workers():
            events.append("verify")
            return [worker]

        coordinator = Mock()
        coordinator.workers.side_effect = workers
        with (patch.object(manager, "lock", return_value=recording_lock(events)),
              patch.object(manager, "Coordinator", return_value=coordinator)):
            manager.terminate(Path("/data/anytls"), instance)

        self.assertEqual(events, ["lock", "verify", "unlock", "stop"])

    def test_terminate_accepts_a_confirmed_worker_exit_after_stop_error(self):
        instance = "0123456789abcdef0123456789abcdef"
        worker = Mock(id=instance, state="retired")
        worker.stop.side_effect = manager.subprocess.CalledProcessError(1, "systemctl stop")
        coordinator = Mock()
        coordinator.workers.return_value = [worker]
        with (patch.object(manager, "lock", return_value=nullcontext()),
              patch.object(manager, "Coordinator", return_value=coordinator),
              patch.object(manager, "live_ids", return_value=set())):
            manager.terminate(Path("/data/anytls"), instance)

        worker.stop.assert_called_once_with()

    def test_plain_reload_checks_configured_access_without_granting_permissions(self):
        with patch.object(sys, "argv", ["anytls-server-systemd", "reload"]):
            args = manager.arguments().parse_args()
        with patch.object(sys, "argv", ["anytls-server-systemd", "cert", "--reload"]):
            self.assertEqual(args, manager.arguments().parse_args())
        self.assertFalse(args.grant_acl)

    def test_rejected_reload_and_missing_ack_are_errors(self):
        worker = object.__new__(manager.Worker)
        worker.pid, worker.version, worker.unit = 42, "1.0.1", "test.service"
        for marker in ('', ', "reloaded":false'):
            worker.read = Mock(return_value='{"protocol":1,"pid":42,"version":"1.0.1","state":"active"'
                               + marker + '}')
            with self.assertRaises(RuntimeError):
                worker.command("reload")

    def test_slow_download_leaves_installation_lock_available_for_recovery(self):
        import fcntl
        import tempfile
        from contextlib import contextmanager
        from unittest.mock import patch
        import anytls_versions as versions

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            @contextmanager
            def slow_download(_root):
                # A second lock owner must be able to run while network IO is in progress.
                with (root / ".anytls-update.lock").open("a") as other:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                yield "1.0.2", None

            with patch.object(manager, "property_of", return_value="active"), \
                    patch.object(versions, "download_update", slow_download), \
                    patch.object(manager.Coordinator, "change") as change, \
                    patch.object(manager, "remove_stale_pins"):
                manager.internal(root, ["_change", "update", "infinity"])
            change.assert_called_once_with("update", "infinity", ("1.0.2", None))
