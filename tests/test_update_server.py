import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from urllib.parse import urlsplit
from unittest import mock
from contextlib import nullcontext


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "update-server.py"
SYSTEMCTL = r'''#!/usr/bin/env python3
import json, os, sys
path = os.environ["ANYTLS_TEST_STATE"]
server_path = os.environ["ANYTLS_TEST_SERVER_PATH"]
with open(path, encoding="utf-8") as source:
    state = json.load(source)
if sys.argv[1] == "show":
    active = state["active"]
    exec_start = os.environ.get("ANYTLS_TEST_EXEC_START", server_path)
    mode = os.environ.get("ANYTLS_TEST_RESTART_MODE", "")
    if mode == "increment-before-first" and state["restart_calls"] == 1 and state["post_restart_shows"] == 0:
        state["n_restarts"] += 1
    if mode == "increment-first" and state["restart_calls"] == 1 and state["post_restart_shows"] == 1:
        state["n_restarts"] += 1
    if state["restart_calls"]:
        state["post_restart_shows"] += 1
    with open(path, "w", encoding="utf-8") as destination:
        json.dump(state, destination)
    for key, value in (("LoadState", "loaded"), ("ActiveState", active),
                       ("SubState", "running" if active == "active" else "dead"),
                       ("MainPID", 4242 if active == "active" else 0),
                       ("NRestarts", state["n_restarts"]),
                       ("ExecStart", "{ path=" + exec_start + " ; argv[]=" + exec_start + " ; ignore_errors=no ; }")):
        print(f"{key}={value}")
elif sys.argv[1] == "restart":
    state["restart_calls"] += 1
    mode = os.environ.get("ANYTLS_TEST_RESTART_MODE", "")
    state["n_restarts"] = 0
    state["post_restart_shows"] = 0
    will_fail = mode == "fail-all" or (mode == "fail-first" and state["restart_calls"] == 1)
    state["active"] = "failed" if will_fail else "inactive"
    with open(path, "w", encoding="utf-8") as destination:
        json.dump(state, destination)
    if will_fail:
        print("injected restart failure", file=sys.stderr)
        raise SystemExit(1)
    state["active"] = "active"
    with open(path, "w", encoding="utf-8") as destination:
        json.dump(state, destination)
elif sys.argv[1] == "stop":
    state["stop_calls"] += 1
    if state["active"] != "failed":
        state["active"] = "inactive"
    with open(path, "w", encoding="utf-8") as destination:
        json.dump(state, destination)
elif sys.argv[1] == "reset-failed":
    state["reset_calls"] = state.get("reset_calls", 0) + 1
    if state["active"] == "failed":
        state["active"] = "inactive"
    with open(path, "w", encoding="utf-8") as destination:
        json.dump(state, destination)
else:
    raise SystemExit(2)
'''


class FileTransport:
    """Local file-backed release transport; the updater still validates HTTPS URLs."""

    def __init__(self, root, requests):
        self.root = root
        self.requests = requests

    def open(self, request, timeout):
        url = request.full_url
        self.requests.append(url)
        relative = Path(urlsplit(url).path.lstrip("/"))
        return self.root.joinpath(*relative.parts).open("rb")


class UpdateServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="anytls-update-test-")
        self.root = Path(self.temp.name)
        self.install_dir = self.root / "install"
        self.install_dir.mkdir()
        self.release_dir = self.root / "release"
        self.release_dir.mkdir()
        self.bin_dir = self.root / "bin"
        self.bin_dir.mkdir()
        self.state_path = self.root / "systemd.json"
        self.state_path.write_text(
            json.dumps({"active": "active", "restart_calls": 0, "stop_calls": 0, "reset_calls": 0, "n_restarts": 0, "post_restart_shows": 0})
        )
        self.proc_root = self.root / "no-procfs"
        self.proc_root.mkdir()
        self._write_server(self.install_dir / "anytls-server", "0.5.7-custom.1")
        (self.install_dir / "anytls-client").write_bytes(b"old client")
        (self.install_dir / "anytls-client").chmod(0o755)
        (self.install_dir / "server.env").write_text("PASSWORD=deployed-value\n")
        (self.install_dir / "README.md").write_text("old documentation\n")
        systemctl = self.bin_dir / "systemctl"
        systemctl.write_text(SYSTEMCTL)
        systemctl.chmod(0o755)
        self.env = {
            "PATH": str(self.bin_dir) + os.pathsep + os.environ.get("PATH", ""),
            "ANYTLS_TEST_STATE": str(self.state_path),
            "ANYTLS_TEST_SERVER_PATH": str(self.install_dir / "anytls-server"),
        }
        self.requests = []
        self._write_release()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def _server_source(version, failure=None):
        check = (
            "if '--version' in sys.argv:\n    print(%r, file=sys.stderr)\n    raise SystemExit(127)\n" % failure
            if failure
            else "if '--version' in sys.argv:\n    print('anytls-server ' + VERSION)\n    raise SystemExit(0)\n"
        )
        return (
            "#!" + sys.executable + "\n"
            "import sys, time\n"
            "VERSION = %r\n" % version
            + check
            + "if '--serve' in sys.argv:\n    while True:\n        time.sleep(60)\n"
            + "raise SystemExit(2)\n"
        ).encode()

    def _write_server(self, path, version, failure=None):
        path.write_bytes(self._server_source(version, failure))
        path.chmod(0o755)

    def _write_release(self, *, tag="custom-v0.5.7.2", version="0.5.7-custom.2", failure=None, symlink=False):
        archive_name = "anytls-linux-aarch64-%s.tar.gz" % tag
        archive_path = self.release_dir / archive_name
        with tarfile.open(archive_path, "w:gz") as tar:
            self._add_dir(tar, "./")
            self._add_file(tar, "./anytls-server", self._server_source(version, failure), 0o755)
            self._add_file(tar, "./anytls-client", b"new client", 0o755)
            self._add_file(tar, "./LICENSE", b"new license\n", 0o644)
            self._add_file(tar, "./README.md", b"new documentation\n", 0o644)
            self._add_file(tar, "./server.env", b"must not install\n", 0o600)
            self._add_file(tar, "./scripts/update-server.py", b"packaged updater\n", 0o755)
            self._add_file(tar, "./examples/systemd/anytls-server.service", b"example unit\n", 0o644)
            self._add_file(tar, "./examples/systemd/server.env", b"example arguments\n", 0o644)
            self._add_dir(tar, "./docs/")
            self._add_file(tar, "./docs/RELEASE_NOTES.md", b"release notes\n", 0o644)
            if symlink:
                link = tarfile.TarInfo("./docs/link.md")
                link.type = tarfile.SYMTYPE
                link.linkname = "../../server.env"
                tar.addfile(link)
        digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        (self.release_dir / (archive_name + ".sha256")).write_text(digest + "  " + archive_name + "\n")
        metadata = {
            "tag_name": tag,
            "draft": False,
            "prerelease": False,
            "assets": [
                {"name": archive_name, "browser_download_url": "https://assets.test/" + archive_name},
                {"name": archive_name + ".sha256", "browser_download_url": "https://assets.test/" + archive_name + ".sha256"},
            ],
        }
        (self.release_dir / "latest").write_text(json.dumps(metadata))

    @staticmethod
    def _add_dir(tar, name):
        entry = tarfile.TarInfo(name)
        entry.type = tarfile.DIRTYPE
        entry.mode = 0o755
        tar.addfile(entry)

    @staticmethod
    def _add_file(tar, name, content, mode):
        entry = tarfile.TarInfo(name)
        entry.size = len(content)
        entry.mode = mode
        tar.addfile(entry, io.BytesIO(content))

    def _module(self):
        spec = importlib.util.spec_from_file_location("update_server", SCRIPT)
        if spec is None or spec.loader is None:
            self.fail("could not load scripts/update-server.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.RELEASE_API_URL = "https://api.test/latest"
        module.URL_OPENER = FileTransport(self.release_dir, self.requests)
        module.PROC_ROOT = self.proc_root
        module.STABILITY_WINDOW_SECONDS = 0.03
        module.STARTUP_TIMEOUT_SECONDS = 0.2
        module.POLL_INTERVAL_SECONDS = 0.005
        return module

    def _run(
        self,
        *arguments,
        install_dir=None,
        fail_second_replace=False,
        interrupt_install=False,
        interrupt_restart=False,
        interrupt_signal=signal.SIGTERM,
        service_identity=((4242, 1),),
    ):
        module = self._module()
        output, error = io.StringIO(), io.StringIO()
        original_replace = module.os.replace
        replace_count = 0

        def replace(source, destination):
            nonlocal replace_count
            replace_count += 1
            if fail_second_replace and replace_count == 2:
                raise OSError("injected replacement failure")
            result = original_replace(source, destination)
            if interrupt_install and replace_count == 1:
                os.kill(os.getpid(), interrupt_signal)
            return result

        original_manage = module.manage_service
        restart_count = 0

        def manage(action, service):
            nonlocal restart_count
            restart_count += 1
            if action == "restart" and interrupt_restart and restart_count == 1:
                os.kill(os.getpid(), signal.SIGTERM)
            return original_manage(action, service)

        replace_patch = mock.patch.object(module.os, "replace", side_effect=replace) if (fail_second_replace or interrupt_install) else nullcontext()
        restart_patch = mock.patch.object(module, "manage_service", side_effect=manage) if interrupt_restart else nullcontext()
        identity_patch = (
            mock.patch.object(module, "process_tree_server_identities", return_value=service_identity)
            if service_identity is not None
            else nullcontext()
        )
        with mock.patch.dict(os.environ, self.env, clear=False):
            with mock.patch.object(module.platform, "system", return_value="Linux"):
                with mock.patch.object(module.platform, "machine", return_value="aarch64"):
                    with mock.patch.object(module.platform, "libc_ver", return_value=("glibc", "2.40")):
                        with replace_patch, restart_patch, identity_patch:
                            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                                selected_install_dir = install_dir if install_dir is not None else self.install_dir
                                result = module.main(list(arguments) + ["--install-dir", str(selected_install_dir)])
        return result, output.getvalue(), error.getvalue()

    def test_installs_verified_release_and_preserves_deployment_config(self):
        updater = self.install_dir / "scripts/update-server.py"
        updater.parent.mkdir()
        updater.write_text("local updater\n")
        unit = self.install_dir / "examples/systemd/anytls-server.service"
        unit.parent.mkdir(parents=True)
        unit.write_text("local service\n")
        result, output, error = self._run("--service", "anytls-server.service")
        self.assertEqual(result, 0, error)
        self.assertIn("0.5.7-custom.2", output)
        version = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(version.stdout.strip(), "anytls-server 0.5.7-custom.2")
        self.assertEqual((self.install_dir / "server.env").read_text(), "PASSWORD=deployed-value\n")
        self.assertEqual(updater.read_text(), "local updater\n")
        self.assertEqual(unit.read_text(), "local service\n")
        self.assertFalse((unit.parent / "server.env").exists())
        self.assertEqual((self.install_dir / "README.md").read_text(), "new documentation\n")
        self.assertTrue((self.install_dir / "docs/RELEASE_NOTES.md").is_file())
        client = self.install_dir / "anytls-client"
        self.assertEqual(client.read_bytes(), b"new client")
        self.assertTrue(client.stat().st_mode & 0o111)
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 1)

    def test_check_and_equal_or_newer_versions_do_not_download_or_restart(self):
        original = (self.install_dir / "anytls-server").read_bytes()
        result, output, error = self._run("--check")
        self.assertEqual(result, 0, error)
        self.assertIn("available", output.lower())
        self.assertEqual((self.install_dir / "anytls-server").read_bytes(), original)
        self.assertFalse((self.install_dir / ".anytls-update.lock").exists())
        self.assertFalse(any(".tar.gz" in url or ".sha256" in url for url in self.requests))
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

        for version in ("0.5.7-custom.2", "0.5.7-custom.3"):
            with self.subTest(version=version):
                self._write_server(self.install_dir / "anytls-server", version)
                before = (self.install_dir / "anytls-server").read_bytes()
                result, _output, error = self._run()
                self.assertEqual(result, 0, error)
                self.assertEqual((self.install_dir / "anytls-server").read_bytes(), before)
                self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_standard_and_custom_release_names_match_release_workflow(self):
        module = self._module()
        with mock.patch.object(module.platform, "system", return_value="Linux"):
            with mock.patch.object(module.platform, "machine", return_value="x86_64"):
                with mock.patch.object(module.platform, "libc_ver", return_value=("glibc", "2.36")):
                    self.assertEqual(
                        module.linux_asset_names("v0.5.8")[0],
                        "anytls-linux-x86_64-0.5.8.tar.gz",
                    )
                    self.assertEqual(
                        module.linux_asset_names("custom-v0.5.7.2")[0],
                        "anytls-linux-x86_64-custom-v0.5.7.2.tar.gz",
                    )

    def test_legacy_updater_refuses_managed_markers_but_allows_generic_current_layout(self):
        independent = self.install_dir / "releases" / "standalone"
        independent.mkdir(parents=True)
        module = self._module()
        module.refuse_managed_directory(independent)
        state = self.install_dir / ".anytls-versions.json"
        state.write_text('{"schema": 1, "releases": {}, "history": []}\n')
        (independent / ".anytls-release.json").write_text("{}\n")
        # A failed adoption may leave a registered staged release beside the restored legacy binary.
        module.refuse_managed_directory(self.install_dir)
        managed_state = self.install_dir / "managed.json"
        managed_state.write_text("{}")
        result, _output, error = self._run("--check")
        self.assertNotEqual(result, 0)
        self.assertIn("managed installation", error)
        self.assertFalse(self.requests)

        state.unlink()
        with self.assertRaisesRegex(module.UpdateError, "managed installation"):
            module.refuse_managed_directory(self.install_dir)
        managed_state.unlink()
        releases = self.install_dir / "releases"
        version_dir = releases / "0.5.7-custom.1"
        version_dir.mkdir(parents=True)
        self._write_server(version_dir / "anytls-server", "0.5.7-custom.1")
        current = self.install_dir / "current"
        current.symlink_to("releases/0.5.7-custom.1")
        result, output, error = self._run("--check", install_dir=current)
        self.assertEqual(result, 0, error)
        self.assertIn("Update available", output)
        self.assertEqual(self.requests, ["https://api.test/latest"])

        managed_state.write_text("{}")
        with self.assertRaisesRegex(module.UpdateError, "managed release directory"):
            module.refuse_managed_directory(current)
        managed_state.unlink()
        (version_dir / ".anytls-release.json").write_text("{}\n")
        for managed_path in (self.install_dir, current, version_dir):
            with self.subTest(path=managed_path):
                with self.assertRaisesRegex(module.UpdateError, "managed"):
                    module.refuse_managed_directory(managed_path)

    def test_archive_filter_includes_managed_release_tools(self):
        module = self._module()
        for path in (
            "anytls-server-systemd",
            "scripts/anytls_versions.py",
            "scripts/anytls_install.py",
            "scripts/anytls_manager.py",
            "scripts/update-server.py",
        ):
            with self.subTest(path=path):
                self.assertFalse(module.is_release_file(path))
                self.assertTrue(module.is_release_file(path, managed=True))

    def test_restart_stability_baseline_allows_systemd_counter_reset(self):
        self.state_path.write_text(
            json.dumps({"active": "active", "restart_calls": 0, "stop_calls": 0, "reset_calls": 0, "n_restarts": 7, "post_restart_shows": 0})
        )
        self.env["ANYTLS_TEST_RESTART_MODE"] = "reset-count"
        result, _output, error = self._run()
        self.assertEqual(result, 0, error)
        self.assertEqual(json.loads(self.state_path.read_text())["n_restarts"], 0)

    def test_automatic_restart_before_first_stability_sample_rolls_back(self):
        self.env["ANYTLS_TEST_RESTART_MODE"] = "increment-before-first"
        result, _output, error = self._run()
        self.assertNotEqual(result, 0)
        self.assertIn("automatically restarted", error)
        version = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(version.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 2)

    def test_active_unrelated_unit_is_rejected_before_asset_download(self):
        result, _output, error = self._run(service_identity=())
        self.assertNotEqual(result, 0)
        self.assertIn("does not run", error)
        self.assertFalse(any(".tar.gz" in url or ".sha256" in url for url in self.requests))
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_active_unit_is_refused_before_download_when_procfs_is_unavailable(self):
        self.proc_root.rmdir()
        result, _output, error = self._run(service_identity=None)
        self.assertNotEqual(result, 0)
        self.assertIn("executable identity", error)
        self.assertFalse(any(".tar.gz" in url or ".sha256" in url for url in self.requests))
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_inactive_direct_unit_can_start_and_ambiguous_wrapper_is_refused(self):
        state = json.loads(self.state_path.read_text())
        state["active"] = "inactive"
        self.state_path.write_text(json.dumps(state))
        result, _output, error = self._run()
        self.assertEqual(result, 0, error)
        self.assertEqual(json.loads(self.state_path.read_text())["active"], "active")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 1)

    def test_inactive_wrapper_and_glob_pattern_are_refused_without_restarting(self):
        state = json.loads(self.state_path.read_text())
        state["active"] = "inactive"
        self.state_path.write_text(json.dumps(state))
        self.env["ANYTLS_TEST_EXEC_START"] = "/opt/anytls/start.sh"
        result, _output, error = self._run()
        self.assertNotEqual(result, 0)
        self.assertIn("configured wrapper", error)
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

        self.env.pop("ANYTLS_TEST_EXEC_START")
        result, _output, error = self._run("--service", "anytls-*.service")
        self.assertNotEqual(result, 0)
        self.assertIn("literal systemd unit", error)
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_failed_inactive_upgrade_restores_files_without_starting_old_server(self):
        state = json.loads(self.state_path.read_text())
        state["active"] = "inactive"
        self.state_path.write_text(json.dumps(state))
        self.env["ANYTLS_TEST_RESTART_MODE"] = "fail-all"

        result, _output, error = self._run()

        self.assertNotEqual(result, 0)
        self.assertIn("prior service state restored", error)
        version = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(version.stdout.strip(), "anytls-server 0.5.7-custom.1")
        state = json.loads(self.state_path.read_text())
        self.assertEqual(state["active"], "inactive")
        self.assertEqual(state["restart_calls"], 1)
        self.assertEqual(state["stop_calls"], 1)
        self.assertEqual(state["reset_calls"], 1)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

    def test_stale_backup_is_reported_before_same_version_noop(self):
        self._write_server(self.install_dir / "anytls-server", "0.5.7-custom.2")
        stale = self.install_dir / ".anytls-update-backup-interrupted"
        stale.mkdir()
        (stale / "anytls-server").write_bytes(b"recoverable copy")

        result, _output, error = self._run()

        self.assertNotEqual(result, 0)
        self.assertIn(str(stale), error)
        self.assertFalse(self.requests)
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_mid_install_failure_and_sigterm_restore_original_binary(self):
        self._write_release()
        result, _output, error = self._run(fail_second_replace=True)
        self.assertNotEqual(result, 0)
        self.assertIn("injected replacement failure", error)
        restored = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(restored.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

        result, _output, error = self._run(interrupt_install=True)
        self.assertEqual(result, 128 + signal.SIGTERM, error)
        restored = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(restored.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

        result, _output, error = self._run(interrupt_install=True, interrupt_signal=signal.SIGHUP)
        self.assertEqual(result, 128 + signal.SIGHUP, error)
        self.assertIn("interrupted by SIGHUP", error)
        restored = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(restored.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

    def test_sigterm_during_restart_restores_and_restarts_old_server(self):
        self._write_release()
        result, _output, error = self._run(interrupt_restart=True)
        self.assertEqual(result, 128 + signal.SIGTERM, error)
        restored = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(restored.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 1)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

    def test_restart_failure_restores_old_files_and_restarts_old_server(self):
        self.env["ANYTLS_TEST_RESTART_MODE"] = "fail-first"
        result, _output, error = self._run()
        self.assertNotEqual(result, 0)
        self.assertIn("injected restart failure", error)
        version = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(version.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual((self.install_dir / "README.md").read_text(), "old documentation\n")
        self.assertEqual((self.install_dir / "anytls-client").read_bytes(), b"old client")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 2)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

    def test_staged_runtime_error_or_archive_link_leaves_installation_untouched(self):
        for options, expected in (({"failure": "GLIBC_2.38 not found"}, "glibc_2.38"), ({"symlink": True}, "link")):
            with self.subTest(options=options):
                self._write_release(**options)
                original = (self.install_dir / "anytls-server").read_bytes()
                result, _output, error = self._run()
                self.assertNotEqual(result, 0)
                self.assertIn(expected, error.lower())
                self.assertEqual((self.install_dir / "anytls-server").read_bytes(), original)
                self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 0)

    def test_uncompressed_pax_metadata_is_bounded_before_tar_parsing(self):
        module = self._module()
        module.MAX_UNPACKED_BYTES = 1024 * 1024
        archive_path = self.root / "large-pax-metadata.tar.gz"
        with tarfile.open(archive_path, "w:gz", format=tarfile.PAX_FORMAT) as archive:
            member = tarfile.TarInfo("./anytls-server")
            member.mode = 0o755
            member.size = len(b"server")
            member.pax_headers = {"comment": "x" * (2 * 1024 * 1024)}
            archive.addfile(member, io.BytesIO(b"server"))
        stage = self.root / "stage"
        stage.mkdir()

        with self.assertRaisesRegex(module.UpdateError, "unpacked-size limit"):
            module.extract_release(archive_path, stage)

        self.assertEqual(list(stage.iterdir()), [])

    def test_unstable_restart_rolls_back_and_failed_rollback_keeps_backup(self):
        self.env["ANYTLS_TEST_RESTART_MODE"] = "increment-first"
        result, _output, error = self._run()
        self.assertNotEqual(result, 0)
        self.assertIn("restart", error.lower())
        version = subprocess.run([str(self.install_dir / "anytls-server"), "--version"], check=True, capture_output=True, text=True)
        self.assertEqual(version.stdout.strip(), "anytls-server 0.5.7-custom.1")
        self.assertEqual(json.loads(self.state_path.read_text())["restart_calls"], 2)
        self.assertEqual(list(self.install_dir.glob(".anytls-update-backup-*")), [])

        self.env["ANYTLS_TEST_RESTART_MODE"] = "fail-all"
        result, _output, error = self._run()
        self.assertNotEqual(result, 0)
        self.assertIn("backup", error.lower())
        backups = list(self.install_dir.glob(".anytls-update-backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertTrue((backups[0] / "anytls-server").is_file())


@unittest.skipUnless(Path("/proc").is_dir(), "requires Linux procfs")
class ProcessIdentityTests(unittest.TestCase):
    def test_main_process_can_be_a_wrapper_with_server_descendant(self):
        spec = importlib.util.spec_from_file_location("update_server", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        command = ["/bin/sh", "-c", "%s -c 'import time; time.sleep(60)' & wait" % sys.executable]
        wrapper = subprocess.Popen(command, start_new_session=True)
        try:
            for _ in range(100):
                if module.process_tree_server_identities(wrapper.pid, sys.executable):
                    return
                time.sleep(0.01)
            self.fail("the wrapper's executable descendant was not found")
        finally:
            os.killpg(wrapper.pid, signal.SIGTERM)
            wrapper.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
