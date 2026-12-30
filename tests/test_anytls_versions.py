import contextlib
import fcntl
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "anytls_versions.py"


def load_versions():
    spec = importlib.util.spec_from_file_location("anytls_versions", SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load scripts/anytls_versions.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AnyTLSVersionsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="anytls-versions-test-")
        self.root = Path(self.temp.name) / "install"
        self.root.mkdir()
        self.module = load_versions()

    def tearDown(self):
        self.temp.cleanup()

    @staticmethod
    def make_source(parent, version, version_marker=None):
        source = Path(parent) / ("source-" + version)
        source.mkdir()
        source.joinpath("anytls-server").write_text(
            "#!" + sys.executable + "\n"
            "import pathlib, sys\n"
            "if '--version' in sys.argv:\n"
            + ("    pathlib.Path(%r).write_text('called\\n')\n" % str(version_marker) if version_marker else "")
            + "    print('anytls-server " + version + "')\n"
            "    raise SystemExit(0)\n"
            "raise SystemExit(2)\n"
        )
        source.joinpath("anytls-server").chmod(0o755)
        for name in ("anytls-client", "anytls-server-systemd"):
            source.joinpath(name).write_text("#!/bin/sh\nexit 0\n")
            source.joinpath(name).chmod(0o755)
        scripts = source / "scripts"
        scripts.mkdir()
        for name in ("anytls_versions.py", "anytls_install.py", "anytls_manager.py", "update-server.py"):
            scripts.joinpath(name).write_text("#!/usr/bin/env python3\n# " + name + "\n")
            scripts.joinpath(name).chmod(0o755)
        (source / "docs").mkdir()
        (source / "docs" / "RELEASE_NOTES.md").write_text("bundled release notes\n")
        (source / "server.env").write_text("PASSWORD=must-not-copy\n")
        (source / "releases").mkdir()
        (source / "releases" / "previous-version").write_text("must-not-copy\n")
        (source / ".anytls-update-backup-old").mkdir()
        (source / ".anytls-update-backup-old" / "server.env").write_text("must-not-copy\n")
        return source

    def install_version(self, version):
        source = self.make_source(self.root.parent, version)
        self.assertEqual(self.module.publish(self.root, source), version)
        self.module.switch(self.root, version)
        self.module.record(self.root, version)
        return source

    def test_strict_umask_does_not_hide_new_releases_from_service_user(self):
        version = "0.5.7-custom.1"
        source = self.make_source(self.root.parent, version)
        old_mask = os.umask(0o077)
        try:
            self.module.publish(self.root, source)
        finally:
            os.umask(old_mask)
        self.assertTrue((self.root / "releases").stat().st_mode & 0o001)
        self.assertTrue((self.root / "releases" / version).stat().st_mode & 0o001)

    @unittest.skipUnless(sys.platform == "linux", "requires /proc file descriptor links")
    def test_deleted_worker_image_must_match_registered_server_and_original_path(self):
        version = "0.5.7-custom.1"
        self.install_version(version)
        binary = self.root / "releases" / version / "anytls-server"
        with binary.open("rb") as running:
            binary.unlink()
            proc_image = Path(f"/proc/self/fd/{running.fileno()}")
            self.module.verify_worker_image(self.root, version, proc_image)
            with self.assertRaises(self.module.VersionError):
                self.module.verify_worker_image(self.root, "0.5.7-custom.2", proc_image)
        binary.write_bytes(b"unexpected executable")
        with binary.open("rb") as running:
            binary.unlink()
            with self.assertRaises(self.module.VersionError):
                self.module.verify_worker_image(self.root, version, Path(f"/proc/self/fd/{running.fileno()}"))

    def test_publish_switch_record_and_rollback_keep_ordered_owned_history(self):
        first_source = self.install_version("0.5.7-custom.1")
        source_before = {path.relative_to(first_source): path.read_bytes() for path in first_source.rglob("*") if path.is_file()}
        second_source = self.install_version("0.5.7-custom.2")

        self.assertEqual(self.module.current(self.root), "0.5.7-custom.2")
        self.assertEqual(self.module.rollback(self.root), "0.5.7-custom.1")
        self.assertEqual(self.module.verify(self.root, "0.5.7-custom.1"), "0.5.7-custom.1")
        self.assertEqual(
            {path.relative_to(first_source): path.read_bytes() for path in first_source.rglob("*") if path.is_file()},
            source_before,
        )
        self.assertEqual((self.root / "releases" / "0.5.7-custom.2" / "docs" / "RELEASE_NOTES.md").read_text(), "bundled release notes\n")
        self.assertTrue(second_source.is_dir())
        self.assertFalse((self.root / "releases" / "0.5.7-custom.2" / "server.env").exists())
        self.assertFalse((self.root / "releases" / "0.5.7-custom.2" / "releases").exists())
        self.assertFalse((self.root / "releases" / "0.5.7-custom.2" / ".anytls-update-backup-old").exists())

    def test_runtime_verification_ignores_document_changes_but_full_verification_does_not(self):
        self.install_version("0.5.7-custom.1")
        release = self.root / "releases" / "0.5.7-custom.1"
        (release / "docs" / "RELEASE_NOTES.md").write_text("updated documentation\n")
        (release / "README.md").write_text("updated readme\n")

        self.assertEqual(self.module.verify_runtime(self.root, "0.5.7-custom.1"), "0.5.7-custom.1")
        with self.assertRaisesRegex(self.module.VersionError, "modified or unrecognized"):
            self.module.verify(self.root, "0.5.7-custom.1")

    def test_prune_ignores_current_documentation_changes_and_removes_verified_old_release(self):
        versions = ["0.5.7-custom.1", "0.5.7-custom.2", "0.5.7-custom.3"]
        for version in versions:
            self.install_version(version)
        current_docs = self.root / "releases" / versions[-1] / "docs" / "RELEASE_NOTES.md"
        current_docs.write_text("updated documentation\n")

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.module.prune(self.root, protected=set(), keep=1, apply=True)

        self.assertIn("REMOVED " + versions[0], output.getvalue())
        self.assertFalse((self.root / "releases" / versions[0]).exists())
        self.assertTrue((self.root / "releases" / versions[1]).is_dir())
        self.assertTrue((self.root / "releases" / versions[2]).is_dir())

    def test_runtime_verification_rejects_injected_python_module(self):
        self.install_version("0.5.7-custom.1")
        injected = self.root / "releases" / "0.5.7-custom.1" / "scripts" / "unexpected.py"
        injected.write_text("print('untrusted module')\n")

        with self.assertRaisesRegex(self.module.VersionError, "modified or unrecognized"):
            self.module.verify_runtime(self.root, "0.5.7-custom.1")
        self.assertEqual(injected.read_text(), "print('untrusted module')\n")

    def test_verify_current_and_prune_hash_files_without_executing_server(self):
        marker = self.root.parent / "version-command-marker"
        source = self.make_source(self.root.parent, "0.5.7-custom.1", marker)
        self.module.publish(self.root, source)
        self.module.switch(self.root, "0.5.7-custom.1")
        self.module.record(self.root, "0.5.7-custom.1")
        self.assertTrue(marker.is_file())
        marker.unlink()

        self.module.verify(self.root, "0.5.7-custom.1")
        self.assertEqual(self.module.current(self.root), "0.5.7-custom.1")
        with contextlib.redirect_stdout(io.StringIO()):
            self.module.prune(self.root, protected=set(), keep=1, apply=True)

        self.assertFalse(marker.exists())

    def test_record_of_current_version_is_idempotent(self):
        self.install_version("0.5.7-custom.1")
        state = self.root / self.module.STATE_NAME
        before = state.read_bytes()
        modified = state.stat().st_mtime_ns
        (self.root / "releases" / "0.5.7-custom.1" / "anytls-server").write_text("damaged\n")

        self.module.record(self.root, "0.5.7-custom.1")

        self.assertEqual(state.read_bytes(), before)
        self.assertEqual(state.stat().st_mtime_ns, modified)

    def test_pointer_and_switch_can_leave_a_damaged_current_release(self):
        self.install_version("0.5.7-custom.1")
        second = self.make_source(self.root.parent, "0.5.7-custom.2")
        self.module.publish(self.root, second)
        damaged = self.root / "releases" / "0.5.7-custom.1" / "anytls-server"
        damaged.write_text("damaged\n")

        self.assertEqual(self.module.pointer(self.root), "0.5.7-custom.1")
        with self.assertRaises(self.module.VersionError):
            self.module.verify_runtime(self.root, "0.5.7-custom.1")
        self.assertEqual(self.module.switch(self.root, "0.5.7-custom.2"), "0.5.7-custom.2")
        self.assertEqual(self.module.pointer(self.root), "0.5.7-custom.2")

    def test_rollback_uses_trusted_history_and_healthy_target_without_checking_bad_current(self):
        self.install_version("0.5.7-custom.1")
        self.install_version("0.5.7-custom.2")
        damaged = self.root / "releases" / "0.5.7-custom.2" / "anytls-server-systemd"
        damaged.write_text("damaged\n")

        self.assertEqual(self.module.rollback(self.root), "0.5.7-custom.1")

    def test_rollback_rejects_history_that_does_not_match_current(self):
        self.install_version("0.5.7-custom.1")
        self.install_version("0.5.7-custom.2")
        state_path = self.root / self.module.STATE_NAME
        state = json.loads(state_path.read_text())
        state["history"] = ["0.5.7-custom.1", "0.5.7-custom.2"]
        state_path.write_text(json.dumps(state))

        with self.assertRaisesRegex(self.module.VersionError, "history does not match current"):
            self.module.rollback(self.root)

    def test_publish_retry_registers_only_an_exact_unregistered_release(self):
        source = self.make_source(self.root.parent, "0.5.7-custom.1")
        interruption = self.module.VersionError("simulated interruption")
        with mock.patch.object(self.module, "_write_state", side_effect=interruption):
            with self.assertRaisesRegex(self.module.VersionError, "simulated interruption"):
                self.module.publish(self.root, source, reuse_identical=True)

        release = self.root / "releases" / "0.5.7-custom.1"
        self.assertTrue(release.is_dir())
        state = self.module._read_state(self.root, missing_ok=True)
        self.assertNotIn("0.5.7-custom.1", state["releases"])

        self.assertEqual(self.module.publish(self.root, source, reuse_identical=True), "0.5.7-custom.1")
        self.assertEqual(self.module.verify(self.root, "0.5.7-custom.1"), "0.5.7-custom.1")
        state = self.module._read_state(self.root, missing_ok=True)
        self.assertIn("0.5.7-custom.1", state["releases"])

    def test_publish_retry_preserves_unregistered_release_with_extra_file(self):
        source = self.make_source(self.root.parent, "0.5.7-custom.1")
        interruption = self.module.VersionError("simulated interruption")
        with mock.patch.object(self.module, "_write_state", side_effect=interruption):
            with self.assertRaisesRegex(self.module.VersionError, "simulated interruption"):
                self.module.publish(self.root, source, reuse_identical=True)

        release = self.root / "releases" / "0.5.7-custom.1"
        extra = release / "scripts" / "unexpected.py"
        extra.write_text("must survive\n")
        with self.assertRaisesRegex(self.module.VersionError, "modified or unrecognized"):
            self.module.publish(self.root, source, reuse_identical=True)
        self.assertEqual(extra.read_text(), "must survive\n")
        state = self.module._read_state(self.root, missing_ok=True)
        self.assertNotIn("0.5.7-custom.1", state["releases"])

    def test_runtime_verification_rejects_mode_drift_and_nested_mount(self):
        self.install_version("0.5.7-custom.1")
        release = self.root / "releases" / "0.5.7-custom.1"
        executable = release / "anytls-server-systemd"
        executable.chmod(0o644)
        with self.assertRaisesRegex(self.module.VersionError, "modified or unrecognized"):
            self.module.verify_runtime(self.root, "0.5.7-custom.1")

        executable.chmod(0o755)
        with mock.patch.object(self.module, "_mountpoints", return_value={executable}):
            with self.assertRaisesRegex(self.module.VersionError, "nested mount"):
                self.module.verify_runtime(self.root, "0.5.7-custom.1")

    def test_publish_retry_does_not_repair_mismatched_registered_release(self):
        source = self.make_source(self.root.parent, "0.5.7-custom.1")
        self.module.publish(self.root, source)
        damaged = self.root / "releases" / "0.5.7-custom.1" / "anytls-server"
        damaged.write_text("damaged\n")

        with self.assertRaisesRegex(self.module.VersionError, "modified or unrecognized"):
            self.module.publish(self.root, source, reuse_identical=True)
        self.assertEqual(damaged.read_text(), "damaged\n")
        self.assertIn("0.5.7-custom.1", self.module._read_state(self.root)["releases"])

    def test_publish_update_retry_registers_exact_release_after_state_write_interruption(self):
        version = "0.5.7-custom.1"
        source = self.make_source(self.root.parent, version)
        interruption = self.module.VersionError("simulated interruption")
        with mock.patch.object(self.module, "_write_state", side_effect=interruption):
            with self.assertRaisesRegex(self.module.VersionError, "simulated interruption"):
                self.module.publish_update(self.root, version, source)

        self.assertEqual(self.module.publish_update(self.root, version, source), version)
        self.assertEqual(self.module.verify(self.root, version), version)

    def test_update_redownloads_package_to_recover_unregistered_release(self):
        version = "0.5.7-custom.1"
        source = self.make_source(self.root.parent, version)
        interruption = self.module.VersionError("simulated interruption")
        with mock.patch.object(self.module, "_write_state", side_effect=interruption):
            with self.assertRaisesRegex(self.module.VersionError, "simulated interruption"):
                self.module.publish(self.root, source, reuse_identical=True)

        class Updater:
            class UpdateError(RuntimeError):
                pass

            def latest_release(self):
                return {"version": version, "version_key": self.module._version_key(version)}

            def verified_archive(self, _release, download_dir):
                return download_dir / "verified.tar.gz"

            def extract_release(self, _archive, stage, *, managed):
                if not managed:
                    raise AssertionError("managed artifacts must use the managed release filter")
                shutil.copytree(source, stage, dirs_exist_ok=True)

            @staticmethod
            def server_version(_binary):
                return self.module._version_key(version), version

            def __init__(self, module):
                self.module = module

        with mock.patch.object(self.module, "_load_updater", return_value=Updater(self.module)):
            with self.module.download_update(self.root) as download:
                self.assertIsNotNone(download[1])
                self.assertEqual(self.module.publish_update(self.root, *download), version)

        self.assertEqual(self.module.verify(self.root, version), version)

    def test_publish_refuses_existing_version_and_source_symlinks(self):
        source = self.make_source(self.root.parent, "0.5.7-custom.1")
        self.module.publish(self.root, source)
        with self.assertRaisesRegex(self.module.VersionError, "already exists"):
            self.module.publish(self.root, source)
        # Installer retries may reuse only the exact previously staged package.
        self.assertEqual(self.module.publish(self.root, source, reuse_identical=True), "0.5.7-custom.1")
        (source / "anytls-client").write_text("different contents")
        with self.assertRaisesRegex(self.module.VersionError, "already exists"):
            self.module.publish(self.root, source, reuse_identical=True)

        linked_source = self.root.parent / "linked-source"
        shutil.copytree(source, linked_source)
        (linked_source / "docs" / "link.md").symlink_to(source / "anytls-client")
        with self.assertRaisesRegex(self.module.VersionError, "symlink"):
            self.module.publish(self.root, linked_source)

    def test_prune_uses_history_protection_and_only_removes_verified_release(self):
        versions = [f"0.5.7-custom.{number}" for number in range(1, 5)]
        for version in versions:
            self.install_version(version)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.module.prune(self.root, protected=set(), keep=3, apply=False)
        self.assertIn("0.5.7-custom.1", output.getvalue())
        self.assertIn("WOULD REMOVE", output.getvalue())
        self.assertTrue((self.root / "releases" / versions[0]).is_dir())

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.module.prune(self.root, protected={versions[0]}, keep=2, apply=True)
        self.assertIn("protected", output.getvalue())
        self.assertTrue((self.root / "releases" / versions[0]).is_dir())
        self.assertIn("REMOVED " + versions[1], output.getvalue())
        self.assertFalse((self.root / "releases" / versions[1]).exists())
        self.assertTrue((self.root / "releases" / versions[2]).is_dir())
        self.assertTrue((self.root / "releases" / versions[3]).is_dir())

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.module.prune(self.root, protected=set(), keep=1, apply=True)
        self.assertFalse((self.root / "releases" / versions[0]).exists())
        self.assertFalse((self.root / "releases" / versions[1]).exists())
        self.assertTrue((self.root / "releases" / versions[2]).is_dir())
        self.assertTrue((self.root / "releases" / versions[3]).is_dir())

    def test_prune_skips_modified_release_unknown_directory_and_shared_locked_release(self):
        versions = [f"0.5.7-custom.{number}" for number in range(1, 5)]
        for version in versions:
            self.install_version(version)

        corrupt = self.root / "releases" / versions[0]
        (corrupt / "user-file").write_text("must survive\n")
        unknown = self.root / "releases" / "user-managed"
        unknown.mkdir()
        (unknown / "data").write_text("untouched\n")
        locked_path = self.root / "releases" / versions[1]
        descriptor = os.open(locked_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        fcntl.flock(descriptor, fcntl.LOCK_SH)
        try:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.module.prune(self.root, protected=set(), keep=1, apply=True)
        finally:
            os.close(descriptor)

        self.assertIn("modified or unrecognized", output.getvalue())
        self.assertIn("locked", output.getvalue())
        self.assertTrue((corrupt / "user-file").is_file())
        self.assertTrue((unknown / "data").is_file())
        self.assertTrue(locked_path.is_dir())

    def test_corrupt_history_fails_closed_without_deleting_releases(self):
        version = "0.5.7-custom.1"
        self.install_version(version)
        state = json.loads((self.root / self.module.STATE_NAME).read_text())
        state["history"].append("0.5.7-custom.999")
        (self.root / self.module.STATE_NAME).write_text(json.dumps(state))

        with self.assertRaisesRegex(self.module.VersionError, "history"):
            self.module.prune(self.root, protected=set(), keep=1, apply=True)
        self.assertTrue((self.root / "releases" / version).is_dir())

    def update(self):
        with self.module.download_update(self.root) as download:
            return self.module.publish_update(self.root, *download)

    def test_update_returns_current_if_latest_is_not_newer_and_reuses_staged_release(self):
        current_version = "0.5.7-custom.1"
        staged_version = "0.5.7-custom.2"
        self.install_version(current_version)
        staged_source = self.make_source(self.root.parent, staged_version)
        self.module.publish(self.root, staged_source)

        class Updater:
            class UpdateError(RuntimeError):
                pass

            def latest_release(self):
                return {
                    "tag": "custom-v0.5.7.2",
                    "version": self.version,
                    "version_key": self.module._version_key(self.version),
                }

            def __init__(self, version, module):
                self.version = version
                self.module = module

            def verified_archive(self, *_args):
                raise AssertionError("verified staged release should be reused")

        with mock.patch.object(self.module, "_load_updater", return_value=Updater(current_version, self.module)):
            self.assertEqual(self.update(), current_version)
        with mock.patch.object(self.module, "_load_updater", return_value=Updater(staged_version, self.module)):
            self.assertEqual(self.update(), staged_version)
        self.assertEqual(self.module.current(self.root), current_version)

    def test_update_publishes_verified_archive_without_switching_or_recording(self):
        version = "0.5.7-custom.2"
        tag = "custom-v0.5.7.2"
        source = self.make_source(self.root.parent, version)
        archive_name = f"anytls-linux-x86_64-{tag}.tar.gz"
        archive_path = self.root.parent / archive_name
        with tarfile.open(archive_path, "w:gz") as archive:
            archive.add(source, arcname=".")

        updater = self.module._load_updater()
        release = {
            "tag": tag,
            "version": version,
            "version_key": self.module._version_key(version),
        }

        with mock.patch.object(self.module, "_load_updater", return_value=updater), \
                mock.patch.object(updater, "latest_release", return_value=release), \
                mock.patch.object(updater, "verified_archive", return_value=archive_path):
            with self.module.download_update(self.root) as (selected, stage):
                self.assertEqual(selected, version)
                self.assertIsNotNone(stage)
                self.assertFalse((stage / "server.env").exists())
                self.assertEqual(self.module.publish_update(self.root, selected, stage), version)
                self.assertEqual(self.module.verify_runtime(self.root, version), version)

        self.assertFalse((self.root / "releases" / version / "server.env").exists())
        self.assertFalse((self.root / "current").is_symlink())
        state = self.module._read_state(self.root)
        self.assertEqual(state["history"], [])
        self.assertIn(version, state["releases"])

    def test_prune_refuses_writable_release_parent_before_deleting_anything(self):
        for version in ["1.0.0", "1.0.1", "1.0.2"]:
            self.install_version(version)
        releases = self.root / "releases"
        releases.chmod(0o777)
        with self.assertRaises(self.module.VersionError):
            self.module.prune(self.root, set(), keep=1, apply=True)
        self.assertTrue((releases / "1.0.0").exists())

    def test_deletion_failure_is_reported_to_the_caller(self):
        for version in ("1.0.0", "1.0.1", "1.0.2"):
            self.install_version(version)
        with mock.patch.object(shutil, "rmtree", side_effect=OSError("read only")), \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(self.module.VersionError, "cleanup failed"):
                self.module.prune(self.root, set(), keep=1, apply=True)

    def test_unexpected_version_or_sync_failure_does_not_publish_or_switch(self):
        self.install_version("1.0.0")
        source = self.make_source(self.root.parent, "1.0.1")
        with self.assertRaisesRegex(self.module.VersionError, "expected 1.0.2"):
            self.module.publish_update(self.root, "1.0.2", source)
        with mock.patch.object(self.module, "_fsync_directory", side_effect=OSError("sync failed")):
            with self.assertRaisesRegex(OSError, "sync failed"):
                self.module.publish_update(self.root, "1.0.1", source)
        self.assertFalse((self.root / "releases" / "1.0.1").exists())
        self.assertEqual(self.module.current(self.root), "1.0.0")

    def test_publish_rejects_same_device_mountpoint_in_allowlisted_tree(self):
        source = self.make_source(self.root.parent, "0.5.7-custom.1")
        mounted_directory = source / "docs"
        with mock.patch.object(self.module, "_mountpoints", return_value={mounted_directory}):
            with self.assertRaisesRegex(self.module.VersionError, "nested mount"):
                self.module.publish(self.root, source)


if __name__ == "__main__":
    unittest.main()
