"""Focused tests for the host integration owned by anytls_install."""
import argparse
import contextlib
import importlib.util
import io
import json
import os
import ssl
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "anytls_install.py"
sys.path.insert(0, str(ROOT / "scripts"))


def load_module():
    spec = importlib.util.spec_from_file_location("anytls_install", SCRIPT)
    if spec is None or spec.loader is None:
        raise AssertionError("could not load scripts/anytls_install.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class AnyTLSInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="anytls-install-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "install"
        self.root.mkdir()
        self.install = load_module()

    def test_cli_registers_host_actions_and_explicit_certificate_options(self):
        parser = argparse.ArgumentParser()
        subparsers = parser.add_subparsers(dest="command", required=True)
        self.install.add_commands(subparsers)

        for command in ("check", "install", "adopt", "uninstall", "password", "cert"):
            self.assertIn(command, subparsers.choices)
        args = parser.parse_args(["cert", "--grant-acl", "--reload"])
        self.assertTrue(args.grant_acl)
        self.assertTrue(args.reload)

    def test_install_options_survive_config_and_only_limit_workers(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        options = ["install", "--listen", "127.0.0.1:443", "--password-file", "/root/input"]
        args = parser.parse_args([*options, "--server-arg=--watch-cert", "--limit-nofile", "1048576",
                                  "--", "--max-streams", "65536", "--log-level", "warn"])
        settings = self.install.install_settings(self.root, args)
        with mock.patch.object(self.install.os, "fchown"):
            self.install._write_config(self.root, settings, allow_replace=False)
        saved = self.install.config(self.root)
        self.assertEqual(saved["args"], ["--watch-cert", "--max-streams", "65536", "--log-level", "warn"])
        units = self.install.render_units(self.root, saved)
        worker = units.pop("anytls-worker@.service")
        self.assertIn("LimitNOFILE=1048576\n", worker)
        self.assertIn("--watch-cert --max-streams 65536 --log-level warn", worker)
        self.assertFalse(any("LimitNOFILE=" in unit for unit in units.values()))
        self.assertNotIn("LimitNOFILE=", self.install.render_units(
            self.root, self.install.install_settings(self.root, parser.parse_args(options))
        )["anytls-worker@.service"])

    def test_install_rejects_conflicts_and_early_exit_on_both_argument_paths(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        options = ["install", "--listen", "127.0.0.1:443", "--password-file", "/root/input"]
        for arg in ("--password", "-p", "--key=override", "--managed", "--listen", "--managed-check",
                    "--metrics-socket", "--help", "-h", "--version", "-V"):
            for extra in (["--server-arg=" + arg], ["--", arg]):
                with self.subTest(extra=extra), self.assertRaises(self.install.InstallError):
                    self.install.install_settings(self.root, parser.parse_args(options + extra))

    def test_install_refuses_limit_above_linux_ceiling_before_creating_account(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["install", "--listen", "127.0.0.1:443", "--password-file", "/input",
                                  "--limit-nofile", "1048577"])
        with (mock.patch.object(self.install, "_require_root"),
              mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
              mock.patch.object(Path, "read_text", return_value="1048576\n"),
              mock.patch.object(self.install, "_systemd_version"),
              mock.patch.object(self.install, "_password_bytes", return_value=b"test"),
              mock.patch.object(self.install, "_ensure_service_identity") as create,
              self.assertRaisesRegex(self.install.InstallError, "nr_open")):
            self.install._install(self.root, self.root, args)
        create.assert_not_called()

    def test_invalid_file_limits_cannot_enter_worker_unit(self):
        path = self.root / "managed.json"
        for value in (0, -1, True, 1.5, "42\nUser=root", 2**64):
            path.write_text(json.dumps({"listen": "127.0.0.1:443", "limit_nofile": value}))
            path.chmod(0o600)
            with self.subTest(limit=value), self.assertRaises(self.install.InstallError):
                self.install.config(self.root)

    def test_generated_units_delegate_listening_credentials_and_recovery(self):
        units = self.install.render_units(
            self.root,
            {"listen": "127.0.0.1:18443", "cert": "/etc/ssl/server.pem",
             "key": "/etc/ssl/server.key", "user": "anytls", "group": "anytls",
             "supplementary_groups": ["ssl-cert"], "args": ["--watch-cert"]},
        )

        managed = units["anytls-managed.service"]
        socket = units["anytls-managed.socket"]
        worker = units["anytls-worker@.service"]
        recover = units["anytls-recover@.service"]
        rollback_recover = units["anytls-rollback-recover@.service"]
        self.assertIn("RequiresMountsFor=" + str(self.root), managed)
        self.assertIn("Restart=on-failure", recover)
        self.assertIn("Type=oneshot", managed)
        self.assertIn("RemainAfterExit=yes", managed)
        self.assertIn("Requires=anytls-managed.socket", managed)
        self.assertIn("TimeoutStopSec=40s", managed)
        self.assertIn("ExecStart=" + str(self.root / "anytls-server-systemd") + " _boot", managed)
        self.assertIn("ExecStopPost=" + str(self.root / "anytls-server-systemd") + " _stop", managed)
        self.assertIn("PartOf=anytls-managed.service", socket)
        self.assertIn("ListenStream=127.0.0.1:18443", socket)
        self.assertIn("Service=anytls-managed.service", socket)
        self.assertIn("Accept=no", socket)
        self.assertIn("Type=exec", worker)
        self.assertIn("Sockets=anytls-managed.socket", worker)
        self.assertIn("NonBlocking=yes", worker)
        self.assertIn("RuntimeDirectory=anytls-%i", worker)
        self.assertIn("RuntimeDirectoryMode=0700", worker)
        self.assertIn("SupplementaryGroups=ssl-cert", worker)
        self.assertIn("OnSuccess=anytls-recover@%i.service", worker)
        self.assertIn("OnFailure=anytls-recover@%i.service", worker)
        self.assertIn("--managed /run/anytls-%i/control.sock", worker)
        self.assertIn("--metrics-socket /run/anytls-%i/metrics.sock", worker)
        self.assertNotIn("/run/anytls-%%i", worker)
        self.assertIn("${CREDENTIALS_DIRECTORY}/password", worker)
        self.assertNotIn("--listen", worker)
        self.assertIn(" _recover %i", recover)
        self.assertIn("ExecStart=" + str(self.root / "releases" / "%i" / "anytls-server-systemd")
                      + " _recover_rollback %i", rollback_recover)
        self.assertIn("Restart=on-failure", rollback_recover)
        self.assertNotIn("FreeBind=yes", socket)
        self.assertNotIn("WantedBy=sockets.target", socket)

    def test_generated_path_directives_preserve_spaces_and_escape_specifiers(self):
        root = self.root / "安装目录 50%"
        working_directory = root / "工作区 with spaces"
        environment_file = root / "server 配置.env"
        units = self.install.render_units(root, {
            "listen": "127.0.0.1:18443", "user": "anytls", "group": "anytls",
            "working_directory": str(working_directory), "environment_file": str(environment_file),
            "args": [],
        })
        worker = units["anytls-worker@.service"]
        managed = units["anytls-managed.service"]

        def expected_path(path):
            return str(path).replace("%", "%%")

        self.assertIn(f"WorkingDirectory={expected_path(working_directory)}\n", worker)
        self.assertIn(f"EnvironmentFile=-{expected_path(environment_file)}\n", worker)
        self.assertIn(f"LoadCredential=password:{expected_path(root / 'password')}\n", worker)
        self.assertIn(f'RequiresMountsFor="{expected_path(root)}"\n', managed)
        self.assertIn(f'ExecStart="{str(root / "anytls-server-systemd").replace("%", "%%")}" _boot', managed)
        self.assertNotIn('WorkingDirectory="', worker)

    def test_rollback_recovery_only_keeps_its_fixed_instance_specifier(self):
        root = Path("/data/anytls%instance")
        units = self.install.render_units(root, {
            "listen": "127.0.0.1:18443", "user": "anytls", "group": "anytls", "args": [],
        })

        self.assertIn(
            "ExecStart=/data/anytls%%instance/releases/%i/anytls-server-systemd _recover_rollback %i",
            units[self.install.ROLLBACK_RECOVER_SERVICE],
        )

    def test_root_dollar_is_literal_in_mount_and_executable_paths(self):
        root = Path("/data/anytls$service")
        units = self.install.render_units(root, {
            "listen": "127.0.0.1:18443", "user": "anytls", "group": "anytls", "args": [],
        })

        managed = units[self.install.MANAGED_SERVICE]
        rollback = units[self.install.ROLLBACK_RECOVER_SERVICE]
        self.assertIn('RequiresMountsFor="/data/anytls$service"', managed)
        self.assertIn('ExecStart="/data/anytls$service/anytls-server-systemd" _boot', managed)
        self.assertIn('ExecStopPost="/data/anytls$service/anytls-server-systemd" _stop', managed)
        self.assertIn(
            'ExecStart="/data/anytls$service/releases/%i/anytls-server-systemd" _recover_rollback %i',
            rollback,
        )

    def test_user_paths_matching_internal_exec_arguments_are_escaped(self):
        units = self.install.render_units(self.root, {
            "listen": "127.0.0.1:18443", "user": "anytls", "group": "anytls",
            "cert": "/run/anytls-%i/control.sock", "key": "/run/anytls-%i/metrics.sock",
            "args": ["/run/anytls-%i/control.sock"],
        })
        worker = units["anytls-worker@.service"]

        self.assertEqual(worker.count("/run/anytls-%i/control.sock"), 1)
        self.assertEqual(worker.count("/run/anytls-%%i/control.sock"), 2)
        self.assertEqual(worker.count("/run/anytls-%%i/metrics.sock"), 1)

    def test_environment_file_globs_are_rejected_without_restricting_other_paths(self):
        root = Path("/data/anytls[1]")
        settings = {"listen": "127.0.0.1:18443", "user": "anytls", "group": "anytls", "args": [],
                    "environment_file": "/etc/anytls/server.env"}
        worker = self.install.render_units(root, settings)["anytls-worker@.service"]
        self.assertIn("WorkingDirectory=/data/anytls[1]\n", worker)
        self.assertIn("LoadCredential=password:/data/anytls[1]/password\n", worker)

        for character in ("*", "?", "[", "]"):
            with self.subTest(character=character), self.assertRaisesRegex(
                self.install.InstallError, "EnvironmentFile path cannot contain glob characters"
            ):
                self.install.render_units(root, {**settings, "environment_file": f"/etc/anytls/server{character}.env"})
        with self.assertRaisesRegex(self.install.InstallError, "EnvironmentFile path cannot contain glob characters"):
            self.install.render_units(root, {**settings, "environment_file": "/etc/anytls/server\\.env"})

    def test_environment_file_glob_is_rejected_before_install_preparation(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["install", "--listen", "127.0.0.1:443", "--password-file", "/input"])
        root = self.root.parent / "install[1]"

        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=root),
            mock.patch.object(self.install, "_systemd_version",
                              side_effect=self.install.InstallError("reached systemd version check")) as systemd_version,
            mock.patch.object(self.install, "_password_bytes", return_value=b"test"),
            mock.patch.object(self.install, "_ensure_service_identity") as identity,
            mock.patch.object(self.install, "_prepare_certificate_access") as certificate_access,
            self.assertRaisesRegex(
                self.install.InstallError, "EnvironmentFile path cannot contain glob characters"
            ),
        ):
            self.install._install(root, self.root, args)

        systemd_version.assert_not_called()
        identity.assert_not_called()
        certificate_access.assert_not_called()

    def test_unencodable_unit_path_is_rejected_before_install_preparation(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        args = parser.parse_args(["install", "--listen", "127.0.0.1:443", "--password-file", "/input"])
        invalid_root = self.root.parent / "unsafe\nroot"

        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=invalid_root),
            mock.patch.object(self.install, "_systemd_version",
                              side_effect=self.install.InstallError("reached systemd version check")) as systemd_version,
            mock.patch.object(self.install, "_password_bytes", return_value=b"test"),
            mock.patch.object(self.install, "_ensure_service_identity") as identity,
            mock.patch.object(self.install, "_prepare_certificate_access") as certificate_access,
            self.assertRaisesRegex(self.install.InstallError, "cannot encode"),
        ):
            self.install._install(invalid_root, self.root, args)

        systemd_version.assert_not_called()
        identity.assert_not_called()
        certificate_access.assert_not_called()

    def test_specific_non_loopback_listener_waits_for_network_and_uses_freebind(self):
        settings = {"listen": "192.0.2.4:443", "cert": None, "key": None,
                    "user": "anytls", "group": "anytls", "args": []}
        units = self.install.render_units(self.root, settings)

        self.assertIn("Wants=network-online.target", units["anytls-managed.service"])
        self.assertIn("After=network-online.target", units["anytls-managed.service"])
        self.assertIn("FreeBind=yes", units["anytls-managed.socket"])
        for listen in ("127.0.0.1:443", "0.0.0.0:443", "[::]:443", "[::1]:443"):
            with self.subTest(listen=listen):
                units = self.install.render_units(self.root, {**settings, "listen": listen})
                self.assertNotIn("FreeBind=yes", units["anytls-managed.socket"])
                self.assertNotIn("network-online.target", units["anytls-managed.service"])

    def test_config_reads_managed_settings_with_ipv6_listener(self):
        config_path = self.root / "managed.json"
        config_path.write_text(json.dumps({
            "listen": "[2001:db8::4]:443", "cert": "/etc/ssl/server.pem",
            "key": "/etc/ssl/server.key", "user": "anytls", "args": [],
        }))

        config_path.chmod(0o600)
        settings = self.install.config(self.root)

        self.assertEqual(settings["listen"], "[2001:db8::4]:443")
        self.assertEqual(settings["cert"], "/etc/ssl/server.pem")
        self.assertEqual(settings["user"], "anytls")

    def test_service_identity_uses_selected_primary_group_and_keeps_explicit_groups(self):
        user = SimpleNamespace(pw_uid=1010, pw_gid=20)
        selected_group = SimpleNamespace(gr_gid=30)

        with (
            mock.patch.object(self.install.pwd, "getpwnam", return_value=user),
            mock.patch.object(self.install.grp, "getgrnam", side_effect=[selected_group,
                                                                           SimpleNamespace(gr_gid=40)]),
            mock.patch.object(self.install.os, "getgrouplist", return_value=[30, 50]) as getgrouplist,
        ):
            identity = self.install._resolve_service_identity("worker", "selected", ["extra"])

        getgrouplist.assert_called_once_with("worker", 30)
        self.assertEqual(identity, (1010, 30, (40, 50)))

    def test_adopt_derives_settings_without_rewriting_legacy_environment(self):
        env = self.root / "server.env"
        original = (
            "RUST_LOG=warn,anytls_metrics=info\n"
            "ANYTLS_ARGS=--listen 127.0.0.1:9443 --cert certs/server.pem "
            "--key certs/server.key --watch-cert --drain-timeout 30 "
            "--metrics-socket /run/legacy-metrics.sock\n"
        )
        env.write_text(original)

        settings = self.install.legacy_config(self.root, user="nobody", working_directory=self.root)

        self.assertEqual(settings["listen"], "127.0.0.1:9443")
        self.assertEqual(settings["cert"], os.path.abspath(self.root / "certs/server.pem"))
        self.assertEqual(settings["key"], os.path.abspath(self.root / "certs/server.key"))
        self.assertEqual(settings["user"], "nobody")
        self.assertEqual(settings["group"], "nobody")
        self.assertIn("--watch-cert", settings["args"])
        self.assertEqual(settings["legacy_metrics_socket"], "/run/legacy-metrics.sock")
        self.assertEqual(settings["legacy_process_args"][0:2], ["--listen", "127.0.0.1:9443"])
        self.assertNotIn("--metrics-socket", settings["args"])
        self.assertNotIn("--listen", settings["args"])
        self.assertNotIn("--key", settings["args"])
        self.assertEqual(env.read_text(), original)

    def test_active_adoption_checks_running_args_from_the_single_environment_parse(self):
        env = self.root / "server.env"
        env.write_text("ANYTLS_ARGS=--listen 127.0.0.1:9443 --password-file /etc/anytls/password\n")
        fragment = self.root / "legacy.service"
        fragment.write_text(
            "[Unit]\nAfter=network.target\n\n[Service]\nType=simple\n"
            f"WorkingDirectory={self.root}\nEnvironmentFile={env}\nExecStart={self.root / 'anytls-server'} $ANYTLS_ARGS\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        expected_binary = str(self.root / "anytls-server")
        properties = {
            "DropInPaths": "", "ExecStart": f"path={expected_binary} ; argv[]={expected_binary} $ANYTLS_ARGS",
            "FragmentPath": str(fragment), "WorkingDirectory": str(self.root),
            "ActiveState": "active", "UnitFileState": "enabled", "MainPID": "4242", "Id": "legacy.service",
        }
        original_environment_file = self.install._environment_file
        original_lstat = Path.lstat
        def root_owned_lstat(path):
            details = original_lstat(path)
            if path != fragment:
                return details
            return SimpleNamespace(st_mode=details.st_mode, st_uid=0)
        proc_cmdline = [expected_binary, "--listen", "127.0.0.1:9443", "--password-file", "/etc/anytls/password"]
        with (
            mock.patch.object(self.install, "_read_systemd_properties", return_value=properties),
            mock.patch.object(self.install, "_environment_file", wraps=original_environment_file) as read_environment,
            mock.patch.object(Path, "readlink", autospec=True,
                              side_effect=lambda path: Path(expected_binary) if path.name == "exe" else self.root),
            mock.patch.object(Path, "read_bytes", return_value=b"\0".join(os.fsencode(arg) for arg in proc_cmdline) + b"\0"),
            mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat),
        ):
            settings, _ = self.install._direct_unit_settings(self.root, "legacy.service", None, None)

        self.assertEqual(settings["listen"], "127.0.0.1:9443")
        self.assertEqual(read_environment.call_count, 1)

    def test_active_load_credential_must_match_its_running_snapshot(self):
        env = self.root / "server.env"
        env.write_text("ANYTLS_ARGS=--listen 127.0.0.1:9443\n")
        password_source = self.root / "password-source"
        password_source.write_bytes(b"disk password\n")
        password_source.chmod(0o600)
        fragment = self.root / "legacy.service"
        expected_binary = str(self.root / "anytls-server")
        fragment.write_text(
            "[Unit]\nAfter=network.target\n\n[Service]\nType=simple\n"
            f"WorkingDirectory={self.root}\nEnvironmentFile={env}\n"
            f"LoadCredential=password:{password_source}\n"
            f"ExecStart={expected_binary} --password-file ${{CREDENTIALS_DIRECTORY}}/password $ANYTLS_ARGS\n\n"
            "[Install]\nWantedBy=multi-user.target\n"
        )
        properties = {
            "DropInPaths": "", "ExecStart": f"path={expected_binary} ; argv[]={expected_binary} $ANYTLS_ARGS",
            "FragmentPath": str(fragment), "WorkingDirectory": str(self.root),
            "ActiveState": "active", "UnitFileState": "enabled", "MainPID": "4243", "Id": "legacy.service",
        }
        proc = Path("/proc/4243")
        proc_cmdline = [expected_binary, "--password-file", "/run/credentials/legacy.service/password",
                        "--listen", "127.0.0.1:9443"]
        runtime_value = {"content": b"stale runtime password\n"}
        original_read_bytes = Path.read_bytes
        original_lstat = Path.lstat

        def read_bytes(path):
            if path == proc / "cmdline":
                return b"\0".join(os.fsencode(arg) for arg in proc_cmdline) + b"\0"
            if path == proc / "root/run/credentials/legacy.service/password":
                value = runtime_value["content"]
                if isinstance(value, BaseException):
                    raise value
                return value
            return original_read_bytes(path)

        def root_owned_lstat(path):
            details = original_lstat(path)
            if path != fragment:
                return details
            return SimpleNamespace(st_mode=details.st_mode, st_uid=0)

        with (
            mock.patch.object(self.install, "_read_systemd_properties", return_value=properties),
            mock.patch.object(Path, "readlink", autospec=True,
                              side_effect=lambda path: Path(expected_binary) if path.name == "exe" else self.root),
            mock.patch.object(Path, "read_bytes", autospec=True, side_effect=read_bytes),
            mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat),
        ):
            with self.assertRaisesRegex(self.install.InstallError, "active systemd password credential differs"):
                self.install._direct_unit_settings(self.root, "legacy.service", None, None)
            runtime_value["content"] = b"disk password"
            settings, _ = self.install._direct_unit_settings(self.root, "legacy.service", None, None)
            self.assertEqual(settings["password_file"], str(password_source))
            runtime_value["content"] = PermissionError("credential unavailable")
            with self.assertRaisesRegex(self.install.InstallError, "could not read the active service password credential"):
                self.install._direct_unit_settings(self.root, "legacy.service", None, None)

    def test_legacy_config_rejects_paths_that_change_anytls_args_resolution(self):
        for cert, key in (("link/../server.pem", "server.key"), ("server.pem", "~/server.key")):
            with self.subTest(cert=cert, key=key):
                env = self.root / "server.env"
                env.write_text(f"ANYTLS_ARGS=--listen 127.0.0.1:9443 --cert {cert} --key {key}\n")
                with self.assertRaisesRegex(self.install.InstallError, "cannot start with '~' or contain '\\.\\.'"):
                    self.install.legacy_config(self.root, working_directory=self.root)

    def test_granting_watch_read_keeps_existing_other_traversal_in_named_acl(self):
        with (
            mock.patch.object(self.install, "_acl_entries", return_value=[
                "user::rwx", "group::--x", "other::--x",
            ]),
            mock.patch.object(self.install.shutil, "which", return_value="setfacl"),
            mock.patch.object(self.install.subprocess, "run", return_value=mock.Mock(returncode=0)) as run,
        ):
            self.install._grant_one_acl(self.root / "watch-directory", "anytls", "r-x")

        self.assertIn("u:anytls:r-x,m::r-x", run.call_args.args[0])

    def test_direct_adoption_rejects_policy_it_cannot_preserve(self):
        example = (ROOT / "examples/systemd/anytls-server.service").read_text()
        self.assertIn("ExecStart", self.install._direct_service(example))
        for setting in ("IPAddressDeny=any", "Environment=RUST_LOG=trace", "ExecStartPre=/bin/true"):
            changed = example.replace("[Service]", "[Service]\n" + setting)
            with self.subTest(setting=setting), self.assertRaises(self.install.InstallError):
                self.install._direct_service(changed)

    def test_listener_parser_accepts_ipv4_and_bracketed_ipv6_only(self):
        self.assertEqual(self.install.validate_listen("127.0.0.1:443"), "127.0.0.1:443")
        self.assertEqual(self.install.validate_listen("[::1]:8443"), "[::1]:8443")
        for value in ("0.0.0.0", "example.com:443", "[::1]8443", "[::1]:0", "127.0.0.1:65536"):
            with self.subTest(value=value), self.assertRaises(self.install.InstallError):
                self.install.validate_listen(value)

    def test_password_update_writes_private_file_without_printing_secret(self):
        self.root.joinpath("managed.json").write_text(json.dumps({
            "listen": "127.0.0.1:8443", "cert": None, "key": None,
            "user": "anytls", "args": [],
        }))
        (self.root / "managed.json").chmod(0o600)
        self.install.UNIT_DIR = self.root
        for name, data in self.install.render_units(self.root, self.install.config(self.root)).items():
            (self.root / name).write_text(data)
        args = argparse.Namespace(command="password", stdin=True)
        output = io.StringIO()
        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "installation_lock"),
            mock.patch.object(self.install.os, "fchown"),
            mock.patch.object(self.install.sys, "stdin", io.StringIO("new secret\n")),
            mock.patch.object(self.install.sys, "stdout", output),
        ):
            self.install.run(self.root, self.root, args)

        password = self.root / "password"
        self.assertEqual(password.read_text(), "new secret\n")
        self.assertEqual(password.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("new secret", output.getvalue())

    def test_install_retries_after_unregistered_release_without_stale_password_file(self):
        self.install.UNIT_DIR = self.root
        source = self.root.parent / "release-source"
        source.mkdir()
        password_source = self.root / "bootstrap-password"
        password_source.write_bytes(b"candidate password\n")
        password_source.chmod(0o600)
        args = argparse.Namespace(
            listen="127.0.0.1:8443", user="anytls", group="anytls", cert=None, key=None,
            supplementary_group=[], server_arg=[], server_options=[], limit_nofile=None,
            password_file=password_source, grant_acl=False,
        )
        events = []

        def publish(root, source, reuse_identical):
            events.append("publish")
            if events.count("publish") == 1:
                incomplete = root / "releases" / "1.2.3"
                incomplete.mkdir(parents=True)
                raise self.install.versions.VersionError("release directory exists but is not registered")
            return "1.2.3"

        write_password = self.install._write_password
        def track_password_write(root, content):
            events.append("password")
            write_password(root, content)

        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "_systemd_version"),
            mock.patch.object(self.install, "installation_lock"),
            mock.patch.object(self.install, "_ensure_service_identity", return_value=(1001, 1001, ())),
            mock.patch.object(self.install, "_check_candidate", side_effect=lambda *items: events.append("candidate")),
            mock.patch.object(self.install, "_write_password", side_effect=track_password_write),
            mock.patch.object(self.install, "_write_config"),
            mock.patch.object(self.install, "_write_units"),
            mock.patch.object(self.install, "_link_stable_binaries"),
            mock.patch.object(self.install, "_daemon_reload"),
            mock.patch.object(self.install, "_rollback_files"),
            mock.patch.object(self.install.versions, "publish", side_effect=publish),
            mock.patch.object(self.install.versions, "switch"),
            mock.patch.object(self.install.versions, "record"),
            mock.patch.object(self.install.os, "fchown"),
            mock.patch.object(self.install.sys, "stdout", io.StringIO()),
        ):
            with self.assertRaisesRegex(self.install.versions.VersionError, "not registered"):
                self.install._install(self.root, source, args)
            self.assertFalse((self.root / "password").exists())
            self.install._install(self.root, source, args)

        self.assertEqual(events, ["publish", "publish", "candidate", "password"])
        self.assertEqual((self.root / "password").read_bytes(), b"candidate password\n")

    def test_install_refuses_to_replace_existing_password_file(self):
        self.install.UNIT_DIR = self.root
        source = self.root.parent / "release-source"
        source.mkdir()
        password_source = self.root / "bootstrap-password"
        password_source.write_bytes(b"new password\n")
        password_source.chmod(0o600)
        existing = self.root / "password"
        existing.write_bytes(b"existing password\n")
        existing.chmod(0o600)
        args = argparse.Namespace(
            listen="127.0.0.1:8443", user="anytls", group="anytls", cert=None, key=None,
            supplementary_group=[], server_arg=[], server_options=[], limit_nofile=None,
            password_file=password_source, grant_acl=False,
        )
        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "_systemd_version"),
            mock.patch.object(self.install, "installation_lock"),
            mock.patch.object(self.install.versions, "publish") as publish,
            self.assertRaisesRegex(self.install.InstallError, "refusing to overwrite existing password file"),
        ):
            self.install._install(self.root, source, args)

        publish.assert_not_called()
        self.assertEqual(existing.read_bytes(), b"existing password\n")

    def test_failed_adoption_restores_enabled_but_stopped_legacy_service(self):
        settings = dict(user="anytls", group="anytls", listen="127.0.0.1:443", cert=None, key=None)
        prior = dict(ActiveState="inactive", UnitFileState="enabled")
        args = argparse.Namespace(service="old.service", user=None, group=None, supplementary_group=[],
                                  grant_acl=False, password_file=self.root / "password")
        args.password_file.write_bytes(b"no trailing newline")
        args.password_file.chmod(0o600)
        source = self.root.parent / "release-source"
        source.mkdir()
        backup = self.root / "backup"
        backup.mkdir()
        (backup / "metadata.json").write_text("{}")
        def systemctl(*arguments):
            if arguments == ("enable", self.install.MANAGED_SERVICE):
                raise self.install.InstallError("simulated enable failure")
        with contextlib.ExitStack() as patches:
            for name in ("_require_root", "_systemd_version", "installation_lock", "_check_existing_names",
                         "_ensure_service_identity", "_check_candidate", "_write_config", "_write_units",
                         "_link_stable_binaries", "_daemon_reload"):
                patches.enter_context(mock.patch.object(self.install, name))
            for name, value in (("_trusted_directory", self.root), ("_direct_unit_settings", (settings, prior)),
                                ("_prepare_adoption_backup", backup), ("_read_systemd_properties", prior)):
                patches.enter_context(mock.patch.object(self.install, name, return_value=value))
            patches.enter_context(mock.patch.object(self.install.os, "fchown"))
            patches.enter_context(mock.patch.object(self.install.versions, "publish", return_value="1.0.1"))
            patches.enter_context(mock.patch.object(self.install.versions, "switch"))
            self.install.UNIT_DIR = self.root
            run = patches.enter_context(mock.patch.object(self.install, "_run_systemctl", side_effect=systemctl))
            with self.assertRaisesRegex(self.install.InstallError, "simulated enable failure"):
                self.install._adopt(self.root, source, args)
        self.assertEqual(run.call_args_list, [
            mock.call("disable", "old.service"), mock.call("enable", self.install.MANAGED_SERVICE),
            mock.call("disable", "--now", self.install.MANAGED_SERVICE), mock.call("enable", "old.service")])
        self.assertEqual(args.password_file.read_bytes(), b"no trailing newline")

    def test_adoption_candidate_failure_does_not_stop_legacy_service(self):
        settings = dict(user="anytls", group="anytls", listen="127.0.0.1:443", cert=None, key=None,
                        args=[], supplementary_groups=[], working_directory=str(self.root), root=str(self.root))
        prior = dict(ActiveState="active", UnitFileState="enabled")
        password = self.root / "password"
        password.write_bytes(b"existing password\n")
        password.chmod(0o600)
        args = argparse.Namespace(service="old.service", user=None, group=None, supplementary_group=[],
                                  grant_acl=False, password_file=None)
        source = self.root.parent / "release-source"
        source.mkdir()
        backup = self.root / "backup"
        backup.mkdir()
        (backup / "metadata.json").write_text("{}")

        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "_direct_unit_settings", return_value=(settings, prior)),
            mock.patch.object(self.install, "_prepare_adoption_backup", return_value=backup),
            mock.patch.object(self.install, "_snapshot_stable_files", return_value={}),
            mock.patch.object(self.install, "_ensure_service_identity"),
            mock.patch.object(self.install, "_prepare_certificate_access"),
            mock.patch.object(self.install, "_systemd_version"),
            mock.patch.object(self.install, "installation_lock"),
            mock.patch.object(self.install.versions, "publish", return_value="1.0.1"),
            mock.patch.object(self.install, "_check_candidate",
                              side_effect=self.install.InstallError("candidate CHDIR failed")),
            mock.patch.object(self.install, "_rollback_files"),
            mock.patch.object(self.install, "_daemon_reload"),
            mock.patch.object(self.install.os, "fchown"),
            mock.patch.object(self.install, "_run_systemctl") as systemctl,
            self.assertRaisesRegex(self.install.InstallError, "candidate CHDIR failed"),
        ):
            self.install._adopt(self.root, source, args)

        systemctl.assert_not_called()

    def test_adoption_requires_a_release_source_outside_the_install_root(self):
        password_source = self.root / "source-password"
        password_source.write_bytes(b"valid password\n")
        password_source.chmod(0o600)
        settings = {"user": "anytls", "group": "anytls", "listen": "127.0.0.1:443",
                    "cert": None, "key": None, "password_file": str(password_source)}
        prior = {"ActiveState": "failed", "UnitFileState": "disabled"}
        args = argparse.Namespace(service="old.service", user=None, group=None, supplementary_group=[],
                                  grant_acl=False, password_file=None)
        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root.resolve()),
            mock.patch.object(self.install, "_direct_unit_settings", return_value=(settings, prior)),
            mock.patch.object(self.install, "_systemd_version"),
        ):
            for source in (self.root, self.root / "nested-release", self.root.parent):
                if not source.exists():
                    source.mkdir()
                with self.subTest(source=source), self.assertRaisesRegex(
                    self.install.InstallError, "release source must be separate from the installation root"
                ):
                    self.install._adopt(self.root, source, args)

    def test_adoption_rejects_any_password_source_that_differs_from_existing_target(self):
        existing = self.root / "password"
        existing.write_bytes(b"effective password\n")
        existing.chmod(0o600)
        original = self.root / "original-password"
        original.write_bytes(b"old password\n")
        original.chmod(0o600)
        explicit = self.root / "explicit-password"
        explicit.write_bytes(b"effective password\n")
        explicit.chmod(0o600)
        settings = {"user": "anytls", "group": "anytls", "listen": "127.0.0.1:443",
                    "cert": None, "key": None, "password_file": str(original)}
        prior = {"ActiveState": "inactive", "UnitFileState": "disabled"}
        args = argparse.Namespace(service="old.service", user=None, group=None, supplementary_group=[],
                                  grant_acl=False, password_file=explicit)
        source = self.root.parent / "release-source"
        source.mkdir(exist_ok=True)
        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "_direct_unit_settings", return_value=(settings, prior)),
        ):
            with self.assertRaisesRegex(self.install.InstallError, "password sources do not match"):
                self.install._adopt(self.root, source, args)
        self.assertEqual(existing.read_bytes(), b"effective password\n")

    def test_no_password_overwrite_on_unmanaged_root(self):
        password = self.root / "password"
        password.write_bytes(b"original")
        with (mock.patch.object(self.install, "_require_root"),
              mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
              mock.patch.object(self.install, "installation_lock"),
              mock.patch.object(self.install, "_stdin_password", return_value=b"changed"),
              self.assertRaises(self.install.InstallError)):
            self.install._password(self.root, argparse.Namespace(stdin=True))
        self.assertEqual(password.read_bytes(), b"original")

    def test_mask_cannot_grant_another_principal_access(self):
        with (mock.patch.object(self.install, "_acl_entries", return_value=[
                "user::rw-", "user:other:r--  #effective:---", "group::---", "mask::---"]),
              mock.patch.object(self.install.subprocess, "run") as run,
              self.assertRaisesRegex(self.install.InstallError, "widen")):
            self.install._grant_one_acl(self.root / "key", "anytls", "r--")
        run.assert_not_called()

    def test_adding_read_preserves_other_masked_bits_and_service_permissions(self):
        with (mock.patch.object(self.install, "_acl_entries", return_value=[
                "user::rw-", "user:other:rw-", "user:anytls:--x", "group::---", "mask::r-x"]),
              mock.patch.object(self.install.shutil, "which", return_value="setfacl"),
              mock.patch.object(self.install.subprocess, "run", return_value=mock.Mock(returncode=0)) as run):
            self.install._grant_one_acl(self.root / "key", "anytls", "r--")
        self.assertIn("u:anytls:r-x,m::r-x", run.call_args.args[0])

    def test_uninstall_checks_every_unit_and_activity_before_unlinking(self):
        self.install.UNIT_DIR = self.root
        settings = {"user": "anytls", "listen": "127.0.0.1:8443", "args": []}
        units = self.install.render_units(self.root, settings)
        for name, data in units.items():
            (self.root / name).write_text(data)
        with (mock.patch.object(self.install, "_require_root"),
              mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
              mock.patch.object(self.install, "installation_lock"),
              mock.patch.object(self.install, "config", return_value=settings),
              mock.patch("anytls_manager.live_ids", return_value={"worker"})):
            with self.assertRaisesRegex(self.install.InstallError, "stop and disable"):
                self.install._uninstall(self.root)
            (self.root / self.install.ROLLBACK_RECOVER_SERVICE).write_text("foreign")
            with self.assertRaisesRegex(self.install.InstallError, "does not match"):
                self.install._uninstall(self.root)
        self.assertTrue(all((self.root / name).is_file() for name in units))

    def test_adoption_snapshot_keeps_inode_and_detects_in_place_content_changes(self):
        original = self.root / "anytls-server"
        original.write_bytes(b"original binary")
        original.chmod(0o751)
        backup_dir = self.root / "backup"
        backup_dir.mkdir()
        backup = backup_dir / "anytls-server"
        original_lstat = Path.lstat
        def root_owned_lstat(path):
            details = original_lstat(path)
            if path not in {original, backup}:
                return details
            return SimpleNamespace(st_mode=details.st_mode, st_uid=0, st_gid=details.st_gid,
                                   st_dev=details.st_dev, st_ino=details.st_ino, st_size=details.st_size,
                                   st_mtime_ns=details.st_mtime_ns, st_ctime_ns=details.st_ctime_ns)
        with mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat):
            snapshots = self.install._snapshot_stable_files(self.root, backup_dir)
        self.assertEqual(backup.stat().st_ino, original.stat().st_ino)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o751)
        with mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat):
            self.install._verify_stable_snapshot(self.root, snapshots)
            original.write_bytes(b"changed binary")
            with self.assertRaisesRegex(self.install.InstallError, "stable binary changed during adoption"):
                self.install._verify_stable_snapshot(self.root, snapshots)

    def test_adoption_rollback_restores_the_original_inode(self):
        original = self.root / "anytls-server"
        original.write_bytes(b"original binary")
        original.chmod(0o751)
        original_inode = original.stat().st_ino
        backup_dir = self.root / "backup"
        backup_dir.mkdir()
        original_lstat = Path.lstat
        backup = backup_dir / "anytls-server"
        def root_owned_lstat(path):
            details = original_lstat(path)
            if path not in {original, backup}:
                return details
            return SimpleNamespace(st_mode=details.st_mode, st_uid=0, st_gid=details.st_gid,
                                   st_dev=details.st_dev, st_ino=details.st_ino, st_size=details.st_size,
                                   st_mtime_ns=details.st_mtime_ns, st_ctime_ns=details.st_ctime_ns)
        with mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat):
            snapshots = self.install._snapshot_stable_files(self.root, backup_dir)
        original.unlink()
        original.symlink_to("current/anytls-server")

        with mock.patch.object(Path, "lstat", autospec=True, side_effect=root_owned_lstat):
            self.install._restore_stable_files(self.root, snapshots)

        restored = original.stat()
        self.assertEqual(restored.st_ino, original_inode)
        self.assertEqual(restored.st_mode & 0o777, 0o751)
        self.assertEqual(original.read_bytes(), b"original binary")

    def test_new_install_rollback_copies_release_files_instead_of_hardlinking(self):
        release = self.root / "releases" / "1.0.0"
        release.mkdir(parents=True)
        binary = release / "anytls-server"
        binary.write_bytes(b"release binary")
        stable = self.root / "anytls-server"
        stable.symlink_to("current/anytls-server")

        self.install._restore_stable_files(self.root, {"anytls-server": binary})

        self.assertFalse(stable.is_symlink())
        self.assertNotEqual(stable.stat().st_ino, binary.stat().st_ino)
        self.assertEqual(stable.read_bytes(), b"release binary")

    def test_external_watched_pair_does_not_require_acl_authority(self):
        directory = self.root / "target"
        directory.mkdir()
        directory.chmod(0o770)
        for name in ("cert.pem", "key.pem"):
            (directory / name).write_text("fixture")
            (self.root / name).symlink_to(directory / name)
        settings = {"user": "fixture", "args": ["--watch-cert"]}
        with mock.patch.object(self.install, "_resolve_service_identity",
                               return_value=(os.getuid(), os.getgid(), None)):
            self.install.check_certificate_access(dict(settings, cert=str(self.root / "cert.pem"),
                                                       key=str(self.root / "key.pem")))
        with self.assertRaises(self.install.InstallError):
            self.install._certificate_target(self.root / "cert.pem")

    @unittest.skipIf(os.geteuid() == 0, "root bypasses directory mode checks")
    def test_watcher_requires_read_access_to_entry_and_target_but_not_ancestors(self):
        entry = self.root / "live"
        target = self.root / "archive"
        entry.mkdir()
        target.mkdir()
        for name in ("cert", "key"):
            (target / name).write_text("fixture")
            (entry / name).symlink_to(target / name)
        settings = {"user": "fixture", "args": ["--watch-cert"]}
        settings.update(cert=str(entry / "cert"), key=str(entry / "key"))
        self.addCleanup(self.root.chmod, 0o700)
        self.root.chmod(0o100)
        with mock.patch.object(self.install, "_resolve_service_identity",
                               return_value=(os.getuid(), os.getgid(), None)):
            for directory in (entry, target):
                directory.chmod(0o100)
                with self.subTest(directory=directory), self.assertRaisesRegex(
                    self.install.InstallError, "cannot monitor TLS certificate directory"
                ):
                    self.install.check_certificate_access(settings)
                directory.chmod(0o700)
            self.install.check_certificate_access(settings)

    def test_service_probe_returns_only_first_leaf_and_bounds_its_read(self):
        path = self.root / "cert.pem"
        first = ssl.DER_cert_to_PEM_cert(b"first")
        path.write_text(first + ssl.DER_cert_to_PEM_cert(b"second") + "x" * 1024**2)
        settings = {"user": "fixture", "cert": str(path)}
        with mock.patch.object(self.install, "_resolve_service_identity",
                               return_value=(os.getuid(), os.getgid(), None)):
            self.assertEqual(self.install.certificate_leaf(settings), b"first")
            path.write_text("x" * 1024**2 + first)
            with self.assertRaises(self.install.InstallError):
                self.install.certificate_leaf(settings)

    def test_service_certificate_probe_rejects_nonregular_files(self):
        certificate = self.root / "cert.pem"
        os.mkfifo(certificate)
        with (mock.patch.object(self.install, "_resolve_service_identity",
                                return_value=(os.getuid(), os.getgid(), None)),
              self.assertRaises(self.install.InstallError)):
            self.install.certificate_leaf({"user": "fixture", "cert": str(certificate)})

    def test_grant_rejects_untrusted_intermediate_symlink_before_any_acl_write(self):
        base = self.root.resolve()
        (base / "live").mkdir()
        (base / "archive").mkdir()
        (base / "archive/cert").touch()
        (base / "archive/key").touch()
        (base / "live/cert").symlink_to("../archive/cert")
        (base / "live/key").symlink_to("../link")
        middle = base / "link"
        middle.symlink_to("archive/key")
        original = Path.lstat
        untrusted = {middle}

        def ownership(path):
            details = original(path)
            return SimpleNamespace(st_uid=42 if path in untrusted else 0,
                                   st_mode=details.st_mode & ~0o022)

        with (mock.patch.object(Path, "lstat", ownership),
              mock.patch.object(self.install, "_service_path_access", return_value=False),
              mock.patch.object(self.install, "_grant_one_acl") as grant):
            with self.assertRaisesRegex(self.install.InstallError, "not root-owned"):
                self.install.grant_certificate_acl(dict(cert=str(base / "live/cert"), key=str(base / "live/key"),
                                                        user="anytls"))
            grant.assert_not_called()
            untrusted.clear()
            target, _ = self.install._certificate_target(base / "live/key")
            self.assertEqual(target, base / "archive/key")

    def test_acl_rejects_ambiguous_certificate_paths_before_normalization(self):
        parser = argparse.ArgumentParser()
        self.install.add_commands(parser.add_subparsers(dest="command"))
        for key in ("/live/link/../key", "/live/key/", "/live/key/."):
            args = parser.parse_args(["install", "--listen", "127.0.0.1:443", "--password-file", "/input",
                                      "--grant-acl", "--cert", "/live/cert", "--key", key])
            with self.subTest(key=key), self.assertRaises(self.install.InstallError):
                self.install.install_settings(self.root, args)

    def test_acl_rejects_invalid_symlink_directory_suffix_before_writing(self):
        base = self.root.resolve()
        (base / "cert").touch()
        (base / "key").touch()
        (base / "link").symlink_to("key/")
        original = Path.lstat

        def ownership(path):
            return SimpleNamespace(st_uid=0, st_mode=original(path).st_mode & ~0o022)

        with (mock.patch.object(Path, "lstat", ownership),
              mock.patch.object(self.install, "_service_path_access", return_value=False),
              mock.patch.object(self.install, "_grant_one_acl") as grant):
            with self.assertRaises((OSError, self.install.InstallError)):
                self.install.grant_certificate_acl(dict(cert=str(base / "cert"), key=str(base / "link"),
                                                        user="anytls"))
            grant.assert_not_called()

    def test_leaf_probe_uses_worker_identity_and_timeout(self):
        settings = dict(user="worker", group="primary", supplementary_groups=["readers"], cert="/cert")
        with (mock.patch.object(self.install, "_resolve_service_identity",
                                return_value=(101, 202, [303])) as identity,
              mock.patch.object(self.install.subprocess, "run",
                                return_value=SimpleNamespace(returncode=0, stdout=b"leaf")) as run):
            self.install.certificate_leaf(settings)
        identity.assert_called_once_with("worker", "primary", ["readers"])
        options = run.call_args.kwargs
        self.assertEqual((options["user"], options["group"], options["extra_groups"]), (101, 202, [303]))
        self.assertGreater(options["timeout"], 0)

    def test_failed_permission_probe_does_not_authorize_acl_changes(self):
        cert = self.root / "cert"
        key = self.root / "key"
        with (mock.patch.object(self.install, "_certificate_target", side_effect=lambda p: (p, set())),
              mock.patch.object(self.install, "_resolve_service_identity", return_value=(42, 42, [])),
              mock.patch.object(self.install.subprocess, "run",
                                return_value=SimpleNamespace(returncode=1, stderr=b"probe failed")),
              mock.patch.object(self.install, "_grant_one_acl") as grant,
              self.assertRaises(self.install.InstallError)):
            self.install.grant_certificate_acl(dict(cert=str(cert), key=str(key), user="anytls"))
        grant.assert_not_called()

    def test_grant_acl_adds_only_missing_watch_permissions_to_directories(self):
        canonical_root = self.root.resolve()
        entry_parent = canonical_root / "entry"
        target_parent = canonical_root / "real" / "versions"
        ancestor = canonical_root / "real"
        entry_parent.mkdir()
        target_parent.mkdir(parents=True)
        certificate = entry_parent / "cert.pem"
        key = entry_parent / "key.pem"
        targets = {
            certificate: (target_parent / "cert.pem", {entry_parent, target_parent, ancestor}),
            key: (target_parent / "key.pem", {entry_parent, target_parent, ancestor}),
        }
        def accessible(settings, path, permission):
            return path == entry_parent and permission == os.X_OK

        with (
            mock.patch.object(self.install, "_certificate_target", side_effect=lambda path: targets[path]),
            mock.patch.object(self.install, "_service_path_access", side_effect=accessible),
            mock.patch.object(self.install, "_grant_one_acl") as grant,
        ):
            self.install.grant_certificate_acl(dict(cert=str(certificate), key=str(key), user="anytls",
                                                    args=["--watch-cert"]))

        grants = {(call.args[0], call.args[2]) for call in grant.call_args_list}
        self.assertIn((entry_parent, "r-x"), grants)
        self.assertIn((target_parent, "r-x"), grants)
        self.assertIn((ancestor, "--x"), grants)
        self.assertIn((target_parent / "cert.pem", "r--"), grants)
        self.assertIn((target_parent / "key.pem", "r--"), grants)

    def test_directory_sync_failure_reports_committed_password(self):
        path = self.root / "password"
        path.write_bytes(b"previous")
        with (mock.patch.object(self.install.os, "fchown"),
              mock.patch.object(self.install.os, "fsync", side_effect=[None, OSError("sync failure")]),
              self.assertRaisesRegex(self.install.InstallError, "was replaced")):
            self.install._write_password(self.root, b"saved")
        self.assertEqual(path.read_bytes(), b"saved")

    def test_candidate_password_is_passed_only_through_an_inherited_unlinked_fd(self):
        binary = self.root / "anytls-server"
        binary.write_text("placeholder executable")
        binary.chmod(0o755)
        settings = {
            "root": str(self.root), "listen": "127.0.0.1:8443", "cert": None,
            "key": None, "user": "anytls", "group": "anytls",
            "supplementary_groups": [], "args": [],
        }
        with (
            mock.patch.object(self.install, "_ensure_service_identity", return_value=(1001, 1001, ())),
            mock.patch.object(self.install.os, "fchown"),
            mock.patch.object(self.install.subprocess, "run", return_value=mock.Mock(returncode=0, stderr="", stdout="")) as run,
        ):
            self.install._check_candidate(binary, settings, b"candidate secret\n")

        call = run.call_args
        command = call.args[0]
        self.assertIn("--password-file", command)
        fd_path = command[command.index("--password-file") + 1]
        self.assertRegex(fd_path, r"^/proc/self/fd/\d+$")
        self.assertEqual(call.kwargs["pass_fds"], (int(fd_path.rsplit("/", 1)[1]),))
        self.assertEqual(call.kwargs["user"], 1001)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.getuid() == 0,
                         "requires Linux root to verify a real privilege drop")
    def test_candidate_checks_working_directory_after_dropping_to_service_identity(self):
        binary = self.root / "anytls-server"
        working_directory = self.root / "worker 工作目录"
        working_directory.mkdir()
        self.root.chmod(0o755)
        Path(self.temp.name).chmod(0o711)
        working_directory.chmod(0o700)
        binary.write_text(f"#!{sys.executable}\nraise SystemExit(0)\n")
        binary.chmod(0o755)
        service_user = self.install.pwd.getpwnam("nobody")
        service_group = self.install.grp.getgrgid(service_user.pw_gid).gr_name
        settings = {
            "root": str(self.root), "listen": "127.0.0.1:8443", "cert": None,
            "key": None, "user": "nobody", "group": service_group,
            "supplementary_groups": [], "args": [],
            "working_directory": str(working_directory),
        }
        with self.assertRaisesRegex(self.install.InstallError, "working directory"):
            self.install._check_candidate(binary, settings, b"candidate secret\n")
        working_directory.chmod(0o711)
        self.install._check_candidate(binary, settings, b"candidate secret\n")

    def test_cert_command_rejects_path_changes_without_rewriting_unit_configuration(self):
        certificate = self.root / "server.pem"
        key = self.root / "server.key"
        certificate.write_text("cert")
        key.write_text("key")
        config_path = self.root / "managed.json"
        config_path.write_text(json.dumps({
            "listen": "127.0.0.1:8443", "cert": str(certificate), "key": str(key),
            "user": "anytls", "group": "anytls", "args": [],
        }))
        config_path.chmod(0o600)
        original = config_path.read_bytes()
        args = argparse.Namespace(command="cert", cert=Path("/other/server.pem"), key=Path("/other/server.key"),
                                  grant_acl=False, reload=True)

        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
        ):
            status = self.install.run(self.root, self.root, args)

        self.assertEqual(status, 1)
        self.assertEqual(config_path.read_bytes(), original)

    def test_cert_reload_checks_access_and_calls_coordinator_while_locked(self):
        certificate = self.root / "server.pem"
        key = self.root / "server.key"
        certificate.write_text("cert")
        key.write_text("key")
        (self.root / "managed.json").write_text("{}")
        settings = {"cert": str(certificate), "key": str(key), "user": "anytls", "group": "anytls",
                    "supplementary_groups": [], "args": ["--watch-cert"]}
        events = []

        @contextlib.contextmanager
        def lock(root):
            events.append("lock-enter")
            yield
            events.append("lock-exit")

        class Coordinator:
            def __init__(self, root):
                events.append("coordinator")

            def reload(self):
                events.append("reload")

        args = argparse.Namespace(cert=None, key=None, grant_acl=False, reload=True)
        with (
            mock.patch.object(self.install, "_require_root"),
            mock.patch.object(self.install, "_trusted_directory", return_value=self.root),
            mock.patch.object(self.install, "config", return_value=settings),
            mock.patch.object(self.install, "_validate_certificate_pair"),
            mock.patch.object(self.install, "installation_lock", side_effect=lock),
            mock.patch.object(self.install, "checked_units"),
            mock.patch.object(self.install, "check_certificate_access", side_effect=lambda *items: events.append("access")),
            mock.patch("anytls_manager.Coordinator", Coordinator),
        ):
            self.install._cert(self.root, args)

        self.assertEqual(events, ["lock-enter", "access", "coordinator", "reload", "lock-exit"])


if __name__ == "__main__":
    unittest.main()
