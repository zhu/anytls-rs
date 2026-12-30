#!/usr/bin/env python3
"""Install and maintain the host files used by the AnyTLS systemd manager."""

from __future__ import annotations

import argparse
import configparser
import hashlib
import getpass
import grp
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass

import anytls_versions as versions


MANAGED_CONFIG = "managed.json"
PASSWORD_FILE = "password"
UNIT_DIR = Path("/etc/systemd/system")
MANAGED_SERVICE = "anytls-managed.service"
MANAGED_SOCKET = "anytls-managed.socket"
WORKER_SERVICE = "anytls-worker@.service"
RECOVER_SERVICE = "anytls-recover@.service"
ROLLBACK_RECOVER_SERVICE = "anytls-rollback-recover@.service"
SYSTEMD_MIN_VERSION = 249
DEFAULT_USER = "anytls"
STABLE_BINARIES = ("anytls-server-systemd", "anytls-server", "anytls-client")
MANAGED_ARGUMENTS = {
    "--listen", "-l", "--cert", "--key", "--password", "-p", "--password-file",
    "--metrics-socket", "--managed", "--managed-check",
}
USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,30}\$?$")


@dataclass(frozen=True)
class StableFileSnapshot:
    backup: Path
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    sha256: str


class InstallError(RuntimeError):
    """An installation action cannot safely continue."""


def add_commands(subparsers: argparse._SubParsersAction) -> None:
    check = subparsers.add_parser("check", help="check managed installation prerequisites")
    check.add_argument("--listen")
    check.add_argument("--service", default="anytls-server.service")

    install = subparsers.add_parser("install", help="install a new managed AnyTLS server")
    install.add_argument("--listen", required=True)
    install.add_argument("--password-file", required=True, type=Path)
    install.add_argument("--cert")
    install.add_argument("--key")
    install.add_argument("--user", default=DEFAULT_USER)
    install.add_argument("--group", default=DEFAULT_USER)
    install.add_argument("--supplementary-group", action="append", default=[], metavar="GROUP")
    install.add_argument("--grant-acl", action="store_true", help="explicitly grant certificate access using ACLs")
    install.add_argument("--limit-nofile", type=int, metavar="N",
                         help="set the soft and hard open-file limits for each worker")
    install.add_argument("--server-arg", action="append", default=[], metavar="ARG")
    install.add_argument("server_options", nargs=argparse.REMAINDER, metavar="-- SERVER_OPTIONS",
                         help="pass additional server options after --")

    adopt = subparsers.add_parser("adopt", help="adopt a supported direct systemd installation")
    adopt.add_argument("--service", default="anytls-server.service")
    adopt.add_argument("--password-file", type=Path)
    adopt.add_argument("--user")
    adopt.add_argument("--group")
    adopt.add_argument("--supplementary-group", action="append", default=[], metavar="GROUP")
    adopt.add_argument("--grant-acl", action="store_true", help="explicitly grant certificate access using ACLs")

    subparsers.add_parser("uninstall", help="remove managed unit files and stable links")

    password = subparsers.add_parser("password", help="replace the password for future workers")
    password.add_argument("--stdin", action="store_true", help="read one password line from standard input")

    cert = subparsers.add_parser("cert", help="check access to the configured TLS files")
    cert.add_argument("--cert")
    cert.add_argument("--key")
    cert.add_argument("--grant-acl", action="store_true", help="grant the service user access using ACLs")
    cert.add_argument("--reload", action="store_true", help="reload and verify the active worker's certificate")


def validate_listen(value: str) -> str:
    """Validate a numeric IPv4 or bracketed IPv6 address and nonzero port."""
    if not isinstance(value, str):
        raise InstallError("listen address must be text")
    if value.startswith("["):
        closing = value.find("]")
        if closing < 0 or value[closing + 1 : closing + 2] != ":":
            raise InstallError(f"invalid listen address: {value!r}")
        host, port_text = value[1:closing], value[closing + 2 :]
        try:
            ipaddress.IPv6Address(host)
        except ipaddress.AddressValueError as error:
            raise InstallError(f"invalid IPv6 listen address: {value!r}") from error
    else:
        if value.count(":") != 1:
            raise InstallError(f"listen address must be IPv4:port or [IPv6]:port: {value!r}")
        host, port_text = value.rsplit(":", 1)
        try:
            ipaddress.IPv4Address(host)
        except ipaddress.AddressValueError as error:
            raise InstallError(f"invalid IPv4 listen address: {value!r}") from error
    if not port_text.isdecimal() or not 1 <= int(port_text) <= 65535:
        raise InstallError(f"invalid listen port in {value!r}")
    return value


def _validate_user(user: str) -> str:
    if not isinstance(user, str) or not USER_RE.fullmatch(user) or user == "root":
        raise InstallError(f"invalid service user: {user!r}")
    return user


def _absolute_path(value: str | Path, base: Path | None = None) -> str:
    path = Path(value).expanduser()
    if not path.is_absolute():
        if base is None:
            raise InstallError(f"path must be absolute: {path}")
        path = base / path
    return os.path.abspath(os.fspath(path))


def _certificate_path(value: str | Path, base: Path | None = None) -> str:
    # abspath collapses ".." across symlinks and Path ignores trailing slashes.
    if not value or ".." in Path(value).parts or os.fspath(value).endswith(("/", "/.")):
        raise InstallError("certificate paths must name files without '..' or a directory suffix")
    return _absolute_path(value, base)


def _legacy_absolute_path(value: str | Path, base: Path) -> str:
    text = os.fspath(value)
    path = Path(text)
    if text.startswith("~") or ".." in path.parts:
        raise InstallError("server.env paths cannot start with '~' or contain '..'")
    if not text or text.endswith(("/", "/.")):
        raise InstallError("server.env file paths cannot be empty or end with a directory suffix")
    return _absolute_path(path, base)


def _validate_args(args: list[str]) -> list[str]:
    if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
        raise InstallError("server arguments must be a list of strings")
    for item in args:
        if not item or any(character in item for character in "\x00\r\n") or "$" in item:
            raise InstallError("server arguments contain an unsupported value")
        option = item.split("=", 1)[0]
        if option in {"-h", "--help", "-V", "--version"}:
            raise InstallError(f"{option} would skip server configuration validation")
        if option in MANAGED_ARGUMENTS:
            raise InstallError(f"{option} is managed by the systemd installer")
    return args


def _validate_nofile(value: int) -> int:
    if type(value) is not int or not 0 < value < 2**64 - 1:
        raise InstallError("limit_nofile must be a positive integer")
    return value


def config(root: Path) -> dict:
    managed_path = root / MANAGED_CONFIG
    try:
        data = json.loads(_trusted_file(managed_path, exact_mode=0o600))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InstallError(f"invalid managed configuration: {error}") from error
    if not isinstance(data, dict):
        raise InstallError("managed configuration must be a JSON object")
    try:
        listen = validate_listen(data["listen"])
        user = _validate_user(data.get("user", DEFAULT_USER))
        group = _validate_user(data.get("group", user))
        supplementary_groups = data.get("supplementary_groups", [])
        if not isinstance(supplementary_groups, list):
            raise InstallError("supplementary_groups must be a list")
        supplementary_groups = [_validate_user(value) for value in supplementary_groups]
        certificate = data.get("cert")
        key = data.get("key")
        _validate_certificate_pair(certificate, key)
        if "limit_nofile" in data:
            _validate_nofile(data["limit_nofile"])
        args = _validate_args(data.get("args", []))
        working_directory = data.get("working_directory", str(root))
        if not isinstance(working_directory, str) or not Path(working_directory).is_absolute():
            raise InstallError("configured working directory must be absolute")
        environment_file = data.get("environment_file", str(root / "server.env"))
        if not isinstance(environment_file, str) or not Path(environment_file).is_absolute():
            raise InstallError("configured EnvironmentFile path must be absolute")
        return {
            **data,
            "listen": listen,
            "cert": certificate,
            "key": key,
            "user": user,
            "group": group,
            "supplementary_groups": supplementary_groups,
            "args": args,
            "working_directory": working_directory,
            "environment_file": environment_file,
        }
    except (KeyError, TypeError) as error:
        raise InstallError(f"managed configuration is missing required settings: {error}") from error


def _environment_file(path: Path) -> dict[str, str]:
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise InstallError(f"could not read existing server environment: {error}") from error
    logical_lines: list[str] = []
    current = ""
    for line in content.splitlines():
        current += line
        if current.endswith("\\"):
            current = current[:-1] + " "
            continue
        logical_lines.append(current)
        current = ""
    if current:
        raise InstallError("server.env ends with an incomplete line continuation")
    values: dict[str, str] = {}
    for line in logical_lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in line:
            raise InstallError("server.env contains a line without '='")
        name, value = line.split("=", 1)
        name = name.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            raise InstallError(f"server.env contains an invalid variable name: {name!r}")
        values[name] = value.strip()
    return values


def _extract_legacy_args(raw: str) -> tuple[list[str], dict[str, str], list[str]]:
    if "$" in raw:
        raise InstallError("server.env uses variable expansion; direct adoption cannot preserve it safely")
    try:
        values = shlex.split(raw, posix=True)
    except ValueError as error:
        raise InstallError(f"server.env has invalid ANYTLS_ARGS quoting: {error}") from error
    extracted: dict[str, str] = {}
    remaining: list[str] = []
    index = 0
    value_options = {"--listen", "-l", "--cert", "--key", "--password-file", "--metrics-socket"}
    while index < len(values):
        item = values[index]
        option, equals, inline = item.partition("=")
        if option in value_options:
            value = inline if equals else None
            if value is None:
                index += 1
                if index >= len(values):
                    raise InstallError(f"server.env has no value for {option}")
                value = values[index]
            if option in extracted:
                raise InstallError(f"server.env repeats {option}; adoption needs one unambiguous value")
            extracted[option] = value
        elif option in {"--password", "-p"}:
            raise InstallError("direct password arguments cannot be adopted; use a protected password file")
        elif option in MANAGED_ARGUMENTS:
            raise InstallError(f"server.env already sets managed argument {option}")
        else:
            remaining.append(item)
        index += 1
    if "--listen" not in extracted and "-l" not in extracted:
        raise InstallError("server.env does not contain an explicit --listen address")
    if "--listen" in extracted and "-l" in extracted:
        raise InstallError("server.env repeats the listen address")
    if ("--cert" in extracted) != ("--key" in extracted):
        raise InstallError("server.env must configure both --cert and --key")
    extracted["listen"] = validate_listen(extracted.get("--listen", extracted.get("-l", "")))
    return remaining, extracted, values


def legacy_config(root: Path, user: str = DEFAULT_USER, group: str | None = None,
                  working_directory: str | Path | None = None,
                  environment_file: str | Path | None = None) -> dict:
    """Read only a direct ANYTLS_ARGS setup; never changes the original server.env."""
    root = Path(root)
    env_path = Path(_legacy_absolute_path(environment_file or root / "server.env", root))
    values = _environment_file(env_path)
    raw = values.get("ANYTLS_ARGS")
    if raw is None:
        raise InstallError("server.env does not define ANYTLS_ARGS")
    # A caller may provide the systemd unit's original working directory. Without a
    # unit override, systemd starts services in /, so preserve that behavior.
    base = Path(working_directory) if working_directory is not None else root
    remaining, extracted, process_args = _extract_legacy_args(raw)
    password_file = extracted.get("--password-file")
    cert = extracted.get("--cert")
    key = extracted.get("--key")
    return {
        "listen": extracted["listen"],
        "cert": _legacy_absolute_path(cert, base) if cert is not None else None,
        "key": _legacy_absolute_path(key, base) if key is not None else None,
        "user": _validate_user(user),
        "group": _validate_user(group or user),
        "supplementary_groups": [],
        "args": _validate_args(remaining),
        "working_directory": str(base),
        "environment_file": _legacy_absolute_path(env_path, base),
        "password_file": _legacy_absolute_path(password_file, base) if password_file else None,
        "legacy_metrics_socket": extracted.get("--metrics-socket"),
        "legacy_process_args": process_args,
    }


def _systemd_quote(value: str, *, suffix: str = "", escape_dollar: bool = True) -> str:
    """Quote a unit word, appending a trusted suffix after escaping its value."""
    if any(character in value + suffix for character in "\x00\r\n"):
        raise InstallError("unit values cannot contain newlines")
    escaped = value.replace("%", "%%")
    if escape_dollar:
        escaped = escaped.replace("$", "$$")
    escaped += suffix
    if re.fullmatch(r"[A-Za-z0-9_./:@%+=,-]+", value + suffix):
        return escaped
    escaped = escaped.replace("\\", "\\\\").replace('"', '\\"')
    return '"' + escaped + '"'


def _systemd_path(value: str, directive: str) -> str:
    """Render a path for directives that consume one path as their whole value."""
    if not isinstance(value, str) or not value.startswith("/"):
        raise InstallError(f"{directive} path must be absolute")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise InstallError(f"{directive} path is not valid UTF-8") from error
    if any(ord(character) < 0x20 or ord(character) == 0x7f for character in value) or value.endswith((" ", "\\")):
        raise InstallError(f"{directive} path contains a value systemd cannot encode")
    return value.replace("%", "%%")


def render_units(root: Path, settings: dict) -> dict[str, str]:
    """Render deterministic systemd units for one managed installation root."""
    root = Path(root)
    listen = validate_listen(settings["listen"])
    host = listen.rsplit(":", 1)[0].strip("[]")
    address = ipaddress.ip_address(host)
    free_bind = not address.is_loopback and not address.is_unspecified
    network_online = "Wants=network-online.target\nAfter=network-online.target\n" if free_bind else ""
    user = _validate_user(settings.get("user", DEFAULT_USER))
    group = _validate_user(settings.get("group", user))
    supplementary_groups = [_validate_user(value) for value in settings.get("supplementary_groups", [])]
    fixed_argument_groups = [
        "--managed /run/anytls-%i/control.sock",
        "--metrics-socket /run/anytls-%i/metrics.sock",
        "--password-file ${CREDENTIALS_DIRECTORY}/password",
    ]
    arguments: list[str] = []
    if settings.get("cert"):
        arguments.extend(["--cert", str(settings["cert"]), "--key", str(settings["key"])])
    arguments.extend(_validate_args(list(settings.get("args", []))))
    command = " ".join([*fixed_argument_groups, *(_systemd_quote(value) for value in arguments)])
    working_directory = _systemd_path(str(settings.get("working_directory", root)), "WorkingDirectory")
    environment_file_path = str(settings.get("environment_file", root / "server.env"))
    if any(character in environment_file_path for character in "*?[]\\"):
        raise InstallError("EnvironmentFile path cannot contain glob characters or backslashes")
    environment_file = _systemd_path(environment_file_path, "EnvironmentFile")
    credential_file = _systemd_path(str(root / PASSWORD_FILE), "LoadCredential")
    stop_seconds = 40
    for index, option in enumerate(arguments):
        if option == "--drain-timeout":
            if index + 1 == len(arguments) or not arguments[index+1].isdecimal():
                raise InstallError("--drain-timeout requires seconds")
            stop_seconds = max(40, int(arguments[index+1]) + 10)
    root_command = _systemd_quote(str(root / "anytls-server-systemd"), escape_dollar=False)
    rollback_executable = _systemd_quote(
        str(root / "releases"), suffix="/%i/anytls-server-systemd", escape_dollar=False
    )

    def recovery_unit(description: str, command: str) -> str:
        return (
            "[Unit]\n"
            f"Description={description}\n"
            "StartLimitIntervalSec=60s\nStartLimitBurst=4\n"
            f"After={MANAGED_SERVICE}\n\n"
            "[Service]\n"
            "Type=oneshot\n"
            "Restart=on-failure\nRestartSec=3s\n"
            f"ExecStart={command}\n"
        )

    return {
        MANAGED_SERVICE: (
            "[Unit]\n"
            "Description=AnyTLS managed server entry point\n"
            f"RequiresMountsFor={_systemd_quote(str(root), escape_dollar=False)}\n"
            f"Requires={MANAGED_SOCKET}\n"
            f"After={MANAGED_SOCKET} network.target\n"
            f"{network_online}\n"
            "[Service]\n"
            "Type=oneshot\n"
            "RemainAfterExit=yes\n"
            f"ExecStart={root_command} _boot\n"
            f"ExecStopPost={root_command} _stop\n\n"
            f"TimeoutStopSec={stop_seconds}s\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n"
        ),
        MANAGED_SOCKET: (
            "[Unit]\n"
            "Description=AnyTLS managed listening socket\n"
            f"PartOf={MANAGED_SERVICE}\n\n"
            "[Socket]\n"
            f"ListenStream={listen}\n"
            + ("FreeBind=yes\n" if free_bind else "")
            + f"Service={MANAGED_SERVICE}\n"
            "Accept=no\n\n"
        ),
        WORKER_SERVICE: (
            "[Unit]\n"
            "Description=AnyTLS worker %i\n"
            "After=anytls-managed.socket\n"
            "Requires=anytls-managed.socket\n"
            f"OnSuccess={RECOVER_SERVICE.replace('@.service', '@%i.service')}\n"
            f"OnFailure={RECOVER_SERVICE.replace('@.service', '@%i.service')}\n\n"
            "[Service]\n"
            "Type=exec\n"
            "Sockets=anytls-managed.socket\n"
            "NonBlocking=yes\n"
            f"User={user}\n"
            f"Group={group}\n"
            + (f"SupplementaryGroups={' '.join(supplementary_groups)}\n" if supplementary_groups else "")
            + (f"LimitNOFILE={settings['limit_nofile']}\n" if "limit_nofile" in settings else "")
            + f"WorkingDirectory={working_directory}\n"
            "RuntimeDirectory=anytls-%i\n"
            "RuntimeDirectoryMode=0700\n"
            f"EnvironmentFile=-{environment_file}\n"
            f"LoadCredential=password:{credential_file}\n"
            f"ExecStart=/run/anytls-managed/%i/anytls-server {command}\n"
            "Restart=no\n"
            f"TimeoutStopSec={stop_seconds}s\n"
        ),
        RECOVER_SERVICE: (
            recovery_unit("Recover AnyTLS managed worker state for %i", f"{root_command} _recover %i")
        ),
        ROLLBACK_RECOVER_SERVICE: (
            recovery_unit(
                "Recover AnyTLS managed rollback state for %i",
                f"{rollback_executable} _recover_rollback %i",
            )
        ),
    }


def _write_atomic(path: Path, content: bytes, mode: int, *, root_owned: bool = True) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        raise InstallError(f"refusing to replace non-regular file: {path}")
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as destination:
            os.fchmod(destination.fileno(), mode)
            if root_owned and hasattr(os, "fchown"):
                os.fchown(destination.fileno(), 0, 0)
            destination.write(content)
            destination.flush()
            os.fsync(destination.fileno())
        os.replace(temporary, path)
        try:
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as error:
            raise InstallError(f"{path} was replaced but directory sync failed; "
                               f"persistence after a crash is uncertain: {error}") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def _write_config(root: Path, settings: dict, *, allow_replace: bool) -> None:
    path = root / MANAGED_CONFIG
    if path.exists() and not allow_replace:
        raise InstallError(f"managed installation already exists at {root}; use adopt or uninstall first")
    normalized = {
        "listen": validate_listen(settings["listen"]),
        "cert": settings.get("cert"),
        "key": settings.get("key"),
        "user": _validate_user(settings.get("user", DEFAULT_USER)),
        "group": _validate_user(settings.get("group", settings.get("user", DEFAULT_USER))),
        "supplementary_groups": [_validate_user(value) for value in settings.get("supplementary_groups", [])],
        "args": _validate_args(list(settings.get("args", []))),
        "working_directory": _absolute_path(settings.get("working_directory", root)),
    }
    if "limit_nofile" in settings:
        normalized["limit_nofile"] = _validate_nofile(settings["limit_nofile"])
    if settings.get("environment_file") is not None:
        normalized["environment_file"] = _absolute_path(settings["environment_file"])
    if (normalized["cert"] is None) != (normalized["key"] is None):
        raise InstallError("certificate and private key must be configured together")
    if normalized["cert"] is not None:
        normalized["cert"] = _certificate_path(normalized["cert"])
        normalized["key"] = _certificate_path(normalized["key"])
    _write_atomic(path, (json.dumps(normalized, indent=2) + "\n").encode(), 0o600)


@contextmanager
def installation_lock(root: Path):
    """Use the manager's installation lock for every host mutation."""
    with versions.installation_lock(root):
        yield


def _require_root() -> None:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise InstallError("this operation must be run as root")


def _trusted_directory(path: Path, *, allow_create: bool = False) -> Path:
    original = Path(os.path.abspath(path))
    if not original.is_absolute():
        raise InstallError(f"installation path must be absolute: {original}")
    missing: list[Path] = []
    current = original
    while True:
        try:
            details = current.lstat()
        except FileNotFoundError:
            if not allow_create:
                raise InstallError(f"required directory does not exist: {current}")
            missing.append(current)
            if current.parent == current:
                raise InstallError(f"no existing ancestor for {original}")
            current = current.parent
            continue
        except OSError as error:
            raise InstallError(f"could not inspect directory {current}: {error}") from error
        is_link = stat.S_ISLNK(details.st_mode)
        if is_link:
            if details.st_uid != 0:
                raise InstallError(f"path symlink is not root-owned: {current}")
        elif not stat.S_ISDIR(details.st_mode):
            raise InstallError(f"path component is not a directory: {current}")
        if details.st_uid != 0:
            raise InstallError(f"path component is not root-owned: {current}")
        if not is_link and details.st_mode & 0o022 and not details.st_mode & stat.S_ISVTX:
            raise InstallError(f"path component is writable by group or other: {current}")
        if current.parent == current:
            break
        current = current.parent
    resolved = original.resolve(strict=False)
    check = resolved
    while True:
        try:
            details = check.lstat()
        except FileNotFoundError:
            if not allow_create:
                raise InstallError(f"required directory does not exist: {check}")
        except OSError as error:
            raise InstallError(f"could not inspect resolved directory {check}: {error}") from error
        else:
            if not stat.S_ISDIR(details.st_mode) or stat.S_ISLNK(details.st_mode):
                raise InstallError(f"resolved path component is not a real directory: {check}")
            if details.st_uid != 0:
                raise InstallError(f"resolved path component is not root-owned: {check}")
            if details.st_mode & 0o022 and not details.st_mode & stat.S_ISVTX:
                raise InstallError(f"resolved path component is writable by group or other: {check}")
        if check.parent == check:
            break
        check = check.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o755)
        os.chown(directory, 0, 0)
    return resolved


def _trusted_file(path: Path, *, exact_mode: int | None = None, root_owned: bool = True) -> bytes:
    try:
        details = path.lstat()
    except OSError as error:
        raise InstallError(f"could not inspect protected file {path}: {error}") from error
    if not stat.S_ISREG(details.st_mode):
        raise InstallError(f"protected file must be a regular file: {path}")
    if root_owned and details.st_uid != os.geteuid():
        raise InstallError(f"protected file must be owned by root: {path}")
    if exact_mode is not None and stat.S_IMODE(details.st_mode) != exact_mode:
        raise InstallError(f"protected file must have mode {exact_mode:04o}: {path}")
    if exact_mode is None and details.st_mode & 0o077:
        raise InstallError(f"protected file must not be accessible by group or other: {path}")
    try:
        return path.read_bytes()
    except OSError as error:
        raise InstallError(f"could not read protected file {path}: {error}") from error


def _normalize_password(content: bytes) -> bytes:
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InstallError("password file must contain UTF-8 text") from error
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text or "\x00" in text or "\r" in text or "\n" in text:
        raise InstallError("password must be one nonempty line")
    return (text + "\n").encode("utf-8")


def _password_bytes(path: Path) -> bytes:
    return _normalize_password(_trusted_file(path, root_owned=True))


def _stdin_password() -> bytes:
    line = sys.stdin.readline()
    if line == "":
        raise InstallError("no password was provided on standard input")
    if line.endswith("\r\n"):
        line = line[:-2]
    elif line.endswith("\n"):
        line = line[:-1]
    if not line or "\x00" in line or "\r" in line or "\n" in line:
        raise InstallError("password must be one nonempty line")
    return (line + "\n").encode("utf-8")


def _write_password(root: Path, content: bytes) -> None:
    _write_atomic(root / PASSWORD_FILE, content, 0o600)


def _ensure_service_identity(user: str, group: str,
                             supplementary_groups: list[str] | None = None) -> tuple[int, int, tuple[int, ...]]:
    _validate_user(user)
    _validate_user(group)
    try:
        user_details = pwd.getpwnam(user)
    except KeyError:
        if group != user:
            raise InstallError(f"service user {user} is missing; automatic creation requires matching user/group names")
        command = shutil.which("useradd")
        if command is None:
            raise InstallError("useradd is required to create the anytls service account")
        result = subprocess.run(
            [command, "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent",
             "--shell", "/usr/sbin/nologin", user],
            capture_output=True, text=True, check=False,
        )
        if result.returncode != 0:
            detail = result.stderr.strip() or f"exit status {result.returncode}"
            raise InstallError(f"could not create service user {user}: {detail}")
        user_details = pwd.getpwnam(user)
    return _resolve_service_identity(user, group, supplementary_groups)


def _resolve_service_identity(user: str, group: str,
                              supplementary_groups: list[str] | None = None) -> tuple[int, int, tuple[int, ...]]:
    _validate_user(user)
    _validate_user(group)
    try:
        user_details = pwd.getpwnam(user)
    except KeyError as error:
        raise InstallError(f"service user does not exist: {user}") from error
    if user_details.pw_uid == 0:
        raise InstallError("the AnyTLS service user must not have UID 0")
    try:
        group_details = grp.getgrnam(group)
    except KeyError as error:
        raise InstallError(f"service group does not exist: {group}") from error
    groups = set(os.getgrouplist(user, group_details.gr_gid))
    groups.add(group_details.gr_gid)
    for supplementary_group in supplementary_groups or []:
        try:
            groups.add(grp.getgrnam(_validate_user(supplementary_group)).gr_gid)
        except KeyError as error:
            raise InstallError(f"supplementary service group does not exist: {supplementary_group}") from error
    return user_details.pw_uid, group_details.gr_gid, tuple(sorted(groups - {group_details.gr_gid}))


def _systemd_version() -> int:
    executable = shutil.which("systemd")
    if executable is None:
        raise InstallError("systemd is not available")
    result = subprocess.run([executable, "--version"], capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise InstallError("could not determine the installed systemd version")
    match = re.search(r"(?m)^systemd\s+(\d+)", result.stdout)
    if match is None:
        raise InstallError("systemd returned an unrecognized version")
    version = int(match.group(1))
    if version < SYSTEMD_MIN_VERSION:
        raise InstallError(f"managed mode requires systemd {SYSTEMD_MIN_VERSION} or newer (found {version})")
    return version


def _validate_certificate_pair(certificate: str | None, key: str | None) -> None:
    if (certificate is None) != (key is None):
        raise InstallError("certificate and private key must be provided together")
    for path in (certificate, key):
        if path is not None:
            _certificate_path(path)


def _check_candidate(binary: Path, settings: dict, password_content: bytes) -> None:
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise InstallError(f"managed server executable is unavailable: {binary}")
    uid, gid, extra_groups = _ensure_service_identity(
        settings["user"], settings.get("group", settings["user"]),
        list(settings.get("supplementary_groups", [])),
    )
    command = [str(binary), "--managed-check", "--listen", settings["listen"]]
    if settings.get("cert"):
        command.extend(["--cert", str(settings["cert"]), "--key", str(settings["key"])])
    command.extend(_validate_args(list(settings.get("args", []))))
    working_directory = str(settings.get("working_directory") or settings["root"])
    command = [sys.executable, "-I", "-S", "-c",
               "import os, sys; os.chdir(sys.argv[1]); os.execv(sys.argv[2], sys.argv[2:])",
               working_directory, *command]
    with tempfile.TemporaryFile(mode="w+b", dir=settings["root"]) as password_file:
        os.fchmod(password_file.fileno(), 0o400)
        os.fchown(password_file.fileno(), uid, gid)
        password_file.write(password_content)
        password_file.flush()
        password_file.seek(0)
        command.extend(["--password-file", f"/proc/self/fd/{password_file.fileno()}"])
        result = subprocess.run(command, capture_output=True,
                                text=True, check=False, user=uid, group=gid, extra_groups=extra_groups,
                                pass_fds=(password_file.fileno(),), timeout=30)
        if result.returncode != 0:
            detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
            raise InstallError(
                f"candidate server settings or working directory did not validate as {settings['user']}: {detail}"
            )


def _check_existing_names(root: Path, *, adopting: bool, source: Path | None = None) -> None:
    config_path = root / MANAGED_CONFIG
    if config_path.exists() or config_path.is_symlink():
        raise InstallError(f"managed configuration already exists at {root}; refusing to adopt or overwrite it")
    if (root / "current").exists() or (root / "current").is_symlink():
        raise InstallError(f"current already exists at {root}; refusing to replace an existing managed version")
    if any(root.glob(".anytls-update-backup-*")):
        raise InstallError("resolve backups from the previous updater before proceeding")
    source_is_root = source is not None and Path(source).resolve(strict=False) == root
    for name in STABLE_BINARIES:
        path = root / name
        if not path.exists() and not path.is_symlink():
            continue
        if source_is_root and not path.is_symlink() and path.is_file():
            continue
        if adopting and not path.is_symlink() and path.is_file():
            continue
        if not adopting or path.is_symlink():
            raise InstallError(f"refusing to replace existing file outside managed install: {path}")
        raise InstallError(f"refusing to adopt a directory in place of a binary: {path}")
    if not adopting and (root / PASSWORD_FILE).exists():
        raise InstallError(f"refusing to overwrite existing password file: {root / PASSWORD_FILE}")
    unit_directory = Path(UNIT_DIR)
    for name in (MANAGED_SERVICE, MANAGED_SOCKET, WORKER_SERVICE, RECOVER_SERVICE, ROLLBACK_RECOVER_SERVICE):
        path = unit_directory / name
        if path.exists() or path.is_symlink():
            raise InstallError(f"systemd unit path is already occupied: {path}")


def _link_stable_binaries(root: Path) -> None:
    for name in STABLE_BINARIES:
        path = root / name
        expected = f"current/{name}"
        if path.is_symlink() and os.readlink(path) == expected:
            continue
        temporary = root / f".{name}.new-{os.getpid()}"
        try:
            temporary.symlink_to(expected)
            os.replace(temporary, path)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def _write_units(root: Path, settings: dict) -> None:
    unit_directory = _trusted_directory(UNIT_DIR, allow_create=False)
    generated = render_units(root, settings)
    for name, content in generated.items():
        path = unit_directory / name
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not stat.S_ISREG(path.lstat().st_mode):
                raise InstallError(f"refusing to replace non-regular systemd unit: {path}")
            if path.read_text(encoding="utf-8") != content:
                raise InstallError(f"refusing to replace unrelated systemd unit: {path}")
            continue
        _write_atomic(path, content.encode("utf-8"), 0o644)


def _daemon_reload() -> None:
    _run_systemctl("daemon-reload")


def install_settings(root: Path, args: argparse.Namespace) -> dict:
    extra = args.server_options
    if extra and extra[0] != "--":
        raise InstallError("put additional server arguments after --")
    listen = validate_listen(args.listen)
    user = _validate_user(args.user)
    certificate = _certificate_path(args.cert, Path.cwd()) if args.cert is not None else None
    key = _certificate_path(args.key, Path.cwd()) if args.key is not None else None
    group = _validate_user(args.group)
    supplementary_groups = [_validate_user(value) for value in args.supplementary_group]
    settings = {"listen": listen, "cert": certificate, "key": key, "user": user, "group": group,
                "supplementary_groups": supplementary_groups,
                "args": _validate_args([*args.server_arg, *extra[1:]]), "working_directory": str(root)}
    settings["root"] = str(root)
    _validate_certificate_pair(settings["cert"], settings["key"])
    if args.limit_nofile is not None:
        settings["limit_nofile"] = _validate_nofile(args.limit_nofile)
    return settings


def _install(root: Path, source: Path, args: argparse.Namespace) -> None:
    _require_root()
    root = _trusted_directory(root, allow_create=True)
    source = Path(source).absolute()
    if source.is_symlink() or not source.is_dir():
        raise InstallError(f"release source must be a real directory: {source}")
    settings = install_settings(root, args)
    render_units(root, settings)
    if "limit_nofile" in settings:
        ceiling = int(Path("/proc/sys/fs/nr_open").read_text())
        if settings["limit_nofile"] > ceiling:
            raise InstallError(f"--limit-nofile exceeds the kernel fs.nr_open limit of {ceiling}")
    user, group = settings["user"], settings["group"]
    supplementary_groups = settings["supplementary_groups"]
    _systemd_version()
    password_content = _password_bytes(Path(args.password_file).absolute())
    with installation_lock(root):
        _check_existing_names(root, adopting=False, source=source)
        _ensure_service_identity(user, group, supplementary_groups)
        _prepare_certificate_access(settings, grant_acl=args.grant_acl)
        snapshots = {}
        version = None
        password_written = False
        current_changed = False
        stable_changed = False
        try:
            version = versions.publish(root, source, reuse_identical=True)
            release = root / "releases" / version
            snapshots = {name: release / name if (root / name).is_file() else None for name in STABLE_BINARIES}
            candidate = release / "anytls-server"
            _check_candidate(candidate, settings, password_content)
            _write_password(root, password_content)
            password_written = True
            current_changed = True
            versions.switch(root, version)
            stable_changed = True
            _link_stable_binaries(root)
            _write_config(root, settings, allow_replace=False)
            _write_units(root, settings)
            _daemon_reload()
            versions.record(root, version)
        except BaseException:
            _rollback_files(root, version, settings, snapshots,
                            remove_password=password_written or (root / PASSWORD_FILE).exists(),
                            password_content=password_content, restore_stable=stable_changed,
                            remove_current=current_changed)
            raise
    print(f"Installed AnyTLS managed version {version} at {root}.")


def _read_systemd_properties(service: str) -> dict[str, str]:
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@:-]*", service):
        raise InstallError(f"invalid systemd service name: {service!r}")
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        raise InstallError("systemctl is not available")
    result = subprocess.run(
        [systemctl, "show", service, "--property=FragmentPath", "--property=DropInPaths",
         "--property=WorkingDirectory", "--property=ExecStart", "--property=ActiveState",
         "--property=UnitFileState", "--property=MainPID", "--property=Id"],
        capture_output=True, text=True, check=False,
    )
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise InstallError(f"could not inspect existing unit {service}: {detail}")
    properties = {}
    for line in result.stdout.splitlines():
        name, separator, value = line.partition("=")
        if separator:
            properties[name] = value
    return properties


def _direct_service(unit_text: str) -> dict[str, str]:
    # Only migrate the example's direct launch form. Dropping unknown systemd
    # policy (e.g. IPAddressDeny= or Environment=) can change access or behavior.
    allowed = {
        "Unit": {"Description", "After"},
        "Service": {"Type", "User", "Group", "RuntimeDirectory", "RuntimeDirectoryMode",
                    "WorkingDirectory", "EnvironmentFile", "LoadCredential", "ExecStart",
                    "ExecReload", "TimeoutStopSec", "Restart", "RestartSec"},
        "Install": {"WantedBy"},
    }
    unit = configparser.ConfigParser(interpolation=None, delimiters=("=",))
    unit.optionxform = str
    try:
        unit.read_string(unit_text)
    except configparser.Error as error:
        raise InstallError("cannot safely parse the existing unit for direct adoption") from error
    if unit.defaults() or "Service" not in unit:
        raise InstallError("expected a direct systemd service")
    for section in unit:
        for name, value in unit[section].items():
            if name not in allowed.get(section, set()) or "\n" in value:
                raise InstallError(f"cannot preserve [{section}] {name} during direct adoption")
    service = dict(unit["Service"])
    if (service.get("Type", "simple") not in {"simple", "exec"}
            or unit.get("Unit", "After", fallback="network.target") != "network.target"
            or unit.get("Install", "WantedBy", fallback="multi-user.target") != "multi-user.target"):
        raise InstallError("direct adoption requires the example service type and dependencies")
    return service


def _direct_unit_settings(root: Path, service: str, user: str | None, group: str | None) -> tuple[dict, dict]:
    properties = _read_systemd_properties(service)
    if properties.get("DropInPaths", "").strip():
        raise InstallError("direct adoption refuses systemd drop-ins because their merged settings are ambiguous")
    expected_binary = str(root / "anytls-server")
    start = properties.get("ExecStart", "")
    if f"path={expected_binary} ; argv[]={expected_binary}" not in start:
        raise InstallError("direct adoption supports only a unit that starts root/anytls-server directly")
    fragment = properties.get("FragmentPath", "")
    if not fragment:
        raise InstallError("existing systemd unit has no FragmentPath")
    try:
        unit_path = Path(fragment)
        details = unit_path.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
            raise InstallError(f"existing systemd unit is not a trusted regular file: {fragment}")
        unit_text = unit_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise InstallError(f"could not read existing systemd unit {fragment}: {error}") from error
    direct = _direct_service(unit_text)
    try:
        arguments = shlex.split(direct.get("ExecStart", ""), posix=True)
    except ValueError as error:
        raise InstallError("existing systemd unit has invalid ExecStart quoting") from error
    environment_file = direct.get("EnvironmentFile", "").removeprefix("-")
    if not re.fullmatch(r"/[^%*?\[\]\\\s]+", environment_file):
        raise InstallError("direct adoption requires one literal absolute EnvironmentFile path")
    credential_path = None
    if "LoadCredential" in direct:
        credential = re.fullmatch(r"password:(/[^%\\\s]+)", direct["LoadCredential"])
        if not credential:
            raise InstallError("direct adoption supports one absolute password credential path")
        credential_path = credential[1]
    credential_start = [expected_binary, "--password-file", "${CREDENTIALS_DIRECTORY}/password", "$ANYTLS_ARGS"]
    if arguments not in ([expected_binary, "$ANYTLS_ARGS"], credential_start):
        raise InstallError("direct adoption supports only a direct binary with optional systemd password credential and $ANYTLS_ARGS")
    if arguments == credential_start and not credential_path:
        raise InstallError("direct adoption password credential path is not backed by LoadCredential=password")
    working_directory = properties.get("WorkingDirectory", "") or "/"
    configured_user = user or DEFAULT_USER
    configured_group = group or configured_user
    settings = legacy_config(root, user=configured_user, group=configured_group,
                             working_directory=working_directory, environment_file=environment_file)
    if properties.get("ActiveState") == "active":
        proc = Path("/proc") / str(int(properties["MainPID"]))
        if (proc / "exe").readlink() != Path(expected_binary) or (proc / "cwd").readlink() != Path(working_directory):
            raise InstallError("active executable or working directory differs from the unit")
        expected = [expected_binary]
        if arguments == credential_start:
            expected.extend(["--password-file", f"/run/credentials/{properties['Id']}/password"])
        expected.extend(settings["legacy_process_args"])
        if (proc / "cmdline").read_bytes().split(b"\0") != [os.fsencode(arg) for arg in expected] + [b""]:
            raise InstallError("running arguments differ from disk; reconcile the direct service before adoption")
        if arguments == credential_start:
            unit_id = properties.get("Id", "")
            if not re.fullmatch(r"[A-Za-z0-9_.@:-]+", unit_id):
                raise InstallError("active service has an invalid systemd unit identity")
            running_credential = proc / "root" / "run" / "credentials" / unit_id / "password"
            try:
                running_password = _normalize_password(running_credential.read_bytes())
            except OSError as error:
                raise InstallError(f"could not read the active service password credential: {error}") from error
            configured_password = _password_bytes(Path(credential_path))
            if running_password != configured_password:
                raise InstallError("active systemd password credential differs from its configured source; reconcile before adoption")
    if settings["legacy_metrics_socket"]:
        print("Metrics will move to /run/anytls-<instance>/metrics.sock.", file=sys.stderr)
    if arguments == credential_start:
        if settings.get("password_file"):
            raise InstallError("ambiguous password sources in the unit and ANYTLS_ARGS")
        settings["password_file"] = credential_path
    if not settings["password_file"]:
        raise InstallError("direct service must use a known password file or credential")

    settings["root"] = str(root)
    return settings, properties


def _adoption_password(root: Path, original_source: str | Path | None,
                       explicit_source: str | Path | None) -> tuple[bytes, bool]:
    target = root / PASSWORD_FILE
    target_exists = target.exists() or target.is_symlink()
    sources: list[tuple[str, Path]] = []
    if target_exists:
        _trusted_file(target, exact_mode=0o600)
        sources.append(("installation password", target))
    if original_source:
        sources.append(("existing unit password", Path(original_source)))
    if explicit_source:
        sources.append(("explicit password copy", Path(explicit_source)))
    if not sources:
        raise InstallError("adoption needs root/password or a protected password source from the unit")

    expected: bytes | None = None
    for label, path in sources:
        content = _password_bytes(path)
        if expected is None:
            expected = content
        elif content != expected:
            raise InstallError(f"password sources do not match, including the {label}; refusing adoption")
    return expected, target_exists


def _run_systemctl(*arguments: str) -> None:
    systemctl = shutil.which("systemctl")
    if systemctl is None:
        raise InstallError("systemctl is not available")
    try:
        # systemd owns the stop deadline, which can exceed the default CLI timeout.
        timeout = None if "stop" in arguments or "--now" in arguments else 120
        result = subprocess.run([systemctl, *arguments], capture_output=True, text=True,
                                check=False, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as error:
        raise InstallError(f"systemctl {' '.join(arguments)} failed: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise InstallError(f"systemctl {' '.join(arguments)} failed: {detail}")


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as error:
        raise InstallError(f"could not read stable binary {path}: {error}") from error
    return digest.hexdigest()


def _snapshot_stable_files(root: Path, backup_directory: Path) -> dict[str, Path | StableFileSnapshot | None]:
    snapshots: dict[str, Path | StableFileSnapshot | None] = {}
    for name in STABLE_BINARIES:
        source = root / name
        if not source.exists() and not source.is_symlink():
            snapshots[name] = None
            continue
        details = source.lstat()
        if not stat.S_ISREG(details.st_mode):
            raise InstallError(f"direct adoption requires a regular existing binary: {source}")
        if details.st_uid != 0 or details.st_mode & 0o022:
            raise InstallError(f"existing binary must be root-owned and not writable by group or other: {source}")
        backup = backup_directory / name
        try:
            os.link(source, backup, follow_symlinks=False)
        except OSError as error:
            raise InstallError(f"could not preserve stable binary identity in the adoption backup: {error}") from error
        linked = backup.lstat()
        if (linked.st_dev, linked.st_ino) != (details.st_dev, details.st_ino):
            raise InstallError(f"stable binary backup did not preserve inode identity: {backup}")
        if not stat.S_ISREG(linked.st_mode) or linked.st_uid != 0 or linked.st_mode & 0o022:
            raise InstallError(f"stable binary changed while its adoption backup was prepared: {source}")
        before_hash = (linked.st_size, linked.st_mtime_ns, linked.st_ctime_ns)
        content_hash = _file_sha256(backup)
        after_hash = backup.lstat()
        if before_hash != (after_hash.st_size, after_hash.st_mtime_ns, after_hash.st_ctime_ns):
            raise InstallError(f"stable binary changed while its adoption backup was prepared: {source}")
        snapshots[name] = StableFileSnapshot(
            backup=backup,
            device=linked.st_dev,
            inode=linked.st_ino,
            uid=linked.st_uid,
            gid=linked.st_gid,
            mode=stat.S_IMODE(linked.st_mode),
            sha256=content_hash,
        )
    return snapshots


def _prepare_adoption_backup(root: Path, settings: dict, service: str, properties: dict) -> Path:
    backup_root = root / "adoption-backups"
    if backup_root.exists() or backup_root.is_symlink():
        details = backup_root.lstat()
        if not stat.S_ISDIR(details.st_mode) or details.st_uid != 0 or stat.S_IMODE(details.st_mode) != 0o700:
            raise InstallError(f"adoption backup directory must be a root-owned 0700 directory: {backup_root}")
    else:
        backup_root.mkdir(mode=0o700)
        os.chown(backup_root, 0, 0)
        os.chmod(backup_root, 0o700)
    backup = Path(tempfile.mkdtemp(prefix="adopt-", dir=backup_root))
    os.chown(backup, 0, 0)
    os.chmod(backup, 0o700)
    fragment = Path(properties["FragmentPath"])
    unit_backup = backup / "original-unit"
    shutil.copyfile(fragment, unit_backup, follow_symlinks=False)
    os.chown(unit_backup, 0, 0)
    os.chmod(unit_backup, 0o600)
    environment_file = Path(settings["environment_file"])
    if environment_file.exists() or environment_file.is_symlink():
        details = environment_file.lstat()
        if not stat.S_ISREG(details.st_mode) or details.st_uid != 0 or details.st_mode & 0o022:
            raise InstallError(f"existing environment file is not a trusted regular file: {environment_file}")
        environment_backup = backup / "original-environment"
        shutil.copyfile(environment_file, environment_backup, follow_symlinks=False)
        os.chown(environment_backup, 0, 0)
        os.chmod(environment_backup, 0o600)
    metadata = {
        "service": service,
        "fragment_path": str(fragment),
        "environment_file": str(environment_file),
        "active_state": properties.get("ActiveState"),
        "unit_file_state": properties.get("UnitFileState"),
        "version": None,
    }
    _write_atomic(backup / "metadata.json", (json.dumps(metadata, indent=2) + "\n").encode(), 0o600)
    return backup


def _restore_stable_files(root: Path, snapshots: dict[str, Path | StableFileSnapshot | None]) -> None:
    for name, snapshot in snapshots.items():
        target = root / name
        if snapshot is None:
            if target.is_symlink() and os.readlink(target) == f"current/{name}":
                target.unlink()
            elif target.exists():
                raise InstallError(f"refusing to remove an unexpected file during rollback: {target}")
            continue
        preserve_identity = isinstance(snapshot, StableFileSnapshot)
        backup = snapshot.backup if preserve_identity else snapshot
        if target.is_symlink() and os.readlink(target) != f"current/{name}":
            raise InstallError(f"refusing to replace a changed stable link during rollback: {target}")
        backup_details = backup.lstat()
        if preserve_identity:
            expected_identity = (snapshot.device, snapshot.inode)
            if (not stat.S_ISREG(backup_details.st_mode)
                    or (backup_details.st_dev, backup_details.st_ino) != expected_identity):
                raise InstallError(f"stable binary backup identity changed: {backup}")
            if (backup_details.st_uid != snapshot.uid or backup_details.st_gid != snapshot.gid
                    or stat.S_IMODE(backup_details.st_mode) != snapshot.mode
                    or _file_sha256(backup) != snapshot.sha256):
                raise InstallError(f"stable binary backup content or permissions changed: {backup}")
            if target.exists() and not target.is_symlink():
                target_details = target.lstat()
                if not stat.S_ISREG(target_details.st_mode):
                    raise InstallError(f"refusing to replace an unexpected path during rollback: {target}")
                if (target_details.st_dev, target_details.st_ino) == expected_identity:
                    continue
                raise InstallError(f"refusing to replace a changed stable binary during rollback: {target}")
        elif target.exists() and not target.is_symlink() and not stat.S_ISREG(target.lstat().st_mode):
            raise InstallError(f"refusing to replace an unexpected path during rollback: {target}")
        temporary = root / f".{name}.restore-{os.getpid()}"
        if preserve_identity:
            if temporary.exists() or temporary.is_symlink():
                raise InstallError(f"refusing to replace an unexpected rollback temporary: {temporary}")
            os.link(backup, temporary, follow_symlinks=False)
        else:
            shutil.copy2(backup, temporary, follow_symlinks=False)
        os.replace(temporary, target)
        if preserve_identity:
            restored = target.lstat()
            if (restored.st_dev, restored.st_ino) != expected_identity:
                raise InstallError(f"restored stable binary did not retain its original identity: {target}")


def _verify_stable_snapshot(root: Path, snapshots: dict[str, Path | StableFileSnapshot | None]) -> None:
    for name, snapshot in snapshots.items():
        path = root / name
        if snapshot is None:
            if path.exists() or path.is_symlink():
                raise InstallError(f"stable binary appeared during adoption: {path}")
        else:
            if not isinstance(snapshot, StableFileSnapshot):
                raise InstallError(f"stable binary snapshot metadata is missing: {path}")
            backup = snapshot.backup
            try:
                details = path.lstat()
                backup_details = backup.lstat()
            except OSError:
                raise InstallError(f"stable binary changed during adoption: {path}") from None
            expected_identity = (snapshot.device, snapshot.inode)
            stable_identity = (details.st_dev, details.st_ino)
            backup_identity = (backup_details.st_dev, backup_details.st_ino)
            if (not stat.S_ISREG(details.st_mode) or not stat.S_ISREG(backup_details.st_mode)
                    or stable_identity != expected_identity or backup_identity != expected_identity
                    or details.st_uid != snapshot.uid or details.st_gid != snapshot.gid
                    or stat.S_IMODE(details.st_mode) != snapshot.mode
                    or _file_sha256(path) != snapshot.sha256):
                raise InstallError(f"stable binary changed during adoption: {path}")


def _rollback_files(root: Path, version: str | None, settings: dict,
                    snapshots: dict[str, Path | StableFileSnapshot | None], *,
                    remove_password: bool, password_content: bytes | None = None,
                    restore_stable: bool = False, remove_current: bool = False) -> None:
    errors = []
    try:
        generated = render_units(root, settings)
        for name, content in generated.items():
            path = Path(UNIT_DIR) / name
            if path.is_file() and not path.is_symlink() and path.read_text(encoding="utf-8") == content:
                path.unlink()
            elif path.exists() or path.is_symlink():
                raise InstallError(f"refusing to remove changed systemd unit during rollback: {path}")
    except (OSError, InstallError) as error:
        errors.append(str(error))
    try:
        if restore_stable:
            _restore_stable_files(root, snapshots)
    except (OSError, InstallError) as error:
        errors.append(str(error))
    config_path = root / MANAGED_CONFIG
    if config_path.is_file() and not config_path.is_symlink():
        config_path.unlink()
    password = root / PASSWORD_FILE
    if remove_password and password.is_file() and not password.is_symlink():
        if password_content is None or password.read_bytes() == password_content:
            password.unlink()
        else:
            errors.append(f"password file changed during rollback and was kept: {password}")
    current = root / "current"
    if remove_current and version is not None and current.is_symlink() and os.readlink(current) == f"releases/{version}":
        current.unlink()
    if errors:
        raise InstallError("filesystem rollback was incomplete: " + "; ".join(errors))


def _adopt(root: Path, source: Path, args: argparse.Namespace) -> None:
    _require_root()
    root = _trusted_directory(root, allow_create=False)
    source = Path(source).absolute()
    if source.is_symlink() or not source.is_dir():
        raise InstallError(f"release source must be a real directory: {source}")
    resolved_source = source.resolve(strict=True)
    if resolved_source == root or root in resolved_source.parents or resolved_source in root.parents:
        raise InstallError("release source must be separate from the installation root")
    settings, prior_unit = _direct_unit_settings(root, args.service, args.user, args.group)
    settings["supplementary_groups"] = [_validate_user(value) for value in args.supplementary_group]
    settings["root"] = str(root)
    render_units(root, settings)
    password_content, had_password = _adoption_password(
        root, settings.get("password_file"), args.password_file
    )
    _validate_certificate_pair(settings["cert"], settings["key"])
    _systemd_version()
    old_active = prior_unit.get("ActiveState") == "active"
    old_enabled = prior_unit.get("UnitFileState") == "enabled"
    if prior_unit.get("ActiveState") not in {"active", "inactive"}:
        raise InstallError(f"existing unit is not in a stable active state: {prior_unit.get('ActiveState')!r}")
    if prior_unit.get("UnitFileState") not in {"enabled", "disabled"}:
        raise InstallError(f"existing unit has unsupported enablement state: {prior_unit.get('UnitFileState')!r}")
    snapshots: dict[str, Path | StableFileSnapshot | None] = {}
    version: str | None = None
    password_created = False
    stage_started = False
    stable_changed = False
    current_changed = False
    legacy_change_attempted = False
    managed_activation_attempted = False
    try:
        with installation_lock(root):
            _check_existing_names(root, adopting=True, source=source)
            backup_directory = _prepare_adoption_backup(root, settings, args.service, prior_unit)
            snapshots = _snapshot_stable_files(root, backup_directory)
            _ensure_service_identity(settings["user"], settings["group"], settings["supplementary_groups"])
            _prepare_certificate_access(settings, grant_acl=args.grant_acl)
            stage_started = True
            if not had_password:
                password_created = True
                _write_password(root, password_content)
            version = versions.publish(root, source, reuse_identical=True)
            metadata_path = backup_directory / "metadata.json"
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["version"] = version
            _write_atomic(metadata_path, (json.dumps(metadata, indent=2) + "\n").encode(), 0o600)
            _check_candidate(root / "releases" / version / "anytls-server", settings, password_content)
            if _read_systemd_properties(args.service) != prior_unit:
                raise InstallError("original service changed during preparation; retry adoption")
            _write_config(root, settings, allow_replace=False)
            _write_units(root, settings)
            _daemon_reload()
        # Do not hold the installation lock while systemd runs ExecStopPost.
        if old_active:
            legacy_change_attempted = True
            _run_systemctl("stop", args.service)
        if old_enabled:
            legacy_change_attempted = True
            _run_systemctl("disable", args.service)
        with installation_lock(root):
            _verify_stable_snapshot(root, snapshots)
            if (root / "current").exists() or (root / "current").is_symlink():
                raise InstallError("current changed during adoption; refusing to switch versions")
            current_changed = True
            versions.switch(root, version)
            stable_changed = True
            _link_stable_binaries(root)
        if old_enabled:
            managed_activation_attempted = True
            _run_systemctl("enable", MANAGED_SERVICE)
        if old_active:
            managed_activation_attempted = True
            _run_systemctl("start", MANAGED_SERVICE)
        with installation_lock(root):
            versions.record(root, version)
    except BaseException as error:
        rollback_errors = []
        if managed_activation_attempted:
            try:
                _run_systemctl("disable", "--now", MANAGED_SERVICE)
            except InstallError as cleanup_error:
                rollback_errors.append(str(cleanup_error))
        if stage_started:
            try:
                with installation_lock(root):
                    _rollback_files(root, version, settings, snapshots,
                                      remove_password=password_created,
                                      password_content=password_content,
                                      restore_stable=stable_changed,
                                      remove_current=current_changed)
            except (InstallError, OSError, versions.VersionError) as cleanup_error:
                rollback_errors.append(str(cleanup_error))
            try:
                _daemon_reload()
            except InstallError as cleanup_error:
                rollback_errors.append(str(cleanup_error))
        if old_enabled and legacy_change_attempted:
            try:
                _run_systemctl("enable", args.service)
            except InstallError as cleanup_error:
                rollback_errors.append(str(cleanup_error))
        if old_active and legacy_change_attempted:
            try:
                _run_systemctl("start", args.service)
            except InstallError as cleanup_error:
                rollback_errors.append(str(cleanup_error))
        if rollback_errors:
            raise InstallError(f"adoption failed ({error}); rollback was incomplete: {'; '.join(rollback_errors)}") from error
        raise InstallError(f"could not activate adopted installation: {error}") from error
    print(f"Adopted direct AnyTLS unit {args.service}; original server.env was preserved.")


def _password(root: Path, args: argparse.Namespace) -> None:
    _require_root()
    root = _trusted_directory(root, allow_create=False)
    if args.stdin:
        content = _stdin_password()
    else:
        first = getpass.getpass("New AnyTLS password: ")
        second = getpass.getpass("Confirm new password: ")
        if first != second:
            raise InstallError("password confirmation does not match")
        if not first or any(character in first for character in "\x00\r\n"):
            raise InstallError("password must be one nonempty line")
        content = (first + "\n").encode("utf-8")
    with installation_lock(root):
        checked_units(root)
        try:
            _write_password(root, content)
        except InstallError as error:
            raise InstallError(f"{error}. Running workers still use their existing password.") from error
    print("Password saved for future workers; currently running workers were not updated.")


def _acl_entries(path: Path) -> list[str]:
    getfacl = shutil.which("getfacl")
    if getfacl is None:
        raise InstallError("getfacl is required to safely grant certificate ACLs")
    result = subprocess.run([getfacl, "--omit-header", "--absolute-names", "--no-effective", str(path)],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise InstallError(f"could not inspect ACL on {path}: {detail}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip() and not line.startswith("#")]


def _grant_one_acl(path: Path, user: str, permission: str) -> None:
    entries = {}
    for entry in _acl_entries(path):
        if entry.startswith("default:"):
            continue
        kind, name, bits = entry.partition("#")[0].strip().split(":")
        entries[kind, name] = set(bits) - {"-"}
    mask = entries.get(("mask", ""), entries["group", ""])
    requested = set(permission) - {"-"}
    new_mask = mask | requested
    for (kind, name), bits in entries.items():
        if kind == "group" or (kind == "user" and name and name != user):
            if bits & (new_mask - mask):
                raise InstallError(f"granting {permission} on {path} would widen another ACL entry; adjust its ACL mask first")
    existing = entries.get(("user", user), set())
    def format_bits(bits):
        return "".join(c if c in bits else "-" for c in "rwx")
    change = f"u:{user}:{format_bits(existing | requested)},m::{format_bits(new_mask)}"
    setfacl = shutil.which("setfacl")
    if setfacl is None:
        raise InstallError("setfacl is required to grant certificate ACLs")
    result = subprocess.run([setfacl, "--no-mask", "-m", change, str(path)],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit status {result.returncode}"
        raise InstallError(f"could not grant service access to {path}: {detail}")


def _certificate_target(path: Path) -> tuple[Path, set[Path]]:
    """Validate every component before root grants access, including link targets."""
    if not path.is_absolute():
        raise InstallError("certificate and key paths must be absolute before granting ACLs")
    directories = set()
    directory = Path("/")
    pending = list(reversed(path.parts[1:]))
    links = 0
    while pending:
        name = pending.pop()
        if name == "..":
            directory = directory.parent
            continue
        current = directory / name
        details = current.lstat()
        if details.st_uid != 0:
            raise InstallError(f"certificate path component is not root-owned: {current}")
        if stat.S_ISLNK(details.st_mode):
            links += 1
            if links > 40:
                raise InstallError(f"too many certificate symlinks: {path}")
            target = current.readlink()
            if target.is_absolute():
                directory = Path("/")
                target = target.relative_to(target.anchor)
            pending.extend(reversed(target.parts))
            continue
        if details.st_mode & 0o022:
            raise InstallError(f"certificate path component is writable by group or other: {current}")
        if not pending:
            if stat.S_ISREG(details.st_mode) and path.samefile(current):
                return current, directories
            break
        if not stat.S_ISDIR(details.st_mode):
            raise InstallError(f"certificate path component is not a directory: {current}")
        directories.add(current)
        directory = current
    raise InstallError(f"certificate path must resolve to a regular file: {path}")


def _service_path_access(settings: dict, path: Path, permission: int) -> bool:
    probe = "import os, sys; print(int(os.access(sys.argv[1], int(sys.argv[2]))))"
    result = _run_certificate_check(settings, probe, str(path), str(permission))
    if result not in (b"0\n", b"1\n"):
        raise InstallError(f"invalid service permission check for {path}")
    return result == b"1\n"


def grant_certificate_acl(settings: dict) -> None:
    user = _validate_user(settings["user"])
    watch = "--watch-cert" in settings.get("args", [])
    targets = []
    directories: dict[Path, bool] = {}
    for value in (settings["cert"], settings["key"]):
        target, parents = _certificate_target(Path(value))
        targets.append(target)
        watched = {Path(value).parent.resolve(strict=True), target.parent} if watch else set()
        for directory in parents:
            directories[directory] = directories.get(directory, False) or directory in watched
    for directory, needs_read in sorted(directories.items(), key=lambda item: len(item[0].parts)):
        required = os.X_OK | (os.R_OK if needs_read else 0)
        if not _service_path_access(settings, directory, required):
            _grant_one_acl(directory, user, "r-x" if needs_read else "--x")
    for target in targets:
        if not _service_path_access(settings, target, os.R_OK):
            _grant_one_acl(target, user, "r--")


def _run_certificate_check(settings: dict, program: str, *arguments: str) -> bytes:
    user = settings["user"]
    uid, gid, groups = _resolve_service_identity(
        user, settings.get("group", user), settings.get("supplementary_groups", [])
    )
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-c", program, *arguments], cwd="/",
        user=uid, group=gid, extra_groups=groups, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=5,
    )
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise InstallError(f"TLS check as {user} failed: {detail or result.returncode}")
    return result.stdout


# Resolve external paths only after dropping privileges. Path lookup checks
# traversal of every ancestor, but only watched directories need read access.
_CHECK_PAIR = """
import os, sys
from pathlib import Path

watch, cert, key = sys.argv[1:]
for path in (Path(cert), Path(key)):
    if not path.is_file() or not os.access(path, os.R_OK):
        sys.exit(f"cannot read TLS file {path}")
    if watch == "yes":
        for directory in {path.parent.resolve(strict=True), path.resolve(strict=True).parent}:
            if not os.access(directory, os.R_OK | os.X_OK):
                sys.exit(f"cannot monitor TLS certificate directory {directory}")
"""


def check_certificate_access(settings: dict) -> None:
    watch = "--watch-cert" in settings.get("args", [])
    _run_certificate_check(settings, _CHECK_PAIR, "yes" if watch else "no", settings["cert"], settings["key"])


def _prepare_certificate_access(settings: dict, *, grant_acl: bool) -> None:
    if settings["cert"]:
        if grant_acl:
            grant_certificate_acl(settings)
        check_certificate_access(settings)


# Return only the first certificate, never the rest of a combined PEM file.
_READ_LEAF = """
import os, ssl, stat, sys

fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
with os.fdopen(fd, "rb") as source:
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        sys.exit("expected a regular certificate file")
    data = source.read(1024 * 1024)
begin = b"-----BEGIN CERTIFICATE-----"
end = b"-----END CERTIFICATE-----"
start = data.find(begin)
stop = data.find(end, start)
if start < 0 or stop < 0:
    sys.exit("missing or oversized first certificate")
pem = data[start:stop + len(end)].decode("ascii")
sys.stdout.buffer.write(ssl.PEM_cert_to_DER_cert(pem))
"""


def certificate_leaf(settings: dict) -> bytes:
    leaf = _run_certificate_check(settings, _READ_LEAF, settings["cert"])
    if not leaf:
        raise InstallError("empty leaf certificate")
    return leaf


def _cert(root: Path, args: argparse.Namespace) -> None:
    _require_root()
    root = _trusted_directory(root, allow_create=False)
    if not (root / MANAGED_CONFIG).is_file():
        raise InstallError("certificate management requires a completed managed install or adoption")
    current = config(root)
    certificate = current["cert"]
    key = current.get("key")
    if certificate is None or key is None:
        raise InstallError("no external certificate and key are configured")
    if args.cert is not None and _certificate_path(args.cert, Path.cwd()) != certificate:
        raise InstallError("changing the certificate path requires install-level unit recreation; use a stable certificate path")
    if args.key is not None and _certificate_path(args.key, Path.cwd()) != key:
        raise InstallError("changing the private key path requires install-level unit recreation; use a stable certificate path")
    _validate_certificate_pair(certificate, key)
    with installation_lock(root):
        checked_units(root, current)
        _prepare_certificate_access(current, grant_acl=args.grant_acl)
        if args.reload:
            from anytls_manager import Coordinator
            try:
                Coordinator(root).reload()
            except RuntimeError as error:
                raise InstallError(f"certificate reload failed: {error}") from error
    if not args.reload:
        print("Certificate access is ready; the running worker was not reloaded.")


def checked_units(root: Path, settings: dict | None = None) -> dict[str, str]:
    units = render_units(root, settings or config(root))
    for name, content in units.items():
        path = UNIT_DIR / name
        if path.is_symlink() or not path.is_file() or path.read_text() != content:
            raise InstallError(f"systemd unit does not match this installation: {path}")
    return units


def _uninstall(root: Path) -> None:
    from anytls_manager import live_ids, property_of
    _require_root()
    root = _trusted_directory(root)
    _trusted_directory(UNIT_DIR)
    with installation_lock(root):
        units = checked_units(root)
        if (live_ids() or property_of(MANAGED_SERVICE, "UnitFileState") != "disabled"
                or any(property_of(name, "ActiveState") not in {"inactive", "failed"}
                       for name in (MANAGED_SERVICE, MANAGED_SOCKET))):
            raise InstallError("stop and disable the managed installation before uninstalling")
        paths = [UNIT_DIR / name for name in units]
        for name in STABLE_BINARIES:
            path = root / name
            if not path.is_symlink() or os.readlink(path) != f"current/{name}":
                raise InstallError(f"refusing to remove unexpected stable link: {path}")
            paths.append(path)
        for path in paths:
            path.unlink()
        _daemon_reload()
    print(f"Removed managed units and stable links from {root}; configuration, password, and releases were kept.")


def _check(root: Path, args: argparse.Namespace) -> None:
    _systemd_version()
    if args.listen:
        validate_listen(args.listen)
    if not root.exists():
        print(f"Installation root does not exist yet: {root}")
        return
    _trusted_directory(root)
    if (root / MANAGED_CONFIG).exists():
        settings = config(root)
        checked_units(root, settings)
        versions.current(root)
        _trusted_file(root / PASSWORD_FILE, exact_mode=0o600)
        if settings["cert"]:
            check_certificate_access(settings)
        print("Checked installed units and current release.")
    elif args.listen:
        _check_existing_names(root, adopting=False, source=root)
        print("Installation directory and listener syntax checked.")
        return
    else:
        settings, _ = _direct_unit_settings(root, args.service, None, None)
        _check_existing_names(root, adopting=True)
        for path in (settings.get("cert"), settings.get("key")):
            if path and not Path(path).is_file():
                raise InstallError(f"certificate path must resolve to a regular file: {path}")
        print(f"Direct unit {args.service}, environment {settings['environment_file']}.")
    _validate_certificate_pair(settings.get("cert"), settings.get("key"))
    print(f"Listener {settings['listen']}, managed user {settings['user']}.")


def run(root: Path, source: Path, args: argparse.Namespace) -> int:
    """Run one installation subcommand, returning a process-style status code."""
    root = Path(root)
    source = Path(source)
    try:
        if args.command == "check":
            _check(root, args)
        elif args.command == "install":
            _install(root, source, args)
        elif args.command == "adopt":
            _adopt(root, source, args)
        elif args.command == "uninstall":
            _uninstall(root)
        elif args.command == "password":
            _password(root, args)
        elif args.command == "cert":
            _cert(root, args)
        else:
            raise InstallError(f"unsupported installation command: {args.command}")
    except (InstallError, OSError, subprocess.SubprocessError) as error:
        print(f"anytls: {error}", file=sys.stderr)
        return 1
    return 0
