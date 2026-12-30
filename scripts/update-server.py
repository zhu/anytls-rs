#!/usr/bin/env python3
"""Update an installed AnyTLS server from the latest stable GitHub release."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import signal
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


RELEASE_API_URL = "https://api.github.com/repos/zhu/anytls-rs/releases/latest"
SERVER_NAME = "anytls-server"
DEFAULT_SERVICE = "anytls-server.service"
DOWNLOAD_TIMEOUT_SECONDS = 30
SYSTEMCTL_QUERY_TIMEOUT_SECONDS = 30
VERSION_TIMEOUT_SECONDS = 10
STARTUP_TIMEOUT_SECONDS = 30
STABILITY_WINDOW_SECONDS = 5
POLL_INTERVAL_SECONDS = 0.5
MAX_DOWNLOAD_BYTES = 512 * 1024 * 1024
MAX_UNPACKED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 10_000
PROC_ROOT = Path("/proc")
VERSION_STATE_NAME = ".anytls-versions.json"
MANAGED_EXECUTABLES = {SERVER_NAME, "anytls-client", "anytls-server-systemd"}
MANAGED_SCRIPTS = {
    "scripts/anytls_versions.py",
    "scripts/anytls_install.py",
    "scripts/anytls_manager.py",
    "scripts/update-server.py",
}

VERSION_PATTERN = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-custom\.(\d+))?$")
CUSTOM_TAG_PATTERN = re.compile(r"^custom-v(\d+\.\d+\.\d+)\.(\d+)$")
STABLE_TAG_PATTERN = re.compile(r"^v(\d+\.\d+\.\d+)$")
CHECKSUM_PATTERN = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?([^\s]+))?\s*$")
SERVICE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.@:-]+$")


class UpdateError(RuntimeError):
    """An update could not be completed safely."""


class UpdateInterrupted(Exception):
    def __init__(self, signum: int, message: str | None = None):
        super().__init__(message or f"received signal {signum}")
        self.signum = signum


def parse_version(value: str) -> tuple[tuple[int, int, int, int], str]:
    match = VERSION_PATTERN.fullmatch(value)
    if match is None:
        raise UpdateError(f"unrecognized server version: {value!r}")
    major, minor, patch, custom_revision = match.groups()
    key = (int(major), int(minor), int(patch), int(custom_revision or 0))
    return key, value


def version_from_tag(tag: str) -> tuple[tuple[int, int, int, int], str]:
    custom = CUSTOM_TAG_PATTERN.fullmatch(tag)
    if custom is not None:
        return parse_version(f"{custom.group(1)}-custom.{custom.group(2)}")
    stable = STABLE_TAG_PATTERN.fullmatch(tag)
    if stable is not None:
        return parse_version(stable.group(1))
    raise UpdateError(f"latest release tag is not a supported stable version: {tag!r}")


def server_version(binary: Path) -> tuple[tuple[int, int, int, int], str]:
    try:
        result = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=VERSION_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UpdateError(f"could not run {binary} --version: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise UpdateError(f"{binary} --version failed: {detail}")
    lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    prefix = SERVER_NAME + " "
    if len(lines) != 1 or not lines[0].startswith(prefix):
        raise UpdateError(f"unrecognized {binary} --version output: {result.stdout.strip()!r}")
    return parse_version(lines[0][len(prefix) :])


def path_stat(path: Path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise UpdateError(f"could not inspect {path}: {error}") from error


def validate_server_file(path: Path) -> None:
    details = path_stat(path)
    if details is None:
        raise UpdateError(f"installed server is unavailable at {path}")
    if not stat.S_ISREG(details.st_mode) or not details.st_mode & 0o111:
        raise UpdateError(f"installed server must be a regular executable file: {path}")


def safe_url(url: str, purpose: str) -> str:
    try:
        parsed = urlsplit(url)
        hostname = (parsed.hostname or "").lower()
    except ValueError as error:
        raise UpdateError(f"invalid {purpose} URL: {error}") from error
    if (
        parsed.scheme != "https"
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise UpdateError(f"{purpose} URL must use HTTPS: {url!r}")
    return url


class SafeRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        safe_url(new_url, "redirect")
        return super().redirect_request(request, response, code, message, headers, new_url)


URL_OPENER = build_opener(SafeRedirectHandler())


def fetch_url(url: str, purpose: str, limit: int, destination: Path | None = None) -> bytes | None:
    safe_url(url, purpose)
    request = Request(url, headers={"User-Agent": "anytls-server-updater/1"})
    received = 0
    try:
        with URL_OPENER.open(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            if destination is None:
                content = response.read(limit + 1)
                if len(content) > limit:
                    raise UpdateError(f"{purpose} exceeds the {limit}-byte limit")
                return content
            with destination.open("xb") as target:
                while block := response.read(128 * 1024):
                    received += len(block)
                    if received > limit:
                        raise UpdateError(f"{purpose} exceeds the {limit}-byte limit")
                    target.write(block)
    except UpdateError:
        raise
    except (HTTPError, URLError, OSError, TimeoutError) as error:
        raise UpdateError(f"could not fetch {purpose}: {error}") from error
    return None


def latest_release() -> dict:
    try:
        metadata = json.loads(fetch_url(RELEASE_API_URL, "latest release metadata", 2 * 1024 * 1024))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise UpdateError(f"invalid latest release metadata: {error}") from error
    if not isinstance(metadata, dict) or metadata.get("draft") is not False or metadata.get("prerelease") is not False:
        raise UpdateError("GitHub did not return a published stable release")
    tag = metadata.get("tag_name")
    if not isinstance(tag, str):
        raise UpdateError("latest release has no valid tag_name")
    version_key, version_text = version_from_tag(tag)
    asset_list = metadata.get("assets")
    if not isinstance(asset_list, list):
        raise UpdateError("latest release has no asset list")
    assets = {}
    for asset in asset_list:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            continue
        name = asset["name"]
        if name in assets:
            raise UpdateError(f"latest release contains duplicate asset name {name!r}")
        assets[name] = asset
    return {"tag": tag, "version": version_text, "version_key": version_key, "assets": assets}


def linux_libc() -> str:
    name, _version = platform.libc_ver()
    name = name.lower().replace("_", "-")
    if name in {"glibc", "gnu libc"}:
        return "glibc"
    if name in {"musl", "musl libc"}:
        return "musl"
    try:
        ctypes.CDLL(None).gnu_get_libc_version
        return "glibc"
    except (AttributeError, OSError):
        for directory in (Path("/lib"), Path("/lib64"), Path("/usr/lib")):
            if next(directory.glob("ld-musl-*.so.1"), None) is not None:
                return "musl"
    raise UpdateError(f"could not identify a supported Linux libc: {name or 'unknown'}")


def linux_asset_names(tag: str) -> tuple[str, str]:
    if platform.system() != "Linux":
        raise UpdateError("update-server.py supports Linux hosts only")
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        architecture = "x86_64"
    elif machine in {"aarch64", "arm64"}:
        architecture = "aarch64"
    else:
        raise UpdateError(f"no Linux release asset for machine architecture {machine!r}")

    libc_name = linux_libc()
    if libc_name == "glibc":
        libc_suffix = ""
    else:
        if architecture != "x86_64":
            raise UpdateError("the latest release does not provide an aarch64 musl asset")
        libc_suffix = "-musl"

    archive_tag = tag[1:] if tag.startswith("v") else tag
    archive_name = f"anytls-linux-{architecture}{libc_suffix}-{archive_tag}.tar.gz"
    return archive_name, archive_name + ".sha256"


def verified_archive(release: dict, download_dir: Path) -> Path:
    archive_name, checksum_name = linux_asset_names(release["tag"])
    assets = release["assets"]
    archive = assets.get(archive_name)
    checksum = assets.get(checksum_name)
    if not isinstance(archive, dict) or not isinstance(archive.get("browser_download_url"), str):
        raise UpdateError(f"latest release is missing asset {archive_name!r}")
    if not isinstance(checksum, dict) or not isinstance(checksum.get("browser_download_url"), str):
        raise UpdateError(f"latest release is missing checksum asset {checksum_name!r}")

    checksum_data = fetch_url(checksum["browser_download_url"], "release checksum", 4096)
    try:
        checksum_lines = checksum_data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise UpdateError("release checksum is not ASCII text") from error
    if len(checksum_lines) != 1:
        raise UpdateError("release checksum must contain one SHA256 line")
    match = CHECKSUM_PATTERN.fullmatch(checksum_lines[0])
    if match is None:
        raise UpdateError("release checksum is not in sha256sum format")
    if match.group(2) is not None and Path(match.group(2)).name != archive_name:
        raise UpdateError("release checksum names a different archive")

    archive_path = download_dir / archive_name
    fetch_url(archive["browser_download_url"], "release archive", MAX_DOWNLOAD_BYTES, archive_path)
    digest = hashlib.sha256()
    with archive_path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest().lower() != match.group(1).lower():
        raise UpdateError("release archive SHA256 does not match its checksum")
    return archive_path


def normalized_archive_path(raw_path: str) -> str:
    if not raw_path or "\x00" in raw_path or "\\" in raw_path or raw_path.startswith("/"):
        raise UpdateError(f"unsafe archive path: {raw_path!r}")
    parts = raw_path.split("/")
    if any(part == ".." for part in parts):
        raise UpdateError(f"unsafe archive path: {raw_path!r}")
    cleaned = [part for part in parts if part not in {"", "."}]
    if not cleaned:
        if raw_path in {".", "./", "././"}:
            return "."
        raise UpdateError(f"unsafe archive path: {raw_path!r}")
    if ":" in cleaned[0]:
        raise UpdateError(f"unsafe archive path: {raw_path!r}")
    return "/".join(cleaned)


def is_release_file(relative_path: str, *, managed: bool = False) -> bool:
    base_files = {SERVER_NAME, "anytls-client", "LICENSE", "README.md", "README.en.md"}
    managed_files = MANAGED_EXECUTABLES | MANAGED_SCRIPTS
    if relative_path in base_files or (managed and relative_path in managed_files):
        return True
    if relative_path.startswith("docs/"):
        return Path(relative_path).suffix.lower() in {".md", ".json"}
    return False


def extract_release(archive_path: Path, stage_dir: Path, *, managed: bool = False) -> list[str]:
    seen = set()
    install_files = []
    unpacked_bytes = 0
    try:
        with tempfile.TemporaryFile(mode="w+b", dir=stage_dir) as uncompressed:
            with gzip.open(archive_path, mode="rb") as source:
                total = 0
                while block := source.read(min(128 * 1024, MAX_UNPACKED_BYTES - total + 1)):
                    total += len(block)
                    if total > MAX_UNPACKED_BYTES:
                        raise UpdateError("release archive exceeds the unpacked-size limit")
                    uncompressed.write(block)
            uncompressed.seek(0)
            with tarfile.open(fileobj=uncompressed, mode="r:") as archive:
                for entry_count, member in enumerate(archive, start=1):
                    if entry_count > MAX_ARCHIVE_ENTRIES:
                        raise UpdateError(f"release archive contains more than {MAX_ARCHIVE_ENTRIES} entries")
                    relative_path = normalized_archive_path(member.name)
                    if relative_path == "." and member.isdir():
                        continue
                    if relative_path in seen:
                        raise UpdateError(f"release archive contains duplicate path {relative_path!r}")
                    seen.add(relative_path)
                    if member.isdir():
                        continue
                    if not member.isreg():
                        raise UpdateError(f"release archive contains a link or non-regular entry: {member.name!r}")
                    if member.name.endswith("/") or member.size < 0:
                        raise UpdateError(f"release archive contains an invalid file entry: {member.name!r}")
                    unpacked_bytes += member.size
                    if unpacked_bytes > MAX_UNPACKED_BYTES:
                        raise UpdateError("release archive exceeds the unpacked-size limit")
                    required_nonempty = {SERVER_NAME, "anytls-client", "anytls-server-systemd"} if managed else {SERVER_NAME}
                    if relative_path in required_nonempty and member.size == 0:
                        raise UpdateError(f"release archive contains an empty {relative_path}")
                    if not is_release_file(relative_path, managed=managed):
                        continue
                    mode = member.mode & 0o777
                    executable_paths = MANAGED_EXECUTABLES if managed else {SERVER_NAME, "anytls-client"}
                    if relative_path in executable_paths and not mode & 0o111:
                        raise UpdateError(f"release {relative_path} is not executable")

                    destination = stage_dir.joinpath(*PurePosixPath(relative_path).parts)
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    source = archive.extractfile(member)
                    if source is None:
                        raise UpdateError(f"could not read archive entry {member.name!r}")
                    with source, destination.open("xb") as target:
                        shutil.copyfileobj(source, target)
                    destination.chmod(mode)
                    install_files.append(relative_path)
    except UpdateError:
        raise
    except (gzip.BadGzipFile, tarfile.TarError, EOFError, OSError) as error:
        raise UpdateError(f"could not safely read release archive: {error}") from error
    if SERVER_NAME not in install_files:
        raise UpdateError("release archive is missing anytls-server")
    return install_files


def refuse_managed_directory(path: Path) -> None:
    requested = Path(path)
    try:
        resolved = requested.resolve(strict=True)
    except OSError as error:
        raise UpdateError(f"installation directory does not exist: {error}") from error

    manifest = ".anytls-release.json"
    if path_stat(resolved / manifest) is not None:
        raise UpdateError(f"legacy updater cannot modify a managed release directory: {resolved}")
    if resolved.parent.name == "releases":
        root = resolved.parent.parent
        if path_stat(root / "managed.json") is not None or path_stat(root / VERSION_STATE_NAME) is not None:
            raise UpdateError(f"legacy updater cannot modify a managed release directory: {resolved}")

    # A failed adoption can leave registered releases next to a restored flat
    # installation. A current link alone is also common in standalone setups.
    roots = {resolved}
    if requested.name == "current" and requested.is_symlink():
        roots.add(requested.parent)
    for root in roots:
        current = root / "current"
        if path_stat(root / "managed.json") is not None or (
            current.is_symlink() and (
                path_stat(root / VERSION_STATE_NAME) is not None
                or (current.is_dir() and path_stat(current / manifest) is not None)
            )
        ):
            raise UpdateError(f"legacy updater cannot modify a managed installation: {root}")


def installation_path(
    install_dir: Path, relative_path: str, created_dirs: list[Path] | None = None
) -> Path:
    parent = install_dir
    for part in PurePosixPath(relative_path).parts[:-1]:
        parent = parent / part
        details = path_stat(parent)
        if details is None:
            if created_dirs is None:
                break
            parent.mkdir(mode=0o755)
            created_dirs.append(parent)
        elif not stat.S_ISDIR(details.st_mode) or stat.S_ISLNK(details.st_mode):
            raise UpdateError(f"installation parent is not a real directory: {parent}")
    destination = install_dir.joinpath(*PurePosixPath(relative_path).parts)
    details = path_stat(destination)
    if details is not None and not stat.S_ISREG(details.st_mode):
        raise UpdateError(f"refusing to replace a non-regular installation file: {destination}")
    return destination


def systemd_state(service: str) -> dict[str, int | str]:
    command = [
        "systemctl",
        "show",
        "--property=LoadState",
        "--property=ActiveState",
        "--property=SubState",
        "--property=MainPID",
        "--property=NRestarts",
        "--property=ExecStart",
        service,
    ]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=SYSTEMCTL_QUERY_TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise UpdateError(f"could not inspect systemd unit {service}: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise UpdateError(f"systemctl show {service} failed: {detail}")
    values = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value
    required = {"LoadState", "ActiveState", "SubState", "MainPID", "NRestarts", "ExecStart"}
    if not required.issubset(values):
        raise UpdateError(f"systemctl show {service} omitted required service state")
    if values["LoadState"] != "loaded":
        raise UpdateError(f"systemd unit {service} is not loaded")
    try:
        pid = int(values["MainPID"])
        restarts = int(values["NRestarts"])
    except ValueError as error:
        raise UpdateError(f"systemctl returned invalid MainPID or NRestarts for {service}") from error
    return {
        "active": values["ActiveState"],
        "substate": values["SubState"],
        "pid": pid,
        "restarts": restarts,
        "exec_start": values["ExecStart"],
    }


def process_start_time(proc_stat: Path) -> int:
    fields = proc_stat.read_text(encoding="ascii").rsplit(")", 1)[-1].split()
    if len(fields) <= 19:
        raise ValueError("short proc stat record")
    return int(fields[19])


def process_tree_server_identities(
    main_pid: int, executable: str | Path, proc_root: Path | None = None
) -> tuple[tuple[int, int], ...] | None:
    if proc_root is None:
        proc_root = PROC_ROOT
    if not proc_root.is_dir():
        return None
    try:
        expected = Path(executable).stat()
    except OSError:
        return ()
    pending = [main_pid]
    visited = set()
    matches = []
    while pending and len(visited) < 4096:
        pid = pending.pop()
        if pid in visited or pid <= 0:
            continue
        visited.add(pid)
        process_dir = proc_root / str(pid)
        try:
            running = (process_dir / "exe").stat()
            if (running.st_dev, running.st_ino) == (expected.st_dev, expected.st_ino):
                matches.append((pid, process_start_time(process_dir / "stat")))
        except OSError:
            pass
        except ValueError:
            pass
        children_path = process_dir / "task" / str(pid) / "children"
        try:
            children = children_path.read_text(encoding="ascii").split()
            pending.extend(int(child) for child in children)
        except (OSError, ValueError):
            continue
    return tuple(sorted(matches))


def exec_start_matches_server(value: str, executable: Path) -> bool:
    paths = re.findall(r"(?:\{|;)\s*path=(.*?)\s*;", value)
    if len(paths) != 1:
        return False
    try:
        return Path(paths[0].strip()).samefile(executable)
    except OSError:
        return False


def verify_service(service: str, executable: Path, expected_active: bool | None = None) -> bool:
    if not PROC_ROOT.is_dir():
        raise UpdateError(f"cannot verify {service} executable identity because {PROC_ROOT} is unavailable")
    state = systemd_state(service)
    is_active = state["active"] == "active"
    if expected_active is not None and is_active != expected_active:
        raise UpdateError(
            f"systemd unit {service} changed state while the update was being prepared"
        )
    if is_active:
        if state["pid"] <= 0:
            raise UpdateError(f"active systemd unit {service} has no MainPID")
        matches = process_tree_server_identities(state["pid"], executable)
        if matches is None:
            raise UpdateError(f"cannot verify {service} executable identity because {PROC_ROOT} is unavailable")
        if matches == ():
            raise UpdateError(f"active systemd unit {service} does not run {executable}")
        return True
    if state["active"] != "inactive":
        raise UpdateError(f"systemd unit {service} is {state['active']}; start it before updating")
    if not exec_start_matches_server(str(state["exec_start"]), executable):
        raise UpdateError(
            f"inactive systemd unit {service} does not directly start {executable}; "
            "start it through its configured wrapper before updating"
        )
    return False


def require_stable_service(service: str, executable: Path) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    stable_until = None
    stable_pid = None
    stable_processes = None
    baseline_restarts = None
    while True:
        state = systemd_state(service)
        if baseline_restarts is None:
            baseline_restarts = int(state["restarts"])
            if baseline_restarts != 0:
                raise UpdateError(f"systemd automatically restarted {service} before the stability check began")
        if state["restarts"] != baseline_restarts:
            raise UpdateError(
                f"systemd restart count changed for {service}: "
                f"{baseline_restarts} -> {state['restarts']}"
            )
        now = time.monotonic()
        is_running = state["active"] == "active" and state["substate"] == "running" and state["pid"] > 0
        if is_running:
            processes = process_tree_server_identities(state["pid"], executable)
            if processes is None:
                raise UpdateError(f"cannot verify {service} executable identity because {PROC_ROOT} is unavailable")
            if processes:
                if stable_until is None:
                    stable_pid = state["pid"]
                    stable_processes = processes
                    stable_until = now + STABILITY_WINDOW_SECONDS
                elif state["pid"] != stable_pid or processes != stable_processes:
                    raise UpdateError(f"systemd process identity changed during the stability window for {service}")
                if now >= stable_until:
                    return
            elif stable_until is not None or now >= deadline:
                raise UpdateError(f"systemd MainPID for {service} does not run {executable}")
        elif stable_until is not None or now >= deadline:
            raise UpdateError(f"systemd unit {service} did not remain active/running with a nonzero MainPID")
        if stable_until is None and now >= deadline:
            raise UpdateError(f"systemd unit {service} did not become active/running with a nonzero MainPID")
        time.sleep(min(POLL_INTERVAL_SECONDS, max(0, (stable_until or deadline) - time.monotonic())))


def manage_service(action: str, service: str) -> None:
    # systemd owns the stop/start deadlines, including the configured drain period.
    result = subprocess.run(["systemctl", action, service], capture_output=True, text=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit status {result.returncode}"
        raise UpdateError(f"systemctl {action} {service} failed: {detail}")


def require_inactive_service(service: str) -> None:
    state = systemd_state(service)
    if state["active"] == "failed" and state["pid"] == 0:
        manage_service("reset-failed", service)
        state = systemd_state(service)
    if state["active"] != "inactive" or state["pid"] != 0:
        raise UpdateError(f"systemd unit {service} did not return to its previous inactive state")


def file_identity(path: Path) -> tuple[int, int] | None:
    details = path_stat(path)
    if details is None:
        return None
    return details.st_dev, details.st_ino


def restore_files(
    install_dir: Path,
    old_files: dict[str, Path | None],
    file_plan: dict[str, tuple[tuple[int, int] | None, tuple[int, int]]],
) -> list[str]:
    errors = []
    for relative_path in reversed(list(file_plan)):
        destination = install_dir.joinpath(*PurePosixPath(relative_path).parts)
        original_identity, staged_identity = file_plan[relative_path]
        backup = old_files[relative_path]
        temporary = None
        try:
            current_identity = file_identity(destination)
            if current_identity == original_identity:
                continue
            if current_identity is None and original_identity is None:
                continue
            if current_identity is not None and current_identity != staged_identity:
                raise UpdateError(f"installation file changed during rollback: {destination}")
            if backup is None:
                if current_identity is not None:
                    destination.unlink()
                continue
            temporary = destination.with_name(f".{destination.name}.rollback-{os.getpid()}-{time.monotonic_ns()}")
            os.link(backup, temporary)
            os.replace(temporary, destination)
        except (OSError, UpdateError) as error:
            errors.append(f"{destination}: {error}")
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass
    return errors


def remove_empty_directories(paths: list[Path]) -> None:
    for path in reversed(paths):
        try:
            path.rmdir()
        except OSError:
            pass


def install_staged_files(
    install_dir: Path,
    stage_dir: Path,
    relative_files: list[str],
    service: str,
    service_was_active: bool,
) -> None:
    backup_dir = Path(tempfile.mkdtemp(prefix=".anytls-update-backup-", dir=install_dir))
    old_files: dict[str, Path | None] = {}
    file_plan: dict[str, tuple[tuple[int, int] | None, tuple[int, int]]] = {}
    created_dirs: list[Path] = []
    restart_attempted = False
    try:
        for relative_path in relative_files:
            destination = installation_path(install_dir, relative_path)
            if file_identity(destination) is None:
                old_files[relative_path] = None
                original_identity = None
            else:
                original_identity = file_identity(destination)
                backup = backup_dir.joinpath(*PurePosixPath(relative_path).parts)
                backup.parent.mkdir(parents=True, exist_ok=True)
                os.link(destination, backup, follow_symlinks=False)
                old_files[relative_path] = backup
            staged = stage_dir.joinpath(*PurePosixPath(relative_path).parts)
            staged_identity = file_identity(staged)
            if staged_identity is None:
                raise UpdateError(f"staged file disappeared before replacement: {staged}")
            file_plan[relative_path] = (original_identity, staged_identity)
        if old_files.get(SERVER_NAME) is None:
            raise UpdateError("installed server disappeared before replacement")

        verify_service(service, install_dir / SERVER_NAME, service_was_active)
        for relative_path in file_plan:
            destination = installation_path(install_dir, relative_path, created_dirs)
            staged = stage_dir.joinpath(*PurePosixPath(relative_path).parts)
            os.replace(staged, destination)

        restart_attempted = True
        manage_service("restart", service)
        require_stable_service(service, install_dir / SERVER_NAME)
    except BaseException as failure:
        rollback_errors = restore_files(install_dir, old_files, file_plan)
        if not rollback_errors and restart_attempted:
            try:
                if service_was_active:
                    manage_service("restart", service)
                    require_stable_service(service, install_dir / SERVER_NAME)
                else:
                    manage_service("stop", service)
                    require_inactive_service(service)
            except Exception as error:
                rollback_errors.append(f"previous systemd state could not be restored: {error}")
        if rollback_errors:
            raise UpdateError(
                f"update failed: {failure}; rollback failed: {'; '.join(rollback_errors)}; "
                f"recoverable backup retained at {backup_dir}"
            ) from failure
        remove_empty_directories(created_dirs)
        try:
            shutil.rmtree(backup_dir)
        except OSError as error:
            raise UpdateError(
                f"update failed: {failure}; original files were restored, but backup remains at {backup_dir}: {error}"
            ) from failure
        if isinstance(failure, UpdateInterrupted):
            message = (
                "original files restored and prior service state restored"
                if restart_attempted
                else "original files restored"
            )
            raise UpdateInterrupted(failure.signum, message) from failure
        if isinstance(failure, KeyboardInterrupt):
            raise failure
        if restart_attempted:
            raise UpdateError(f"update failed: {failure}; original files and prior service state restored") from failure
        raise UpdateError(f"update failed: {failure}; original files restored") from failure
    else:
        try:
            shutil.rmtree(backup_dir)
        except OSError as error:
            print(f"warning: update completed; backup remains at {backup_dir}: {error}", file=sys.stderr)


@contextmanager
def installation_lock(install_dir: Path):
    lock_path = install_dir / ".anytls-update.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(lock_path, flags, 0o600)
    except OSError as error:
        raise UpdateError(f"could not open update lock {lock_path}: {error}") from error
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UpdateError(f"update lock is not a regular file: {lock_path}")
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        os.close(descriptor)


def report_release(local_version: tuple[int, int, int, int], release: dict) -> None:
    if release["version_key"] > local_version:
        print(f"Update available: {release['version']} (installed version is older)")
    else:
        print("No update available: installed version is equal to or newer than the latest stable release")


def run_update(install_dir: Path, service: str, release: dict, service_was_active: bool) -> bool:
    with tempfile.TemporaryDirectory(prefix="anytls-update-download-") as download_temp:
        archive_path = verified_archive(release, Path(download_temp))
        stage_dir = Path(tempfile.mkdtemp(prefix=".anytls-update-stage-", dir=install_dir))
        try:
            relative_files = extract_release(archive_path, stage_dir)
            staged_version_key, staged_version = server_version(stage_dir / SERVER_NAME)
            if staged_version != release["version"] or staged_version_key != release["version_key"]:
                raise UpdateError(
                    f"release binary reports {staged_version}, but release tag {release['tag']} means {release['version']}"
                )
            installed_version_key, _installed_version = server_version(install_dir / SERVER_NAME)
            if installed_version_key >= release["version_key"]:
                print("No update available: installed version changed while waiting for the update lock")
                return False
            install_staged_files(
                install_dir,
                stage_dir,
                relative_files,
                service,
                service_was_active,
            )
            return True
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)


def handle_interruption(signum, _frame) -> None:
    raise UpdateInterrupted(signum)


def refuse_stale_backups(install_dir: Path) -> None:
    backups = sorted(install_dir.glob(".anytls-update-backup-*"))
    if backups:
        raise UpdateError(f"unfinished update backup found at {backups[0]}; inspect and recover it before retrying")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-dir", type=Path, help="directory containing anytls-server")
    parser.add_argument("--service", default=DEFAULT_SERVICE, help="systemd unit to restart")
    parser.add_argument("--check", action="store_true", help="report whether an update is available without changing files")
    arguments = parser.parse_args(argv)

    previous_signal_handlers = {
        signum: signal.signal(signum, handle_interruption)
        for signum in (signal.SIGTERM, signal.SIGHUP)
    }
    try:
        if platform.system() != "Linux":
            raise UpdateError("update-server.py supports Linux hosts only")
        install_dir = arguments.install_dir if arguments.install_dir is not None else Path(__file__).resolve().parent
        refuse_managed_directory(install_dir)
        try:
            install_dir = install_dir.resolve(strict=True)
        except OSError as error:
            raise UpdateError(f"installation directory does not exist: {error}") from error
        if not install_dir.is_dir():
            raise UpdateError(f"installation path is not a directory: {install_dir}")
        if not SERVICE_NAME_PATTERN.fullmatch(arguments.service):
            raise UpdateError(f"--service must name one literal systemd unit: {arguments.service!r}")
        server_path = install_dir / SERVER_NAME
        if arguments.check:
            refuse_stale_backups(install_dir)
            validate_server_file(server_path)
            local_version_key, _local_version = server_version(server_path)
            report_release(local_version_key, latest_release())
            return 0

        with installation_lock(install_dir):
            refuse_stale_backups(install_dir)
            validate_server_file(server_path)
            local_version_key, local_version = server_version(server_path)
            release = latest_release()
            if release["version_key"] <= local_version_key:
                report_release(local_version_key, release)
                return 0
            service_was_active = verify_service(arguments.service, server_path)
            if run_update(install_dir, arguments.service, release, service_was_active):
                print(f"Updated {SERVER_NAME} from {local_version} to {release['version']}")
        return 0
    except UpdateInterrupted as error:
        signal_name = signal.Signals(error.signum).name
        print(f"error: interrupted by {signal_name}: {error}", file=sys.stderr)
        return 128 + error.signum
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except UpdateError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"error: filesystem operation failed: {error}", file=sys.stderr)
        return 1
    finally:
        for signum, handler in previous_signal_handlers.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    raise SystemExit(main())
