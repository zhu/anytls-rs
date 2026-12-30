#!/usr/bin/env python3
"""Manage immutable AnyTLS release directories and successful-use history."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile
import time
from typing import Iterator


STATE_NAME = ".anytls-versions.json"
MANIFEST_NAME = ".anytls-release.json"
SERVER_NAME = "anytls-server"
REQUIRED_FILES = (
    SERVER_NAME,
    "anytls-client",
    "anytls-server-systemd",
    "scripts/anytls_versions.py",
    "scripts/anytls_install.py",
    "scripts/anytls_manager.py",
    "scripts/update-server.py",
)
VERSION_PATTERN = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-custom\.(\d+))?$")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_FILES = 10_000
MAX_BYTES = 512 * 1024 * 1024


class VersionError(RuntimeError):
    """Version state or release content could not be trusted."""


def _version_key(version: str) -> tuple[int, int, int, int]:
    if not isinstance(version, str) or len(version) > 64:
        raise VersionError(f"unrecognized release version: {version!r}")
    match = VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise VersionError(f"unrecognized release version: {version!r}")
    major, minor, patch, custom = match.groups()
    return int(major), int(minor), int(patch), int(custom or 0)


def _require_trusted(path: Path, details) -> None:
    # The management entry point runs as root. Tests may use a private user tree.
    if details.st_uid != os.geteuid() or details.st_mode & 0o022:
        raise VersionError(f"unsafe owner or write permissions: {path}")


def _root(root: Path) -> Path:
    root = Path(root)
    try:
        details = root.lstat()
    except OSError as error:
        raise VersionError(f"could not inspect installation root {root}: {error}") from error
    if not stat.S_ISDIR(details.st_mode) or stat.S_ISLNK(details.st_mode):
        raise VersionError(f"installation root must be a real directory: {root}")
    _require_trusted(root, details)
    return root


def _real_directory(path: Path, *, create: bool = False, mode: int = 0o755) -> Path:
    details = _lstat(path)
    if details is None and create:
        try:
            path.mkdir(mode=mode)
        except FileExistsError:
            pass
        else:
            path.chmod(mode)
        details = _lstat(path)
    if details is None or not stat.S_ISDIR(details.st_mode) or stat.S_ISLNK(details.st_mode):
        raise VersionError(f"expected a real directory at {path}")
    _require_trusted(path, details)
    return path


def _lstat(path: Path):
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as error:
        raise VersionError(f"could not inspect {path}: {error}") from error


def _safe_relative(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (
        not value
        or "\x00" in value
        or "\\" in value
        or path.is_absolute()
        or any(part in {"", ".", ".."} for part in path.parts)
        or path.as_posix() != value
    ):
        raise VersionError(f"unsafe release path: {value!r}")
    return path


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise VersionError(f"could not read release file {path}: {error}") from error
    return digest.hexdigest()


def _copy_verified_file(source: Path, destination: Path, expected: dict) -> None:
    source_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    destination_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        source_fd = os.open(source, source_flags)
    except OSError as error:
        raise VersionError(f"could not safely open release file {source}: {error}") from error
    try:
        source_details = os.fstat(source_fd)
        if (
            not stat.S_ISREG(source_details.st_mode)
            or source_details.st_nlink != 1
            or source_details.st_size != expected["size"]
            or stat.S_IMODE(source_details.st_mode) != expected["mode"]
        ):
            raise VersionError(f"release source changed while publishing: {source}")
        destination_fd = os.open(destination, destination_flags, expected["mode"])
        digest = hashlib.sha256()
        total_bytes = 0
        with os.fdopen(source_fd, "rb", closefd=False) as input_file, os.fdopen(destination_fd, "wb") as output_file:
            for block in iter(lambda: input_file.read(1024 * 1024), b""):
                digest.update(block)
                total_bytes += len(block)
                output_file.write(block)
            output_file.flush()
            os.fchmod(output_file.fileno(), expected["mode"])
            os.fsync(output_file.fileno())
        if total_bytes != expected["size"] or digest.hexdigest() != expected["sha256"]:
            raise VersionError(f"release source changed while publishing: {source}")
    except OSError as error:
        raise VersionError(f"could not copy release file {source}: {error}") from error
    finally:
        os.close(source_fd)


def _package_path(relative: str, is_directory: bool) -> bool:
    if relative in {"scripts", "docs"}:
        return is_directory
    if relative in {
        SERVER_NAME,
        "anytls-client",
        "anytls-server-systemd",
        "LICENSE",
        "README.md",
        "README.en.md",
        *REQUIRED_FILES[3:],
    }:
        return not is_directory
    if relative.startswith("docs/"):
        return is_directory or PurePosixPath(relative).suffix.lower() in {".md", ".json"}
    return False


def _is_documentation_path(relative: str) -> bool:
    return (
        relative == "docs"
        or relative.startswith("docs/")
        or relative in {"README.md", "README.en.md", "LICENSE"}
    )


def _mountpoints() -> set[Path]:
    if sys.platform != "linux":
        return set()
    # st_dev cannot distinguish same-filesystem bind mounts.
    paths = set()
    for line in Path("/proc/self/mountinfo").read_bytes().splitlines():
        fields = line.split()
        if len(fields) < 6:
            raise VersionError("malformed /proc/self/mountinfo")
        name = re.sub(rb"\\([0-7]{3})", lambda m: bytes([int(m[1], 8)]), fields[4])
        paths.add(Path(os.fsdecode(name)))
    return paths


def _inventory(source: Path, *, installed: bool = False, ignore_docs: bool = False) -> dict:
    source = Path(source)
    root_details = _lstat(source)
    if root_details is None or not stat.S_ISDIR(root_details.st_mode) or stat.S_ISLNK(root_details.st_mode):
        raise VersionError(f"release source must be a real directory: {source}")
    _require_trusted(source, root_details)
    root_device = root_details.st_dev
    mounts = _mountpoints()
    if installed and (source in mounts or source / MANIFEST_NAME in mounts):
        raise VersionError(f"unexpected mount in release: {source}")
    files: dict[str, dict[str, int | str]] = {}
    directories: list[str] = []
    total_bytes = 0

    def walk(directory: Path, prefix: str) -> None:
        nonlocal total_bytes
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as error:
            raise VersionError(f"could not scan release directory {directory}: {error}") from error
        for entry in entries:
            if entry.name in {".", ".."} or "/" in entry.name or "\\" in entry.name:
                raise VersionError(f"unsafe release path component: {entry.name!r}")
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            _safe_relative(relative)
            if relative == MANIFEST_NAME:
                if installed:
                    continue
                raise VersionError(f"release source may not contain reserved file {MANIFEST_NAME}")
            try:
                details = entry.stat(follow_symlinks=False)
            except OSError as error:
                raise VersionError(f"could not inspect release path {relative!r}: {error}") from error
            if ignore_docs and _is_documentation_path(relative):
                continue
            is_directory = stat.S_ISDIR(details.st_mode)
            if not _package_path(relative, is_directory):
                if installed:
                    raise VersionError(f"release contains an unknown file or directory at {relative!r}")
                continue
            if stat.S_ISLNK(details.st_mode):
                raise VersionError(f"release source contains a symlink at {relative!r}")
            _require_trusted(Path(entry.path), details)
            if details.st_dev != root_device:
                raise VersionError(f"release source contains a nested mount at {relative!r}")
            if Path(entry.path) in mounts:
                raise VersionError(f"release contains a nested mount at {relative!r}")
            if is_directory:
                directories.append(relative)
                if len(files) + len(directories) > MAX_FILES:
                    raise VersionError(f"release contains more than {MAX_FILES} files and directories")
                walk(Path(entry.path), relative)
                continue
            if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
                raise VersionError(f"release source contains a non-regular or linked file at {relative!r}")
            files[relative] = {
                "sha256": _hash_file(Path(entry.path)),
                "mode": stat.S_IMODE(details.st_mode),
                "size": details.st_size,
            }
            total_bytes += details.st_size
            if total_bytes > MAX_BYTES or len(files) + len(directories) > MAX_FILES:
                raise VersionError("release exceeds the file-count or unpacked-size limit")

    walk(source, "")
    for relative in REQUIRED_FILES:
        entry = files.get(relative)
        if entry is None:
            raise VersionError(f"release is missing required file {relative!r}")
        if entry["size"] == 0:
            raise VersionError(f"release contains an empty required file: {relative}")
        if relative in {SERVER_NAME, "anytls-client", "anytls-server-systemd"} and not entry["mode"] & 0o111:
            raise VersionError(f"release executable is not executable: {relative}")
    return {"files": files, "directories": sorted(directories)}


def _canonical_json(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode("ascii")


def _unique_json_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON object field: {key!r}")
        value[key] = item
    return value


def _state_path(root: Path) -> Path:
    return root / STATE_NAME


def _read_state(root: Path, *, missing_ok: bool = False) -> dict:
    path = _state_path(root)
    details = _lstat(path)
    if details is None:
        if missing_ok:
            return {"schema": 1, "releases": {}, "history": []}
        raise VersionError(f"managed version state is missing: {path}")
    if not stat.S_ISREG(details.st_mode) or stat.S_ISLNK(details.st_mode):
        raise VersionError(f"managed version state must be a regular file: {path}")
    _require_trusted(path, details)
    if details.st_size > 4 * 1024 * 1024:
        raise VersionError(f"managed version state is too large: {path}")
    try:
        state = json.loads(path.read_text(encoding="ascii"), object_pairs_hook=_unique_json_object)
    except (OSError, UnicodeError, ValueError) as error:
        raise VersionError(f"could not read managed version state {path}: {error}") from error
    if (
        not isinstance(state, dict)
        or set(state) != {"schema", "releases", "history"}
        or type(state.get("schema")) is not int
        or state.get("schema") != 1
    ):
        raise VersionError(f"managed version state has an unsupported shape: {path}")
    releases = state.get("releases")
    history = state.get("history")
    if not isinstance(releases, dict) or not isinstance(history, list):
        raise VersionError(f"managed version state has an invalid release history: {path}")
    for version, metadata in releases.items():
        try:
            _version_key(version)
        except (TypeError, VersionError) as error:
            raise VersionError(f"managed version state contains an invalid release name: {version!r}") from error
        if (
            not isinstance(metadata, dict)
            or set(metadata) != {"manifest_sha256"}
            or not isinstance(metadata["manifest_sha256"], str)
            or not SHA256_PATTERN.fullmatch(metadata["manifest_sha256"])
        ):
            raise VersionError(f"managed version state has invalid ownership data for {version!r}")
    if any(not isinstance(version, str) for version in history):
        raise VersionError("managed version history contains a non-string version")
    if len(history) != len(set(history)):
        raise VersionError("managed version history contains duplicate entries")
    for version in history:
        try:
            _version_key(version)
        except (TypeError, VersionError) as error:
            raise VersionError(f"managed version history contains an invalid version: {version!r}") from error
        if version not in releases:
            raise VersionError(f"managed version history refers to an unowned release: {version!r}")
    return state


def _write_state(root: Path, state: dict) -> None:
    destination = _state_path(root)
    details = _lstat(destination)
    if details is not None and (not stat.S_ISREG(details.st_mode) or stat.S_ISLNK(details.st_mode)):
        raise VersionError(f"managed version state must be a regular file: {destination}")
    temporary = root / f".{STATE_NAME}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "wb") as target:
            target.write(_canonical_json(state))
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, destination)
        _fsync_directory(root)
    except OSError as error:
        raise VersionError(f"could not atomically write managed version state {destination}: {error}") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _release_dir(root: Path) -> Path:
    return _real_directory(root / "releases")


def _checked_release_directory(root: Path, version: str) -> Path:
    releases = _release_dir(root)
    release = releases / version
    details = _lstat(release)
    if details is None or not stat.S_ISDIR(details.st_mode) or stat.S_ISLNK(details.st_mode):
        raise VersionError(f"release is missing or is not a real directory: {release}")
    _require_trusted(release, details)
    if details.st_dev != releases.stat().st_dev or release in _mountpoints():
        raise VersionError(f"release is mounted or on another filesystem: {release}")
    return release


def _manifest_bytes(release: Path) -> bytes:
    path = release / MANIFEST_NAME
    details = _lstat(path)
    if (
        details is None
        or not stat.S_ISREG(details.st_mode)
        or stat.S_ISLNK(details.st_mode)
        or details.st_nlink != 1
        or details.st_mode & 0o022
    ):
        raise VersionError(f"release manifest is missing or unsafe: {path}")
    _require_trusted(path, details)
    if details.st_size > 4 * 1024 * 1024:
        raise VersionError(f"release manifest is too large: {path}")
    try:
        return path.read_bytes()
    except OSError as error:
        raise VersionError(f"could not read release manifest {path}: {error}") from error


def _registered_release(root: Path, version: str) -> tuple[Path, dict]:
    root = _root(root)
    _version_key(version)
    release = _checked_release_directory(root, version)
    state = _read_state(root)
    ownership = state["releases"].get(version)
    if ownership is None:
        raise VersionError(f"release is not owned by this installer: {version}")
    manifest_bytes = _manifest_bytes(release)
    if hashlib.sha256(manifest_bytes).hexdigest() != ownership["manifest_sha256"]:
        raise VersionError(f"release ownership manifest changed: {version}")
    try:
        manifest = json.loads(manifest_bytes.decode("ascii"), object_pairs_hook=_unique_json_object)
    except (UnicodeError, ValueError) as error:
        raise VersionError(f"release ownership manifest is invalid: {version}: {error}") from error
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"schema", "version", "files", "directories"}
        or type(manifest.get("schema")) is not int
        or manifest.get("schema") != 1
        or manifest.get("version") != version
        or not isinstance(manifest.get("files"), dict)
        or not isinstance(manifest.get("directories"), list)
    ):
        raise VersionError(f"release ownership manifest has an unsupported shape: {version}")
    try:
        for relative, metadata in manifest["files"].items():
            _safe_relative(relative)
            if (
                relative == MANIFEST_NAME
                or not isinstance(metadata, dict)
                or set(metadata) != {"sha256", "mode", "size"}
                or not isinstance(metadata["sha256"], str)
                or not SHA256_PATTERN.fullmatch(metadata["sha256"])
                or type(metadata["mode"]) is not int
                or not 0 <= metadata["mode"] <= 0o7777
                or type(metadata["size"]) is not int
                or metadata["size"] < 0
            ):
                raise ValueError("invalid file entry")
        directories = manifest["directories"]
        if (
            any(not isinstance(path, str) for path in directories)
            or len(directories) != len(set(directories))
            or directories != sorted(directories)
        ):
            raise ValueError("invalid directory entries")
        for relative in directories:
            _safe_relative(relative)
    except (TypeError, ValueError, VersionError) as error:
        raise VersionError(f"release ownership manifest has invalid entries: {version}: {error}") from error
    return release, manifest


def _compare_release_inventory(release: Path, manifest: dict, *, ignore_docs: bool = False) -> None:
    try:
        actual = _inventory(release, installed=True, ignore_docs=ignore_docs)
    except VersionError as error:
        raise VersionError(f"release is modified or unrecognized: {release.name}: {error}") from error
    if ignore_docs:
        expected_files = {
            path: metadata for path, metadata in manifest["files"].items()
            if not _is_documentation_path(path)
        }
        expected_directories = [
            path for path in manifest["directories"]
            if not _is_documentation_path(path)
        ]
    else:
        expected_files = manifest["files"]
        expected_directories = manifest["directories"]
    if actual["files"] != expected_files or actual["directories"] != expected_directories:
        raise VersionError(f"release is modified or unrecognized: {release.name}")


def verify(root: Path, version: str) -> str:
    release, manifest = _registered_release(root, version)
    _compare_release_inventory(release, manifest)
    return version


def verify_worker_image(root: Path, version: str, executable: Path) -> None:
    expected = root / "releases" / version / SERVER_NAME
    actual = executable.readlink()
    if actual == expected:
        return
    # Linux retains an unlinked image for the process lifetime. Never trust
    # the deleted suffix alone or use the replacement file to identify it.
    if actual == Path(f"{expected} (deleted)") and executable.stat().st_nlink == 0:
        _, manifest = _registered_release(root, version)
        if _hash_file(executable) == manifest["files"][SERVER_NAME]["sha256"]:
            return
    raise VersionError(f"{executable}: executable differs from pinned release {version}")


def verify_runtime(root: Path, version: str) -> str:
    """Verify registered runtime files while allowing documentation to change."""
    release, manifest = _registered_release(root, version)
    _compare_release_inventory(release, manifest, ignore_docs=True)
    return version


def publish(root: Path, source: Path, *, expected_version: str | None = None,
            reuse_identical: bool = False) -> str:
    root = _root(root)
    releases = _real_directory(root / "releases", create=True)
    state = _read_state(root, missing_ok=True)
    inventory = _inventory(Path(source))
    stage = Path(tempfile.mkdtemp(prefix=f".anytls-publish-{os.getpid()}-", dir=releases))
    stage_details = stage.stat()
    if stage_details.st_dev != releases.stat().st_dev:
        shutil.rmtree(stage, ignore_errors=True)
        raise VersionError(f"temporary release is not on the releases filesystem: {stage}")
    try:
        stage.chmod(0o755)
        for relative in inventory["directories"]:
            stage.joinpath(*PurePosixPath(relative).parts).mkdir(parents=True, exist_ok=True, mode=0o755)
        for relative, metadata in inventory["files"].items():
            source_path = Path(source).joinpath(*PurePosixPath(relative).parts)
            destination_path = stage.joinpath(*PurePosixPath(relative).parts)
            destination_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            _copy_verified_file(source_path, destination_path, metadata)
        updater = _load_updater()
        try:
            _, version = updater.server_version(stage / SERVER_NAME)
        except updater.UpdateError as error:
            raise VersionError(str(error)) from error
        if expected_version is not None and version != expected_version:
            raise VersionError(f"release binary reports {version}, expected {expected_version}")
        destination = releases / version
        manifest_bytes = _canonical_json({"schema": 1, "version": version, **inventory})
        if _lstat(destination) is not None:
            if not reuse_identical:
                raise VersionError(f"release version directory already exists and will not be overwritten: {destination}")
            if version in state["releases"]:
                verify(root, version)
                if _manifest_bytes(destination) != manifest_bytes:
                    raise VersionError(f"release version directory already exists and will not be overwritten: {destination}")
                return version
            # A crash can leave a complete release between rename and registration.
            # Trust the newly verified package, never the orphan's manifest alone.
            _checked_release_directory(root, version)
            if _manifest_bytes(destination) != manifest_bytes:
                raise VersionError(f"existing unregistered release does not match trusted package: {version}")
            _compare_release_inventory(destination, inventory)
        else:
            if version in state["releases"]:
                raise VersionError(f"release version is already registered: {version}")
            manifest_path = stage / MANIFEST_NAME
            with manifest_path.open("xb") as stream:
                stream.write(manifest_bytes)
                stream.flush()
                os.fchmod(stream.fileno(), 0o444)
                os.fsync(stream.fileno())
            for relative in reversed(inventory["directories"]):
                _fsync_directory(stage / relative)
            _fsync_directory(stage)
            os.rename(stage, destination)
        _fsync_directory(releases)
        state["releases"][version] = {"manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest()}
        _write_state(root, state)
    finally:
        if _lstat(stage) is not None:
            shutil.rmtree(stage, ignore_errors=True)
    return version


def _current_version(root: Path) -> str | None:
    current_path = root / "current"
    details = _lstat(current_path)
    if details is None:
        return None
    if not stat.S_ISLNK(details.st_mode):
        raise VersionError(f"current must be a managed symlink: {current_path}")
    try:
        target = os.readlink(current_path)
    except OSError as error:
        raise VersionError(f"could not read current symlink {current_path}: {error}") from error
    parts = PurePosixPath(target).parts
    if PurePosixPath(target).is_absolute() or len(parts) != 2 or parts[0] != "releases":
        raise VersionError(f"current points outside the managed releases directory: {target!r}")
    version = parts[1]
    _version_key(version)
    return version


def current(root: Path) -> str:
    root = _root(root)
    version = _current_version(root)
    if version is None:
        raise VersionError(f"installation has no current release: {root / 'current'}")
    return verify(root, version)


def pointer(root: Path) -> str:
    """Resolve the trusted current symlink without checking release file contents."""
    root = _root(root)
    version = _current_version(root)
    if version is None:
        raise VersionError(f"installation has no current release: {root / 'current'}")
    _checked_release_directory(root, version)
    return version


def switch(root: Path, version: str) -> str:
    root = _root(root)
    _version_key(version)
    verify_runtime(root, version)
    prior = pointer(root) if _lstat(root / "current") is not None else None
    if prior == version:
        return version
    temporary = root / f".current.{os.getpid()}.{time.monotonic_ns()}.tmp"
    try:
        os.symlink(f"releases/{version}", temporary)
        os.replace(temporary, root / "current")
        _fsync_directory(root)
    except OSError as error:
        raise VersionError(f"could not atomically switch current to {version}: {error}") from error
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass
    return version


def record(root: Path, version: str) -> str:
    root = _root(root)
    active = pointer(root) if _lstat(root / "current") is not None else None
    if active != version:
        raise VersionError(f"cannot record {version}: current points to {active!r}")
    state = _read_state(root)
    if state["history"] and state["history"][0] == version:
        return version
    verify_runtime(root, version)
    state["history"] = [version, *(entry for entry in state["history"] if entry != version)]
    _write_state(root, state)
    return version


def rollback(root: Path) -> str:
    root = _root(root)
    active = pointer(root)
    state = _read_state(root)
    history = state["history"]
    if not history or history[0] != active:
        raise VersionError("successful version history does not match current; repair history before rollback")
    if len(history) < 2:
        raise VersionError("no prior successfully used release is available for rollback")
    return verify_runtime(root, history[1])


def _load_updater():
    path = Path(__file__).with_name("update-server.py")
    spec = importlib.util.spec_from_file_location("anytls_legacy_updater", path)
    if spec is None or spec.loader is None:
        raise VersionError(f"could not load legacy update safeguards from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@contextmanager
def installation_lock(root: Path) -> Iterator[None]:
    root = _root(root)
    updater = _load_updater()
    try:
        with updater.installation_lock(root):
            yield
    except updater.UpdateError as error:
        raise VersionError(str(error)) from error


@contextmanager
def download_update(root: Path):
    """Keep network access outside the installation lock, including metadata fetches."""
    updater = _load_updater()
    try:
        latest = updater.latest_release()
    except updater.UpdateError as error:
        raise VersionError(str(error)) from error
    version = latest["version"]
    active = _current_version(root)
    if active and _version_key(active) >= latest["version_key"]:
        yield version, None
        return
    existing = _lstat(root / "releases" / version)
    if existing is not None:
        state = _read_state(root, missing_ok=True)
        if version in state["releases"]:
            yield version, None
            return
    with tempfile.TemporaryDirectory(prefix="anytls-version-update-") as download_temp:
        stage = Path(download_temp) / "unpacked"
        stage.mkdir()
        try:
            archive = updater.verified_archive(latest, Path(download_temp))
            updater.extract_release(archive, stage, managed=True)
        except updater.UpdateError as error:
            raise VersionError(str(error)) from error
        yield version, stage


def publish_update(root: Path, version: str, stage: Path | None) -> str:
    """Re-evaluate the selection under lock after any concurrent switch or cleanup."""
    active = _current_version(root)
    if active and _version_key(active) >= _version_key(version):
        return verify_runtime(root, active)
    if _lstat(root / "releases" / version) is not None:
        state = _read_state(root, missing_ok=True)
        if version in state["releases"]:
            return verify_runtime(root, version)
        if stage is None:
            raise VersionError("release is unregistered; retry update with a verified package")
        return publish(root, stage, expected_version=version, reuse_identical=True)
    if stage is None:
        raise VersionError("selected release changed while waiting; retry update")
    return publish(root, stage, expected_version=version, reuse_identical=True)


def _open_locked_release(path: Path, expected_device: int) -> tuple[int | None, str | None]:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return None, "release disappeared before lock"
    except OSError as error:
        return None, f"could not open release directory safely: {error}"
    try:
        details = os.fstat(descriptor)
        if not stat.S_ISDIR(details.st_mode) or details.st_dev != expected_device:
            os.close(descriptor)
            return None, "release is not a direct directory on the releases filesystem"
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            return None, "release is locked by a running manager"
        return descriptor, None
    except BaseException:
        os.close(descriptor)
        raise


def _release_size(manifest: dict) -> int:
    return sum(entry["size"] for entry in manifest["files"].values())


def prune(root: Path, protected: set[str], keep: int = 3, apply: bool = False) -> None:
    root = _root(root)
    if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
        raise VersionError("keep must be a positive integer")
    if not isinstance(protected, set):
        raise VersionError("protected must be a set of version strings")
    for version in protected:
        if not isinstance(version, str):
            raise VersionError("protected contains a non-string version")
        _version_key(version)
    releases = _release_dir(root)
    releases_device = releases.stat().st_dev
    state = _read_state(root)
    history = state["history"]
    active = pointer(root)
    verify_runtime(root, active)
    if not history or history[0] != active:
        raise VersionError("successful version history does not match current; refusing to prune")
    protected_set = set(protected)
    protected_set.add(active)
    if len(history) > 1:
        protected_set.add(history[1])
    keep_set = set(history[:keep]) | protected_set
    print(f"Version cleanup {'apply' if apply else 'preview'} (keep={keep})")
    for version in state["releases"]:
        if version not in keep_set:
            continue
        reasons = []
        if version == active:
            reasons.append("current")
        if version in protected:
            reasons.append("protected by caller")
        if len(history) > 1 and version == history[1]:
            reasons.append("rollback target")
        if version in history[:keep]:
            reasons.append("recent successful use")
        if not reasons:
            reasons.append("protected")
        print(f"KEEP {version}: {', '.join(reasons)}")
    candidate_versions = [version for version in state["releases"] if version not in keep_set]
    for version in candidate_versions:
        path = releases / version
        descriptor, reason = _open_locked_release(path, releases_device)
        if reason is not None:
            print(f"KEEP {version}: {reason}")
            continue
        try:
            try:
                release, manifest = _registered_release(root, version)
                _compare_release_inventory(release, manifest)
            except (VersionError, UnicodeError, ValueError) as error:
                print(f"KEEP {version}: modified or unrecognized ({error})")
                continue
            size = _release_size(manifest)
            if not apply:
                print(f"WOULD REMOVE {version}: eligible; approximately {size} bytes")
                continue
            opened = os.fstat(descriptor)
            named = _lstat(path)
            if named is None or (named.st_dev, named.st_ino) != (opened.st_dev, opened.st_ino):
                print(f"KEEP {version}: release path changed while locked")
                continue
            try:
                shutil.rmtree(path)
                _fsync_directory(releases)
            except OSError as error:
                raise VersionError(
                    f"cleanup failed for {version}, files may already be removed: {error}"
                ) from error
            state["releases"].pop(version, None)
            state["history"] = [entry for entry in state["history"] if entry != version]
            _write_state(root, state)
            print(f"REMOVED {version}: approximately {size} bytes")
        finally:
            os.close(descriptor)


if __name__ == "__main__":
    raise SystemExit("anytls_versions.py is a library and is invoked by anytls-manager")
