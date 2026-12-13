"""Private, content-verified backup for an opt-in stopped-host upgrade.

Only the stable plugin data root is eligible. Never follow a link, export
state to the console, touch the live files, or reuse a partial archive.
An archive covers relative names, empty directories and file bytes. It is
not an ACL snapshot or an automatic rollback of an official installation.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import stat
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from tools.validation import native_acceptance as native
from tools.validation import native_upgrade_acceptance as base

DATA_NAME = "context-guard-codex-context-guard"
MAX_ENTRIES = 250_000
MAX_BYTES = 8 * 1024**3
BUFFER = 1024 * 1024
require = base.require


def source(home: Path, configured: str | None) -> Path:
    root = home / "plugins" / "data" / DATA_NAME
    require(configured is None or Path(configured) == root,
            "one-exit backs up only the stable plugin data directory")
    base._no_link_ancestors(root)
    require(root.is_dir() and root.resolve(strict=True) == root,
            "stable plugin data directory unavailable")
    return root


@contextmanager
def _directory(path: Path, parent_fd: int | None):
    if os.name == "nt":
        with native.pinned_windows_directory(path):
            yield None
        return
    fd = os.open(path if parent_fd is None else path.name,
                 os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _items(root: Path, *, preparing=False):
    """Yield each file with its parent pinned through the entire copy."""
    def visit(directory, parent_fd, depth):
        require(depth <= 64, "plugin data nesting limit exceeded")
        before = directory.lstat()
        with _directory(directory, parent_fd) as fd:
            with os.scandir(directory if fd is None else fd) as entries:
                rows = sorted(entries, key=lambda item: item.name)
            for item in rows:
                path = directory / item.name
                base._reject_credential_path(Path(item.name))
                require(item.name.casefold() not in {
                    ".auth.json", "auth.toml", "credentials.toml", "credentials.yaml",
                    "credentials.yml", "credentials.ini", "secrets.toml", "secrets.yaml",
                    "secrets.yml", "id_dsa", "id_ecdsa", ".azure", ".git-credentials",
                    ".docker", ".kube",
                }, "credential-named path refused")
                require(not any(c in item.name for c in ("\\", ":", "\x00")),
                        "nonportable plugin data name")
                # Windows directory enumeration can return zero for st_ino,
                # st_dev and st_nlink. Query the path for a real link count
                # before comparing it with the no-follow opened handle.
                info = path.lstat() if os.name == "nt" else item.stat(follow_symlinks=False)
                require(not getattr(info, "st_file_attributes", 0) & 0x400,
                        "plugin data reparse point refused")
                if stat.S_ISDIR(info.st_mode):
                    yield path, info, fd
                    yield from visit(path, fd, depth + 1)
                else:
                    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                            "plugin data must contain only single-link regular files")
                    if not preparing:
                        require(item.name.casefold() != "prompt-transaction.json",
                                "unfinished prompt transaction, keep the original data")
                    yield path, info, fd
            if not preparing:
                require(base._stat_identity(before) == base._stat_identity(directory.lstat()),
                        "plugin data directory changed during backup")

    base._no_link_ancestors(root)
    with ExitStack() as stack:
        if os.name == "nt":
            for parent in native.windows_snapshot_ancestors(root):
                stack.enter_context(native.pinned_windows_directory(parent))
        size = 0
        for index, row in enumerate(visit(root, None, 0), 1):
            size += row[1].st_size
            require(index <= MAX_ENTRIES and size <= MAX_BYTES, "plugin data backup limit exceeded")
            yield row


def check_space(root: Path, output: Path) -> None:
    """Only metadata while the host may still be writing. Recheck at rest."""
    needed = 16 * 1024**2
    for path, info, _ in _items(root, preparing=True):
        needed += info.st_size + 256 + 2 * len(str(path).encode("utf-8"))
    require(shutil.disk_usage(output).free >= needed, "insufficient space for plugin data backup")


def _stream(reader, writer=None):
    digest = hashlib.sha256()
    while chunk := reader.read(BUFFER):
        digest.update(chunk)
        if writer is not None:
            writer.write(chunk)
    return digest.hexdigest()


def _snapshot(root: Path, archive=None):
    rows = {}
    for path, info, fd in _items(root):
        name = path.relative_to(root).as_posix()
        if stat.S_ISDIR(info.st_mode):
            rows[name + "/"] = (0, None)
            if archive is not None:
                archive.writestr(name + "/", b"")
            continue
        with ExitStack() as stack:
            reader = stack.enter_context(os.fdopen(native.open_snapshot_file(path, dir_fd=fd), "rb"))
            opened = os.fstat(reader.fileno())
            exe = base._windows_executable(path)
            require(base._common_identity(opened, windows_executable=exe)
                    == base._common_identity(info, windows_executable=exe),
                    "plugin data file changed before read")
            dest = (stack.enter_context(archive.open(name, "w", force_zip64=info.st_size >= 2**31))
                    if archive is not None else None)
            rows[name] = (info.st_size, _stream(reader, dest))
            require(base._stat_identity(os.fstat(reader.fileno())) == base._stat_identity(opened)
                    and base._stat_identity(path.lstat()) == base._stat_identity(info),
                    "plugin data file changed during read")
    return rows


def _readback(stream, rows):
    with zipfile.ZipFile(stream) as archive:
        require(archive.namelist() == list(rows), "backup inventory mismatch")
        for entry in archive.infolist():
            size, expected = rows[entry.filename]
            require(entry.file_size == size, "backup size mismatch")
            if expected is not None:
                with archive.open(entry) as reader:
                    require(_stream(reader) == expected, "backup content mismatch")


def capture(root: Path, output: Path, prepared_sha: str) -> dict:
    """Copy and read back the archive. Only confirm() publishes a receipt."""
    base._no_link_ancestors(output)
    base._private_directory(output)
    require(not base._within(output, root) and not base._within(root, output),
            "backup and plugin data overlap")
    check_space(root, output)
    for index in range(1, 1001):
        archive = output / f"guard-data-{index}.zip"
        receipt = archive.with_suffix(".json")
        if not os.path.lexists(archive) and not os.path.lexists(receipt):
            break
    else:
        raise base.UpgradeError("too many retained backup attempts")
    fd = os.open(archive, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "w+b") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as target:
            rows = _snapshot(root, target)
        stream.flush()
        os.fsync(stream.fileno())
        _readback(stream, rows)
        stream.seek(0)
        archive_sha = _stream(stream)
    return {"schema": "cg-daily-backup/v1", "prepared_sha256": prepared_sha,
            "archive": archive.name, "sha256": archive_sha,
            "files": sum(row[1] is not None for row in rows.values()),
            "bytes": sum(row[0] for row in rows.values()), "tree_sha256": base.digest(rows)}


def confirm(root: Path, output: Path, record: dict) -> None:
    """Compare the source just before the first official change, then bind the copy."""
    base._no_link_ancestors(output)
    base._private_directory(output)
    require_unchanged(root, output, record)
    base._write_durable_new((output / record["archive"]).with_suffix(".json"), record)


def require_unchanged(root: Path, output: Path, record: dict) -> None:
    require(record["tree_sha256"] == base.digest(_snapshot(root)),
            "plugin data changed since backup")
    require(base.sha(output / record["archive"]) == record["sha256"],
            "private plugin data backup changed")
