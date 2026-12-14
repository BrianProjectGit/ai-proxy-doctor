"""Atomic file replacement shared by ``generate`` and ``--fix=apply``.

Render -> check -> atomic apply: callers render and verify the new
content in memory first; this module only moves verified bytes onto
disk. The sequence is:

1. If the target exists and ``backup`` is set, copy its current bytes
   to ``<name>.bak`` (or ``.bak.1``, ``.bak.2``, ... -- an existing
   backup is never clobbered), fsync the backup.
2. Write the new bytes to a temp file in the *same directory*
   (``O_EXCL``, mode applied before any data), flush + ``fsync``.
3. ``os.replace`` the temp file onto the target (atomic rename on
   POSIX and Windows), then best-effort fsync the directory so the
   rename itself is durable.

Any failure before the rename leaves the original file byte-for-byte
intact and removes the temp file (and the backup created by this
call, so a failed apply changes nothing on disk). A failure *after*
the rename cannot un-replace the file; the backup is kept in that
case so the caller can roll back. A partial file is never visible
at the target path.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path


def _fsync_dir(directory: Path) -> None:
    """Best-effort directory fsync (durability of the rename itself).

    Some platforms/filesystems refuse to fsync a directory; that must
    not fail an apply whose rename already succeeded, so errors are
    swallowed here -- the file contents were fsynced before rename.
    """
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _make_backup(target: Path, mode: int) -> Path:
    """Copy target's current bytes to the first free .bak name."""
    original = target.read_bytes()
    backup = target.with_name(target.name + ".bak")
    counter = 0
    while True:
        try:
            fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            break
        except FileExistsError:
            counter += 1
            backup = target.with_name(f"{target.name}.bak.{counter}")
    try:
        os.fchmod(fd, mode)
        _write_all(fd, original)
        os.fsync(fd)
        os.close(fd)
        fd = -1
    except BaseException:
        if fd >= 0:
            os.close(fd)
        backup.unlink(missing_ok=True)
        raise
    _fsync_dir(target.parent)
    return backup


def atomic_write_bytes(path: str | Path, data: bytes, *,
                       mode: int = 0o600, backup: bool = True,
                       preserve_mode: bool = False) -> Path | None:
    """Atomically replace ``path`` with ``data``; return backup path.

    ``mode`` is the permission bits for the new file (and its backup);
    with ``preserve_mode`` an existing target's mode wins instead.
    Symlinks are written through to their target (the link is kept).
    Returns the ``.bak`` path, or None when there was nothing to back
    up (new file) or ``backup`` is False.
    """
    target = Path(path)
    if target.is_symlink():
        target = target.resolve()
    existed = target.exists()
    if existed and preserve_mode:
        mode = stat.S_IMODE(target.stat().st_mode)
    backup_path: Path | None = None
    replaced = False
    tmp_name: str | None = None
    try:
        if existed and backup:
            backup_path = _make_backup(target, mode)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                        prefix=target.name + ".",
                                        suffix=".tmp")
        try:
            os.fchmod(fd, mode)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, target)
        replaced = True
        tmp_name = None
        _fsync_dir(target.parent)
    except BaseException:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)
        if backup_path is not None and not replaced:
            # Failed apply must leave the directory as it was.
            backup_path.unlink(missing_ok=True)
        raise
    return backup_path


def atomic_write_text(path: str | Path, text: str, *,
                      mode: int = 0o600, backup: bool = True,
                      preserve_mode: bool = False) -> Path | None:
    """``atomic_write_bytes`` for UTF-8 text."""
    return atomic_write_bytes(path, text.encode("utf-8"), mode=mode,
                              backup=backup, preserve_mode=preserve_mode)


def same_path(a: str | Path, b: str | Path) -> bool:
    """True when two paths name the same file (symlink/hardlink aware)."""
    pa, pb = Path(a), Path(b)
    try:
        if pa.exists() and pb.exists() and os.path.samefile(pa, pb):
            return True
    except OSError:
        pass
    return pa.resolve() == pb.resolve()


def guide_target_error(path: str | Path,
                       protected: list[str | Path | None]) -> str | None:
    """Refuse guide writes that would destroy a config or follow a link.

    A guide is documentation, never a config: writing it over the
    input config, the generated output, or through a symlink onto
    either silently destroys secrets (audit 2026-12-15 H1).
    """
    target = Path(path)
    if target.is_symlink():
        return (f"guide output {path} is a symlink; refusing to write "
                "through it (point --guide-output/-o at a real file)")
    if target.exists() and not target.is_file():
        return f"guide output {path} exists and is not a regular file"
    for other in protected:
        if other and same_path(target, other):
            return (f"guide output {path} is the same file as {other}; "
                    "refusing to overwrite a config with the guide")
    return None


def write_guide_text(path: str | Path, text: str,
                     protected: list[str | Path | None]) -> Path | None:
    """Atomically write a guide (0644, .bak kept) after target checks."""
    error = guide_target_error(path, protected)
    if error:
        raise ValueError(error)
    return atomic_write_text(path, text, mode=0o644, backup=True)
