"""Atomic file replacement shared by ``generate`` and ``--fix=apply``.

Render -> check -> atomic apply: callers render and verify the new
content in memory first; this module only moves verified bytes onto
disk. The sequence is:

1. Pin the target's parent directory with a directory fd (POSIX), so
   swapping a path component for a symlink after the checks cannot
   redirect the backup, temp file, or rename into another directory.
   All creates/stats/rename/unlink then happen relative to that fd.
2. If the target exists it must be a regular file with exactly one
   hard link. A hard-linked target is refused: the atomic rename
   would silently split the links, leaving the old (secret-bearing)
   content alive under the other name. Non-regular targets (fifo,
   device, socket, directory) are refused for the same reason --
   replacing them would destroy something that is not a config.
   A symlinked target is written through to its resolved file (the
   link is kept), but the link's identity and text are re-verified
   immediately before the rename; a swapped link aborts the write.
   (Guide output is stricter: see :func:`guide_target_error`.)
3. If ``backup`` is set, copy the current bytes -- read through an
   ``O_NOFOLLOW`` fd whose identity is checked against the earlier
   stat -- to ``<name>.bak`` (or ``.bak.1``, ...; an existing backup
   is never clobbered, ``O_EXCL|O_NOFOLLOW``), fsync the backup and
   the directory. The backup keeps the original's timestamps and,
   best-effort, its ownership; its mode is never wider than either
   the requested mode or the original mode (plus owner-read, so a
   rollback stays possible).
4. Write the new bytes to a temp file in the *same directory*
   (``O_EXCL|O_NOFOLLOW``, mode applied before any data), flush +
   ``fsync``.
5. Re-verify the target is still the exact file that was checked
   (device/inode/link count/mode/owner/size/mtime/ctime), or still
   absent for a new file. Anything that changed under us -- or, when
   ``expected`` is given, content that no longer matches what the
   caller read -- aborts before the rename, so a concurrent edit is
   never silently clobbered with a stale backup beside it.
6. ``os.replace`` the temp file onto the target (atomic rename on
   POSIX and Windows), then best-effort fsync the directory so the
   rename itself is durable. (Directory fsync errors are swallowed:
   some filesystems refuse it, and by then the rename has already
   succeeded -- the file contents were fsynced before the rename.)

Metadata: the new file gets the requested mode (or the original's
with ``preserve_mode``), with setuid/setgid/sticky bits always
stripped, and best-effort the original's ownership (an unprivileged
caller cannot give a file away, so a foreign-owned target ends up
owned by the caller -- documented, not hidden). The new file's
mtime is deliberately *not* preserved: the content changed, and
watchers/reloaders key on mtime. ACLs and extended attributes are
not copied (copying them blindly could carry e.g. file capabilities
onto new content); only the backup preserves timestamps.

Residual race, honestly stated: between the final identity check
(step 5) and the rename there is a microscopic window in which a
writer with write access to the directory could still swap the
target. Closing it fully needs renameat2(RENAME_EXCHANGE)-style
semantics or locking the directory, neither portable; the checks
above shrink the window from "the whole write" to that instant and
make every realistic concurrent edit abort instead of being lost.

Any failure before the rename leaves the original file byte-for-byte
intact and removes the temp file (and the backup created by this
call, so a failed apply changes nothing on disk). A failure *after*
the rename cannot un-replace the file; the backup is kept in that
case so the caller can roll back. A partial file is never visible
at the target path.
"""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path

# Directory-fd relative operations pin the parent directory inode.
# Windows has no equivalent in the stdlib; there we fall back to
# path-based operations with the same checks (weaker TOCTOU story,
# same refusal rules).
_USE_DIR_FD = os.name == "posix" and hasattr(os, "O_NOFOLLOW")
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
# Windows os.open without O_BINARY is text mode: writes translate
# LF to CRLF and reads translate CRLF back, so written bytes differ
# from the verified bytes and the ``expected`` comparison against
# the caller's binary read spuriously aborts as a concurrent edit.
_BINARY = getattr(os, "O_BINARY", 0)


def _fsync_dir(directory: Path | int) -> None:
    """Best-effort directory fsync (durability of the rename itself).

    Some platforms/filesystems refuse to fsync a directory; that must
    not fail an apply whose rename already succeeded, so errors are
    swallowed here -- the file contents were fsynced before rename.
    """
    if isinstance(directory, int):
        try:
            os.fsync(directory)
        except OSError:
            pass
        return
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


def _read_all(fd: int) -> bytes:
    chunks = []
    while True:
        chunk = os.read(fd, 1024 * 1024)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)


def _identity(st: os.stat_result,
              windows: bool | None = None) -> tuple:
    """Everything that must not change between check and rename.

    On Windows ``st_ctime_ns`` is deprecated (3.12+) and its value
    depends on the query path -- creation time via a path stat,
    metadata-change time via a handle -- so a file this module
    just replaced failed its own re-check on the next write even
    though nothing had changed; uid/gid are always 0 there.
    Windows identity therefore rests on device/inode, link count,
    mode, size and mtime, which still catch a concurrent edit or
    a swapped file.  POSIX keeps ctime and ownership.
    """
    if windows is None:
        windows = os.name == "nt"
    if windows:
        return (st.st_dev, st.st_ino, st.st_nlink,
                stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns)
    return (st.st_dev, st.st_ino, st.st_nlink, stat.S_IMODE(st.st_mode),
            st.st_uid, st.st_gid, st.st_size, st.st_mtime_ns,
            st.st_ctime_ns)


def _stat_name(parent: Path, name: str,
               dir_fd: int | None) -> os.stat_result | None:
    try:
        if dir_fd is not None:
            return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return os.lstat(parent / name)
    except FileNotFoundError:
        return None


def _open_name(parent: Path, name: str, flags: int, mode: int,
               dir_fd: int | None) -> int:
    flags |= _BINARY
    if dir_fd is not None:
        return os.open(name, flags, mode, dir_fd=dir_fd)
    return os.open(parent / name, flags, mode)


def _unlink_name(parent: Path, name: str, dir_fd: int | None,
                 expect_ino: int | None = None) -> None:
    """Remove a file we created; never a swapped-in replacement."""
    try:
        if expect_ino is not None:
            st = _stat_name(parent, name, dir_fd)
            if st is None or st.st_ino != expect_ino:
                return
        if dir_fd is not None:
            os.unlink(name, dir_fd=dir_fd)
        else:
            os.unlink(parent / name)
    except OSError:
        pass


def _apply_mode(fd: int, path: Path, mode: int) -> None:
    """Apply permission bits; Windows chmod only honours the
    read-only bit, so there we ensure the file is not read-only
    (mode 0600/0644 both need owner-write) and the POSIX bits
    simply do not exist to enforce.  Never fchmod on Windows
    even though 3.13 added it: applying a read-only backup mode
    (0o400) through the fd before the bytes are written can
    make the write itself fail."""
    fchmod = getattr(os, "fchmod", None)
    if fchmod is not None and os.name != "nt":
        fchmod(fd, mode)
        return
    try:
        os.chmod(path, mode | 0o200)
    except OSError:
        pass


def _try_preserve_owner(fd: int, st: os.stat_result | None) -> None:
    """Best-effort ownership preservation (see module docstring)."""
    if st is None or not hasattr(os, "fchown"):
        return
    try:
        if os.fstat(fd).st_uid != st.st_uid \
                or os.fstat(fd).st_gid != st.st_gid:
            os.fchown(fd, st.st_uid, st.st_gid)
    except OSError:
        pass  # unprivileged callers cannot give files away


def _create_exclusive(parent: Path, name: str, mode: int,
                      dir_fd: int | None) -> int:
    """O_EXCL|O_NOFOLLOW create: a planted symlink is never followed."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW
    return _open_name(parent, name, flags, mode, dir_fd)


def _make_backup(parent: Path, name: str, original: bytes,
                 mode: int, orig_stat: os.stat_result,
                 dir_fd: int | None) -> tuple[str, int]:
    """Copy original bytes to the first free .bak name.

    Returns (backup_name, backup_inode). The backup keeps the
    original's timestamps and (best-effort) ownership.
    """
    counter = 0
    while True:
        backup_name = name + ".bak" if counter == 0 \
            else f"{name}.bak.{counter}"
        try:
            fd = _create_exclusive(parent, backup_name, mode, dir_fd)
            break
        except FileExistsError:
            counter += 1
    try:
        _try_preserve_owner(fd, orig_stat)
        _apply_mode(fd, parent / backup_name, mode)
        _write_all(fd, original)
        try:
            os.utime(fd, ns=(orig_stat.st_atime_ns,
                             orig_stat.st_mtime_ns))
        except (OSError, TypeError, NotImplementedError):
            # Windows rejects an fd here with TypeError; the path
            # form works.  Timestamps are preservation, not
            # correctness, so failure stays best-effort.
            try:
                os.utime(parent / backup_name,
                         ns=(orig_stat.st_atime_ns,
                             orig_stat.st_mtime_ns))
            except (OSError, TypeError, NotImplementedError):
                pass
        os.fsync(fd)
        ino = os.fstat(fd).st_ino
        os.close(fd)
        fd = -1
    except BaseException:
        if fd >= 0:
            try:
                ino = os.fstat(fd).st_ino
            except OSError:
                ino = None
            os.close(fd)
        else:
            ino = None
        _unlink_name(parent, backup_name, dir_fd, ino)
        raise
    _fsync_dir(dir_fd if dir_fd is not None else parent)
    return backup_name, ino


def atomic_write_bytes(path: str | Path, data: bytes, *,
                       mode: int = 0o600, backup: bool = True,
                       preserve_mode: bool = False,
                       expected: bytes | None = None) -> Path | None:
    """Atomically replace ``path`` with ``data``; return backup path.

    ``mode`` is the permission bits for the new file (special bits
    are stripped); with ``preserve_mode`` an existing target's mode
    wins instead. ``expected``, when given, is the content the
    caller based its edit on: if the file no longer holds exactly
    those bytes the write is refused (concurrent edit). Symlinks are
    written through to their resolved target (the link is kept, and
    re-verified before the rename); hard-linked (``nlink > 1``) and
    non-regular targets are refused. Returns the ``.bak`` path, or
    None when there was nothing to back up (new file) or ``backup``
    is False. See the module docstring for the full contract.
    """
    given = Path(path)
    if not given.name or given.name in (".", ".."):
        raise OSError(f"refusing to write to {path!r}: not a file path")

    # Resolve a symlinked target once, remembering the link itself so
    # a swap before the rename is detected rather than followed.
    link_stat: os.stat_result | None = None
    link_text: str | None = None
    try:
        given_stat = os.lstat(given)
    except FileNotFoundError:
        given_stat = None
    if given_stat is not None and stat.S_ISLNK(given_stat.st_mode):
        link_stat = given_stat
        link_text = os.readlink(given)
        target = given.resolve()
        if not target.name:
            raise OSError(f"refusing to write through symlink {path!r}: "
                          "it resolves to a directory")
    else:
        target = given
    parent = target.parent if str(target.parent) else Path(".")
    name = target.name

    dir_fd: int | None = None
    backup_name: str | None = None
    backup_ino: int | None = None
    tmp_name: str | None = None
    tmp_ino: int | None = None
    replaced = False
    try:
        if _USE_DIR_FD:
            dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)

        orig_stat = _stat_name(parent, name, dir_fd)
        if orig_stat is not None:
            if stat.S_ISLNK(orig_stat.st_mode):
                raise OSError(
                    f"refusing to write to {path}: target is a symlink "
                    "that appeared or changed during the write")
            if not stat.S_ISREG(orig_stat.st_mode):
                raise OSError(
                    f"refusing to replace {path}: it exists and is not "
                    "a regular file")
            if orig_stat.st_nlink > 1:
                raise OSError(
                    f"refusing to replace {path}: it has "
                    f"{orig_stat.st_nlink} hard links; an atomic rename "
                    "would split them and leave the old content under "
                    "the other name(s). Break the extra link(s) first.")
        elif expected is not None:
            raise OSError(f"{path} changed since it was read "
                          "(it no longer exists); re-run the command")

        effective_mode = mode & 0o777
        if orig_stat is not None and preserve_mode:
            effective_mode = stat.S_IMODE(orig_stat.st_mode) & 0o777

        original: bytes | None = None
        if orig_stat is not None and (backup or expected is not None):
            fd = _open_name(parent, name,
                            os.O_RDONLY | _NOFOLLOW, 0, dir_fd)
            try:
                if _identity(os.fstat(fd)) != _identity(orig_stat):
                    raise OSError(f"{path} changed while it was being "
                                  "checked; re-run the command")
                original = _read_all(fd)
                if _identity(os.fstat(fd)) != _identity(orig_stat):
                    raise OSError(f"{path} changed while it was being "
                                  "read; re-run the command")
            finally:
                os.close(fd)
            if expected is not None and original != expected:
                raise OSError(f"{path} changed since it was read; "
                              "re-run the command")

        if orig_stat is not None and backup:
            assert original is not None
            # Never wider than requested or original; owner-read so
            # the rollback copy stays usable.
            # Cap at 0600 unconditionally: a backup of a
            # secret-bearing config must not stay group/world
            # readable just because the original was (audit H3/M).
            backup_mode = ((effective_mode
                            & stat.S_IMODE(orig_stat.st_mode))
                           & 0o600) | 0o400
            backup_name, backup_ino = _make_backup(
                parent, name, original, backup_mode & 0o777,
                orig_stat, dir_fd)

        while True:
            tmp_name = f".{name}.{secrets.token_hex(8)}.tmp"
            try:
                fd = _create_exclusive(parent, tmp_name, 0o600, dir_fd)
                break
            except FileExistsError:
                continue
        try:
            tmp_ino = os.fstat(fd).st_ino
            _try_preserve_owner(fd, orig_stat)
            _apply_mode(fd, parent / tmp_name, effective_mode)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)

        # Final re-verification immediately before the rename.
        if link_stat is not None:
            try:
                now_link = os.lstat(given)
                now_text = os.readlink(given)
            except OSError:
                now_link, now_text = None, None
            if now_link is None \
                    or (now_link.st_dev, now_link.st_ino) \
                    != (link_stat.st_dev, link_stat.st_ino) \
                    or now_text != link_text:
                raise OSError(f"symlink {path} changed during the "
                              "write; re-run the command")
        now_stat = _stat_name(parent, name, dir_fd)
        if orig_stat is None:
            if now_stat is not None:
                raise OSError(f"{path} appeared during the write; "
                              "refusing to clobber it, re-run the "
                              "command")
        elif now_stat is None \
                or _identity(now_stat) != _identity(orig_stat):
            raise OSError(f"{path} changed during the write; "
                          "re-run the command")

        if dir_fd is not None:
            os.replace(tmp_name, name, src_dir_fd=dir_fd,
                       dst_dir_fd=dir_fd)
        else:
            os.replace(parent / tmp_name, parent / name)
        replaced = True
        tmp_name = None
        _fsync_dir(dir_fd if dir_fd is not None else parent)
    except BaseException:
        if tmp_name is not None:
            _unlink_name(parent, tmp_name, dir_fd, tmp_ino)
        if backup_name is not None and not replaced:
            # Failed apply must leave the directory as it was.
            _unlink_name(parent, backup_name, dir_fd, backup_ino)
        raise
    finally:
        if dir_fd is not None:
            os.close(dir_fd)
    return parent / backup_name if backup_name is not None else None


def atomic_write_text(path: str | Path, text: str, *,
                      mode: int = 0o600, backup: bool = True,
                      preserve_mode: bool = False,
                      expected: bytes | None = None) -> Path | None:
    """``atomic_write_bytes`` for UTF-8 text."""
    return atomic_write_bytes(path, text.encode("utf-8"), mode=mode,
                              backup=backup, preserve_mode=preserve_mode,
                              expected=expected)


def _resolved_equal(a: str | Path, b: str | Path,
                    windows: bool | None = None) -> bool:
    """Resolved-path equality; case-insensitive on Windows, where
    ``Out.json`` and ``out.json`` are the same file even before
    either exists (resolve() preserves the given case)."""
    if windows is None:
        windows = os.name == "nt"
    ra, rb = str(Path(a).resolve()), str(Path(b).resolve())
    if windows:
        import ntpath
        return ntpath.normcase(ra) == ntpath.normcase(rb)
    return ra == rb


def same_path(a: str | Path, b: str | Path) -> bool:
    """True when two paths name the same file (symlink/hardlink aware)."""
    pa, pb = Path(a), Path(b)
    try:
        if pa.exists() and pb.exists() and os.path.samefile(pa, pb):
            return True
    except OSError:
        pass
    return _resolved_equal(pa, pb)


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
    if target.exists() and target.stat().st_nlink > 1:
        return (f"guide output {path} has multiple hard links; "
                "refusing to replace it (the other name would keep "
                "the old content)")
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
