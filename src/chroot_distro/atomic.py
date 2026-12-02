# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Write a file by staging a sibling temporary and publishing it atomically.

Every cache, manifest, layer and state-file writer here goes through this, so one
place resolves the destination directory, mints a process-unique temporary name
so two concurrent writers cannot collide, and removes the temporary when the
block exits unsuccessfully, KeyboardInterrupt included, so a Ctrl-C never
publishes half a file.

A destination inside this program's own state directories is reached through a
descriptor, never by path. `os.makedirs(exist_ok=True)` accepts a symlink to a
directory and `tempfile.mkstemp(dir=...)` then resolves the same name again, so a
guest that leaves `cache/oci_layers -> <host dir>` behind has every blob written
into that host directory and renamed into place there; RUNTIME_DIR and
BASE_CACHE_DIR are guest-writable on Termux, where both sit under the
$TERMUX_PREFIX bound read-write into every non-isolated container. The components
below whichever root contains the destination are therefore walked one at a time
with O_NOFOLLOW, the temporary is created O_EXCL off the descriptor that walk
validated, and the publishing rename runs `src_dir_fd`/`dst_dir_fd` on it. The
final `os.replace` was never the hole, since rename(2) follows no symlink at
either end: the parents were.

A path outside those roots is the user's own (`backup -o`, `build --output`) and
keeps the plain behaviour. Where the user points it is not this program's
business.

`publish_file` publishes a file whose name depends on its content. A build packs
the layer in scratch space. A supplied digest is checked while copying the
pinned source to its final cache entry. Other callers can rename within the
same mount or copy across mounts.

`atomic_write(dir_fd=...)` keeps the caller's directory pin and checks the staged
inode before and after publication. Modes are applied through the live file
descriptor. These checks detect substitution, not changes after the last check.
`atomic_replace` retains the older path-returning contract: its caller opens the
temporary itself, so it does not provide those inode checks.

`atomic_write(replace=False)` preserves any existing destination. Descriptor-relative
writes can use a no-replace rename when the filesystem cannot create a hard link.
"""

import contextlib
import errno
import hashlib
import os
import stat
import sys
import tempfile
import typing
from collections.abc import Iterator

from chroot_distro import dirfd
from chroot_distro.constants import BASE_CACHE_DIR, RUNTIME_DIR
from chroot_distro.syscalls._libc import rename_noreplace_at

# Shortest first: on Termux BASE_CACHE_DIR lives *under* RUNTIME_DIR, so
# matching the outer root is what puts `cache` itself inside the walk rather
# than in the part taken on trust. Off Termux the two are unrelated (XDG data
# vs cache) and at most one of them ever matches.
_STATE_ROOTS = tuple(sorted({RUNTIME_DIR, BASE_CACHE_DIR}, key=len))


def _fsync_directory(dir_path: str) -> None:
    """Fsync a directory to ensure rename/link metadata reaches disk."""
    if sys.platform != "win32":
        fd = os.open(dir_path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _state_location(path: str) -> tuple[str | None, tuple[str, ...]]:
    """Return (root, parts) when *path* is inside a state directory, else (None, ())."""
    for root in _STATE_ROOTS:
        prefix = root.rstrip(os.sep) + os.sep
        if path.startswith(prefix):
            parts = tuple(part for part in path[len(prefix) :].split(os.sep) if part)
            if parts:
                return root, parts
    return None, ()


def _open_dest_dir(path: str) -> int | None:
    """Open the directory *path* is published in, or None for the user's own path.

    The root is created by name, since it is this program's to create; every
    component below it is walked with O_NOFOLLOW and made off the descriptor
    above. One that is not a plain directory raises ENOTDIR rather than being
    followed, which every caller already treats as a failed write.
    """
    root, parts = _state_location(path)
    if root is None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        return None
    with contextlib.suppress(OSError):
        os.makedirs(root, exist_ok=True)
    dir_fd = dirfd.opendir_under(root, parts[:-1], create=True)
    if dir_fd is None:
        raise OSError(errno.ENOTDIR, "not a directory inside the state tree", os.path.dirname(path))
    return dir_fd


def publish_file(
    src_path: str, dest_path: str, *, src_dir_fd: int | None = None, digest: str | None = None,
) -> None:
    """Publish a complete file. If supplied, verify its SHA-256 digest before publication."""
    src_parent, src_name = os.path.split(src_path)
    dst_parent, dst_name = os.path.split(dest_path)
    with contextlib.ExitStack() as stack:
        if src_dir_fd is None:
            src_dir_fd = os.open(src_parent or ".", os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, src_dir_fd)
        dst_fd = _open_dest_dir(dest_path)
        if dst_fd is None:
            dst_fd = os.open(dst_parent or ".", os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, dst_fd)
        if digest is None:
            try:
                os.replace(src_name, dst_name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_fd)
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
            else:
                return

        fd, initial = dirfd.open_regular_at(src_dir_fd, src_name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as source:
            with atomic_write(
                dst_name, binary_mode=True, dir_fd=dst_fd, mode=stat.S_IMODE(initial.st_mode),
                replacement_digest=digest,
            ) as out:
                copied = 0
                hasher = hashlib.sha256() if digest is not None else None
                while chunk := source.read(min(1 << 20, initial.st_size - copied + 1)):
                    copied += len(chunk)
                    if copied > initial.st_size:
                        break
                    out.write(chunk)
                    if hasher is not None:
                        hasher.update(chunk)
                if hasher is not None and "sha256:" + hasher.hexdigest() != digest:
                    raise OSError(errno.ESTALE, "source digest changed before publication", src_path)
                if copied != initial.st_size or dirfd.source_version(initial) != dirfd.source_version(os.fstat(fd)):
                    raise OSError(errno.ESTALE, "source changed during publication", src_path)
            dirfd._cleanup_entry(src_dir_fd, src_name, initial)


@contextlib.contextmanager
def _staged(path: str, suffix: str, mode: int | None, replace: bool = True) -> Iterator[tuple[int, str]]:
    """Yield (descriptor, path) for a temporary beside *path*, published on success.

    The descriptor is the caller's to close; the temporary is this function's to
    remove if the block does not finish.
    """
    dest_dir = os.path.dirname(path) or "."
    dir_fd = _open_dest_dir(path)
    if dir_fd is None:
        fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", suffix=suffix, dir=dest_dir)
        src, dst = tmp, path
    else:
        src = dirfd.temp_name(os.path.basename(path), f".{os.getpid()}.{os.urandom(4).hex()}{suffix}")
        fd, _st = dirfd.open_new_at(dir_fd, src, 0o600)
        tmp, dst = os.path.join(dest_dir, src), os.path.basename(path)
    try:
        yield fd, tmp
        if mode is not None:
            # The caller picks the destination's mode; the temp file was 0o600.
            os.chmod(src, mode, dir_fd=dir_fd)  # lgtm[py/overly-permissive-file]
        if replace:
            os.replace(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        else:
            os.link(src, dst, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
            os.unlink(src, dir_fd=dir_fd)
        if dir_fd is None:
            _fsync_directory(dest_dir)
        else:
            os.fsync(dir_fd)
    except BaseException:
        if dir_fd is None:
            with contextlib.suppress(OSError):
                os.remove(tmp)
        else:
            dirfd.unlink_quietly(dir_fd, src)
        raise
    finally:
        if dir_fd is not None:
            os.close(dir_fd)


@contextlib.contextmanager
def atomic_replace(path: str, *, suffix: str = ".tmp", mode: int | None = None) -> Iterator[str]:
    """Yield a tmp path next to *path*; rename on success, remove on error.

    When *mode* is set it is applied to the temp file before rename (the temp
    file is created ``0o600``).

    .. note::
       Callers that write to the temp file themselves should ``flush()`` and
       ``os.fsync()`` the file descriptor **before** the ``with`` block exits,
       to ensure data reaches disk before the rename.  For the common case of
       writing text or bytes, prefer :func:`atomic_write` which handles this
       automatically.
    """
    with _staged(path, suffix, mode) as (fd, tmp):
        os.close(fd)
        yield tmp


def _identical_replacement(parent: int, name: str, digest: str, size: int) -> bool:
    try:
        fd, info = dirfd.open_regular_at(parent, name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as source:
            if info.st_size != size:
                return False
            hashed = 0
            hasher = hashlib.sha256()
            while chunk := source.read(min(1 << 18, size - hashed + 1)):
                hashed += len(chunk)
                if hashed > size:
                    return False
                hasher.update(chunk)
        return hashed == size and "sha256:" + hasher.hexdigest() == digest
    except OSError:
        return False


@contextlib.contextmanager
def _write_at(
    name: str, parent_fd: int, binary_mode: bool, suffix: str, mode: int | None, replace: bool,
    replacement_digest: str | None,
) -> Iterator[typing.IO[typing.Any]]:
    if not name or name in (os.curdir, os.pardir) or os.sep in name or "\0" in name:
        raise ValueError("descriptor-relative destination must be a single filename")
    if os.sep in suffix or "\0" in suffix:
        raise ValueError("temporary suffix must not contain a separator or NUL")
    parent_fd = os.dup(parent_fd)
    fd = None
    tmp = None
    original = None
    try:
        while True:
            candidate = dirfd.temp_name(name, f".{os.getpid()}.{os.urandom(8).hex()}{suffix}")
            try:
                fd, original = dirfd.open_regular_at(parent_fd, candidate, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                continue
            tmp = candidate
            break
        with open(fd, "wb" if binary_mode else "w", closefd=False) as fh:
            yield fh
            fh.flush()
            if mode is not None:
                os.fchmod(fd, mode)
            os.fsync(fd)
        if not os.path.samestat(original, dirfd.lstat_at(parent_fd, tmp)):
            raise OSError(errno.ESTALE, "atomic staging file was replaced", name)
        if replace:
            os.replace(tmp, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            tmp = None
        else:
            try:
                os.link(tmp, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd, follow_symlinks=False)
            except OSError as exc:
                if exc.errno not in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EPERM):
                    raise
                rename_noreplace_at(parent_fd, tmp, parent_fd, name)
                tmp = None
        if not dirfd._same_entry_at(parent_fd, name, original) and not (
            replace and replacement_digest is not None
            and _identical_replacement(parent_fd, name, replacement_digest, os.fstat(fd).st_size)
        ):
            raise OSError(errno.ESTALE, "atomic destination was replaced", name)
        if tmp is not None:
            if dirfd._same_entry_at(parent_fd, tmp, original):
                os.unlink(tmp, dir_fd=parent_fd)
            tmp = None
        os.fsync(parent_fd)
    finally:
        if tmp is not None and original is not None:
            dirfd._cleanup_entry(parent_fd, tmp, original)
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)


@contextlib.contextmanager
def atomic_write(
    path: str,
    *,
    binary_mode: bool = False,
    suffix: str = ".tmp",
    mode: int | None = None,
    dir_fd: int | None = None,
    replace: bool = True,
    replacement_digest: str | None = None,
) -> Iterator[typing.IO[typing.Any]]:
    """Open a temporary for writing; flush, fsync, and publish on success.

    Yields an open file handle (text or binary depending on *binary_mode*).
    On successful exit the data is flushed and fsynced before the temp file
    is renamed into *path* by default. With *dir_fd*, path must be a single filename and
    the caller's descriptor stays open; publication checks the staged inode.
    With *replace=False*, an existing destination raises FileExistsError,
    including one created while the temporary is being written.
    A descriptor-relative writer may accept a concurrent replacement that
    matches *replacement_digest*, the SHA-256 digest of its verified bytes.
    """
    if dir_fd is not None:
        with _write_at(path, dir_fd, binary_mode, suffix, mode, replace, replacement_digest) as fh:
            yield fh
        return
    if not replace:
        parent, name = os.path.split(path)
        parent_fd = _open_dest_dir(path)
        if parent_fd is None:
            parent_fd = os.open(parent or ".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            with _write_at(name, parent_fd, binary_mode, suffix, mode, replace, replacement_digest) as fh:
                yield fh
        finally:
            os.close(parent_fd)
        return
    with _staged(path, suffix, mode, replace) as (fd, _tmp):
        try:
            with open(fd, "wb" if binary_mode else "w", closefd=True) as fh:
                yield fh
                fh.flush()
                os.fsync(fh.fileno())
        except BaseException:
            # closefd=True already closed it, unless open() itself is what raised.
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
