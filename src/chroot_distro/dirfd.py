# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Filesystem operations addressed by directory descriptor.

Every walk here reaches an entry through openat(2) with O_NOFOLLOW off a pinned
directory fd, so no path this program did not validate is ever resolved twice.
"""

import contextlib
import errno
import os
import shutil
import stat
from collections.abc import Callable, Iterator, Sequence
from typing import Any

from chroot_distro.syscalls._libc import chown_fd

_O_RD_DIR = os.O_RDONLY | os.O_DIRECTORY

_O_PATH_ANY = getattr(os, "O_PATH", 0) or os.O_RDONLY
_O_PATH_DIR = _O_PATH_ANY | os.O_DIRECTORY

REFUSED = frozenset((errno.ELOOP, errno.ENOTDIR))

TMP_SUFFIX = ".~cd_copy"

NAME_MAX = 255

_BUFSIZE = 256 * 1024
_ZERO_CHUNK = bytes(_BUFSIZE)
_MAX_EXTENTS = 1 << 20

_HAS_XATTR = hasattr(os, "listxattr")
_HAS_SEEK_HOLE = hasattr(os, "SEEK_DATA") and hasattr(os, "SEEK_HOLE")

_OnEntry = Callable[[str], None]
_OnError = Callable[[str, OSError], None]
_Frame = list[Any]


def is_refusal(exc: OSError) -> bool:
    """True when *exc* is an openat() refusing to follow a symlink.

    Linux reports ``O_NOFOLLOW|O_DIRECTORY`` on a symlink as ENOTDIR rather
    than ELOOP, so both errnos count as a refusal.
    """
    return exc.errno in REFUSED


def temp_name(name: str, suffix: str) -> str:
    """*name* with *suffix* appended, trimmed to fit in one path component.

    A name already at the filesystem's 255-byte limit turns the write into
    ENAMETOOLONG once a suffix is appended, so the stem is trimmed instead.
    The trim happens on the encoded bytes, since NAME_MAX counts those, and a
    multi-byte character cut in half comes back through os.fsdecode() as
    surrogates that re-encode to exactly the bytes it was cut to.
    """
    room = NAME_MAX - len(os.fsencode(suffix))
    encoded = os.fsencode(name)
    if len(encoded) <= room:
        return name + suffix
    return os.fsdecode(encoded[:room]) + suffix


def opendir_at(dir_fd: int, name: str) -> int:
    """Open subdirectory *name* under dir_fd, refusing a symlink."""
    return os.open(name, _O_RD_DIR | os.O_NOFOLLOW, dir_fd=dir_fd)


def reopen(dir_fd: int, name: str = "") -> int:
    """Return a readable directory fd for *name* under dir_fd.

    With no name, re-opens the directory dir_fd itself refers to. That is how
    a pin taken with O_PATH (which cannot be scanned) becomes something this
    module can walk, without going through /proc.
    """
    if name:
        return opendir_at(dir_fd, name)
    return os.open(os.curdir, _O_RD_DIR, dir_fd=dir_fd)


def opendir(path: str) -> int:
    """Open *path* as a directory. The caller owns the descriptor."""
    return os.open(path, _O_RD_DIR)


def _mount_id(fd: int) -> int:
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        for line in info:
            field, _, value = line.partition(b":")
            if field == b"mnt_id" and value.strip().isdigit():
                return int(value)
    raise OSError(errno.ENOTSUP, "file descriptor mount ID unavailable")


def open_entry_at(dir_fd: int, name: str, *, same_mount: bool = False) -> int:
    """Pin an entry without opening its contents or following a final link."""
    fd = os.open(name, _O_PATH_ANY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        if same_mount and _mount_id(fd) != _mount_id(dir_fd):
            raise OSError(errno.EXDEV, "entry is on another mount", name)
    except BaseException:
        os.close(fd)
        raise
    return fd


# Android Python lacks descriptor-relative access checks. Procfs checks the pinned entry.
def access_at(dir_fd: int, name: str, mode: int) -> bool:
    """Check access with the real IDs without resolving a final symlink."""
    if os.access in os.supports_dir_fd and os.access in os.supports_follow_symlinks:
        return os.access(name, mode, dir_fd=dir_fd, follow_symlinks=False)
    try:
        fd = open_entry_at(dir_fd, name)
    except OSError:
        return False
    try:
        return os.access(f"/proc/self/fd/{fd}", mode)
    finally:
        os.close(fd)


def descend_at(
    dir_fd: int,
    parts: Sequence[str],
    *,
    create: bool = False,
    mkdir_mode: int = 0o777,
    mkdir_owner: tuple[int, int] | None = None,
    mode: int | None = None,
    same_mount: bool = False,
) -> int:
    """Open the directory *parts* names under dir_fd. Descriptor, or raises.

    Each level is opened O_NOFOLLOW off the level above, so a component that is
    a symlink (ELOOP, or ENOTDIR for O_NOFOLLOW|O_DIRECTORY on Linux) or a
    plain file raises rather than being followed. A missing level raises
    FileNotFoundError unless create=True, which makes it with mkdirat off the
    same validated descriptor using *mkdir_mode*. *mode* is applied to the leaf
    through its descriptor.

    *same_mount* requires each opened directory to be on the starting mount.
    Compare mount IDs before using a directory as a parent, since a bind can
    have the same device number. Unavailable mount IDs raise an OSError.

    A caller that has pinned a directory keeps the guarantee that pin gives it
    only by descending from the descriptor: going back to the path re-resolves
    every component above, which is the part that was validated in the first
    place.

    dir_fd itself is left open; with no parts the answer is a fresh descriptor
    on the same directory, so the caller owns and closes what comes back either
    way.
    """
    expected_mount = _mount_id(dir_fd) if same_mount else None
    fd: int | None = None
    try:
        for part in parts:
            src = dir_fd if fd is None else fd
            try:
                nxt = opendir_at(src, part)
            except FileNotFoundError:
                if not create:
                    raise
                with contextlib.suppress(FileExistsError):
                    if mkdir_owner is None:
                        os.mkdir(part, mkdir_mode, dir_fd=src)
                    else:
                        from chroot_distro.syscalls.capabilities import mkdir_as

                        mkdir_as(src, part, mkdir_mode, *mkdir_owner)
                nxt = opendir_at(src, part)
            if fd is not None:
                os.close(fd)
            fd = nxt
            if expected_mount is not None and _mount_id(fd) != expected_mount:
                raise OSError(errno.EXDEV, "directory is on another mount", part)
        if fd is None:
            fd = reopen(dir_fd)
        if mode is not None:
            _chmod_fd(fd, mode)
        opened, fd = fd, None
        return opened
    finally:
        if fd is not None:
            os.close(fd)


def opendir_under(root: str, parts: Sequence[str], *, create: bool = False, mode: int | None = None) -> int | None:
    """Open the directory *parts* names under *root*. Descriptor, or None.

    The path form of descend_at(): the root is opened by name, everything
    below it is reached off a descriptor. What comes back names the inode the
    walk validated, so a caller that keeps addressing entries as
    (dir_fd, name) is proof against the directory being re-pointed afterwards.

    None means the directory is not reachable inside *root*: a component is a
    symlink or is not a directory, is missing (create=False), or the mkdir
    failed. The caller owns the returned descriptor and must close it.
    """
    try:
        root_fd = opendir(root)
    except OSError:
        return None
    try:
        return descend_at(root_fd, parts, create=create, mode=mode)
    except OSError:
        return None
    finally:
        os.close(root_fd)


def makedirs_under(root: str, parts: Sequence[str], mode: int | None = None) -> str | None:
    """Create the directory *parts* names under *root*. Path, or None.

    Every level is made with mkdirat off the descriptor of the level above and
    reopened with O_NOFOLLOW, so a component that is a symlink is refused
    instead of followed. os.makedirs() addresses each level by its path, so a
    link the image shipped (or a guest planted) sends the whole tree
    wherever it points, and the mode applied afterwards goes with it. That
    matters because these directories are made on the *host* side, with
    nothing confining the write.

    None means the directory could not be made inside *root*. Callers treat
    that as "do not use this path" rather than falling back to the name.

    *mode* is applied to the leaf through its descriptor, never through its
    name: Linux has no AT_SYMLINK_NOFOLLOW for fchmodat(2), so a named chmod is
    the very hole this is closing.
    """
    fd = opendir_under(root, parts, create=True, mode=mode)
    if fd is None:
        return None
    os.close(fd)
    return os.path.join(root, *parts)


def open_file_at(dir_fd: int, name: str, flags: int, mode: int = 0o644) -> int:
    """Open the file *name* under dir_fd, never following a symlink."""
    return os.open(name, flags | os.O_NOFOLLOW, mode, dir_fd=dir_fd)


def open_regular_at(
    dir_fd: int, name: str, flags: int, mode: int = 0o644, *, same_mount: bool = False
) -> tuple[int, os.stat_result]:
    """Open *name* under dir_fd as a regular file. Returns (fd, stat).

    O_NOFOLLOW keeps a planted symlink from being followed but says nothing
    about a named pipe, and opening one blocks until a peer appears, a peer a
    hostile guest simply never provides. O_NONBLOCK makes that open return
    instead, and the fstat that follows refuses every remaining type, so a
    device, a socket, or a pipe with a reader attached cannot be read or
    written either. With *same_mount*, also refuse files mounted over the
    parent's entries.
    """
    fd = open_file_at(dir_fd, name, flags | os.O_NONBLOCK, mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "not a regular file", name)
        if same_mount and _mount_id(fd) != _mount_id(dir_fd):
            raise OSError(errno.EXDEV, "file is on another mount", name)
    except BaseException:
        os.close(fd)
        raise
    return fd, st


def open_new_at(dir_fd: int, name: str, mode: int = 0o644, *, readable: bool = False) -> tuple[int, os.stat_result]:
    """Create *name* under dir_fd as a brand-new file. Returns (fd, stat).

    O_EXCL, so no entry already carrying the name is ever written *through*.
    That is the one thing O_NOFOLLOW cannot give: a hardlink is
    indistinguishable from an ordinary file, and a guest that links a host
    file into its rootfs under the name a transfer is about to write leaves
    nothing to refuse. Creating a fresh inode keeps every write inside the
    directory the caller pinned.

    A leftover from an interrupted run is unlinked and the create retried
    once; unlinking removes the *name*, and whatever else the inode is linked
    from keeps its content.
    """
    access = os.O_RDWR if readable else os.O_WRONLY
    flags = access | os.O_CREAT | os.O_EXCL
    try:
        return open_regular_at(dir_fd, name, flags, mode)
    except FileExistsError:
        os.unlink(name, dir_fd=dir_fd)
        return open_regular_at(dir_fd, name, flags, mode)


def unlink_quietly(dir_fd: int, name: str) -> None:
    """Remove *name* under dir_fd, ignoring failure, for temp-file cleanup."""
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=dir_fd)


def listdir_at(dir_fd: int) -> list[str]:
    """Return the sorted entry names of the directory dir_fd refers to."""
    with os.scandir(dir_fd) as it:
        return sorted(entry.name for entry in it)


def lstat_at(dir_fd: int, name: str) -> os.stat_result:
    """stat *name* under dir_fd without following a final symlink."""
    return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)


def exists_at(dir_fd: int, name: str) -> bool:
    """True when *name* exists under dir_fd, symlinks included."""
    try:
        lstat_at(dir_fd, name)
    except OSError:
        return False
    return True


def _copy_xattrs(src_fd: int, dst_fd: int) -> None:
    if not _HAS_XATTR:
        return
    try:
        names = os.listxattr(src_fd)
    except OSError:
        return
    for name in names:
        with contextlib.suppress(OSError):
            os.setxattr(dst_fd, name, os.getxattr(src_fd, name))


def unsupported_metadata(dir_fd: int, exc: OSError) -> bool:
    """Check errors from filesystems that cannot store Unix metadata."""
    if exc.errno in (errno.ENOSYS, errno.EOPNOTSUPP):
        return True
    if exc.errno != errno.EPERM:
        return False
    try:
        mount = str(_mount_id(dir_fd))
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
            for entry in mounts:
                if entry.startswith(mount + " "):
                    before, _, after = entry.partition(" - ")
                    fs = after.split(" ", 1)[0]
                    target = before.split(" ")[4]
                    return fs in {"vfat", "msdos", "exfat", "sdcardfs"} or (
                        fs == "fuse" and target.startswith(("/storage/", "/mnt/user/", "/mnt/runtime/"))
                    )
    except OSError:
        pass
    return False


@contextlib.contextmanager
def _metadata_errors(fd: int, strict: bool):
    try:
        yield
    except OSError as exc:
        if strict and not unsupported_metadata(fd, exc):
            raise


def copy_metadata(
    src_fd: int,
    dst_fd: int,
    src_st: os.stat_result | None = None,
    *,
    owner: tuple[int, int] | None = None,
    strict: bool = False,
    attributes: Callable[[int, int], None] | None = None,
) -> None:
    """Apply src's owner, mode, timestamps and xattrs to the open dst fd.

    shutil.copystat() expressed against file descriptors, plus the ownership it
    does not carry, so no path (and therefore no symlink) is involved.

    Ownership is numeric: a transfer runs as root and the two ends may name
    different users for the same id anyway, so the uid and gid are carried
    across as they stand rather than resolved through either side's passwd. It
    goes on before the mode, since chown(2) drops setuid and setgid whenever the
    caller lacks CAP_FSETID, which would silently disarm those bits on a
    destination the caller could not chmod back.

    *owner* is the pair `--chown` resolved on the destination side, used in place
    of the source's ids. Either half may be -1, which chown(2) reads as "leave
    this one as it is".

    With strict=True unexpected owner, mode and time failures propagate.
    Extended attributes are best effort on filesystems that lack support.
    """
    if src_st is None:
        src_st = os.fstat(src_fd)
    uid, gid = owner if owner is not None else (src_st.st_uid, src_st.st_gid)
    with _metadata_errors(dst_fd, strict):
        os.fchown(dst_fd, uid, gid)
    with _metadata_errors(dst_fd, strict):
        os.fchmod(dst_fd, stat.S_IMODE(src_st.st_mode))
    with _metadata_errors(dst_fd, strict):
        os.utime(dst_fd, ns=(src_st.st_atime_ns, src_st.st_mtime_ns))
    if attributes is None:
        _copy_xattrs(src_fd, dst_fd)
    else:
        attributes(src_fd, dst_fd)


def copy_link_metadata(
    dir_fd: int,
    name: str,
    src_st: os.stat_result | None = None,
    *,
    owner: tuple[int, int] | None = None,
    strict: bool = False,
) -> None:
    """Apply src_st's owner and timestamps to a symlink, never following it.

    A symlink has no mode of its own on Linux, so the two things worth carrying
    are the ones lchown(2) and utimensat(2) can set on the link itself. *owner*
    replaces the source's ids as it does in copy_metadata; with no src_st there
    are no timestamps to carry and only the owner is set.
    """
    if owner is None and src_st is not None:
        owner = (src_st.st_uid, src_st.st_gid)
    if owner is not None:
        with _metadata_errors(dir_fd, strict), contextlib.suppress(NotImplementedError):
            os.chown(name, owner[0], owner[1], dir_fd=dir_fd, follow_symlinks=False)
    if src_st is not None:
        with _metadata_errors(dir_fd, strict), contextlib.suppress(NotImplementedError):
            os.utime(
                name,
                ns=(src_st.st_atime_ns, src_st.st_mtime_ns),
                dir_fd=dir_fd,
                follow_symlinks=False,
            )


def _chmod_fd(fd: int, mode: int) -> bool:
    """Set *mode* on the inode *fd* refers to. True when it took.

    fchmod() covers an ordinary descriptor but fails with EBADF on an O_PATH
    one, and O_PATH is what paths.pin_path() hands out, so the fallback names
    the same descriptor through /proc, which works whatever the flags are.
    Both forms name a descriptor rather than a path, so neither can be
    redirected by a symlink appearing under the entry's name.
    """
    try:
        os.fchmod(fd, mode)
        return True
    except OSError:
        pass
    try:
        os.chmod(f"/proc/self/fd/{fd}", mode)
    except OSError:
        return False
    return True


def make_writable(dir_fd: int) -> None:
    """Add u+rwx to the directory dir_fd refers to, best effort."""
    try:
        st = os.fstat(dir_fd)
    except OSError:
        return
    _chmod_fd(dir_fd, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)


def chmod_at(dir_fd: int, name: str, mode: int, *, only_dir: bool = False) -> bool:
    """Set *mode* on *name* under dir_fd, best effort, never following a link.

    The mode is applied to a descriptor, never to the name: os.chmod() on the
    name follows a symlink (Linux has no AT_SYMLINK_NOFOLLOW for fchmodat), so
    an entry the caller lstat'ed as a directory and that a guest then replaced
    with a link would have its target chmod'ed. Opening O_PATH|O_NOFOLLOW
    refuses the link outright and needs no permission on the entry itself,
    which is usually the whole reason this is reached.

    O_PATH says nothing about the file *type*, so a caller that has already
    decided the entry is a directory passes only_dir=True to have the open
    refuse anything else as well.
    """
    flags = (_O_PATH_DIR if only_dir else _O_PATH_ANY) | os.O_NOFOLLOW
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError:
        return False
    try:
        return _chmod_fd(fd, mode)
    finally:
        os.close(fd)


def _make_readable_at(dir_fd: int, name: str, mode: int) -> None:
    """Add u+rwx to the directory *name* under dir_fd, best effort."""
    chmod_at(dir_fd, name, mode, only_dir=True)


def _looks_sparse(st: os.stat_result) -> bool:
    """True when *st* describes a file stored in fewer blocks than its size.

    st_blocks counts 512-byte units whatever the filesystem's own block size
    is. A compressing filesystem reports fewer blocks for a file with no holes
    at all, which only costs the scan below; the copy is correct either way.
    """
    return st.st_blocks * 512 < st.st_size


def _write_all(fd: int, data: bytes, offset: int) -> None:
    """pwrite *data* at *offset*, which may take more than one call."""
    written = 0
    while written < len(data):
        written += os.pwrite(fd, data[written:], offset + written)


def _data_extents(fd: int, size: int) -> list[tuple[int, int]] | None:
    """Ask the filesystem where the file's data is. None when it will not say.

    SEEK_DATA / SEEK_HOLE give the hole map exactly, which reading cannot: a
    hole shorter than the copy buffer, or one not aligned to it, is
    indistinguishable from written zeros once read. Not every filesystem
    implements them: some fail outright, and the generic kernel fallback
    answers "it is all data", so the caller checks the result against the
    file's length before trusting it.
    """
    if not _HAS_SEEK_HOLE:
        return None
    extents: list[tuple[int, int]] = []
    offset = 0
    try:
        while offset < size:
            try:
                start = os.lseek(fd, offset, os.SEEK_DATA)
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    break
                return None
            if start >= size:
                break
            end = os.lseek(fd, start, os.SEEK_HOLE)
            if end <= start:
                return None
            extents.append((start, min(end, size)))
            offset = end
            if len(extents) > _MAX_EXTENTS:
                return None
    except OSError:
        return None
    finally:
        os.lseek(fd, 0, os.SEEK_SET)
    return extents


def _copy_extents(src_fd: int, dst_fd: int, extents: list[tuple[int, int]], size: int) -> None:
    """Copy the ranges holding data, leaving the rest of the file a hole.

    Nothing is written past the last extent, so a file ending in a hole needs
    its length set explicitly.
    """
    for start, end in extents:
        pos = start
        while pos < end:
            chunk = os.pread(src_fd, min(_BUFSIZE, end - pos), pos)
            if not chunk:
                break
            _write_all(dst_fd, chunk, pos)
            pos += len(chunk)
    os.ftruncate(dst_fd, size)


def _copy_skipping_zeros(src_fd: int, dst_fd: int) -> None:
    """Copy a file, leaving a hole wherever a whole buffer reads back zero.

    The fallback for a filesystem that will not report its hole map. It can
    only find a hole as big as the copy buffer and aligned to it, so the result
    is sparse but not identically so; the content is exact either way.
    """
    pos = 0
    while True:
        chunk = os.pread(src_fd, _BUFSIZE, pos)
        if not chunk:
            break
        hole = chunk == _ZERO_CHUNK if len(chunk) == _BUFSIZE else chunk.count(b"\0") == len(chunk)
        if not hole:
            _write_all(dst_fd, chunk, pos)
        pos += len(chunk)
    os.ftruncate(dst_fd, pos)


def copy_data(src_fd: int, dst_fd: int, src_st: os.stat_result | None = None) -> None:
    """Copy the contents of one open file to another.

    Pass *src_st* to have a sparsely stored source copied hole for hole, so the
    destination takes the space the source actually occupied. Without it a
    rootfs's /var/log/lastlog (sparse, and nominally enormous because its
    length follows the highest uid on the system) is materialised in full.

    The hole map is taken from the filesystem when it will give one, and the
    extents are only believed when they account for less than the file's
    length: a filesystem with no support answers "it is all data", which is
    indistinguishable from a file that really is.
    """
    if src_st is not None and _looks_sparse(src_st):
        size = src_st.st_size
        extents = _data_extents(src_fd, size)
        if extents is not None and sum(e - s for s, e in extents) < size:
            _copy_extents(src_fd, dst_fd, extents, size)
        else:
            _copy_skipping_zeros(src_fd, dst_fd)
        return
    with open(src_fd, "rb", closefd=False) as fin, open(dst_fd, "wb", closefd=False) as fout:
        shutil.copyfileobj(fin, fout, _BUFSIZE)


def _same_entry_at(dir_fd: int, name: str, original: os.stat_result) -> bool:
    try:
        return os.path.samestat(lstat_at(dir_fd, name), original)
    except FileNotFoundError:
        return False


def publish_entry_at(
    dir_fd: int, temporary: str, dst_fd: int, name: str, original: os.stat_result
) -> None:
    """Publish a verified staged entry through pinned parents."""
    if not _same_entry_at(dir_fd, temporary, original):
        raise OSError(errno.ESTALE, "staged entry changed", temporary)
    os.replace(temporary, name, src_dir_fd=dir_fd, dst_dir_fd=dst_fd)
    if not _same_entry_at(dst_fd, name, original):
        raise OSError(errno.ESTALE, "published entry changed", name)


def _cleanup_entry(dir_fd: int, name: str, original: os.stat_result) -> None:
    with contextlib.suppress(OSError):
        if _same_entry_at(dir_fd, name, original):
            os.unlink(name, dir_fd=dir_fd)


@contextlib.contextmanager
def scratch_dir_at(dir_fd: int, *, retry_permissions: bool = False) -> Iterator[tuple[str, int]]:
    """Create a private sibling directory and remove it when empty."""
    while True:
        name = f".cd-transfer-{os.urandom(10).hex()}"
        try:
            os.mkdir(name, 0o700, dir_fd=dir_fd)
            break
        except FileExistsError:
            continue
        except PermissionError:
            if not retry_permissions:
                raise
            make_writable(dir_fd)
            retry_permissions = False
    fd = opendir_at(dir_fd, name)
    try:
        original = os.fstat(fd)
    except BaseException:
        os.close(fd)
        raise
    try:
        yield name, fd
    finally:
        os.close(fd)
        with contextlib.suppress(OSError):
            if _same_entry_at(dir_fd, name, original):
                os.rmdir(name, dir_fd=dir_fd)


def source_version(st: os.stat_result) -> tuple[int, ...]:
    """Identify a source entry and its state, excluding access time."""
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def copy_file_at(
    src_dir_fd: int,
    src_name: str,
    dst_dir_fd: int,
    dst_name: str,
    *,
    replace: bool = False,
    replace_other: bool = False,
    owner: tuple[int, int] | None = None,
    stable: bool = False,
    strict: bool = False,
    retry_permissions: bool = False,
    attributes: Callable[[int, int], None] | None = None,
) -> os.stat_result:
    """Copy a regular file and return the stat of the opened source.

    Replacement stages a new inode. A fresh copy uses O_EXCL at the destination
    itself and removes its own partial file if it fails.
    """
    sfd, sfd_st = open_regular_at(src_dir_fd, src_name, os.O_RDONLY, same_mount=stable)
    try:
        if replace and not replace_other:
            try:
                dst_st = lstat_at(dst_dir_fd, dst_name)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(dst_st.st_mode):
                    raise OSError(errno.EEXIST, "destination exists and is not a regular file", dst_name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        while True:
            name = temp_name(dst_name, f".{os.urandom(8).hex()}{TMP_SUFFIX}") if replace else dst_name
            try:
                dfd, created = open_regular_at(dst_dir_fd, name, flags, 0o600)
                break
            except FileExistsError:
                if not replace:
                    raise
            except PermissionError:
                if not retry_permissions:
                    raise
                make_writable(dst_dir_fd)
                retry_permissions = False
        try:
            copy_data(sfd, dfd, sfd_st)
            copy_metadata(sfd, dfd, sfd_st, owner=owner, strict=strict, attributes=attributes)
            if stable and (
                source_version(os.fstat(sfd)) != source_version(sfd_st)
                or not _same_entry_at(src_dir_fd, src_name, sfd_st)
            ):
                raise OSError(errno.ESTALE, "source changed during copy", src_name)
            if replace:
                publish_entry_at(dst_dir_fd, name, dst_dir_fd, dst_name, created)
        except BaseException:
            _cleanup_entry(dst_dir_fd, name, created)
            raise
        finally:
            os.close(dfd)
        return sfd_st
    finally:
        os.close(sfd)


def copy_symlink_at(
    src_dir_fd: int,
    src_name: str,
    dst_dir_fd: int,
    dst_name: str,
    src_st: os.stat_result | None = None,
    *,
    replace: bool = False,
    owner: tuple[int, int] | None = None,
    stable: bool = False,
    retry_permissions: bool = False,
) -> os.stat_result:
    """Copy the opened link itself and return its stat."""
    sfd = open_entry_at(src_dir_fd, src_name, same_mount=stable)
    try:
        original = os.fstat(sfd)
        if not stat.S_ISLNK(original.st_mode) or (src_st is not None and not os.path.samestat(original, src_st)):
            raise OSError(errno.ESTALE, "source symlink changed", src_name)
        target = os.readlink("", dir_fd=sfd)
        def write_link(parent: int, name: str) -> os.stat_result:
            os.symlink(target, name, dir_fd=parent)
            created = lstat_at(parent, name)
            if not stat.S_ISLNK(created.st_mode) or os.readlink(name, dir_fd=parent) != target:
                raise OSError(errno.ESTALE, "new symlink changed", name)
            try:
                copy_link_metadata(parent, name, original, owner=owner, strict=True)
                if stable and source_version(lstat_at(src_dir_fd, src_name)) != source_version(original):
                    raise OSError(errno.ESTALE, "source symlink changed during copy", src_name)
            except BaseException:
                _cleanup_entry(parent, name, created)
                raise
            return created

        if replace:
            with scratch_dir_at(dst_dir_fd, retry_permissions=retry_permissions) as (_temporary, parent):
                created = write_link(parent, "link")
                try:
                    publish_entry_at(parent, "link", dst_dir_fd, dst_name, created)
                finally:
                    _cleanup_entry(parent, "link", created)
        else:
            write_link(dst_dir_fd, dst_name)
        return original
    finally:
        os.close(sfd)


def close_frames(stack: list[_Frame]) -> None:
    """Close the fds an interrupted walk still holds, ignoring failures.

    Every walk that carries directories on an explicit stack lays its frames
    out the same way: the first two slots are the level's descriptors (the
    second None for a walk that needs only one), and the last is an `owned`
    flag, True for a level the walk opened for itself and False for the
    caller's fds, which stay open. A frame is pushed before its second
    descriptor is filled in, so that slot may still be None when an error lands
    between the two opens.
    """
    for frame in stack:
        if not frame[-1]:
            continue
        for fd in (frame[1], frame[0]):
            if fd is not None:
                with contextlib.suppress(OSError):
                    os.close(fd)


MAX_OPEN_LEVELS = 64


def _dir_key(fd: int) -> tuple[int, int]:
    """(device, inode) of the directory *fd* refers to."""
    st = os.fstat(fd)
    return (st.st_dev, st.st_ino)


class Levels:
    """The directory levels of one walk, holding a bounded number of fds.

    A walk keeps its frames in the layout close_frames() describes and reads
    only the top of the stack, so every level between the root and the deepest
    few holds a descriptor open for nothing but the moment the walk climbs back
    through it. How deep a tree goes is guest or image content like everything
    else in one, and one fd per level meant an EMFILE partway down a few
    thousand levels, which a container can create in a second, against a soft
    limit of 1024 on Android and most distributions. So past
    MAX_OPEN_LEVELS live levels the shallowest is *parked*: its descriptors are
    closed and its identity kept, and it is reopened when the walk pops back
    down to it. Sixty-four is far past any real tree, so nothing ordinary ever
    parks a level.

    Reopening is `openat(child, "..")`, which the kernel answers from the
    directory's own parent link rather than by resolving a name, so nothing a
    guest plants can redirect it. But a directory it *moves* has a different
    parent, and a walk that followed one would leave the tree it was pointed
    at. Every level is therefore checked against the (device, inode) taken when
    it was parked, and one that does not match raises ESTALE.

    The top two levels are never parked: a walk that abandons a half-pushed
    frame resumes on the one below it, with no descendant left to reopen it
    through.

    Frames are the caller's own lists and are mutated in place, so
    close_frames() still unwinds an interrupted walk: a parked level carries
    None in both descriptor slots and has nothing left to close.
    """

    __slots__ = ("_budget", "_keys", "_low", "stack")

    def __init__(self, stack: list[_Frame], budget: int | None = None) -> None:
        self.stack = stack
        self._budget = MAX_OPEN_LEVELS if budget is None else budget
        self._keys: list[tuple[Any, ...] | None] = [None] * len(stack)
        self._low = 1

    def push(self, frame: _Frame) -> None:
        """Add a level, parking the shallowest ones beyond the budget."""
        self.stack.append(frame)
        self._keys.append(None)
        limit = len(self.stack) - 2
        while len(self.stack) - self._low > self._budget and self._low < limit:
            if not self._park(self._low):
                break
            self._low += 1

    def pop(self) -> _Frame:
        """Remove the top level, reviving the one below it. Returns it.

        The revived descriptors come through the popped level's own, so this
        must be called while it still holds them, before the walk does
        whatever it does with the level on the way out and closes them.
        """
        frame = self.stack.pop()
        self._keys.pop()
        if self.stack:
            keys = self._keys[-1]
            if keys is not None:
                _revive_level(self.stack[-1], keys, frame)
                self._keys[-1] = None
                self._low = len(self.stack) - 1
        return frame

    def truncate(self, depth: int) -> None:
        """Drop the levels from *depth* up, closing what they hold.

        For a walk that abandons a level it had only half opened. The level
        below is live by construction (see the class docstring), so nothing has
        to be revived through the frames being dropped.
        """
        close_frames(self.stack[depth:])
        del self.stack[depth:]
        del self._keys[depth:]

    def _park(self, index: int) -> bool:
        """Close a level's descriptors, keeping what it takes to reopen them.

        Both identities are taken before either descriptor is closed, so a
        level that cannot answer for itself is left as it was rather than half
        parked, which would leave the walk holding one descriptor of a level it
        can no longer reopen.
        """
        frame = self.stack[index]
        keys: list[tuple[int, int] | None] = []
        for slot in (0, 1):
            fd = frame[slot]
            if fd is None:
                keys.append(None)
                continue
            try:
                keys.append(_dir_key(fd))
            except OSError:
                return False
        for slot in (0, 1):
            fd = frame[slot]
            if fd is None:
                continue
            frame[slot] = None
            with contextlib.suppress(OSError):
                os.close(fd)
        self._keys[index] = tuple(keys)
        return True


def _revive_level(frame: _Frame, keys: tuple[Any, ...], child: _Frame) -> None:
    """Reopen a parked level's descriptors through *child*'s."""
    for slot in (0, 1):
        key = keys[slot]
        if key is None:
            continue
        below = child[slot]
        if below is None:
            raise OSError(errno.ESTALE, "the level below was closed before this one")
        up = os.open(os.pardir, _O_RD_DIR | os.O_NOFOLLOW, dir_fd=below)
        try:
            if _dir_key(up) != key:
                raise OSError(errno.ESTALE, "a directory was moved while the walk was inside it")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(up)
            raise
        frame[slot] = up


def count_tree_at(dir_fd: int, *, include_dirs: bool = False, apparent_size: bool = False) -> int:
    """Count the files, symlinks and special entries under dir_fd.

    A cheap first pass so a copy can show progress against a total, the way
    `sync` does. Directories are descended into but not counted: copy_tree_at
    reports files and symlinks. Removal passes include_dirs=True to count
    descendant directories too; the caller counts the root. Unreadable
    directories contribute no descendants, so totals are approximate.
    Apparent size includes the root and only counts entries on its device.

    Frame layout: [fd, None, pending names, owned].
    """
    root = os.fstat(dir_fd) if apparent_size else None
    total = root.st_size if root is not None else 0
    stack: list[_Frame] = [[dir_fd, None, None, False]]
    levels = Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, pending, owned = frame
            if pending is None:
                try:
                    pending = frame[2] = listdir_at(fd)
                except OSError:
                    pending = frame[2] = []
            if not pending:
                try:
                    levels.pop()
                finally:
                    if owned:
                        os.close(fd)
                continue
            name = pending.pop()
            try:
                entry = lstat_at(fd, name)
            except OSError:
                total += int(root is None)
                continue
            if root is not None:
                if entry.st_dev != root.st_dev:
                    continue
                total += entry.st_size
            if not stat.S_ISDIR(entry.st_mode):
                total += int(root is None)
                continue
            try:
                sub = opendir_at(fd, name)
            except OSError:
                total += int(root is None)
                continue
            if root is not None:
                try:
                    unchanged = os.path.samestat(entry, os.fstat(sub))
                except BaseException:
                    os.close(sub)
                    raise
                if not unchanged:
                    os.close(sub)
                    continue
            elif include_dirs:
                total += 1
            levels.push([sub, None, None, True])
    except BaseException:
        close_frames(stack)
        raise
    return total


def copy_tree_at(
    src_dir_fd: int,
    dst_dir_fd: int,
    *,
    rel: str = "",
    merge: bool = False,
    owner: tuple[int, int] | None = None,
    owner_for: Callable[[os.stat_result], tuple[int, int] | None] | None = None,
    attributes: Callable[[int, int], None] | None = None,
    inventory: dict[str, os.stat_result] | None = None,
    on_entry: _OnEntry | None = None,
    on_skip: _OnEntry | None = None,
    on_error: _OnError | None = None,
) -> None:
    """Recursively copy the contents of one directory into another.

    Mirrors shutil.copytree(symlinks=True): symlinks are recreated as symlinks
    and never descended into, and modes and timestamps are preserved. Unlike
    copytree, a device/FIFO/socket is reported to on_skip and left out rather
    than aborting the whole transfer.

    With merge=True an entry the destination already holds is written over
    rather than refused, which is what `cp -a` does and what a second run of the
    same copy needs: a directory already there is descended into instead of
    ending the entry on mkdir's EEXIST, a file is replaced through the
    temp-and-rename path (see copy_file_at), and a symlink is staged and replaced.
    Without merge every create is exclusive, which is what
    a move's cross-device fallback wants: rename(2) would not have overwritten a
    populated directory either.

    *owner* is `--chown`'s resolved pair, applied to every entry written in place
    of the ids the source carries.

    on_entry(rel_path) is called for each file and symlink written.

    on_error(rel_path, exc) is called for an entry that could not be copied,
    which is then stepped over: one unreadable file or directory in a tree must
    not end the transfer, since the point of the command is usually to save what
    *can* be saved. A caller with no on_error still gets the exception.

    The descent is an explicit stack rather than recursion. How deep a tree goes
    is the guest's to decide, and a thousand nested directories would exhaust
    the interpreter's own stack and end the command in a traceback, since
    RecursionError is not an OSError and no caller's net catches it.

    A directory is created writable and sealed on the way back up: mkdir's mode
    is masked by the umask and so cannot preserve the source mode on its own,
    and applying it any earlier would have a source directory that is not
    writable itself (0555 and friends) reject its own contents.

    Frame layout: [src_fd, dst_fd, rel, pending names, src_st, owned]. src_st is
    the source directory's lstat, applied to the destination once that level's
    contents are in; the caller's frame carries None for it and owns its own fds
    (see close_frames).
    """
    root_destination = os.fstat(dst_dir_fd)
    root_source = os.fstat(src_dir_fd)
    if os.path.samestat(root_source, root_destination):
        raise OSError(errno.EINVAL, "source and destination are the same directory")
    if inventory is not None:
        inventory[rel] = root_source
    stack: list[_Frame] = [[src_dir_fd, dst_dir_fd, rel, None, None, False]]
    levels = Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            src_fd, dst_fd, cur, pending, dir_st, owned = frame
            if pending is None:
                try:
                    pending = frame[3] = listdir_at(src_fd)
                except OSError as exc:
                    if on_error is None:
                        raise
                    on_error(cur, exc)
                    pending = frame[3] = []
                pending.reverse()
            if not pending:
                try:
                    levels.pop()
                    if owned:
                        try:
                            copy_metadata(
                                src_fd, dst_fd, dir_st, owner=owner_for(dir_st) if owner_for else owner,
                                strict=True, attributes=attributes,
                            )
                        except OSError as exc:
                            if on_error is None:
                                raise
                            on_error(cur, exc)
                finally:
                    if owned:
                        os.close(dst_fd)
                        os.close(src_fd)
                continue

            name = pending.pop()
            child = f"{cur}/{name}" if cur else name
            depth = len(stack)
            try:
                src_st = lstat_at(src_fd, name)
                mode = src_st.st_mode
                entry_owner = owner_for(src_st) if owner_for else owner
                if inventory is not None:
                    pin = open_entry_at(src_fd, name, same_mount=True)
                    try:
                        if not os.path.samestat(os.fstat(pin), src_st):
                            raise OSError(errno.ESTALE, "source changed during copy", name)
                    finally:
                        os.close(pin)

                if stat.S_ISLNK(mode):
                    copied = copy_symlink_at(
                        src_fd, name, dst_fd, name, src_st, replace=merge, owner=entry_owner, stable=inventory is not None,
                    )
                    if inventory is not None:
                        inventory[child] = copied
                    if on_entry:
                        on_entry(child)
                elif stat.S_ISDIR(mode):
                    if os.path.samestat(src_st, root_destination):
                        raise OSError(errno.EINVAL, "source directory aliases the destination", name)
                    fresh = True
                    try:
                        os.mkdir(name, 0o700, dir_fd=dst_fd)
                    except FileExistsError:
                        if not merge:
                            raise
                        fresh = False
                    sub_src = opendir_at(src_fd, name)
                    levels.push([sub_src, None, child, None, src_st, True])
                    opened = os.fstat(sub_src)
                    if not os.path.samestat(opened, src_st) or (inventory is not None and _mount_id(sub_src) != _mount_id(src_fd)):
                        raise OSError(errno.ESTALE, "source directory changed during copy", name)
                    if inventory is not None:
                        inventory[child] = opened
                    sub_dst = stack[-1][1] = opendir_at(dst_fd, name)
                    destination = os.fstat(sub_dst)
                    if os.path.samestat(opened, destination) or os.path.samestat(root_source, destination):
                        raise OSError(errno.EINVAL, "destination directory aliases the source", name)
                    if not fresh:
                        make_writable(sub_dst)
                elif stat.S_ISREG(mode):
                    copied = copy_file_at(
                        src_fd, name, dst_fd, name, replace=merge, owner=entry_owner, stable=inventory is not None, strict=True,
                        attributes=attributes,
                    )
                    if inventory is not None:
                        inventory[child] = copied
                    if on_entry:
                        on_entry(child)
                elif on_skip:
                    on_skip(child)
            except OSError as exc:
                if on_error is None:
                    raise
                if len(stack) > depth:
                    levels.truncate(depth)
                on_error(child, exc)
    except BaseException:
        close_frames(stack)
        raise


def chown_tree_at(
    dir_fd: int,
    name: str,
    owner: tuple[int, int],
    *,
    expected_root: os.stat_result | None = None,
    on_error: _OnError | None = None,
) -> None:
    """Set ownership on pinned entries without crossing mounts or hardlinks."""
    uid, gid = owner

    def report(rel: str, exc: OSError) -> None:
        if on_error is None:
            raise exc
        on_error(rel, exc)

    def visit(parent: int, leaf: str, rel: str, expected: os.stat_result | None = None) -> int | None:
        try:
            pin = open_entry_at(parent, leaf, same_mount=True)
            try:
                current = os.fstat(pin)
                if expected is not None and not os.path.samestat(expected, current):
                    raise OSError(errno.ESTALE, "moved entry changed", leaf)
                is_dir = stat.S_ISDIR(current.st_mode)
                if not is_dir and current.st_nlink != 1:
                    raise OSError(errno.EMLINK, "refusing to chown a hardlinked entry", leaf)
                try:
                    chown_fd(pin, uid, gid)
                except OSError as exc:
                    if not is_dir:
                        raise
                    report(rel, exc)
                return reopen(pin) if is_dir else None
            finally:
                os.close(pin)
        except OSError as exc:
            report(rel, exc)
            return None

    root_fd = visit(dir_fd, name, "", expected_root)
    if root_fd is None:
        return

    stack: list[_Frame] = [[root_fd, None, "", None, True]]
    levels = Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, cur, pending, owned = frame
            if pending is None:
                try:
                    pending = frame[3] = listdir_at(fd)
                except OSError as exc:
                    report(cur, exc)
                    pending = frame[3] = []
            if not pending:
                try:
                    levels.pop()
                finally:
                    if owned:
                        os.close(fd)
                continue

            child = pending.pop()
            child_rel = f"{cur}/{child}" if cur else child
            sub = visit(fd, child, child_rel)
            if sub is not None:
                levels.push([sub, None, child_rel, None, True])
    finally:
        close_frames(stack)


def _unlink_at(dir_fd: int, name: str, is_dir: bool, force: bool) -> None:
    """Remove *name* under dir_fd, relaxing the containing directory on EPERM.

    Only the *containing* directory's mode governs an unlink; the entry's own is
    irrelevant, so there is nothing to relax on it.
    """
    try:
        if is_dir:
            os.rmdir(name, dir_fd=dir_fd)
        else:
            os.unlink(name, dir_fd=dir_fd)
        return
    except PermissionError:
        if not force:
            raise
    make_writable(dir_fd)
    if is_dir:
        os.rmdir(name, dir_fd=dir_fd)
    else:
        os.unlink(name, dir_fd=dir_fd)


def _opendir_for_removal(dir_fd: int, name: str, st: os.stat_result, force: bool) -> int:
    """Open the directory *name* under dir_fd so its contents can go.

    When the descent is refused and *force* is set, the entry itself is made
    readable through a descriptor, not through its name, see _make_readable_at.
    """
    try:
        return opendir_at(dir_fd, name)
    except PermissionError:
        if not force:
            raise
        _make_readable_at(dir_fd, name, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)
        return opendir_at(dir_fd, name)


def _removal_failed(rel: str, exc: OSError, on_error: _OnError | None) -> None:
    """Report *exc* against *rel*, or re-raise when nobody is listening."""
    if on_error is None:
        raise exc
    on_error(rel, exc)


def _unlink_reporting(
    dir_fd: int,
    name: str,
    rel: str,
    force: bool,
    on_error: _OnError | None,
    on_remove: _OnEntry | None,
    info: os.stat_result,
    on_unlink: Callable[[str, os.stat_result], None] | None,
) -> bool:
    """Unlink one non-directory, reporting through the walk's callbacks."""
    try:
        if on_unlink is not None and not _same_entry_at(dir_fd, name, info):
            raise OSError(errno.ESTALE, "entry changed during removal", name)
        _unlink_at(dir_fd, name, False, force)
    except FileNotFoundError:
        return True
    except OSError as exc:
        _removal_failed(rel, exc, on_error)
        return False
    if on_remove is not None:
        on_remove(rel)
    if on_unlink is not None:
        on_unlink(rel, info)
    return True


def rmtree_at(
    dir_fd: int,
    name: str,
    *,
    force: bool = False,
    same_mount: bool = False,
    check_mount: Callable[[int], None] | None = None,
    on_error: _OnError | None = None,
    on_remove: _OnEntry | None = None,
    on_unlink: Callable[[str, os.stat_result], None] | None = None,
) -> bool:
    """Remove *name* under dir_fd, descending without following symlinks.

    A symlink is unlinked, never traversed, so this cannot reach outside the
    tree it was pointed at. With force=True an unwritable directory is chmod'ed
    and retried, which is what `sync --delete` needs.

    The descent is an explicit stack for the reason copy_tree_at's is: the tree
    is guest content, and one deeper than the interpreter's recursion limit
    would end the command in a traceback rather than a message.

    on_error(rel, exc) is called for an entry that would not go, which is then
    stepped over so the rest of the tree still goes. A caller with no on_error
    still gets the exception, and the walk stops where it stands. on_remove(rel)
    is called for each entry that did go. Both name the entry relative to
    *name*, which is "" for the root itself.

    Returns True when nothing of the tree is left. A directory whose contents did
    not all go is not rmdir'ed: the ENOTEMPTY that would follow says nothing the
    failure below it has not already said.

    on_unlink receives the stat of each successfully unlinked non-directory.
    A caller with its own mount guard can supply check_mount to check each pinned
    entry before unlinking it or descending into it.

    Frame layout: [fd, None, own name, own rel, pending, emptied, owned]. The two
    descriptor slots come first and `owned` last so close_frames() unwinds an
    interrupted walk; `emptied` stays True only while everything below the level
    has gone, and it is what decides whether the level itself may be rmdir'ed.
    The directory a level is removed *from* is the level below it, taken from the
    stack rather than kept in the frame: a parked level has closed its
    descriptors, so a copy of one made on the way down would name a closed fd,
    or, once the number is reused, some other file entirely.
    """
    guarded = same_mount or check_mount is not None

    def checked_pin(parent: int, entry: str) -> int:
        fd = open_entry_at(parent, entry, same_mount=same_mount)
        try:
            if check_mount is not None:
                check_mount(fd)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def checked_stat(parent: int, entry: str) -> os.stat_result:
        if not guarded:
            return lstat_at(parent, entry)
        fd = checked_pin(parent, entry)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)

    def checked_open(parent: int, entry: str, st: os.stat_result) -> int:
        if not guarded:
            return _opendir_for_removal(parent, entry, st, force)
        pin = checked_pin(parent, entry)
        try:
            if not os.path.samestat(os.fstat(pin), st):
                raise OSError(errno.ESTALE, "directory changed during removal", entry)
            try:
                return reopen(pin)
            except PermissionError:
                if not force:
                    raise
                make_writable(pin)
                return reopen(pin)
        finally:
            os.close(pin)

    try:
        st = checked_stat(dir_fd, name)
    except FileNotFoundError:
        return True
    except OSError as exc:
        _removal_failed("", exc, on_error)
        return False

    if not stat.S_ISDIR(st.st_mode):
        return _unlink_reporting(dir_fd, name, "", force, on_error, on_remove, st, on_unlink)

    try:
        root_fd = checked_open(dir_fd, name, st)
    except OSError as exc:
        _removal_failed("", exc, on_error)
        return False

    ok = True
    stack: list[_Frame] = [[root_fd, None, name, "", None, True, True]]
    levels = Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, entry, rel, pending, _, _ = frame
            if pending is None:
                try:
                    pending = listdir_at(fd)
                except OSError as exc:
                    _removal_failed(rel, exc, on_error)
                    pending, frame[5] = [], False
                pending.reverse()
                frame[4] = pending

            if not pending:
                expected_dir = os.fstat(fd) if guarded else None
                try:
                    try:
                        levels.pop()
                    finally:
                        os.close(fd)
                except OSError as exc:
                    _removal_failed(rel, exc, on_error)
                    close_frames(stack)
                    del stack[:]
                    return False
                parent_fd = stack[-1][0] if stack else dir_fd
                if frame[5]:
                    try:
                        if expected_dir is not None and not _same_entry_at(parent_fd, entry, expected_dir):
                            raise OSError(errno.ESTALE, "directory changed during removal", entry)
                        _unlink_at(parent_fd, entry, True, force)
                    except OSError as exc:
                        _removal_failed(rel, exc, on_error)
                        frame[5] = False
                    else:
                        if on_remove is not None:
                            on_remove(rel)
                if not frame[5]:
                    ok = False
                    if stack:
                        stack[-1][5] = False
                continue

            child = pending.pop()
            child_rel = f"{rel}/{child}" if rel else child
            try:
                child_st = checked_stat(fd, child)
            except FileNotFoundError:
                continue
            except OSError as exc:
                _removal_failed(child_rel, exc, on_error)
                frame[5] = False
                continue

            if not stat.S_ISDIR(child_st.st_mode):
                if not _unlink_reporting(fd, child, child_rel, force, on_error, on_remove, child_st, on_unlink):
                    frame[5] = False
                continue

            try:
                sub = checked_open(fd, child, child_st)
            except OSError as exc:
                _removal_failed(child_rel, exc, on_error)
                frame[5] = False
                continue
            levels.push([sub, None, child, child_rel, None, True, True])
    except BaseException:
        close_frames(stack)
        raise

    return ok
