# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Stage an ownership conversion while the source rootfs is idle and pinned.

A single persistent selector publishes the new tree. Before its update, a
crash leaves the original selected. Afterwards, either selector value names a
complete tree until the new selector has been synced.
"""

import contextlib
import errno
import os
import re
import stat
import struct
import uuid
from collections.abc import Callable

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers.mount_manager import refuse_rootfs_mounts, rootfs_mount_check
from chroot_distro.ownership import OwnerMap, publish_rootfs, read_owner_map, rootfs_leaf
from chroot_distro.syscalls._libc import get_xattr, link_at, list_xattrs, remove_xattr, set_xattr

_PENDING = "trusted.chroot_distro.rootfs_pending"
_RECORD = re.compile(rb"(rootfs(?:\.[0-9a-f]{32})?) ([0-9]{1,20}) ([0-9]{1,20})")


class RootfsPublicationError(ChrootDistroError):
    """A complete new tree was selected but the selector could not be synced."""


def _owners(source: OwnerMap | None, target: OwnerMap | None, uid: int, gid: int) -> tuple[int, int]:
    guest = source.to_guest(uid, gid) if source is not None else (uid, gid)
    return target.to_host(*guest) if target is not None else guest


def _acl(value: bytes, owner: Callable[[int, int], tuple[int, int]]) -> bytes:
    if len(value) < 4 or value[:4] != b"\x02\0\0\0" or (len(value) - 4) % 8:
        raise OSError(errno.EINVAL, "invalid POSIX ACL")
    result = bytearray(value[:4])
    for tag, permissions, ident in struct.iter_unpack("<HHI", value[4:]):
        translated = ident
        if tag == 2:
            translated = owner(ident, -1)[0]
        elif tag == 8:
            translated = owner(-1, ident)[1]
        result.extend(struct.pack("<HHI", tag, permissions, translated))
    return bytes(result)


def _copy_attributes(
    source: int, target: int, owner: Callable[[int, int], tuple[int, int]], *, leaf: str | None = None,
) -> None:
    for name in list_xattrs(source, leaf=leaf):
        if name == "security.capability" or name.startswith("trusted."):
            raise OSError(errno.ENOTSUP, f"cannot safely translate {name}")
        value = get_xattr(source, name, leaf=leaf)
        if name in ("system.posix_acl_access", "system.posix_acl_default"):
            value = _acl(value, owner)
        try:
            if get_xattr(target, name, leaf=leaf) == value:
                continue
        except OSError as exc:
            if exc.errno != errno.ENODATA:
                raise
        set_xattr(target, name, value, leaf=leaf)


def transfer_attributes(source: OwnerMap | None, target: OwnerMap | None) -> Callable[[int, int], None] | None:
    if source == target:
        return None

    def translate(src_fd: int, dst_fd: int) -> None:
        _copy_attributes(src_fd, dst_fd, lambda uid, gid: _owners(source, target, uid, gid))

    return translate


def _metadata(
    source: int, target: int, info: os.stat_result, owner: Callable[[int, int], tuple[int, int]],
) -> None:
    os.fchown(target, *owner(info.st_uid, info.st_gid))
    os.fchmod(target, stat.S_IMODE(info.st_mode))
    _copy_attributes(source, target, owner)
    os.utime(target, ns=(info.st_atime_ns, info.st_mtime_ns))
    os.fsync(target)
    if dirfd.source_version(os.fstat(source)) != dirfd.source_version(info):
        raise OSError(errno.ESTALE, "source changed during ownership conversion")


def copy_rootfs(source: int, target: int, old: OwnerMap | None, new: OwnerMap | None) -> None:
    """Copy a mount-free rootfs with strict metadata and hardlink preservation."""
    check_mount = rootfs_mount_check(source)

    def owner(uid: int, gid: int) -> tuple[int, int]:
        return _owners(old, new, uid, gid)

    links: dict[tuple[int, int], tuple[tuple[str, ...], int, int]] = {}
    stack: list[list] = [[source, target, (), None, os.fstat(source), False]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            src, dst, parts, names, src_info, owned = frame
            if names is None:
                names = frame[3] = dirfd.listdir_at(src)
            if not names:
                try:
                    _metadata(src, dst, src_info, owner)
                finally:
                    levels.pop()
                    if owned:
                        os.close(dst)
                        os.close(src)
                continue

            leaf = names.pop()
            with contextlib.ExitStack() as pins:
                fd = dirfd.open_entry_at(src, leaf)
                pins.callback(os.close, fd)
                check_mount(fd)
                info = os.fstat(fd)
                if stat.S_ISDIR(info.st_mode):
                    os.mkdir(leaf, 0o700, dir_fd=dst)
                    child = dirfd.reopen(fd)
                    try:
                        dest = dirfd.opendir_at(dst, leaf)
                    except OSError:
                        os.close(child)
                        raise
                    levels.push([child, dest, (*parts, leaf), None, info, True])
                elif stat.S_ISLNK(info.st_mode):
                    if info.st_nlink != 1:
                        raise OSError(errno.ENOTSUP, "hardlinked symlink during ownership conversion", leaf)
                    os.symlink(os.readlink("", dir_fd=fd), leaf, dir_fd=dst)
                    dirfd.copy_link_metadata(dst, leaf, info, owner=owner(info.st_uid, info.st_gid), strict=True)
                    _copy_attributes(src, dst, owner, leaf=leaf)
                elif stat.S_ISREG(info.st_mode):
                    key = (info.st_dev, info.st_ino)
                    if key in links:
                        previous, total, seen = links[key]
                        parent = dirfd.descend_at(target, previous[:-1])
                        pins.callback(os.close, parent)
                        link_at(parent, previous[-1], dst, leaf)
                        links[key] = previous, total, seen + 1
                    else:
                        opened, actual = dirfd.open_regular_at(src, leaf, os.O_RDONLY)
                        pins.callback(os.close, opened)
                        if dirfd.source_version(actual) != dirfd.source_version(info):
                            raise OSError(errno.ESTALE, "source changed during ownership conversion", leaf)
                        dest_file, _ = dirfd.open_new_at(dst, leaf, 0o600)
                        pins.callback(os.close, dest_file)
                        dirfd.copy_data(opened, dest_file, actual)
                        _metadata(opened, dest_file, actual, owner)
                        if info.st_nlink > 1:
                            links[key] = (*parts, leaf), info.st_nlink, 1
                elif info.st_nlink == 1 and (stat.S_ISFIFO(info.st_mode) or stat.S_ISCHR(info.st_mode) or stat.S_ISBLK(info.st_mode)):
                    if stat.S_ISFIFO(info.st_mode):
                        os.mkfifo(leaf, 0o600, dir_fd=dst)
                    else:
                        os.mknod(leaf, stat.S_IFMT(info.st_mode) | 0o600, info.st_rdev, dir_fd=dst)
                    dirfd.copy_link_metadata(dst, leaf, info, owner=owner(info.st_uid, info.st_gid), strict=True)
                    os.chmod(leaf, stat.S_IMODE(info.st_mode), dir_fd=dst)
                    _copy_attributes(src, dst, owner, leaf=leaf)
                else:
                    raise OSError(errno.ENOTSUP, "unsupported entry during ownership conversion", leaf)
                if dirfd.source_version(dirfd.lstat_at(src, leaf)) != dirfd.source_version(info):
                    raise OSError(errno.ESTALE, "source changed during ownership conversion", leaf)
        if any(expected != seen for _, expected, seen in links.values()):
            raise OSError(errno.EXDEV, "source has hardlinks outside the root filesystem")
        refuse_rootfs_mounts(source)
    except BaseException:
        dirfd.close_frames(stack)
        raise


def recover_rootfs(directory: int) -> None:
    """Retire the unselected generation after an interrupted conversion."""
    try:
        raw = get_xattr(directory, _PENDING)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return
        raise
    entries = raw.split(b"\n")
    if len(entries) != 2:
        raise RootfsPublicationError("Invalid rootfs conversion record.")
    old, staged = (_RECORD.fullmatch(entry) for entry in entries)
    if old is None or staged is None or old[1] == staged[1]:
        raise RootfsPublicationError("Invalid rootfs conversion record.")
    selected = rootfs_leaf(directory)
    if selected == os.fsdecode(staged[1]):
        inactive = old
    elif selected == os.fsdecode(old[1]):
        inactive = staged
    else:
        raise RootfsPublicationError("Rootfs conversion record does not name the active generation.")

    os.fsync(directory)
    leaf = os.fsdecode(inactive[1])
    try:
        fd = dirfd.opendir_at(directory, leaf)
    except FileNotFoundError:
        pass
    else:
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != (int(inactive[2]), int(inactive[3])):
                raise RootfsPublicationError("The inactive rootfs generation was replaced.")
            dirfd.rmtree_at(directory, leaf, force=True, check_mount=rootfs_mount_check(fd))
        finally:
            os.close(fd)
    remove_xattr(directory, _PENDING)
    os.fsync(directory)


def switch_rootfs(
    directory: int, new_map: OwnerMap | None, *, validate: Callable[[str], None] | None = None,
) -> str:
    """Publish a completed replacement and retire the old generation after sync."""
    parent = os.fstat(directory)
    if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
        raise PermissionError("unsafe parent directory for rootfs conversion")
    recover_rootfs(directory)
    current = rootfs_leaf(directory)
    old = dirfd.opendir_at(directory, current)
    leaf = "rootfs." + uuid.uuid4().hex
    journaled = False
    try:
        identity = os.fstat(old)
        old_map = read_owner_map(old)
        if old_map == new_map:
            return current
        os.mkdir(leaf, 0o700, dir_fd=directory)
        try:
            staged = dirfd.opendir_at(directory, leaf)
            try:
                replacement = os.fstat(staged)
                record = f"{current} {identity.st_dev} {identity.st_ino}\n{leaf} {replacement.st_dev} {replacement.st_ino}"
                set_xattr(directory, _PENDING, record.encode("ascii"))
                journaled = True
                os.fsync(directory)
                copy_rootfs(old, staged, old_map, new_map)
                if validate is not None:
                    validate(os.readlink(f"/proc/self/fd/{staged}"))
                    refuse_rootfs_mounts(staged)
                if rootfs_leaf(directory) != current or not os.path.samestat(identity, dirfd.lstat_at(directory, current)):
                    raise OSError(errno.ESTALE, "rootfs changed during ownership conversion")
                if not os.path.samestat(replacement, dirfd.lstat_at(directory, leaf)):
                    raise OSError(errno.ESTALE, "staged rootfs was replaced during ownership conversion")
                os.fsync(directory)
                publish_rootfs(directory, leaf, replacement, new_map)
                try:
                    os.fsync(directory)
                except OSError as exc:
                    raise RootfsPublicationError(f"Could not sync the rootfs generation: {exc}") from exc
            finally:
                os.close(staged)
        finally:
            if not journaled:
                with contextlib.suppress(OSError):
                    dirfd.rmtree_at(directory, leaf, force=True)
        with contextlib.suppress(OSError, ChrootDistroError):
            recover_rootfs(directory)
        return leaf
    except BaseException as exc:
        if journaled and not isinstance(exc, RootfsPublicationError):
            with contextlib.suppress(OSError, ChrootDistroError):
                recover_rootfs(directory)
        raise
    finally:
        os.close(old)
