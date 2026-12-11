# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Write PAX archives from pinned trees for backup and rootfs export.

Each entry is pinned before inspecting its type or opening its data. The walk
keeps a bounded number of directory descriptors and refuses observed changes.
Hardlinks in a tree refer to the first regular entry for their inode.
"""

import errno
import os
import stat
import sys
from collections.abc import Callable
from typing import BinaryIO

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro import dirfd
from chroot_distro.ownership import OwnerMap
from chroot_distro.syscalls.mount import fd_path


class _CountingReader:
    def __init__(self, source: BinaryIO, on_read: Callable[[int], None], arcname: str) -> None:
        self.source = source
        self.on_read = on_read
        self.arcname = arcname

    def read(self, size: int = -1) -> bytes:
        try:
            data = self.source.read(size)
        except OSError as exc:
            raise OSError(exc.errno or errno.EIO, f"cannot read archive source: {exc}", self.arcname) from exc
        if data:
            self.on_read(len(data))
        return data


def _check_version(expected: os.stat_result, actual: os.stat_result, arcname: str) -> None:
    if dirfd.source_version(expected) != dirfd.source_version(actual):
        raise OSError(errno.ESTALE, "archive source changed", arcname)


def add_entry(
    tf: tarfile.TarFile,
    fd: int,
    st: os.stat_result,
    arcname: str,
    *,
    on_read: Callable[[int], None],
    output: os.stat_result | None,
    linkname: str = "",
    owner_map: OwnerMap | None = None,
) -> bool:
    """Add a pinned directory, symlink, regular file or hardlink."""
    if output is not None and os.path.samestat(st, output):
        raise OSError(errno.EINVAL, "archive output is inside the source", arcname)

    info = tarfile.TarInfo(arcname)
    info.mode = stat.S_IMODE(st.st_mode)
    info.uid, info.gid = owner_map.to_guest(st.st_uid, st.st_gid) if owner_map else (st.st_uid, st.st_gid)
    info.mtime = st.st_mtime
    if stat.S_ISDIR(st.st_mode):
        info.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(st.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink("", dir_fd=fd)
    elif not stat.S_ISREG(st.st_mode):
        return False
    elif linkname:
        info.type = tarfile.LNKTYPE
        info.linkname = linkname
    else:
        info.size = st.st_size
        try:
            source = open(fd_path(fd), "rb")  # noqa: SIM115
        except OSError as exc:
            raise OSError(exc.errno or errno.EIO, f"cannot open archive source: {exc}", arcname) from exc
        with source:
            _check_version(st, os.fstat(source.fileno()), arcname)
            tf.addfile(info, _CountingReader(source, on_read, arcname))
            _check_version(st, os.fstat(source.fileno()), arcname)
        tf.getmembers().clear()
        return True

    tf.addfile(info)
    tf.getmembers().clear()
    return True


def write_tree(
    tf: tarfile.TarFile,
    root_fd: int,
    arcroot: str,
    *,
    on_read: Callable[[int], None],
    output: os.stat_result | None,
    on_entry: Callable[[str], None] | None = None,
    check_mount: Callable[[int], None] | None = None,
    owner_map: OwnerMap | None = None,
) -> None:
    """Write a tree without following guest symlinks or reopening guest paths."""
    root_st = os.fstat(root_fd)
    links: dict[tuple[int, int], tuple[str, os.stat_result]] = {}
    parts = [arcroot] if arcroot else []
    walk_fd = dirfd.reopen(root_fd)
    stack: list[dirfd._Frame] = [[walk_fd, None, "", root_st, None, True]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            parent, _, leaf, parent_st, pending, _ = frame
            if pending is None:
                arcname = "/".join(parts)
                pending = dirfd.listdir_at(parent)
                pending.reverse()
                frame[4] = pending
                add_entry(tf, parent, parent_st, arcname, on_read=on_read, output=output, owner_map=owner_map)
                if on_entry is not None:
                    on_entry(arcname)
            if not pending:
                _check_version(parent_st, os.fstat(parent), "/".join(parts))
                try:
                    levels.pop()
                    if stack:
                        _check_version(parent_st, dirfd.lstat_at(stack[-1][0], leaf), "/".join(parts))
                        parts.pop()
                finally:
                    os.close(parent)
                continue

            name = pending.pop()
            arcname = "/".join((*parts, name))
            fd = dirfd.open_entry_at(parent, name)
            try:
                if check_mount is not None:
                    check_mount(fd)
                st = os.fstat(fd)
                if stat.S_ISDIR(st.st_mode):
                    sub = dirfd.reopen(fd)
                    levels.push([sub, None, name, st, None, True])
                    parts.append(name)
                    continue

                key = (st.st_dev, st.st_ino)
                linkname = ""
                if stat.S_ISREG(st.st_mode) and st.st_nlink > 1:
                    linkname, original = links.setdefault(key, (arcname, st))
                    _check_version(original, st, arcname)
                    if linkname == arcname:
                        linkname = ""
                if add_entry(tf, fd, st, arcname, on_read=on_read, output=output, linkname=linkname, owner_map=owner_map):
                    _check_version(st, dirfd.lstat_at(parent, name), arcname)
                    if on_entry is not None:
                        on_entry(arcname)
            finally:
                os.close(fd)
    finally:
        dirfd.close_frames(stack)
