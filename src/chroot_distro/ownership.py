# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Translate guest ownership and identify the published rootfs generation.

The generation and map share one trusted attribute on the pinned rootfs
parent, outside the guest. Publishing the attribute selects a complete tree.
"""

import errno
import os
import re
import stat
import sys
from dataclasses import dataclass

from chroot_distro import dirfd
from chroot_distro.syscalls._libc import get_xattr, set_xattr

ID_COUNT = 65536
MAX_BASE = (1 << 32) - 1 - ID_COUNT
DEFAULT_ROOTFS = "rootfs"
_GENERATION = re.compile(rb"(rootfs\.[0-9a-f]{32}) ([0-9]{1,20}) ([0-9]{1,20}) ([0-9]{1,10}) ([0-9]{1,10})")
_ROOT_ATTR = "trusted.chroot_distro.rootfs"


@dataclass(frozen=True)
class OwnerMap:
    uid: int
    gid: int

    def __post_init__(self) -> None:
        if not all(0 < base <= MAX_BASE for base in (self.uid, self.gid)):
            raise OSError(errno.EINVAL, "invalid subordinate ID base")

    def to_guest(self, uid: int, gid: int) -> tuple[int, int]:
        guest = (uid - self.uid if uid != -1 else -1, gid - self.gid if gid != -1 else -1)
        if any(value < 0 or value >= ID_COUNT for value, stored in zip(guest, (uid, gid), strict=True) if stored != -1):
            raise OSError(errno.EOVERFLOW, f"stored owner {uid}:{gid} is outside the subordinate ranges")
        return guest

    def to_host(self, uid: int, gid: int) -> tuple[int, int]:
        if any(value < -1 or value >= ID_COUNT for value in (uid, gid)):
            raise OSError(errno.EOVERFLOW, f"guest owner {uid}:{gid} is outside the subordinate ranges")
        return (self.uid + uid if uid != -1 else -1, self.gid + gid if gid != -1 else -1)

    def proc_maps(self) -> tuple[str, str]:
        return f"0 {self.uid} {ID_COUNT}\n", f"0 {self.gid} {ID_COUNT}\n"


def _read_attr(fd: int, key: str) -> bytes:
    if sys.platform not in ("linux", "android"):
        return b""
    try:
        return get_xattr(fd, key)
    except OSError as exc:
        if exc.errno not in (errno.ENODATA, errno.ENOTSUP):
            raise
        return b""


def _generation(directory: int) -> tuple[str, os.stat_result | None, OwnerMap | None]:
    raw = _read_attr(directory, _ROOT_ATTR)
    if not raw:
        return DEFAULT_ROOTFS, None, None
    match = _GENERATION.fullmatch(raw)
    if match is None:
        raise OSError(errno.EINVAL, "invalid rootfs generation")
    leaf = os.fsdecode(match[1])
    current = dirfd.lstat_at(directory, leaf)
    if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (int(match[2]), int(match[3])):
        raise OSError(errno.ESTALE, "rootfs generation was replaced", leaf)
    uid, gid = int(match[4]), int(match[5])
    return leaf, current, OwnerMap(uid, gid) if uid or gid else None


def rootfs_leaf(directory: int) -> str:
    return _generation(directory)[0]


def publish_rootfs(directory: int, leaf: str, current: os.stat_result, mapping: OwnerMap | None) -> None:
    uid, gid = (mapping.uid, mapping.gid) if mapping is not None else (0, 0)
    set_xattr(directory, _ROOT_ATTR, f"{leaf} {current.st_dev} {current.st_ino} {uid} {gid}".encode("ascii"))


def read_owner_map(rootfs: int) -> OwnerMap | None:
    parent = dirfd.opendir_at(rootfs, "..")
    try:
        _, current, mapping = _generation(parent)
        if current is not None and os.path.samestat(current, os.fstat(rootfs)):
            return mapping
        return None
    finally:
        os.close(parent)


def transfer_owner(
    info: os.stat_result, source: OwnerMap | None, target: OwnerMap | None,
) -> tuple[int, int] | None:
    if source == target:
        return None
    ids = (info.st_uid, info.st_gid)
    if source is not None:
        ids = source.to_guest(*ids)
    return target.to_host(*ids) if target is not None else ids
