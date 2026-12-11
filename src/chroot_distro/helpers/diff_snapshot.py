# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Fingerprint the entries compared by diff.

Live scans prune mounts visible in this namespace before reading them and check
each pinned entry before use. Entry version checks detect changes during reads.
The filesystem can change between entries in a scan.
"""

import errno
import hashlib
import os
import select
import stat
from collections.abc import Callable

from chroot_distro import dirfd
from chroot_distro.helpers.mount_manager import _rootfs_mount
from chroot_distro.ownership import OwnerMap, read_owner_map, rootfs_leaf
from chroot_distro.syscalls.mount import MountInfo, fd_path, read_mountinfo

Fingerprint = tuple[str, int, int, int] | tuple[str, str, int, int] | tuple[str, int, str, int, int, int]
Snapshot = dict[str, Fingerprint]

_EXCLUDED_TOP = frozenset({"dev", "proc", "sys", "run", "tmp"})
_RETRY_ERRORS = {errno.ESTALE, errno.ENOENT, errno.ENOTDIR}


def excluded_path(path: str, mounts: set[str]) -> bool:
    if path.split("/", 1)[0] in _EXCLUDED_TOP:
        return True
    while mounts and path:
        if path in mounts:
            return True
        path = path.rpartition("/")[0]
    return False


def _check_version(fd: int, version: tuple[int, ...], rel: str) -> None:
    if dirfd.source_version(os.fstat(fd)) != version:
        raise OSError(errno.ESTALE, "filesystem entry changed during scan", rel)


def _file_hash(fd: int, size: int, rel: str) -> str:
    hasher = hashlib.sha256()
    remaining = size + 1
    with open(fd_path(fd), "rb") as stream:
        while remaining and (chunk := stream.read(min(128 * 1024, remaining))):
            hasher.update(chunk)
            remaining -= len(chunk)
    if remaining != 1:
        raise OSError(errno.ESTALE, "file size changed during scan", rel)
    return hasher.hexdigest()


def snapshot_tree(
    root_fd: int,
    *,
    exclude: Callable[[str], bool] | None = None,
    check_entry: Callable[[int, str, os.stat_result], None] | None = None,
    owner_map: OwnerMap | None = None,
) -> Snapshot:
    """Read content, permissions, ownership and link targets from one pinned tree."""
    state: Snapshot = {}
    root_version = dirfd.source_version(os.fstat(root_fd))
    stack: list[dirfd._Frame] = [[dirfd.reopen(root_fd), None, None, ("", root_version), True]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, names, (prefix, version), _ = frame
            if names is None:
                names = frame[2] = dirfd.listdir_at(fd)
            if not names:
                _check_version(fd, version, prefix)
                try:
                    levels.pop()
                finally:
                    os.close(fd)
                continue

            name = names.pop()
            rel = prefix + name
            if exclude is not None and exclude(rel):
                continue
            pin = dirfd.open_entry_at(fd, name)
            try:
                st = os.fstat(pin)
                if check_entry is not None:
                    check_entry(pin, rel, st)
                entry_version = dirfd.source_version(st)
                mode = stat.S_IMODE(st.st_mode)
                uid, gid = owner_map.to_guest(st.st_uid, st.st_gid) if owner_map else (st.st_uid, st.st_gid)
                if stat.S_ISDIR(st.st_mode):
                    state[rel] = ("dir", mode, uid, gid)
                    sub = dirfd.reopen(pin)
                    levels.push([sub, None, None, (rel + "/", entry_version), True])
                    continue
                if stat.S_ISREG(st.st_mode):
                    state[rel] = ("file", st.st_size, _file_hash(pin, st.st_size, rel), mode, uid, gid)
                elif stat.S_ISLNK(st.st_mode):
                    state[rel] = ("symlink", os.readlink("", dir_fd=pin), uid, gid)
                _check_version(pin, entry_version, rel)
            finally:
                os.close(pin)
    finally:
        dirfd.close_frames(stack)
    return state


def _mounts_below(table: dict[int, MountInfo], root: str) -> dict[int, MountInfo]:
    return {key: entry for key, entry in table.items() if entry.target.startswith(root + "/")}


def _check_mount_events(watcher: select.poll) -> None:
    if watcher.poll(0):
        raise OSError(errno.ESTALE, "mounts changed during scan")


def _snapshot_live(directory: int, name: str) -> tuple[Snapshot, set[str]]:
    with open("/proc/self/mountinfo", "rb") as events:
        watcher = select.poll()
        watcher.register(events, select.POLLPRI)
        root_fd = dirfd.opendir_at(directory, name)
        try:
            root = os.readlink(fd_path(root_fd))
            table = read_mountinfo()
            mounted_root = _rootfs_mount(root, require_self_bind=True, mounts=table)
            mounts = _mounts_below(table, root)
            excluded = {entry.target[len(root) + 1:] for entry in mounts.values()}
            root_stat = os.fstat(root_fd)
            try:
                root_mount = dirfd._mount_id(root_fd)
            except OSError as exc:
                if exc.errno != errno.ENOTSUP:
                    raise
                root_mount = None
                _check_mount_events(watcher)
                if os.fstat(directory).st_dev != root_stat.st_dev:
                    raise OSError(errno.EXDEV, "container rootfs is on an unexpected mount") from exc
            else:
                parent_mount = dirfd._mount_id(directory)
                expected_mount = mounted_root.mount_id if mounted_root is not None else parent_mount
                if root_mount != expected_mount or (mounted_root is not None and mounted_root.parent_id != parent_mount):
                    raise OSError(errno.ESTALE, "container rootfs mount changed during scan")

            def check_entry(entry_fd: int, rel: str, st: os.stat_result) -> None:
                if root_mount is not None:
                    if dirfd._mount_id(entry_fd) != root_mount:
                        raise OSError(errno.ESTALE, "entry mount changed during scan", rel)
                    return
                # Old Android lacks fdinfo mount IDs. A rename can move a mount target without a poll event.
                entry_path = fd_path(entry_fd)
                expected = root + "/" + rel
                if (
                    st.st_dev != root_stat.st_dev
                    or os.readlink(entry_path) != expected
                    or any(entry.target == expected for entry in read_mountinfo().values())
                    or os.readlink(entry_path) != expected
                ):
                    raise OSError(errno.ESTALE, "entry path or mount changed during scan", rel)
                _check_mount_events(watcher)

            state = snapshot_tree(
                root_fd, exclude=lambda rel: excluded_path(rel, excluded), check_entry=check_entry,
                owner_map=read_owner_map(root_fd),
            )
            if root_mount is None:
                _check_mount_events(watcher)
            current = read_mountinfo()
            if (
                os.readlink(fd_path(root_fd)) != root
                or not os.path.samestat(root_stat, dirfd.lstat_at(directory, name))
                or _rootfs_mount(root, require_self_bind=True, mounts=current) != mounted_root
                or _mounts_below(current, root) != mounts
            ):
                raise OSError(errno.ESTALE, "container storage or mounts changed during scan")
            return state, excluded
        finally:
            os.close(root_fd)


def snapshot_live(directory: int, name: str | None = None) -> tuple[Snapshot, set[str]]:
    """Compare the host-visible tree, retrying once when a change interrupts the scan."""
    name = name if name is not None else rootfs_leaf(directory)
    try:
        return _snapshot_live(directory, name)
    except OSError as exc:
        if exc.errno not in _RETRY_ERRORS:
            raise
    return _snapshot_live(directory, name)
