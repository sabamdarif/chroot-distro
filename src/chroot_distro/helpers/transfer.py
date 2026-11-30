# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Validate and remove the source of a published cross-device move.

The inventory comes from the copy's open source descriptors. Quarantine keeps
the original pathname out of the deletion walk. Recovery uses a no-replace
rename, with the retained quarantine path reported if restoration fails.
"""

import errno
import os
import stat
from collections import defaultdict
from typing import Any

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.message import quote_path
from chroot_distro.paths import PinnedPath
from chroot_distro.syscalls._libc import rename_noreplace_at


def _changed(name: str) -> OSError:
    return OSError(errno.ESTALE, "source changed during cross-device move", name)


def _verified_entry(
    parent: int, name: str, expected: os.stat_result, *, renamed: bool = False
) -> tuple[int, os.stat_result]:
    fd = dirfd.open_entry_at(parent, name, same_mount=True)
    try:
        current = os.fstat(fd)
        version = dirfd.source_version(current)
        original = dirfd.source_version(expected)
        if (version[:-1] if renamed else version) != (original[:-1] if renamed else original):
            raise _changed(name)
        return fd, current
    except BaseException:
        os.close(fd)
        raise


def _check_tree(
    parent: int, name: str, inventory: dict[str, os.stat_result], *, remove: bool = False
) -> None:
    """Compare direct membership and versions with the copy's inventory."""
    children: dict[str, set[str]] = defaultdict(set)
    for rel in inventory:
        if rel:
            head, _, leaf = rel.rpartition("/")
            children[head].add(leaf)

    link_versions: dict[tuple[int, int], os.stat_result] = {}

    def visit(dir_fd: int, leaf: str, rel: str) -> int | None:
        original = inventory[rel]
        key = (original.st_dev, original.st_ino)
        pin, opened = _verified_entry(dir_fd, leaf, link_versions.get(key, original))
        try:
            if stat.S_ISDIR(opened.st_mode):
                return dirfd.reopen(pin)
            if remove:
                if not os.path.samestat(dirfd.lstat_at(dir_fd, leaf), opened):
                    raise _changed(leaf)
                os.unlink(leaf, dir_fd=dir_fd)
                if opened.st_nlink > 1:
                    updated = os.fstat(pin)
                    if updated.st_nlink != opened.st_nlink - 1 or updated.st_mtime_ns != opened.st_mtime_ns:
                        raise _changed(leaf)
                    link_versions[key] = updated
            return None
        finally:
            os.close(pin)

    root = visit(parent, name, "")
    if root is None:
        return
    stack: list[list[Any]] = [[root, None, "", name, None, True]]
    levels = dirfd.Levels(stack)
    try:
        while stack:
            frame = stack[-1]
            fd, _, rel, leaf, pending, _ = frame
            if pending is None:
                pending = frame[4] = dirfd.listdir_at(fd)
                if set(pending) != children.get(rel, set()):
                    raise _changed(leaf)
                if remove and not os.access(os.curdir, os.W_OK | os.X_OK, dir_fd=fd):
                    dirfd.make_writable(fd)
            if pending:
                child = pending.pop()
                child_rel = f"{rel}/{child}" if rel else child
                sub = visit(fd, child, child_rel)
                if sub is not None:
                    levels.push([sub, None, child_rel, child, None, True])
                continue

            try:
                levels.pop()
                if remove:
                    container = stack[-1][0] if stack else parent
                    if not os.path.samestat(os.fstat(fd), dirfd.lstat_at(container, leaf)):
                        raise _changed(leaf)
                    os.rmdir(leaf, dir_fd=container)
            finally:
                os.close(fd)
    finally:
        dirfd.close_frames(stack)


def discard_moved_source(src: PinnedPath, inventory: dict[str, os.stat_result]) -> None:
    """Remove the verified copy source or leave changed data recoverable."""
    _check_tree(src.dir_fd, src.leaf, inventory)
    with dirfd.scratch_dir_at(src.dir_fd) as (quarantine, qfd):
        os.replace(src.leaf, "source", src_dir_fd=src.dir_fd, dst_dir_fd=qfd)
        try:
            pin, inventory[""] = _verified_entry(qfd, "source", inventory[""], renamed=True)
            os.close(pin)
            _check_tree(qfd, "source", inventory)
            _check_tree(qfd, "source", inventory, remove=True)
        except BaseException:
            try:
                rename_noreplace_at(qfd, "source", src.dir_fd, src.leaf)
            except OSError as exc:
                path = os.path.join(os.path.dirname(str(src)), quarantine, "source")
                raise ChrootDistroError(
                    f"move source remains at '{quote_path(path)}'. Restoration failed ({quote_path(str(exc))})."
                ) from exc
            raise
