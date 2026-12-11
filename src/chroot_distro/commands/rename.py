# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Rename an idle container and its per-container runtime data.

Both names stay locked in sorted order throughout. The two trees can live on
different mounts. Move runtime data first, then the container, and roll back
the first move if the second fails. Each rename uses pinned parents and
requires the destination to be absent.
"""

import contextlib
import errno
import os

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import mount_manager, session, session_stop
from chroot_distro.locking import ContainerLock
from chroot_distro.message import log_info
from chroot_distro.names import require_valid_name
from chroot_distro.paths import (
    container_data_dir,
    container_incomplete_marker,
    container_rootfs,
    open_containers_dir,
    open_runtime_data_dir,
)
from chroot_distro.syscalls._libc import rename_noreplace_at


def _require_absent(parent: int, name: str, description: str) -> None:
    try:
        dirfd.lstat_at(parent, name)
    except FileNotFoundError:
        return
    raise ChrootDistroError(f"{description} '{name}' already exists.")


def _matches(parent: int, name: str, fd: int) -> bool:
    try:
        return os.path.samestat(dirfd.lstat_at(parent, name), os.fstat(fd))
    except FileNotFoundError:
        return False


def _move(parent: int, old: str, new: str, source_fd: int) -> None:
    if not _matches(parent, old, source_fd):
        raise OSError(errno.ESTALE, "rename source changed", old)
    rename_noreplace_at(parent, old, parent, new)


def _runtime_parent(pins: contextlib.ExitStack) -> int | None:
    try:
        fd = open_runtime_data_dir()
    except FileNotFoundError:
        return None
    pins.callback(os.close, fd)
    return fd


def command_rename(args) -> None:
    """Rename a container and retain its run log under the new name."""
    orig, new = args.orig_name, args.new_name
    require_valid_name(orig)
    require_valid_name(new)
    if orig == new:
        raise ChrootDistroError("Original and new names must differ.")

    first, second = sorted((orig, new))
    with (
        ContainerLock(first, exclusive=True, command="rename"),
        ContainerLock(second, exclusive=True, command="rename"),
        contextlib.ExitStack() as pins,
    ):
        try:
            containers = open_containers_dir()
            pins.callback(os.close, containers)
            source = dirfd.opendir_at(containers, orig)
            pins.callback(os.close, source)
            rootfs = container_rootfs(orig, dir_fd=source)
            rootfs_fd = dirfd.opendir_at(source, os.path.basename(rootfs))
            pins.callback(os.close, rootfs_fd)
        except FileNotFoundError:
            raise ChrootDistroError(f"Container '{orig}' is not installed.") from None
        with contextlib.suppress(FileNotFoundError):
            dirfd.lstat_at(source, os.path.basename(container_incomplete_marker(orig)))
            raise ChrootDistroError(f"Container '{orig}' has an incomplete install.")

        _require_absent(containers, new, "Container")
        runtime = _runtime_parent(pins)
        if runtime is not None:
            _require_absent(runtime, new, "Runtime data for container")

        active_pids = session.get_active_chroot_pids(orig)
        if active_pids or session.has_active_session(orig):
            raise ChrootDistroError(f"Cannot rename container '{orig}'. It has active sessions (PIDs: {active_pids}).")

        try:
            # A same-name probe leaves the tree intact and checks filesystem support before teardown.
            with contextlib.suppress(FileExistsError):
                _move(containers, orig, orig, source)
            session_stop.cleanup_idle(orig, rootfs)
            if not _matches(source, os.path.basename(rootfs), rootfs_fd):
                raise OSError(errno.ESTALE, "rootfs changed during mount cleanup")
            mount_manager.refuse_rootfs_mounts(source)

            current_runtime = _runtime_parent(pins)
            if runtime is not None and (
                current_runtime is None or not os.path.samestat(os.fstat(runtime), os.fstat(current_runtime))
            ):
                raise OSError(errno.ESTALE, "runtime data parent changed during mount cleanup")
            runtime = current_runtime
            data = None
            if runtime is not None:
                _require_absent(runtime, new, "Runtime data for container")
                with contextlib.suppress(FileNotFoundError):
                    data = dirfd.opendir_at(runtime, orig)
                    pins.callback(os.close, data)
                    mount_manager.refuse_rootfs_mounts(data)

            log_info(f"Renaming '{orig}' to '{new}'...")
            try:
                if runtime is not None and data is not None:
                    _move(runtime, orig, new, data)
                    os.fsync(runtime)
                    if not _matches(runtime, new, data):
                        raise ChrootDistroError(f"Runtime data changed during rename to '{new}'.")
                _move(containers, orig, new, source)
            except BaseException:
                if (
                    runtime is not None and data is not None
                    and _matches(runtime, new, data) and not _matches(containers, new, source)
                ):
                    try:
                        _move(runtime, new, orig, data)
                        os.fsync(runtime)
                    except OSError as rollback:
                        raise ChrootDistroError(
                            f"Cannot finish renaming '{orig}' to '{new}'. Runtime data may remain at "
                            f"'{container_data_dir(new)}'. Rollback failed: {rollback}"
                        ) from rollback
                raise
            if not _matches(containers, new, source):
                raise ChrootDistroError(f"Container storage changed after renaming '{orig}' to '{new}'.")
            try:
                os.fsync(containers)
            except OSError as exc:
                raise ChrootDistroError(f"Renamed container to '{new}'. Could not sync its directory: {exc}") from exc
        except OSError as exc:
            if exc.errno in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
                raise ChrootDistroError("Rename requires kernel and filesystem support for rename without replacement.") from exc
            raise ChrootDistroError(f"Failed to rename container '{orig}' to '{new}': {exc}") from exc

    log_info("Finished renaming the container.")
