# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro remove`: stop the container, unmount it, delete both its trees.

Remove `containers/<name>/` and the per-container runtime state under
`data/<name>/`, then unlink that name's legacy lock and holder hint. The
protected host lock stays held through cleanup and its inode is never removed.

Sessions end the way `unmount` ends them, SIGTERM and then SIGKILL after a grace
period, and a container with a process or a mount still standing afterwards is
refused rather than deleted from under it.

Deletion and progress counting use bounded descriptor walks. Runtime data goes
first so its failure leaves the container available. Before deleting container
contents, publish an incomplete marker and keep it until payload cleanup
finishes. A retry can remove a marked directory even if its rootfs is gone.
"""

import contextlib
import os
import sys
from collections.abc import Callable

import chroot_distro.helpers.mount_manager as mount_manager
import chroot_distro.helpers.session as session
from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import session_stop
from chroot_distro.helpers.install_state import write_incomplete_marker
from chroot_distro.locking import ContainerLock, remove_legacy_container_locks
from chroot_distro.message import crit_error, log_error, log_info, quote_path
from chroot_distro.names import require_valid_name
from chroot_distro.paths import (
    container_data_dir,
    container_dir,
    container_incomplete_marker,
    container_rootfs,
    open_containers_dir,
    open_legacy_locks_dir,
    open_runtime_data_dir,
)


def _remove_path(
    path: str, on_remove=None, *, dir_fd: int | None = None, check_mount: Callable[[int], None] | None = None
) -> bool:
    """Remove one entry beneath a retained parent, reporting display paths."""
    parent, name = os.path.split(os.path.normpath(path))
    try:
        with contextlib.ExitStack() as pins:
            if dir_fd is None:
                dir_fd = dirfd.opendir(parent or os.curdir)
                pins.callback(os.close, dir_fd)

            def _removed(rel: str) -> None:
                if on_remove is not None:
                    on_remove(os.path.join(path, rel) if rel else path)

            return dirfd.rmtree_at(
                dir_fd, name, force=True, check_mount=check_mount, on_remove=_removed, on_error=lambda _rel, _exc: None
            )
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _count_files(path: str, *, dir_fd: int | None = None) -> int:
    """Count a tree including directories, without following links."""
    parent, name = os.path.split(os.path.normpath(path))
    try:
        with contextlib.ExitStack() as pins:
            if dir_fd is None:
                dir_fd = dirfd.opendir(parent or os.curdir)
                pins.callback(os.close, dir_fd)
            fd = dirfd.opendir_at(dir_fd, name)
            pins.callback(os.close, fd)
            return 1 + dirfd.count_tree_at(fd, include_dirs=True)
    except OSError:
        return 1


def command_remove(args) -> None:
    """Delete one or more installed containers."""
    # Internal callers pass a single string; the CLI parser produces a list.
    names = args.container_name if isinstance(args.container_name, list) else [args.container_name]
    verbose = getattr(args, "verbose", False)
    for name in names:
        _remove_one(name, verbose)


def _remove_one(container_name: str, verbose: bool) -> None:
    """Delete an installed container's directory tree after stopping running sessions and unmounting."""
    require_valid_name(container_name)

    rootfs_dir = container_rootfs(container_name)
    rootfs_leaf = os.path.basename(rootfs_dir)
    marker = os.path.basename(container_incomplete_marker(container_name))

    with ContainerLock(container_name, exclusive=True, command="remove"), contextlib.ExitStack() as pins:
        try:
            containers_fd = open_containers_dir()
            pins.callback(os.close, containers_fd)
            container_fd = dirfd.opendir_at(containers_fd, container_name)
            pins.callback(os.close, container_fd)
            try:
                rootfs_fd = dirfd.opendir_at(container_fd, rootfs_leaf)
                pins.callback(os.close, rootfs_fd)
            except FileNotFoundError:
                rootfs_fd = None
                dirfd.lstat_at(container_fd, marker)
        except FileNotFoundError:
            crit_error(f"container '{container_name}' is not installed.")
            sys.exit(1)
        except OSError as exc:
            raise ChrootDistroError(f"Cannot open storage for container '{container_name}': {exc}") from exc

        if rootfs_fd is not None:
            with session.lock(container_name) as state_fd:
                try:
                    session_stop.stop(container_name, rootfs_dir, state_fd)
                except (ChrootDistroError, OSError) as exc:
                    raise ChrootDistroError(
                        f"Cannot remove '{container_name}': {exc} "
                        "Exit its sessions or use 'kill', then retry removal."
                    ) from exc
            if not os.path.samestat(os.fstat(rootfs_fd), dirfd.lstat_at(container_fd, rootfs_leaf)):
                raise ChrootDistroError(f"Rootfs changed during removal of '{container_name}'.")
        elif session.has_active_session(container_name):
            raise ChrootDistroError(f"Container '{container_name}' still has an active session.")
        check_container_mount = mount_manager.rootfs_mount_check(container_fd)

        legacy_fd = None
        try:
            legacy_fd = open_legacy_locks_dir()
            pins.callback(os.close, legacy_fd)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ChrootDistroError(f"Cannot access legacy locks for '{container_name}': {exc}") from exc

        check_runtime_mount = None
        try:
            data_fd = open_runtime_data_dir()
            pins.callback(os.close, data_fd)
            with contextlib.suppress(FileNotFoundError):
                entry_fd = dirfd.open_entry_at(data_fd, container_name)
                pins.callback(os.close, entry_fd)
                check_runtime_mount = mount_manager.rootfs_mount_check(entry_fd)
        except FileNotFoundError:
            data_fd = None
        except OSError as exc:
            raise ChrootDistroError(f"Cannot open runtime data for container '{container_name}': {exc}") from exc
        log_info(f"Removing container '{container_name}'...")

        from chroot_distro.progress import clear_bar, draw_count_bar, progress_active

        show_progress = progress_active() and not verbose
        total_files = 0
        container_path = container_dir(container_name)
        data_path = container_data_dir(container_name)
        if show_progress:
            total_files = _count_files(container_path, dir_fd=containers_fd)
            if data_fd is not None and dirfd.exists_at(data_fd, container_name):
                total_files += _count_files(data_path, dir_fd=data_fd)

        removed_count = 0

        on_remove: Callable[[str], None] | None = None
        if verbose or show_progress:

            def _on_remove(path: str) -> None:
                nonlocal removed_count
                removed_count += 1
                if verbose:
                    log_info(f"Removed: '{quote_path(path)}'")
                elif show_progress:
                    draw_count_bar(removed_count, total_files, label="Removing", unit="files")

            on_remove = _on_remove

        try:
            if data_fd is not None and not _remove_path(
                data_path, on_remove, dir_fd=data_fd, check_mount=check_runtime_mount
            ):
                log_error("Failed to remove runtime data. The container was kept; retry removal.")
                sys.exit(1)
            had_marker = dirfd.exists_at(container_fd, marker)
            if not had_marker:
                write_incomplete_marker(marker, dir_fd=container_fd)
            remaining = False
            for child in dirfd.listdir_at(container_fd):
                if child != marker and not _remove_path(
                    os.path.join(container_path, child), on_remove, dir_fd=container_fd, check_mount=check_container_mount
                ):
                    remaining = True
            if remaining or not _remove_path(
                os.path.join(container_path, marker),
                on_remove if had_marker else None,
                dir_fd=container_fd,
                check_mount=check_container_mount,
            ):
                log_error(f"Could not finish removing '{container_name}'. Retry removal to clear its remaining files.")
                sys.exit(1)
            try:
                if not os.path.samestat(os.fstat(container_fd), dirfd.lstat_at(containers_fd, container_name)):
                    raise ChrootDistroError(f"Container directory changed during removal of '{container_name}'.")
                os.rmdir(container_name, dir_fd=containers_fd)
            except BaseException:
                with contextlib.suppress(OSError):
                    write_incomplete_marker(marker, dir_fd=container_fd)
                raise
            if on_remove is not None:
                on_remove(container_path)
            if legacy_fd is not None:
                try:
                    remove_legacy_container_locks(container_name, directory=legacy_fd)
                except OSError as exc:
                    raise ChrootDistroError(
                        f"Container '{container_name}' was removed, but legacy lock cleanup failed: {exc}"
                    ) from exc
        finally:
            if show_progress:
                clear_bar()

    log_info("Finished removing the container.")
