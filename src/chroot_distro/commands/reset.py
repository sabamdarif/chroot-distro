# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro reset`: clear the rootfs and install the same image again.

Reset requires a registry reference in `manifest.json`. Validate it and the
architecture before clearing the rootfs, then call the registry install path
under the existing container name and lock.

Check sessions and mounts under an exclusive `ContainerLock`. The installer
marks the pinned rootfs incomplete before clearing it and retains the old
manifest until it can publish the replacement. A failed reset can be retried
using the saved registry reference.
"""

import contextlib
import os
import sys

import chroot_distro.helpers.mount_manager as mount_manager
import chroot_distro.helpers.session as session
from chroot_distro import dirfd
from chroot_distro.arch import get_device_cpu_arch, normalize_arch
from chroot_distro.commands.install import _run_install
from chroot_distro.helpers import session_stop
from chroot_distro.helpers.docker import InvalidReferenceError, parse_reference
from chroot_distro.helpers.shifted_rootfs import switch_rootfs
from chroot_distro.locking import ContainerLock
from chroot_distro.message import crit_error, escape_controls
from chroot_distro.names import require_valid_name
from chroot_distro.ownership import read_owner_map
from chroot_distro.paths import (
    container_incomplete_marker,
    container_rootfs,
    open_container_dir,
    read_container_manifest,
)


def command_reset(args) -> None:
    """Wipe the rootfs and reinstall from the saved registry reference."""
    container_name = args.container_name

    require_valid_name(container_name)

    with ContainerLock(container_name, exclusive=True, command="reset"), contextlib.ExitStack() as pins:
        rootfs_dir = container_rootfs(container_name)
        try:
            container_fd = open_container_dir(container_name)
            pins.callback(os.close, container_fd)
            try:
                rootfs_fd = dirfd.opendir_at(container_fd, os.path.basename(rootfs_dir))
                pins.callback(os.close, rootfs_fd)
            except FileNotFoundError:
                rootfs_fd = None
                dirfd.lstat_at(container_fd, os.path.basename(container_incomplete_marker(container_name)))
        except FileNotFoundError:
            crit_error(f"container '{container_name}' is not installed.")
            sys.exit(1)

        try:
            manifest_data = read_container_manifest(container_name, dir_fd=container_fd)
        except (OSError, ValueError, RecursionError):
            manifest_data = {}
        raw_ref = manifest_data.get("image_ref")
        image_ref = raw_ref if isinstance(raw_ref, str) else ""
        try:
            parse_reference(image_ref)
        except InvalidReferenceError:
            crit_error(f"container '{container_name}' has no valid registry reference for reset.")
            sys.exit(1)
        arch = manifest_data.get("arch")
        dist_arch: str | None
        if arch is None or arch == "":
            dist_arch = get_device_cpu_arch()
        else:
            dist_arch = normalize_arch(arch) if isinstance(arch, str) else None
            if dist_arch is None:
                crit_error(f"container '{container_name}' has an invalid architecture for reset.")
                sys.exit(1)

        active_pids = session.get_active_chroot_pids(container_name)
        if active_pids or session.has_active_session(container_name):
            crit_error(f"Cannot reset container '{container_name}': It has active sessions (PIDs: {active_pids}).")
            sys.exit(1)

        try:
            if rootfs_fd is not None:
                session_stop.cleanup_idle(container_name, rootfs_dir)
            mount_manager.ensure_no_mounts(rootfs_dir)
            if rootfs_fd is not None:
                checked_fd = dirfd.opendir_at(container_fd, os.path.basename(rootfs_dir))
                pins.callback(os.close, checked_fd)
                if not os.path.samestat(os.fstat(rootfs_fd), os.fstat(checked_fd)):
                    raise OSError("rootfs changed during mount cleanup")
                mount_manager.refuse_rootfs_mounts(checked_fd)
                rootfs_fd = checked_fd
                if read_owner_map(checked_fd) is not None:
                    rootfs_fd = dirfd.opendir_at(container_fd, switch_rootfs(container_fd, None))
                    pins.callback(os.close, rootfs_fd)
        except Exception as exc:
            crit_error(f"Failed mount safety check: {escape_controls(str(exc))}")
            sys.exit(1)

        _run_install(
            container_name, image_ref, None, None, dist_arch, insecure=getattr(args, "insecure", False),
            reset_from=(container_fd, rootfs_fd),
        )
