# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Stop sessions and unmount under a shared container lock and lifecycle lock."""

import sys

from chroot_distro.helpers import session, session_stop
from chroot_distro.locking import ContainerLock
from chroot_distro.message import crit_error, log_info
from chroot_distro.names import require_valid_name
from chroot_distro.paths import container_is_installed, container_rootfs


def command_unmount(args) -> None:
    """Stop guest processes with SIGTERM and unmount after they exit."""
    name = args.container_name
    require_valid_name(name)
    with ContainerLock(name, exclusive=False, command="unmount"):
        if not container_is_installed(name):
            crit_error(f"container '{name}' is not installed.")
            sys.exit(1)
        with session.lock(name) as state_fd:
            session_stop.stop(name, container_rootfs(name), state_fd)
    log_info(f"Container '{name}' successfully unmounted.")
