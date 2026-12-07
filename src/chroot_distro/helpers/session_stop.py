# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Stop guests and finish mount cleanup under the container lifecycle lock.

Keep pending state and refuse forceful retries when mount propagation cannot
be isolated, since a forced unmount can remove shared host submounts too.
"""

from __future__ import annotations

import signal
import uuid
from dataclasses import replace

from chroot_distro.constants import IS_TERMUX
from chroot_distro.exceptions import ChrootDistroError, MountError, MountPropagationError
from chroot_distro.helpers import mount_manager, namespace, session


def mark_pending(name: str, state_fd: int, state: session.MountState | None) -> None:
    pending = replace(state, pending=True) if state is not None else session.MountState(
        uuid.uuid4().hex, None, None, pending=True,
    )
    session.save_mount_state(name, state_fd, pending)


def _unmount(rootfs: str, holder: namespace.NamespaceHolder | None, *, force: bool) -> None:
    try:
        mount_manager.unmount_all(rootfs, holder=holder)
    except MountPropagationError:
        raise
    except MountError:
        pass
    remaining = mount_manager.get_active_mounts(rootfs, holder=holder)
    if remaining and force:
        for target in remaining:
            try:
                mount_manager.safe_unmount(target, holder=holder, rootfs=rootfs, force=True)
            except MountPropagationError:
                raise
            except (OSError, MountError):
                pass
        remaining = mount_manager.get_active_mounts(rootfs, holder=holder)
    if remaining:
        raise MountError(f"Active mounts remain under {rootfs}: {remaining}")


def finish_mount_cleanup(
    name: str,
    rootfs: str,
    state_fd: int,
    holder: namespace.NamespaceHolder | None,
    *,
    force: bool = False,
    across_namespaces: bool = False,
) -> None:
    """Keep the holder and saved state until all relevant mounts are gone."""
    if holder is not None:
        _unmount(rootfs, holder, force=force)
    if IS_TERMUX and across_namespaces:
        mount_manager.deep_clean_container_mounts(name)
    _unmount(rootfs, None, force=force)
    remaining = mount_manager.get_active_mounts(rootfs, include_root=True)
    if remaining:
        raise MountError(f"Active mounts remain at or under {rootfs}: {remaining}")
    if holder is not None:
        namespace.release_holder(name, holder, state_fd=state_fd)
    else:
        namespace.clear_isolation_mode(name, state_fd=state_fd)
    session.reset(name, state_fd=state_fd)


def stop(
    name: str, rootfs: str, state_fd: int, *, stop_signal: int = signal.SIGTERM, force: bool = False,
) -> None:
    holder = namespace.get_live_holder(name, state_fd=state_fd, target_rootfs=rootfs)
    mark_pending(name, state_fd, session.load_mount_state(name, state_fd))
    survivors = session.reap_chroot_processes(
        name, holder, stop_signal, 1.0 if force else 2.0, 2.0 if force else 1.0, state_fd=state_fd,
    )
    if survivors:
        raise ChrootDistroError(f"Processes {survivors} in container '{name}' survived SIGKILL.")
    finish_mount_cleanup(name, rootfs, state_fd, holder, force=force, across_namespaces=True)


def cleanup_idle(name: str, rootfs: str) -> None:
    """Retire an idle generation while the caller holds the exclusive container lock."""
    with session.lock(name) as state_fd:
        state = session.load_mount_state(name, state_fd)
        holder = namespace.get_live_holder(name, state_fd=state_fd, target_rootfs=rootfs)
        if state is not None or holder is not None:
            mark_pending(name, state_fd, state)
            finish_mount_cleanup(name, rootfs, state_fd, holder, across_namespaces=True)
