# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Force-stop a container selected by name or by a verified live PID.

A live PID takes precedence over a numeric name. --name selects the named
container explicitly. Recheck the selected process under the lifecycle lock
before stopping the container.
"""

import os
import signal
import sys

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import namespace, session, session_stop
from chroot_distro.helpers.session_registry import active_sessions
from chroot_distro.locking import ContainerLock
from chroot_distro.message import crit_error, log_info
from chroot_distro.names import is_valid_name, require_valid_name
from chroot_distro.paths import container_is_installed, container_rootfs, installed_containers
from chroot_distro.syscalls.process import parse_pid


def _read_stop_signal(container_name: str) -> int:
    from chroot_distro.commands.login.env import read_runtime_manifest

    try:
        _, config = read_runtime_manifest(container_name)
    except (ChrootDistroError, RecursionError):
        return signal.SIGTERM
    value = config.get("StopSignal")
    if not isinstance(value, str):
        return signal.SIGTERM
    if value.isascii() and value.isdecimal() and len(value) <= 3:
        number = int(value)
        if number > 0 and number in signal.valid_signals():
            return number
    return signal.Signals.__members__.get(value, signal.SIGTERM)


def _find_pid(pid: int) -> tuple[str, int, bool] | None:
    for record in active_sessions():
        if record["pid"] == pid:
            return record["container"], record["pid_start"], True
    matches = []
    for name in installed_containers():
        if not is_valid_name(name):
            continue
        holder = namespace.get_live_holder(name, target_rootfs=container_rootfs(name))
        start = session.get_active_chroot_processes(name, holder=holder).get(pid)
        if start is not None:
            matches.append((name, start, False))
    if len(matches) > 1:
        raise ChrootDistroError(f"PID {pid} matches more than one container. Use a container name.")
    return matches[0] if matches else None


def command_kill(args) -> None:
    """Stop the selected container, allowing forceful unmount as a last resort."""
    target = args.container_or_pid
    require_valid_name(target, kind="container name or PID")
    if len(os.fsencode(target)) > dirfd.NAME_MAX:
        raise ChrootDistroError("Container name or PID is too long.")

    pid = None if getattr(args, "name", False) is True else parse_pid(target)
    selection = _find_pid(pid) if pid is not None else None
    name = selection[0] if selection else target
    require_valid_name(name)
    with ContainerLock(name, exclusive=False, command="kill"):
        if not container_is_installed(name):
            if pid is not None and selection is None:
                crit_error(f"No running container found with PID {pid}.")
            else:
                crit_error(f"container '{name}' is not installed.")
            sys.exit(1)

        rootfs = container_rootfs(name)
        with session.lock(name) as state_fd:
            if pid is not None and selection is not None:
                _, start, tracked = selection
                if tracked:
                    live = any(
                        record["pid"] == pid and record["pid_start"] == start
                        for record in active_sessions(name, state_fd=state_fd)
                    )
                else:
                    holder = namespace.get_live_holder(name, state_fd=state_fd, target_rootfs=rootfs)
                    live = session.get_active_chroot_processes(name, holder=holder).get(pid) == start
                if not live:
                    raise ChrootDistroError(f"Session PID {pid} exited or changed before the container could be stopped.")
            session_stop.stop(name, rootfs, state_fd, stop_signal=_read_stop_signal(name), force=True)
    log_info(f"Container '{name}' successfully killed and unmounted.")


__all__ = ("command_kill",)
