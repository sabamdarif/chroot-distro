# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Serialize per-container mount setup and stop with host-owned state.

The protected lock is keyed by store and container name. The yielded data
directory pin is still used to find an older authenticated namespace holder.
Saved mount options belong to one boot, storage identity and mount generation.
Only a live reservation in that generation permits another session to adopt
them. A pending cleanup record survives interrupted mount or stop operations.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import signal
import time
from collections.abc import Iterator
from dataclasses import dataclass

from chroot_distro import dirfd, paths
from chroot_distro.atomic import atomic_write
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import holder_state
from chroot_distro.helpers.session_registry import (
    active_sessions,
    matches_process,
    mount_state_name,
    retire_sessions,
    storage_identity,
)
from chroot_distro.names import require_valid_name
from chroot_distro.syscalls.process import open_process, parse_pid, send_signal, start_ticks

_MOUNT_OPTIONS_LIMIT = 1024 * 1024
_BOOL_KEYS = ("shared_display", "shared_tmp", "shared_home", "use_namespaces", "isolated", "minimal", "host_dev")
_TOKEN = re.compile(r"[0-9a-f]{32}")
_GONE = (FileNotFoundError, ProcessLookupError)


@dataclass(frozen=True)
class MountState:
    generation: str
    holder: str | None
    options: dict[str, object] | None
    pending: bool = False
    retain_detached: bool = False


@contextlib.contextmanager
def lock(name: str) -> Iterator[int]:
    """Acquire the protected lifecycle lock and pin the legacy data directory."""
    require_valid_name(name)
    with contextlib.ExitStack() as stack:
        try:
            lock_fd = holder_state.open_lock(paths.RUNTIME_DIR, "lifecycle", name)
            stack.callback(os.close, lock_fd)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            stack.callback(fcntl.flock, lock_fd, fcntl.LOCK_UN)
            state_fd = paths.open_container_data_dir(name, create=True)
            stack.callback(os.close, state_fd)
        except OSError as exc:
            raise ChrootDistroError(f"Cannot access session state for '{name}': {exc}") from exc
        yield state_fd


@contextlib.contextmanager
def _root_identity(name: str) -> Iterator[os.stat_result]:
    fd = paths.open_container_rootfs(name)
    try:
        info = os.fstat(fd)
        if os.path.samestat(info, os.stat("/")):
            raise OSError(errno.EINVAL, "container root is the host root")
        yield info
    finally:
        os.close(fd)


def get_active_chroot_pids(name: str, *, holder=None) -> list[int]:
    """Return host PIDs whose proc root matches the pinned container root."""
    return list(get_active_chroot_processes(name, holder=holder))


def get_active_chroot_processes(name: str, *, holder=None) -> dict[int, int]:
    """Return each matching PID with its start time."""
    try:
        with _root_identity(name) as root:
            return _chroot_processes(root, holder)
    except FileNotFoundError as exc:
        if exc.filename in ("/proc", "self/stat"):
            raise ChrootDistroError(f"Cannot inspect procfs for '{name}': {exc}") from exc
        return {}
    except OSError as exc:
        raise ChrootDistroError(f"Cannot inspect processes for '{name}': {exc}") from exc


def _chroot_processes(root: os.stat_result, holder) -> dict[int, int]:
    proc_fd = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    result = {}
    try:
        os.stat("self/stat", dir_fd=proc_fd)
        for entry in os.listdir(proc_fd):
            pid = parse_pid(entry)
            if pid is None or pid == os.getpid():
                continue
            try:
                fd = open_process(pid, proc_fd=proc_fd)
                try:
                    if not os.path.samestat(root, os.stat("root", dir_fd=fd)):
                        continue
                    start = start_ticks(fd)
                finally:
                    os.close(fd)
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            if holder is not None and holder.record is not None and pid == holder.pid and start == holder.record.start:
                continue
            result[pid] = start
        return result
    finally:
        os.close(proc_fd)


def _signal_chroot_process(root: os.stat_result, pid: int, start: int, signum: int, *, tracked: bool) -> None:
    try:
        fd = open_process(pid)
        try:
            if start_ticks(fd) == start and (tracked or os.path.samestat(root, os.stat("root", dir_fd=fd))):
                send_signal(fd, signum)
        finally:
            os.close(fd)
    except _GONE:
        return


def reap_chroot_processes(
    name: str, holder, stop_signal: int, grace: float, kill_wait: float, *, state_fd: int,
) -> list[int]:
    """Stop only verified members and return the PIDs still rooted here."""
    try:
        with _root_identity(name) as root:
            registered = {record["pid"]: record["pid_start"] for record in active_sessions(name, state_fd=state_fd)}

            def remaining() -> dict[int, int]:
                return _chroot_processes(root, holder) | {
                    pid: start for pid, start in registered.items() if matches_process(pid, start)
                }

            pids = remaining()
            for signum, delay in ((stop_signal, grace), (signal.SIGKILL, kill_wait)):
                if not pids:
                    break
                for pid, start in pids.items():
                    _signal_chroot_process(root, pid, start, signum, tracked=registered.get(pid) == start)
                deadline = time.monotonic() + delay
                while (pids := remaining()) and time.monotonic() < deadline:
                    time.sleep(0.05)
            return list(pids)
    except OSError as exc:
        raise ChrootDistroError(f"Cannot stop processes in container '{name}': {exc}") from exc


def load_mount_state(name: str, state_fd: int) -> MountState | None:
    try:
        with holder_state.authority() as fd:
            record_fd, info = dirfd.open_regular_at(fd, mount_state_name(name), os.O_RDONLY)
            with os.fdopen(record_fd, "rb") as stream:
                if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                    raise ValueError("unsafe mount options record")
                raw = stream.read(_MOUNT_OPTIONS_LIMIT + 1)
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        raise ChrootDistroError(f"Cannot read saved mount options for '{name}': {exc}") from exc
    try:
        if len(raw) > _MOUNT_OPTIONS_LIMIT:
            raise ValueError("oversized record")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("invalid mount options record")
        if data.get("boot") != holder_state.boot_id():
            return None
        if data.get("storage") != storage_identity(name, state_fd):
            raise ValueError("container storage changed")
        generation, holder, options, pending = (data[key] for key in ("generation", "holder", "options", "pending"))
        retain_detached = data.get("retain_detached", False)
        if not isinstance(generation, str) or not _TOKEN.fullmatch(generation):
            raise ValueError("invalid mount generation")
        if holder is not None and (not isinstance(holder, str) or not _TOKEN.fullmatch(holder)):
            raise ValueError("invalid holder generation")
        if type(pending) is not bool or type(retain_detached) is not bool or (options is None and not pending):
            raise ValueError("invalid cleanup state")
        if options is not None and not _valid_options(options):
            raise ValueError("invalid saved mount options")
        return MountState(generation, holder, options, pending, retain_detached)
    except (KeyError, OSError, ValueError, RecursionError) as exc:
        raise ChrootDistroError(f"Cannot verify saved mount options for '{name}': {exc}") from exc


def _valid_options(options: object) -> bool:
    if not isinstance(options, dict) or not all(type(options.get(key)) is bool for key in _BOOL_KEYS):
        return False
    binds, env = options.get("custom_binds"), options.get("custom_env")
    return (
        isinstance(binds, list) and all(isinstance(bind, str) and "\0" not in bind for bind in binds)
        and isinstance(env, dict)
        and all(isinstance(key, str) and isinstance(value, str) and "\0" not in key + value for key, value in env.items())
    )


def save_mount_state(name: str, state_fd: int, state: MountState) -> None:
    try:
        raw = json.dumps({
            "boot": holder_state.boot_id(),
            "storage": storage_identity(name, state_fd),
            "generation": state.generation,
            "holder": state.holder,
            "pending": state.pending,
            "retain_detached": state.retain_detached,
            "options": state.options,
        })
        if len(raw) > _MOUNT_OPTIONS_LIMIT:
            raise ValueError("oversized record")
        with holder_state.authority(create=True) as fd, atomic_write(mount_state_name(name), dir_fd=fd) as stream:
            stream.write(raw)
    except (OSError, ValueError) as exc:
        raise ChrootDistroError(f"Cannot save mount options for '{name}': {exc}") from exc


def live_sessions(name: str, state_fd: int, state: MountState | None) -> list[dict]:
    records = active_sessions(name, state_fd=state_fd, prune=True, include_exiting=True)
    if records and (state is None or any(record["generation"] != state.generation for record in records)):
        raise ChrootDistroError(f"Session and mount state disagree for '{name}'. Unmount it before starting another session.")
    return records


def has_active_session(container: str) -> bool:
    """Check for a guest or a foreground launcher still completing exit."""
    return bool(active_sessions(container, include_exiting=True))


def reset(name: str, *, state_fd: int | None = None) -> None:
    """Retire the generation after verifying cleanup."""
    if state_fd is None:
        with lock(name) as fd:
            reset(name, state_fd=fd)
        return
    retire_sessions(name)
    with contextlib.suppress(FileNotFoundError), holder_state.authority() as fd:
        os.unlink(mount_state_name(name), dir_fd=fd)
