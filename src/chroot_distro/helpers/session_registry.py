# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Host-owned live session records for ps, kill and mount coordination.

A record names the runtime directory, installed rootfs, boot and guest
start ticks. A foreground CLI can keep the reservation while reaping its
guest's descendants. Random filenames let a reader skip dead
records without risking deletion of a later process's reservation.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import time
import uuid
from collections.abc import Iterator

from chroot_distro import dirfd, paths
from chroot_distro.atomic import atomic_write
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers import holder_state
from chroot_distro.names import is_valid_name
from chroot_distro.syscalls.process import PID_LIMIT, open_process, start_ticks

_RECORD_LIMIT = 1024 * 1024
_GONE = (FileNotFoundError, ProcessLookupError)


def _store_prefix() -> str:
    return "session-" + hashlib.sha256(holder_state.storage_key(paths.RUNTIME_DIR)).hexdigest() + "-"


def _prefix(container: str) -> str:
    return _store_prefix() + hashlib.sha256(container.encode("ascii")).hexdigest() + "-"


def mount_state_name(container: str) -> str:
    return _prefix(container) + "mounts"


def storage_identity(container: str, state_fd: int) -> list[int]:
    root_fd = paths.open_container_rootfs(container)
    try:
        return [*holder_state.file_id(os.fstat(state_fd)), *holder_state.file_id(os.fstat(root_fd))]
    finally:
        os.close(root_fd)


class SessionHandle:
    """The token of one reservation made under the lifecycle lock."""

    def __init__(self, filename: str, generation: str) -> None:
        self.filename = filename
        self.generation = generation

    def close(self) -> None:
        with contextlib.suppress(FileNotFoundError), holder_state.authority() as fd:
            os.unlink(self.filename, dir_fd=fd)


def register_session(
    *,
    container: str,
    state_fd: int,
    generation: str,
    kind: str,
    command_argv: list[str],
    user: str,
    isolated: bool = False,
    minimal: bool = False,
    detached: bool = False,
    pid: int,
) -> SessionHandle:
    """Publish one reservation. A detached PID must still be at its startup gate."""
    start = _process_start(pid)
    owner = None if detached else [os.getpid(), _process_start(os.getpid())]
    record = {
        "pid": pid,
        "pid_start": start,
        "owner": owner,
        "boot": holder_state.boot_id(),
        "storage": storage_identity(container, state_fd),
        "generation": generation,
        "container": container,
        "kind": kind,
        "command": list(command_argv),
        "user": user,
        "start_time": time.time(),
        "isolated": isolated,
        "minimal": minimal,
        "detached": detached,
    }
    payload = json.dumps(record, ensure_ascii=True) + "\n"
    if len(payload) > _RECORD_LIMIT:
        raise ChrootDistroError(f"Session record for PID {pid} exceeds the size limit.")
    filename = _prefix(container) + uuid.uuid4().hex + ".json"
    try:
        with (
            holder_state.authority(create=True) as fd,
            atomic_write(filename, dir_fd=fd, replace=False) as stream,
        ):
            stream.write(payload)
    except OSError as exc:
        raise ChrootDistroError(f"Cannot reserve the mounts for container '{container}': {exc}") from exc
    return SessionHandle(filename, generation)


def _process_start(pid: int) -> int:
    proc_fd = open_process(pid)
    try:
        return start_ticks(proc_fd)
    finally:
        os.close(proc_fd)


def _records(
    fd: int,
    container: str | None = None,
) -> Iterator[tuple[str, dict]]:
    prefix = _store_prefix() if container is None else _prefix(container)
    for filename in dirfd.listdir_at(fd):
        if not filename.startswith(prefix) or not filename.endswith(".json"):
            continue
        try:
            record_fd, info = dirfd.open_regular_at(fd, filename, os.O_RDONLY)
        except FileNotFoundError:
            continue
        with os.fdopen(record_fd, "rb") as stream:
            if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                raise ValueError("unsafe session record")
            payload = stream.read(_RECORD_LIMIT + 1)
        if len(payload) > _RECORD_LIMIT:
            raise ValueError("session record exceeds the size limit")
        data = json.loads(payload)
        if not _valid(data) or not filename.startswith(_prefix(data["container"])):
            raise ValueError("invalid session record")
        yield filename, data


def _valid(data: object) -> bool:
    return (
        isinstance(data, dict)
        and isinstance(data.get("container"), str)
        and is_valid_name(data["container"])
        and type(data.get("pid")) is int and 1 < data["pid"] < PID_LIMIT
        and type(data.get("pid_start")) is int and data["pid_start"] >= 0
        and (
            (data.get("detached") is True and data.get("owner") is None)
            or (data.get("detached") is False and _valid_owner(data.get("owner")))
        )
        and isinstance(data.get("boot"), str)
        and isinstance(data.get("generation"), str)
        and isinstance(data.get("storage"), list) and len(data["storage"]) == 4
        and all(type(value) is int and value >= 0 for value in data["storage"])
        and data.get("kind") in ("login", "run")
        and isinstance(data.get("command"), list) and all(isinstance(arg, str) for arg in data["command"])
        and isinstance(data.get("user"), str)
        and type(data.get("start_time")) is float and math.isfinite(data["start_time"])
        and all(type(data.get(key)) is bool for key in ("isolated", "minimal", "detached"))
    )


def _valid_owner(owner: object) -> bool:
    return (
        isinstance(owner, list) and len(owner) == 2
        and type(owner[0]) is int and 1 < owner[0] < PID_LIMIT
        and type(owner[1]) is int and owner[1] >= 0
    )


def matches_process(pid: int, start: int) -> bool:
    try:
        return _process_start(pid) == start
    except _GONE:
        return False


def active_sessions(
    container: str | None = None, *, state_fd: int | None = None, prune: bool = False, include_exiting: bool = False,
) -> list[dict]:
    """Return authenticated, live records. Prune only during a container transaction."""
    if prune and (state_fd is None or container is None):
        raise ValueError("pruning requires a container transaction")
    with contextlib.ExitStack() as stack:
        try:
            fd = stack.enter_context(holder_state.authority())
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise ChrootDistroError(f"Cannot open session reservations: {exc}") from exc
        sessions = []
        try:
            boot = holder_state.boot_id()
            for filename, record in _records(fd, container):
                live = record["boot"] == boot and matches_process(record["pid"], record["pid_start"])
                owner = record["owner"]
                exiting = not live and owner is not None and record["boot"] == boot and matches_process(*owner)
                if live or (include_exiting and exiting):
                    name = record["container"]
                    if state_fd is None:
                        try:
                            data_fd = paths.open_container_data_dir(name)
                        except FileNotFoundError:
                            continue
                        try:
                            identity = storage_identity(name, data_fd)
                        finally:
                            os.close(data_fd)
                    else:
                        identity = storage_identity(name, state_fd)
                    if record["storage"] != identity:
                        raise ValueError(f"storage changed for container '{name}'")
                    sessions.append(record)
                elif prune and not exiting:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(filename, dir_fd=fd)
        except (OSError, ValueError, RecursionError) as exc:
            raise ChrootDistroError(f"Cannot verify session reservations: {exc}") from exc
    return sorted(sessions, key=lambda record: (record["start_time"], record["pid"]))


def retire_sessions(container: str) -> None:
    with contextlib.suppress(FileNotFoundError), holder_state.authority() as fd:
        for filename, _ in _records(fd, container):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(filename, dir_fd=fd)


def containers_with_active_pids() -> dict[str, list[int]]:
    """Find real chroots that remain after a session or older launcher has exited."""
    from chroot_distro.helpers.namespace import get_live_holder
    from chroot_distro.helpers.session import get_active_chroot_pids

    result = {}
    for name in paths.installed_containers():
        if not is_valid_name(name):
            continue
        holder = get_live_holder(name)
        pids = get_active_chroot_pids(name, holder=holder)
        if pids:
            result[name] = pids
    return result
