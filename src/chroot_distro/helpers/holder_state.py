# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Authoritative holder records and process references.

The Linux /run and Android /mnt anchors sit outside automatic guest binds.
A record belongs to one pinned runtime directory and one boot. Its FIFO
lets the holder exit on kernels that lack descriptor-based signals.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass

from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.constants import IS_TERMUX, PROGRAM_NAME
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.syscalls._constants import CLONE_NEWNS, NS_FILE_MAP
from chroot_distro.syscalls.process import open_process, send_signal, start_ticks

__all__ = (
    "HolderRecord", "authority", "boot_id", "file_id", "load", "namespace_ids", "open_lock",
    "open_process", "publish", "record_name", "refuse_shared_authority", "start_ticks", "stop",
    "storage_key", "transaction", "verify",
)

_ID = re.compile(r"[0-9a-f]{32}")
_LIMIT = 4096


def authority_path() -> str:
    return os.path.join("/mnt" if IS_TERMUX else "/run", PROGRAM_NAME)


@contextlib.contextmanager
def authority(*, create: bool = False) -> Iterator[int]:
    """Open the protected host directory without following path aliases."""
    anchor, name = os.path.split(authority_path())
    with contextlib.ExitStack() as stack:
        root = dirfd.opendir("/")
        stack.callback(os.close, root)
        parent = dirfd.opendir_at(root, anchor.removeprefix("/"))
        stack.callback(os.close, parent)
        try:
            fd = dirfd.opendir_at(parent, name)
        except FileNotFoundError:
            if not create:
                raise
            _check_directory(root, private=False)
            _check_directory(parent, private=False)
            with contextlib.suppress(FileExistsError):
                os.mkdir(name, mode=0o700, dir_fd=parent)
            fd = dirfd.opendir_at(parent, name)
        stack.callback(os.close, fd)
        _check_directory(root, private=False)
        _check_directory(parent, private=False)
        _check_directory(fd, private=True)
        yield fd


def refuse_shared_authority(source: str) -> None:
    source = os.path.realpath(source)
    protected = authority_path()
    if os.path.commonpath((source, protected)) in (source, protected):
        raise ChrootDistroError(f"Cannot share the protected holder directory via '{source}'.")


def _check_directory(fd: int, *, private: bool) -> None:
    info = os.fstat(fd)
    mode = stat.S_IMODE(info.st_mode)
    if info.st_uid != 0 or (mode != 0o700 if private else mode & 0o022):
        raise PermissionError(errno.EPERM, "unsafe namespace authority directory", authority_path())


@contextlib.contextmanager
def transaction(state_fd: int) -> Iterator[None]:
    """Serialize holder mutations on the pinned inode using a fresh open."""
    fd = dirfd.reopen(state_fd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def file_id(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def storage_key(store: str) -> bytes:
    return os.fsencode(os.path.realpath(store))


def open_lock(scope: str, name: str = "", *, create: bool = True) -> int:
    """Open a host-wide lock inode independent of configured storage paths."""
    key = hashlib.sha256(os.fsencode(name)).hexdigest()
    flags = os.O_RDWR | os.O_CREAT if create else os.O_RDONLY
    with authority(create=create) as directory_fd:
        fd, info = dirfd.open_regular_at(directory_fd, f"{scope}-{key}.lock", flags, 0o600)
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            os.close(fd)
            raise PermissionError(errno.EPERM, "unsafe protected lock file")
        return fd


def record_name(container: str, state_fd: int) -> str:
    device, inode = file_id(os.fstat(state_fd))
    return hashlib.sha256(f"{device}:{inode}:{container}".encode()).hexdigest() + ".json"


def boot_id() -> str:
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
        return stream.read(64).strip()


@dataclass(frozen=True)
class HolderRecord:
    pid: int
    start: int
    boot: str
    generation: str
    root: tuple[int, int]
    target: tuple[int, int]
    namespaces: dict[int, tuple[int, int]]
    fifo: tuple[int, int]
    maximum: bool
    shifted_ids: tuple[int, int] | None = None

    @property
    def flags(self) -> int:
        return sum(self.namespaces)

    @property
    def control(self) -> str:
        return self.generation + ".fifo"


def _pair(value: object) -> tuple[int, int]:
    if not isinstance(value, list) or len(value) != 2 or any(type(part) is not int or part < 0 for part in value):
        raise ValueError("invalid inode identity")
    return int(value[0]), int(value[1])


def load(fd: int, name: str) -> HolderRecord | None:
    try:
        record_fd, info = dirfd.open_regular_at(fd, name, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(record_fd, "rb") as stream:
        if info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("unsafe holder record")
        raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT:
        raise ValueError("oversized holder record")
    state = json.loads(raw)
    if not isinstance(state, dict):
        raise ValueError("invalid holder record")
    if state.get("boot") != boot_id():
        return None
    pid, start, generation, maximum = (state[key] for key in ("pid", "start", "generation", "maximum"))
    if (type(pid) is not int or pid <= 1 or type(start) is not int or start < 0
            or not isinstance(generation, str) or not _ID.fullmatch(generation) or type(maximum) is not bool):
        raise ValueError("invalid holder identity")
    if not isinstance(state.get("namespaces"), dict):
        raise ValueError("invalid holder namespaces")
    namespaces = {int(flag): _pair(identity) for flag, identity in state["namespaces"].items()}
    if CLONE_NEWNS not in namespaces or any(flag not in NS_FILE_MAP for flag in namespaces):
        raise ValueError("invalid holder namespaces")
    shifted_ids = None if state.get("shifted_ids") is None else _pair(state["shifted_ids"])
    if shifted_ids is not None:
        from chroot_distro.ownership import OwnerMap

        OwnerMap(*shifted_ids)
    return HolderRecord(
        pid, start, state["boot"], generation, _pair(state["root"]), _pair(state["target"]),
        namespaces, _pair(state["fifo"]), maximum, shifted_ids,
    )


def publish(fd: int, name: str, record: HolderRecord) -> None:
    with atomic_write(name, dir_fd=fd) as stream:
        json.dump(asdict(record), stream)


def namespace_ids(proc_fd: int, flags: int) -> dict[int, tuple[int, int]]:
    identities = {}
    for flag, name in NS_FILE_MAP.items():
        if flags & flag:
            with contextlib.suppress(FileNotFoundError):
                identities[flag] = file_id(os.stat(f"ns/{name}", dir_fd=proc_fd))
    return identities


def verify(proc_fd: int, record: HolderRecord) -> None:
    if (start_ticks(proc_fd) != record.start or file_id(os.stat("root", dir_fd=proc_fd)) != record.root
            or namespace_ids(proc_fd, record.flags) != record.namespaces):
        raise ProcessLookupError(errno.ESRCH, "namespace holder identity changed")


def stop(fd: int, proc_fd: int, record: HolderRecord) -> None:
    """Stop the verified generation, with a bounded descriptor-based fallback."""
    try:
        control = os.open(record.control, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            info = os.fstat(control)
            if not stat.S_ISFIFO(info.st_mode) or file_id(info) != record.fifo:
                raise OSError(errno.EINVAL, "namespace holder control pipe changed")
            os.write(control, b"Q")
        finally:
            os.close(control)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENXIO, errno.EPIPE, errno.EAGAIN):
            raise

    if _wait_for_exit(proc_fd, record):
        return
    with contextlib.suppress(OSError):
        send_signal(proc_fd, signal.SIGKILL)
    if _wait_for_exit(proc_fd, record):
        return
    raise ChrootDistroError(f"Namespace holder {record.pid} did not stop. Its runtime record was retained.")


def _wait_for_exit(proc_fd: int, record: HolderRecord) -> bool:
    for _ in range(20):
        try:
            if start_ticks(proc_fd) != record.start:
                return True
        except (FileNotFoundError, ProcessLookupError):
            return True
        time.sleep(0.05)
    return False
