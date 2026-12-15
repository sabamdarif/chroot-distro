# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Protected host flock(2) locks for containers, images and build caches.

Container names and canonical image targets have device-wide identities,
independent of configured storage paths. Lock files stay in place after release
so every caller opens the same inode. Only kernel locks grant ownership;
session records supply status details. Legacy data-folder locks are ignored,
except for descriptor-relative cleanup after successful container removal.

Exclusive locks are re-entrant within one process, keyed by scope and resource.
An inherited descriptor is closed without unlocking the parent's lock.
"""

import contextlib
import fcntl
import hashlib
import os
from collections.abc import Iterator

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError, LockConflictError
from chroot_distro.helpers import holder_state
from chroot_distro.message import escape_controls, warn

_held_exclusive: set[tuple[int, str]] = set()


def _probe_lock(fd: int, *, operation: int) -> bool:
    try:
        fcntl.flock(fd, operation | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    fcntl.flock(fd, fcntl.LOCK_UN)
    return False


def container_busy_status(name: str) -> str:
    """Probe protected ownership and verified sessions without creating state."""
    busy = False
    try:
        fd = holder_state.open_lock("container", name, create=False)
    except FileNotFoundError:
        pass
    except OSError:
        return "unknown"
    else:
        try:
            busy = _probe_lock(fd, operation=fcntl.LOCK_EX)
        except OSError:
            return "unknown"
        finally:
            os.close(fd)

    from chroot_distro.helpers.session_registry import active_sessions

    try:
        sessions = active_sessions(name, include_exiting=True)
    except (OSError, ChrootDistroError) as exc:
        warn(f"Cannot inspect sessions for '{name}': {escape_controls(str(exc))}")
        return "in use" if busy else "unknown"
    if sessions:
        record = sessions[0]
        return f"in use (PID {record['pid']}: {record['kind']})"
    return "in use" if busy else "idle"


def busy_locks() -> list[tuple[str, str]]:
    """Snapshot protected exclusive container and build locks for cache probes."""
    held = []
    try:
        with holder_state.authority() as directory:
            for name in dirfd.listdir_at(directory):
                if not name.startswith(("container-", "build-")) or not name.endswith(".lock"):
                    continue
                fd, _ = dirfd.open_regular_at(directory, name, os.O_RDONLY)
                try:
                    if _probe_lock(fd, operation=fcntl.LOCK_SH):
                        held.append((os.path.join(holder_state.authority_path(), name), ""))
                finally:
                    os.close(fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise LockConflictError(f"Cannot inspect protected locks: {exc}") from exc
    return held


def remove_legacy_container_locks(name: str, *, directory: int) -> None:
    """Unlink only this removed container's legacy entries beneath a pinned root."""
    basename = name
    if len(os.fsencode(f"{name}.lock")) > dirfd.NAME_MAX:
        basename = "~" + hashlib.sha256(os.fsencode(name)).hexdigest()
    for suffix in (".info", ".lock"):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(basename + suffix, dir_fd=directory)


@contextlib.contextmanager
def cache_activity(*, exclusive: bool) -> Iterator[None]:
    """Exclude cache deletion from every command that uses cached layers."""
    try:
        fd = holder_state.open_lock("cache")
    except OSError as exc:
        raise LockConflictError(f"Cannot open the cache activity lock: {exc}") from exc
    try:
        try:
            operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            fcntl.flock(fd, operation | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LockConflictError("Another chroot-distro command is using the cache. Try again when it finishes.") from exc
        except OSError as exc:
            raise LockConflictError(f"Cannot acquire the cache activity lock: {exc}") from exc
        yield
    finally:
        os.close(fd)


class _FlockBase:
    """Shared protected lock acquisition, release and process-local re-entrancy."""

    def __init__(
        self, scope: str, key: str, exclusive: bool, inheritable: bool,
        *, blocking: bool = False,
    ) -> None:
        self._scope = scope
        self._key = key
        self._exclusive = exclusive
        self._inheritable = inheritable
        operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
        self._lock_op = operation if blocking else operation | fcntl.LOCK_NB
        self._fd: int | None = None
        self._owner_pid: int | None = None
        self._reentrant = False
        self._label = "resource"
        self._display = key

    @property
    def lock_path(self) -> str:
        return os.path.join(holder_state.authority_path(), holder_state.lock_name(self._scope, self._key))

    def _exclusive_key(self) -> tuple[int, str]:
        return os.getpid(), f"{self._scope}:{self._key}"

    def acquire(self) -> bool:
        if self._fd is not None or self._reentrant:
            return True
        key = self._exclusive_key()
        if key in _held_exclusive:
            self._reentrant = True
            return True
        fd = None
        try:
            fd = holder_state.open_lock(self._scope, self._key)
            try:
                fcntl.flock(fd, self._lock_op)
            except BlockingIOError:
                return False
            if self._inheritable:
                os.set_inheritable(fd, True)
            self._owner_pid = key[0]
            self._fd = fd
            if self._exclusive:
                _held_exclusive.add(key)
            return True
        except OSError as exc:
            raise LockConflictError(f"Cannot lock {self._label} '{self._display}': {exc}") from exc
        finally:
            if fd is not None and self._fd != fd:
                os.close(fd)

    def release(self) -> None:
        if self._reentrant:
            self._reentrant = False
            return
        if self._fd is None:
            return
        if self._owner_pid == os.getpid():
            if self._exclusive:
                _held_exclusive.discard(self._exclusive_key())
            with contextlib.suppress(OSError):
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        os.close(self._fd)
        self._fd = None
        self._owner_pid = None

    def conflict_error(self) -> LockConflictError:
        return LockConflictError(f"{self._label} '{self._display}' is busy.")

    def __enter__(self):
        if not self.acquire():
            raise self.conflict_error()
        return self

    def __exit__(self, *_) -> None:
        self.release()


class ContainerLock(_FlockBase):
    """Shared or exclusive lock for one container name on the device."""

    def __init__(self, name: str, exclusive: bool, command: str = "", inheritable: bool = False) -> None:
        super().__init__("container", name, exclusive, inheritable)
        self._label = "container"


class BuildLock(_FlockBase):
    """Exclusive lock for a canonical image reference and architecture."""

    def __init__(self, image_ref: str, arch: str, command: str = "build") -> None:
        from chroot_distro.helpers.docker.refs import canonical_ref

        key = hashlib.sha256(f"{canonical_ref(image_ref)}_{arch}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
        super().__init__("build", key, True, False)
        self._label = "image"
        self._display = f"{image_ref} ({arch})"


class RunCacheLock(_FlockBase):
    """Wait for exclusive access to a RUN cache with sharing=locked."""

    def __init__(self, cache_key: str, command: str = "build") -> None:
        super().__init__("run-cache", cache_key, True, False, blocking=True)
