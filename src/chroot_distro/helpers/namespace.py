# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Namespace policy: what this host can isolate, and the process that holds it.

Two things live here. `NamespaceHolder` is a long-lived process that keeps a
session's namespaces open, since namespaces die with their last member and a
`login` that ends would otherwise take them with it. Everything else is the
decision of *which* namespaces to ask for, which the kernel answers and this file
only records.

Support is established by attempting it, never by a kernel version, because a
CLONE_NEW* flag depends on the kernel config, the sysctls and the caller's
privileges. CLONE_NEWUSER is probed even as real root, since an identity-mapped
child user namespace still scopes capabilities away from host resources, but a
user namespace that exists is not one that works: kernels have long EPERM'd proc
and bind mounts inside one, so it is gated on a real mount smoke test through a
disposable holder and dropped when that fails, with `userns_mounts_ok` left behind
so the user can be told why.

The ordinary holder uses an identity user namespace where its mounts work.
Maximum isolation can use subordinate IDs with an idmapped rootfs or with
shifted ownership on disk. A holder for shifted storage has host-owned mount
and PID namespaces. Trusted setup uses those namespaces before the holder
creates its user namespace, and guest entry adopts the recorded IDs before
joining that user namespace.

Holder state in the guest-visible data directory is diagnostic. The protected
host record owns one generation, and a shutdown FIFO lets callers stop it on
old kernels. Acquisition and teardown serialize on the pinned data-directory
inode. Namespace entry verifies the record and opens namespace descriptors
relative to the same procfs directory so a reused PID cannot redirect entry.

Work in the holder's view goes through `holder.call` and the `do_*` methods: a
fork, setns(2), and then ordinary stdlib calls. Nothing execs a tool inside the
guest, and nothing sets up a mount from the host's view of the tree.
"""

from __future__ import annotations

import contextlib
import errno
import functools
import logging
import os
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.constants import IS_TERMUX, PROGRAM_NAME
from chroot_distro.exceptions import ChrootDistroError, MountError
from chroot_distro.helpers import holder_state
from chroot_distro.ownership import OwnerMap
from chroot_distro.paths import open_container_data_dir
from chroot_distro.syscalls._constants import (
    CLONE_NEWCGROUP,
    CLONE_NEWIPC,
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWUSER,
    CLONE_NEWUTS,
    MS_PRIVATE,
    MS_REC,
    MS_SLAVE,
    cli_flags_to_bitmask,
)
from chroot_distro.syscalls._libc import libc_sethostname
from chroot_distro.syscalls.mount import set_propagation
from chroot_distro.syscalls.nsenter import (
    call_in_namespaces,
    enter_namespaces,
    filter_accessible_namespaces,
)
from chroot_distro.syscalls.umount import native_umount
from chroot_distro.syscalls.unshare import (
    HolderIdmapError,
    HolderPids,
    create_holder_process,
)
from chroot_distro.syscalls.unshare import (
    probe_namespace_support as _probe_ns_support,
)

log = logging.getLogger(__name__)

# Only the mount namespace is truly mandatory: without it, mounts leak to the host.
_MANDATORY_NS_FLAGS: int = CLONE_NEWNS

# Worth having, but a kernel without them still works at reduced isolation.
_RECOMMENDED_NS_FLAGS: int = (
    CLONE_NEWPID  # Hides host processes, prevents cross-signal attacks
    | CLONE_NEWUTS  # Isolates hostname
    | CLONE_NEWIPC  # Isolates SysV IPC / POSIX message queues
)

_ENHANCEMENT_NS_FLAGS: int = (
    CLONE_NEWUSER  # uid remapping, capability scoping
    | CLONE_NEWCGROUP  # Cgroup isolation
)

_ALL_PROBE_FLAGS: int = _MANDATORY_NS_FLAGS | _RECOMMENDED_NS_FLAGS | _ENHANCEMENT_NS_FLAGS

ISOLATION_MODE_NAMESPACE = "namespace"
ISOLATION_MODE_HOST = "host"

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

# Selected at runtime by probing.
#   A: identity-mapped user namespace, which scopes capabilities.
#   B: subordinate range plus idmapped rootfs, which also remaps uids.
#   C: no user namespace, capability-bounding-set drop only.
ISOLATION_TIER_REMAP = "B"
ISOLATION_TIER_USERNS = "A"
ISOLATION_TIER_CAPDROP = "C"

# Number of contiguous uids/gids mapped into the container's user namespace.
# 65536 covers every uid a normal distro rootfs uses (root..nobody).
_USERNS_MAP_SIZE = 65536
_MAX_ID_END = (1 << 32) - 1
_SUBID_LIMIT = 8 * 1024 * 1024


def _root_subid_ranges(path: str) -> list[tuple[int, int]]:
    try:
        with open(path, "rb") as stream:
            data = stream.read(_SUBID_LIMIT + 1)
    except OSError:
        return []
    if len(data) > _SUBID_LIMIT:
        return []
    ranges = []
    for line in data.splitlines():
        fields = line.strip().split(b":")
        if len(fields) != 3 or fields[0] not in (b"root", b"0"):
            continue
        start, count = fields[1:]
        if not all(value.isdigit() and len(value) <= 10 for value in (start, count)):
            continue
        base, size = int(start), int(count)
        if base > 0 and size >= _USERNS_MAP_SIZE and base + size <= _MAX_ID_END:
            ranges.append((base, base + size))
    return sorted(ranges)


def _allocated_owners() -> OwnerMap | None:
    raw = os.environ.get("CD_SUBID_BASE", "").strip()
    if raw:
        if raw.isascii() and raw.isdecimal() and len(raw) <= 10:
            base = int(raw)
            if 0 < base <= _MAX_ID_END - _USERNS_MAP_SIZE:
                return OwnerMap(base, base)
        raise ChrootDistroError("CD_SUBID_BASE must start a positive range of 65536 Linux IDs.")
    if IS_TERMUX:
        return None
    uid_ranges = _root_subid_ranges("/etc/subuid")
    gid_ranges = _root_subid_ranges("/etc/subgid")
    uids, gids = iter(uid_ranges), iter(gid_ranges)
    uid, gid = next(uids, None), next(gids, None)
    while uid is not None and gid is not None:
        base = max(uid[0], gid[0])
        if min(uid[1], gid[1]) - base >= _USERNS_MAP_SIZE:
            return OwnerMap(base, base)
        if uid[1] <= gid[1]:
            uid = next(uids, None)
        else:
            gid = next(gids, None)
    if uid_ranges and gid_ranges:
        return OwnerMap(uid_ranges[0][0], gid_ranges[0][0])
    return None


def _subid_base() -> int | None:
    mapping = _allocated_owners()
    return mapping.uid if mapping is not None else None


def _userns_map(base: int) -> tuple[str, str]:
    line = f"0 {base} {_USERNS_MAP_SIZE}\n"
    return line, line


def resolve_userns_map(tier: str) -> tuple[str, str]:
    """Map guest IDs onto a reserved host range, or use an identity map."""
    mapping = _allocated_owners() if tier == ISOLATION_TIER_REMAP else None
    return mapping.proc_maps() if mapping is not None else _userns_map(0)


def use_ns_env_enabled() -> bool:
    """Return True when CD_USE_NS requests full namespace isolation."""
    return os.environ.get("CD_USE_NS", "").strip().lower() in _TRUTHY_ENV_VALUES


def should_use_namespaces(isolated: bool) -> bool:
    """Decide whether to set up Linux namespace isolation."""
    return bool(isolated) or use_ns_env_enabled()


class NamespaceError(ChrootDistroError):
    """Raised when namespace setup or execution fails."""


_STATE_LIMIT = 4096


@contextlib.contextmanager
def _state_dir(container_name: str, *, state_fd: int | None = None, create: bool = False) -> Iterator[int]:
    owned = state_fd is None
    try:
        if state_fd is None:
            state_fd = open_container_data_dir(container_name, create=create)
    except FileNotFoundError:
        if not create:
            raise
        raise ChrootDistroError(f"cannot create namespace state for '{container_name}'.") from None
    except OSError as exc:
        raise ChrootDistroError(f"cannot open namespace state for '{container_name}': {exc}") from exc
    try:
        yield state_fd
    finally:
        if owned:
            os.close(state_fd)


def _read_state(state_fd: int, name: str) -> str | None:
    try:
        fd, st = dirfd.open_regular_at(state_fd, name, os.O_RDONLY)
        with os.fdopen(fd, "rb") as fh:
            if st.st_nlink != 1:
                raise OSError(errno.EINVAL, "namespace state has multiple links", name)
            data = fh.read(_STATE_LIMIT + 1)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ChrootDistroError(f"cannot read namespace state '{name}': {exc}") from exc
    if len(data) > _STATE_LIMIT:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeError:
        return None


def _write_state(state_fd: int, name: str, value: str) -> None:
    try:
        with atomic_write(name, dir_fd=state_fd) as fh:
            fh.write(value)
    except OSError as exc:
        raise ChrootDistroError(f"cannot write namespace state '{name}': {exc}") from exc


def _unlink_state(state_fd: int, name: str) -> None:
    try:
        os.unlink(name, dir_fd=state_fd)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ChrootDistroError(f"cannot remove namespace state '{name}': {exc}") from exc


def holder_is_max_isolation(container_name: str, *, state_fd: int | None = None) -> bool:
    """Return whether the holder has a readable maximum-isolation marker."""
    try:
        with _state_dir(container_name, state_fd=state_fd) as fd:
            return _read_state(fd, "holder.maxiso") is not None
    except FileNotFoundError:
        return False


@dataclass
class NamespaceProbeResult:
    """Result of probing kernel namespace support."""

    supported: int
    """Bitmask of supported ``CLONE_NEW*`` flags."""

    missing_mandatory: int
    """If nonzero, isolation truly cannot work (mount NS missing)."""

    missing_recommended: int
    """Significant security gaps: warn loudly but proceed."""

    missing_enhancements: int
    """Nice-to-have features: warn informatively."""

    warnings: list[str]
    """Human-readable warning messages for missing namespaces."""

    userns_mounts_ok: bool = True
    """False when ``unshare(CLONE_NEWUSER)`` works but mounts inside it are
    rejected (kernel EPERMs proc/bind under a userns). In that case
    ``CLONE_NEWUSER`` is dropped from :attr:`supported` and we fall back to
    the capability-drop tier, and this flag lets the caller explain why."""

    idmapped_mounts: bool = False
    """Whether the disposable tmpfs idmap probe succeeded."""

    subid_base: int | None = None
    """First ID of an available host UID and GID range."""

    @property
    def has_userns(self) -> bool:
        """Return True if user namespace isolation is available *and* usable."""
        return bool(self.supported & CLONE_NEWUSER)

    @property
    def isolation_tier(self) -> str:
        """Which isolation tier (A/B/C) this host will actually run."""
        if not self.has_userns:
            return ISOLATION_TIER_CAPDROP
        if self.idmapped_mounts and self.subid_base is not None:
            return ISOLATION_TIER_REMAP
        return ISOLATION_TIER_USERNS

    def id_map(self) -> tuple[str, str]:
        """The ``(uid_map, gid_map)`` bodies for this host's tier."""
        return _userns_map(self.subid_base or 0) if self.isolation_tier == ISOLATION_TIER_REMAP else _userns_map(0)


def probe_and_report_namespaces(*, shifted: bool = False) -> NamespaceProbeResult:
    """Probe all namespace types and build a structured report.

    Returns a :class:`NamespaceProbeResult` with a per-tier breakdown and
    human-readable warnings for anything missing.
    """
    from chroot_distro.helpers.isolation_warnings import format_isolation_warnings

    # Even as real root, an identity-mapped *child* user namespace still scopes
    # capabilities (a cap held there cannot act on host/init-userns resources),
    # so we always probe CLONE_NEWUSER. It is only usable, though, if the kernel
    # also permits the container's mounts inside a userns, which historically
    # it does not (proc/sysfs EPERM). CLONE_NEWUSER is therefore gated on a
    # mount smoke test, dropping to the capability-drop tier when it fails.
    supported = _probe_ns_support(_ALL_PROBE_FLAGS)

    userns_mounts_ok = True
    if not shifted and supported & CLONE_NEWUSER:
        userns_mounts_ok = _userns_mounts_ok_cached()
        if not userns_mounts_ok:
            log.debug("user namespace present but mounts rejected inside it; dropping CLONE_NEWUSER")
            supported &= ~CLONE_NEWUSER

    idmapped = not shifted and bool(supported & CLONE_NEWUSER) and _idmapped_mounts_supported()

    missing_mandatory = _MANDATORY_NS_FLAGS & ~supported
    missing_recommended = _RECOMMENDED_NS_FLAGS & ~supported
    missing_enhancements = _ENHANCEMENT_NS_FLAGS & ~supported

    warnings = format_isolation_warnings(missing_recommended, missing_enhancements)
    return NamespaceProbeResult(
        supported=supported,
        missing_mandatory=missing_mandatory,
        missing_recommended=missing_recommended,
        missing_enhancements=missing_enhancements,
        warnings=warnings,
        userns_mounts_ok=userns_mounts_ok,
        idmapped_mounts=idmapped,
        subid_base=_subid_base() if idmapped else None,
    )


def emit_isolation_warnings(probe_result: NamespaceProbeResult) -> None:
    """Print isolation warnings to stderr for any missing namespaces."""
    from chroot_distro.helpers.isolation_warnings import emit_isolation_warnings as _emit

    _emit(
        probe_result.missing_recommended,
        probe_result.missing_enhancements,
        probe_result.supported,
        userns_mounts_ok=probe_result.userns_mounts_ok,
    )


def _userns_mount_probe_inner(proc: str, source: str) -> bool:
    """Check proc and bind mounts through a disposable identity-mapped holder."""
    from chroot_distro.syscalls.unshare import _cancel_launcher

    flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID
    control_r, control_w = os.pipe()
    pids = None
    try:
        pids = create_holder_process(flags, id_map=resolve_userns_map(ISOLATION_TIER_USERNS), control_fd=control_r)
        host_userns = os.stat("/proc/self/ns/user")
        if os.path.samestat(host_userns, os.stat(f"/proc/{pids.holder}/ns/user")):
            return False
        live = filter_accessible_namespaces(pids.holder, flags)
        if live != flags:
            return False
        holder = NamespaceHolder(pid=pids.holder, ns_flags=live, container_name="__userns_probe__")
        holder.do_mount_filesystem("proc", proc, [], "proc")
        holder.do_bind_mount(source, source, [])
        return True
    except (OSError, RuntimeError, MountError):
        log.debug("user namespace mount probe failed", exc_info=True)
        return False
    finally:
        os.close(control_r)
        if pids is not None:
            with contextlib.suppress(OSError):
                os.write(control_w, b"Q")
        os.close(control_w)
        if pids is not None:
            _cancel_launcher(pids.launcher)


def _probe_userns_mounts_real() -> bool:
    """Keep probe scratch directories and mounts out of the caller's state."""
    import tempfile

    with tempfile.TemporaryDirectory() as scratch:
        proc, source = (os.path.join(scratch, name) for name in ("proc", "bind"))
        os.mkdir(proc)
        os.mkdir(source)
        return _userns_mount_probe_inner(proc, source)


@functools.lru_cache(maxsize=1)
def _userns_mounts_ok_cached() -> bool:
    """Cached: can the production mount path run inside a user namespace?"""
    return _probe_userns_mounts_real()


@functools.lru_cache(maxsize=1)
def _idmapped_mounts_supported() -> bool:
    """Return True if the kernel supports idmapped mounts (Linux 5.12+).

    This diagnostic measures tmpfs. The holder tests its actual rootfs
    independently because filesystems gained support in different releases.
    """
    try:
        from chroot_distro.syscalls.idmap import idmapped_mounts_supported
    except ImportError:
        return False
    try:
        return idmapped_mounts_supported()
    except Exception:
        log.debug("idmapped-mount probe raised; assuming unsupported", exc_info=True)
        return False


def probe_unshare_flags(*, shifted: bool = False) -> int:
    """Return a bitmask of supported namespace flags; mount NS is required.

    ``CLONE_NEWUSER`` is included only when the kernel both supports it and
    permits mounts inside a user namespace (see
    :func:`probe_and_report_namespaces`).
    """
    supported = _probe_ns_support(_ALL_PROBE_FLAGS)

    if not shifted and (supported & CLONE_NEWUSER) and not _userns_mounts_ok_cached():
        supported &= ~CLONE_NEWUSER

    if not (supported & CLONE_NEWNS):
        raise NamespaceError("Mount namespace not supported by this kernel (unshare CLONE_NEWNS failed).")
    return supported


def read_isolation_mode(container_name: str, *, state_fd: int | None = None) -> str | None:
    """Return the stored isolation mode, or None when absent or malformed."""
    try:
        with _state_dir(container_name, state_fd=state_fd) as fd:
            return (_read_state(fd, "isolation.mode") or "").strip() or None
    except FileNotFoundError:
        return None


def write_isolation_mode(
    container_name: str, mode: str, *, state_fd: int | None = None, holder: NamespaceHolder | None = None
) -> None:
    """Persist the mode only for the current generation."""
    with _state_dir(container_name, state_fd=state_fd, create=True) as fd, holder_state.transaction(fd):
        if not generation_matches(container_name, holder, state_fd=fd):
            raise ChrootDistroError(f"Namespace holder changed during setup for '{container_name}'.")
        _write_state(fd, "isolation.mode", mode)


def clear_isolation_mode(container_name: str, *, state_fd: int | None = None) -> None:
    """Drop stale mode state only when there is no active holder generation."""
    with (
        contextlib.suppress(FileNotFoundError),
        _state_dir(container_name, state_fd=state_fd) as fd,
        holder_state.transaction(fd),
    ):
        try:
            with holder_state.authority() as authority_fd:
                name = holder_state.record_name(container_name, fd)
                record = _load_record(authority_fd, name)
                if _live_holder(container_name, record) is not None:
                    return
                if record is not None:
                    _discard_record(authority_fd, name, record)
        except FileNotFoundError:
            pass
        _unlink_state(fd, "isolation.mode")


def _read_holder_flags(container_name: str, *, state_fd: int | None = None) -> int:
    """Read hex flags or the CLI-style strings written before 2.9."""
    try:
        with _state_dir(container_name, state_fd=state_fd) as fd:
            raw = (_read_state(fd, "holder.flags") or "").strip()
    except FileNotFoundError:
        return CLONE_NEWNS
    if raw.startswith("0x"):
        try:
            return int(raw, 16)
        except ValueError:
            return CLONE_NEWNS
    return cli_flags_to_bitmask(raw.split()) or CLONE_NEWNS


def _write_holder_flags(container_name: str, flags: int, *, state_fd: int | None = None) -> None:
    """Write holder flags as a hex bitmask."""
    with _state_dir(container_name, state_fd=state_fd, create=True) as fd:
        _write_state(fd, "holder.flags", f"0x{flags:08x}")


def _remove_holder_state(container_name: str, *, state_fd: int | None = None) -> None:
    with contextlib.suppress(FileNotFoundError), _state_dir(container_name, state_fd=state_fd) as fd:
        failure = None
        for name in ("holder.pid", "holder.flags", "holder.maxiso"):
            try:
                _unlink_state(fd, name)
            except ChrootDistroError as exc:
                failure = failure or exc
        if failure is not None:
            raise failure


def _read_proc_mounts() -> bytes:
    """The mount table as the caller's mount namespace sees it."""
    with open("/proc/mounts", "rb") as fh:
        return fh.read()


@dataclass
class NamespaceHolder:
    """A long-lived process holding mount/PID/UTS/IPC namespaces."""

    pid: int
    ns_flags: int  # CLONE_NEW* bitmask
    container_name: str
    launcher_pid: int = -1
    record: holder_state.HolderRecord | None = None

    @contextlib.contextmanager
    def process(self) -> Iterator[int]:
        """Pin and verify the process before opening any of its namespaces."""
        fd = holder_state.open_process(self.pid)
        try:
            if self.record is not None:
                holder_state.verify(fd, self.record)
            yield fd
        finally:
            os.close(fd)

    @property
    def shifted_ids(self) -> tuple[int, int] | None:
        return self.record.shifted_ids if self.record is not None else None

    def enter(self, flags: int, *, regain_ids: bool = True, guest_root: str | None = None) -> None:
        if not flags:
            return
        if self.record is None:
            enter_namespaces(self.pid, flags, regain_ids=regain_ids)
            return
        saved = self.record
        shifted_entry = None
        if saved.shifted_ids is not None:
            if guest_root is None:
                flags &= ~CLONE_NEWUSER
            else:
                shifted_entry = (guest_root, saved.root, saved.shifted_ids)
        with self.process() as fd:
            extras = {"shifted_entry": shifted_entry} if shifted_entry is not None else {}
            enter_namespaces(
                self.pid, flags, regain_ids=regain_ids, proc_fd=fd, namespace_ids=saved.namespaces, **extras,
            )

    def _live_ns_flags(self) -> int:
        """Return ns_flags minus any namespace not openable right now."""
        if self.record is not None:
            return self.record.flags
        live = filter_accessible_namespaces(self.pid, self.ns_flags)
        # Mount NS is essential: keep it even if the probe is inconclusive.
        if self.ns_flags & CLONE_NEWNS:
            live |= CLONE_NEWNS
        return live

    def call(self, fn: Callable[..., bytes | None], prepare: Callable[[], int] | None = None) -> bytes | None:
        """Run *fn* inside this holder's namespaces, ``None`` if it failed.

        The way to do filesystem work in the holder's view: a stdlib call,
        moved into the right namespace. ``b""`` is a success that had nothing
        to say. *prepare* is :func:`call_in_namespaces`' pre-regain hook for
        mount-shaped work.
        """
        if self.record is None:
            return call_in_namespaces(self.pid, self._live_ns_flags(), fn, prepare=prepare)
        try:
            with self.process() as fd:
                return call_in_namespaces(
                    self.pid, self.record.flags & ~CLONE_NEWUSER if self.shifted_ids else self.record.flags,
                    fn, prepare=prepare, proc_fd=fd, namespace_ids=self.record.namespaces,
                )
        except (FileNotFoundError, ProcessLookupError):
            return None

    def get_proc_mounts(self) -> str:
        """Read /proc/mounts from inside this holder's namespaces."""
        data = self.call(_read_proc_mounts)
        if data is None:
            return ""
        return data.decode("utf-8", errors="replace")

    def do_bind_mount(
        self,
        source: str,
        rootfs: str,
        parts: list[str],
        *,
        recursive: bool = False,
        options: str = "",
    ) -> None:
        """Bind-mount *source* onto the *parts* names under *rootfs* in the holder.

        The target walk runs in the forked child, after setns(2): a name on a
        tmpfs only the holder's namespace holds resolves nowhere else, and the
        descriptor the mount is addressed to must be opened in the namespace
        the mount lands in. The child enters without re-asserting its mapped
        ids and opens the rootfs by path first: while its kernel uid is still
        0 the DAC check walks a 0700 ``$HOME`` prefix that the mapped
        (subordinate) id cannot, and every descriptor it then opens is a
        walk base the mount can land on.
        """
        flags = self._live_ns_flags()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                from chroot_distro.syscalls.nsenter import _regain_mapped_root

                self.enter(flags, regain_ids=False)
                from chroot_distro.helpers import mount_targets

                rootfs_fd = mount_targets.open_rootfs_fd(rootfs)
                try:
                    if flags & CLONE_NEWUSER:
                        _regain_mapped_root()
                    mount_targets.bind_mount_fd(
                        source,
                        rootfs,
                        parts,
                        want="dir",
                        recursive=recursive,
                        options=options,
                        rootfs_fd=rootfs_fd,
                    )
                finally:
                    if rootfs_fd >= 0:
                        with contextlib.suppress(OSError):
                            os.close(rootfs_fd)
                os._exit(0)
            except BaseException:
                os._exit(1)

        _, status = os.waitpid(child_pid, 0)
        if os.WIFEXITED(status) and os.WEXITSTATUS(status) != 0:
            raise MountError(f"Bind mount {source} -> {rootfs}/{'/'.join(parts)} failed in namespace")
        if os.WIFSIGNALED(status):
            raise MountError(f"Bind mount {source} killed by signal {os.WTERMSIG(status)}")

    def do_umount(self, target: str, *, lazy: bool = False, force: bool = False) -> None:
        """Unmount target inside this holder's namespaces."""
        flags = self._live_ns_flags()
        if not flags & CLONE_NEWNS:
            raise MountError(f"Cannot unmount {target}: holder has no mount namespace")
        child_pid = os.fork()
        if child_pid == 0:
            try:
                self.enter(flags)
            except BaseException:
                os._exit(1)
            try:
                native_umount(target, lazy=lazy, force=force)
                os._exit(0)
            except Exception:
                if not lazy:
                    try:
                        native_umount(target, lazy=True, force=force)
                        os._exit(0)
                    except Exception as exc:
                        log.debug("Fallback lazy unmount of %s failed: %s", target, exc)
                os._exit(1)

        _, status = os.waitpid(child_pid, 0)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise MountError(f"Unmount {target} failed in namespace")

    def do_mount_filesystem(
        self,
        source: str,
        rootfs: str,
        parts: list[str],
        fstype: str,
        *,
        options: str = "",
        create: bool = True,
    ) -> bool:
        """Mount *fstype* on the *parts* names under *rootfs* in the holder.

        True when mounted, False when the target is missing and *create* is
        false (the caller's signal to skip). The target walk runs in the
        forked child, after setns(2), for the same reason as do_bind_mount,
        and the rootfs is opened by path before the id regain for the same
        reason too.
        """
        flags = self._live_ns_flags()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                from chroot_distro.syscalls.nsenter import _regain_mapped_root

                self.enter(flags, regain_ids=False)
                from chroot_distro.helpers import mount_targets

                rootfs_fd = mount_targets.open_rootfs_fd(rootfs)
                try:
                    if flags & CLONE_NEWUSER:
                        _regain_mapped_root()
                    if flags & CLONE_NEWPID:
                        # Double-fork so that the process calling mount(2) is
                        # inside the new PID namespace (setns(2) on a PID
                        # namespace only places subsequent children in it).
                        inner_pid = os.fork()
                        if inner_pid != 0:
                            _, inner_status = os.waitpid(inner_pid, 0)
                            os._exit(os.WEXITSTATUS(inner_status) if os.WIFEXITED(inner_status) else 1)
                    mounted = mount_targets.mount_filesystem_fd(
                        source,
                        rootfs,
                        parts,
                        fstype,
                        options=options,
                        create=create,
                        rootfs_fd=rootfs_fd,
                    )
                    os._exit(0 if mounted else 2)
                finally:
                    if rootfs_fd >= 0:
                        with contextlib.suppress(OSError):
                            os.close(rootfs_fd)
            except BaseException:
                os._exit(1)

        _, status = os.waitpid(child_pid, 0)
        if os.WIFEXITED(status):
            code = os.WEXITSTATUS(status)
            if code == 2:
                return False
            if code != 0:
                raise OSError(
                    f"mount(2) of {fstype} ({source}) on {rootfs}/{'/'.join(parts)} failed inside the namespace"
                )
            return True
        if os.WIFSIGNALED(status):
            raise OSError(f"mount(2) of {fstype} killed by signal {os.WTERMSIG(status)}")
        raise OSError(f"mount(2) of {fstype} failed inside the namespace")

    def do_set_propagation(self, target: str, propagation: int) -> None:
        """Set mount propagation inside this holder's namespaces."""
        flags = self._live_ns_flags()
        child_pid = os.fork()
        if child_pid == 0:
            try:
                self.enter(flags)
                set_propagation(target, propagation)
                os._exit(0)
            except Exception:
                os._exit(1)

        _, status = os.waitpid(child_pid, 0)
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise OSError(f"set_propagation({target}, {propagation:#x}) failed in namespace")


def _load_record(authority_fd: int, name: str) -> holder_state.HolderRecord | None:
    try:
        return holder_state.load(authority_fd, name)
    except (KeyError, TypeError, ValueError, OSError) as exc:
        raise ChrootDistroError(f"Cannot read protected namespace holder state: {exc}") from exc


def _live_holder(container: str, record: holder_state.HolderRecord | None) -> NamespaceHolder | None:
    if record is None:
        return None
    holder = NamespaceHolder(record.pid, record.flags, container, record=record)
    try:
        with holder.process():
            return holder
    except (FileNotFoundError, ProcessLookupError):
        return None


def get_live_holder(
    container_name: str, *, state_fd: int | None = None, target_rootfs: str | None = None
) -> NamespaceHolder | None:
    """Authenticate a holder before returning it, without deleting stale state."""
    try:
        with _state_dir(container_name, state_fd=state_fd) as fd, holder_state.authority() as authority_fd:
            record = _load_record(authority_fd, holder_state.record_name(container_name, fd))
            holder = _live_holder(container_name, record)
            if holder is not None and record is not None and target_rootfs is not None:
                _check_holder_rootfs(container_name, target_rootfs, record)
            return holder
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ChrootDistroError(f"Cannot verify namespace holder for '{container_name}': {exc}") from exc


def generation_matches(container_name: str, holder: NamespaceHolder | None, *, state_fd: int) -> bool:
    try:
        with holder_state.authority() as fd:
            current = _load_record(fd, holder_state.record_name(container_name, state_fd))
    except FileNotFoundError:
        current = None
    except OSError as exc:
        raise ChrootDistroError(f"Cannot verify namespace holder generation for '{container_name}': {exc}") from exc
    return current == (holder.record if holder is not None else None)


def _check_holder_rootfs(container: str, rootfs: str, record: holder_state.HolderRecord) -> None:
    if holder_state.file_id(os.stat(rootfs)) != record.target:
        raise ChrootDistroError(f"The root filesystem changed for container '{container}'.")


def _create_holder(
    container_name: str,
    flags: int,
    rootfs: str | None = None,
    id_map: tuple[str, str] | None = None,
    *,
    state_fd: int,
    authority_fd: int,
    name: str,
    target: tuple[int, int],
    shift: OwnerMap | None = None,
    prepare_shifted: Callable[[str], None] | None = None,
) -> NamespaceHolder:
    """Start and publish a new holder while the caller holds the transaction."""
    generation = uuid.uuid4().hex
    control = generation + ".fifo"
    os.mkfifo(control, 0o600, dir_fd=authority_fd)
    record = None
    try:
        control_fd = os.open(control, os.O_RDWR | os.O_NOFOLLOW, dir_fd=authority_fd)
        with contextlib.ExitStack() as stack:
            stack.callback(os.close, control_fd)
            host_fd = os.open("/proc/self", os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, host_fd)
            host_ids = holder_state.namespace_ids(host_fd, flags)
            root_id = holder_state.file_id(os.stat(rootfs or "/"))
            boot = holder_state.boot_id()

            def register(pid: int) -> None:
                nonlocal record
                proc_fd = holder_state.open_process(pid)
                try:
                    start = holder_state.start_ticks(proc_fd)
                    if holder_state.file_id(os.stat("root", dir_fd=proc_fd)) != root_id:
                        raise NamespaceError("Namespace holder entered an unexpected root filesystem.")
                    actual = {
                        bit: identity for bit, identity in holder_state.namespace_ids(proc_fd, flags).items()
                        if bit in host_ids and identity != host_ids[bit]
                    }
                    if CLONE_NEWNS not in actual:
                        raise NamespaceError("Namespace holder did not enter a separate mount namespace.")
                    shifted_ids = None
                    if shift is not None:
                        if CLONE_NEWUSER not in actual:
                            raise NamespaceError("Shifted rootfs requires a separate user namespace.")
                        _verify_owner_map(proc_fd, shift)
                        shifted_ids = (shift.uid, shift.gid)
                    record = holder_state.HolderRecord(
                        pid, start, boot, generation, root_id, target, actual,
                        holder_state.file_id(os.fstat(control_fd)), rootfs is not None, shifted_ids,
                    )
                finally:
                    os.close(proc_fd)

                _write_state(state_fd, "holder.pid", f"{pid}\n{start}\n")
                _write_holder_flags(container_name, record.flags, state_fd=state_fd)
                if rootfs is not None:
                    _write_state(state_fd, "holder.maxiso", "1")
                holder_state.publish(authority_fd, name, record)

            tree_fd = -1
            if shift is not None:
                if not flags & CLONE_NEWUSER:
                    raise NamespaceError("Shifted rootfs requires a usable user namespace.")
                id_map = shift.proc_maps()
            elif id_map is None and flags & CLONE_NEWUSER:
                mapping = _allocated_owners() if rootfs is not None else None
                if rootfs is not None and mapping is not None:
                    tree_fd = _open_rootfs_clone(rootfs)
                id_map = mapping.proc_maps() if mapping is not None and tree_fd >= 0 else _userns_map(0)

            try:
                if shift is None:
                    pids = _spawn_holder(flags, rootfs, id_map, tree_fd, control_fd, on_ready=register)
                else:
                    pids = _spawn_holder(
                        flags, rootfs, id_map, tree_fd, control_fd, on_ready=register,
                        shift=shift, prepare_shifted=prepare_shifted,
                    )
            except HolderIdmapError as exc:
                log.warning("Idmapped rootfs unavailable (%s). Retrying with the identity user map.", exc)
                pids = _spawn_holder(
                    flags, rootfs, resolve_userns_map(ISOLATION_TIER_USERNS), -1, control_fd, on_ready=register
                )
            if record is None:
                raise NamespaceError("Namespace holder did not publish its identity.")
            return NamespaceHolder(pids.holder, record.flags, container_name, pids.launcher, record)
    except BaseException:
        with contextlib.suppress(Exception):
            if record is not None:
                _unlink_state(authority_fd, name)
            _unlink_state(authority_fd, control)
        with contextlib.suppress(Exception):
            _remove_holder_state(container_name, state_fd=state_fd)
        raise


def _open_rootfs_clone(rootfs: str) -> int:
    """Return a detached ``open_tree(CLONE)`` fd of *rootfs*, or -1.

    Non-recursive: the login rootfs has no submounts at holder-creation time,
    and ``MOUNT_ATTR_IDMAP`` cannot be combined with ``AT_RECURSIVE``.
    """
    from chroot_distro.syscalls import idmap

    try:
        return idmap.open_tree(-100, rootfs, idmap.OPEN_TREE_CLONE | idmap.OPEN_TREE_CLOEXEC)
    except OSError as exc:
        log.debug("open_tree of %s failed; Tier B unavailable here: %s", rootfs, exc)
        return -1


def _verify_owner_map(proc_fd: int, mapping: OwnerMap) -> None:
    for name, expected in zip(("uid_map", "gid_map"), mapping.proc_maps(), strict=True):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=proc_fd)
        with os.fdopen(fd) as stream:
            if stream.read(4096).split() != expected.split():
                raise NamespaceError("The namespace holder did not receive the requested ID map.")


def probe_rootfs_remap(
    rootfs: str, mapping: OwnerMap, *, shifted: bool, prepare: Callable[[str], None] | None = None,
) -> bool:
    """Try the real mount and mapping in a disposable holder."""
    try:
        flags = probe_unshare_flags(shifted=shifted)
        if not flags & CLONE_NEWUSER:
            return False
        with contextlib.ExitStack() as stack:
            control, stop_fd = os.pipe()
            stack.callback(os.close, control)
            stack.callback(os.close, stop_fd)
            tree_fd = -1 if shifted else _open_rootfs_clone(rootfs)
            if tree_fd < 0 and not shifted:
                return False

            def verify(pid: int) -> None:
                fd = holder_state.open_process(pid)
                try:
                    _verify_owner_map(fd, mapping)
                finally:
                    os.close(fd)

            pids = _spawn_holder(
                flags, rootfs, mapping.proc_maps(), tree_fd, control, on_ready=verify,
                shift=mapping if shifted else None, prepare_shifted=prepare,
            )
            try:
                os.write(stop_fd, b"Q")
            finally:
                _, status = os.waitpid(pids.launcher, 0)
            return status == 0
    except (OSError, NamespaceError, HolderIdmapError) as exc:
        log.debug("Could not set up %s ID remapping: %s", "shifted" if shifted else "native", exc)
        return False


def _spawn_holder(
    flags: int,
    rootfs: str | None,
    id_map: tuple[str, str] | None,
    tree_fd: int,
    control_fd: int,
    *,
    on_ready: Callable[[int], None],
    shift: OwnerMap | None = None,
    prepare_shifted: Callable[[str], None] | None = None,
) -> HolderPids:
    try:
        if shift is not None:
            return create_holder_process(
                flags, rootfs=rootfs, id_map=id_map, control_fd=control_fd, on_ready=on_ready,
                shifted_ids=(shift.uid, shift.gid), prepare_shifted=prepare_shifted,
            )
        return create_holder_process(
            flags, rootfs=rootfs, id_map=id_map, idmap_tree_fd=tree_fd, control_fd=control_fd, on_ready=on_ready
        )
    except BaseException as exc:
        if tree_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(tree_fd)
        if isinstance(exc, (OSError, RuntimeError)) and not isinstance(exc, HolderIdmapError):
            raise NamespaceError(f"Failed to start the namespace holder: {exc}") from exc
        raise


def _discard_record(authority_fd: int, name: str, record: holder_state.HolderRecord) -> None:
    _unlink_state(authority_fd, record.control)
    _unlink_state(authority_fd, name)


def acquire_holder(
    container_name: str,
    rootfs: str | None = None,
    id_map: tuple[str, str] | None = None,
    *,
    state_fd: int | None = None,
    target_rootfs: str | None = None,
    shift: OwnerMap | None = None,
    prepare_shifted: Callable[[str], None] | None = None,
) -> NamespaceHolder:
    """Reuse or create a holder under the pinned directory's transaction."""
    target_rootfs = target_rootfs or rootfs or "/"
    try:
        with (
            _state_dir(container_name, state_fd=state_fd, create=True) as fd,
            holder_state.transaction(fd),
            holder_state.authority(create=True) as authority_fd,
        ):
            name = holder_state.record_name(container_name, fd)
            record = _load_record(authority_fd, name)
            existing = _live_holder(container_name, record)
            if existing is not None:
                if record is None or record.maximum != (rootfs is not None):
                    raise ChrootDistroError(f"Container '{container_name}' has a different isolation mode.")
                _check_holder_rootfs(container_name, target_rootfs, record)
                if record.shifted_ids != ((shift.uid, shift.gid) if shift is not None else None):
                    raise NamespaceError("The running holder uses a different ownership map.")
                return existing
            if record is not None:
                _discard_record(authority_fd, name, record)
            _remove_holder_state(container_name, state_fd=fd)
            target = holder_state.file_id(os.stat(target_rootfs))
            if shift is not None:
                return _create_holder(
                    container_name, probe_unshare_flags(shifted=True), rootfs, id_map,
                    state_fd=fd, authority_fd=authority_fd, name=name, target=target,
                    shift=shift, prepare_shifted=prepare_shifted,
                )
            return _create_holder(
                container_name, probe_unshare_flags(), rootfs, id_map, state_fd=fd, authority_fd=authority_fd,
                name=name, target=target,
            )
    except OSError as exc:
        raise ChrootDistroError(f"Cannot create protected namespace holder state for '{container_name}': {exc}") from exc


def release_holder(
    container_name: str, holder: NamespaceHolder | None = None, *, state_fd: int | None = None
) -> None:
    """Stop and clear the expected generation, including its mode marker."""
    try:
        with (
            _state_dir(container_name, state_fd=state_fd) as fd,
            holder_state.transaction(fd),
            holder_state.authority() as authority_fd,
        ):
            name = holder_state.record_name(container_name, fd)
            record = _load_record(authority_fd, name)
            if record is None or holder is None or record != holder.record:
                return
            try:
                with holder.process() as proc_fd:
                    holder_state.stop(authority_fd, proc_fd, record)
            except (FileNotFoundError, ProcessLookupError):
                pass
            if holder.launcher_pid > 1:
                with contextlib.suppress(ChildProcessError):
                    os.waitpid(holder.launcher_pid, 0)
            _discard_record(authority_fd, name, record)
            _remove_holder_state(container_name, state_fd=fd)
            _unlink_state(fd, "isolation.mode")
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise ChrootDistroError(f"Cannot release namespace holder for '{container_name}': {exc}") from exc


def make_mount_private(holder: NamespaceHolder) -> bool:
    """Set mount propagation private inside the holder's mount namespace.

    Fall back from recursive private to recursive slave.
    """
    for propagation in (MS_REC | MS_PRIVATE, MS_REC | MS_SLAVE):
        try:
            holder.do_set_propagation("/", propagation)
            return True
        except OSError:
            log.debug("set_propagation(/, %#x) failed in holder", propagation, exc_info=True)
    return False


def set_namespace_hostname(holder: NamespaceHolder, hostname: str) -> bool:
    """Set *hostname* inside the holder's UTS namespace (best-effort).

    Cosmetic, so a kernel that refuses it is not an error. There is no
    non-syscall way to ask: writing ``/proc/sys/kernel/hostname`` wants the same
    CAP_SYS_ADMIN that sethostname(2) just failed for.
    """
    if not hostname:
        return False
    flags = holder.ns_flags
    if not (flags & CLONE_NEWUTS):
        log.debug("UTS namespace not held; skipping sethostname for %s", hostname)
        return False

    def _sethostname() -> None:
        libc_sethostname(hostname)

    if holder.call(_sethostname) is not None:
        return True
    log.debug("Could not set the namespace hostname to %s", hostname)
    return False


def holder_uid_map_base(pid: int) -> int | None:
    """First host uid of the holder's user namespace map, None when unmapped.

    A base of 0 with a bounded range is Tier A (identity); a nonzero base is
    Tier B (subordinate remap).
    """
    try:
        with open(f"/proc/{pid}/uid_map") as fh:
            fields = fh.read().split()
        return int(fields[1]) if len(fields) >= 3 else None
    except (OSError, ValueError):
        return None


def check_isolation_conflicts(
    container_name: str,
    *,
    use_namespaces: bool,
    host_mounts_exist: bool,
    max_isolation: bool = False,
    state_fd: int | None = None,
) -> None:
    """Raise NamespaceError when incompatible isolation modes would mix."""
    mode = read_isolation_mode(container_name, state_fd=state_fd)
    live_holder = get_live_holder(container_name, state_fd=state_fd)

    if use_namespaces:
        if live_holder is not None and live_holder.record is not None and live_holder.record.maximum != max_isolation:
            raise NamespaceError(
                f"Container '{container_name}' has a different isolation mode. "
                f"Run '{PROGRAM_NAME} unmount {container_name}' first."
            )
        if mode == ISOLATION_MODE_HOST and host_mounts_exist:
            raise NamespaceError(
                f"Container '{container_name}' has active mounts in the host mount namespace. "
                f"Run '{PROGRAM_NAME} unmount {container_name}' before using --isolated."
            )
        if mode == ISOLATION_MODE_HOST and not host_mounts_exist:
            clear_isolation_mode(container_name, state_fd=state_fd)
    else:
        if live_holder is not None or mode == ISOLATION_MODE_NAMESPACE:
            raise NamespaceError(
                f"Container '{container_name}' is in isolated namespace mode. "
                f"Use --isolated or run '{PROGRAM_NAME} unmount {container_name}' first."
            )
