# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Compose namespaces plus chroot once, for every command that needs isolation.

`login`, `run` and `build` all want the same setup, so the holder bring-up, the
bind-recursion rules, the special-mount set and the teardown live here rather than
three times over. `login` composes the pieces inline because it also has a PTY, a
richer bind set and session bookkeeping; `build` takes `max_isolation_session` or
`namespace_session` whole.

Three levels, and the difference between them is namespaces and host binds, not
the pseudo-filesystems: every mode mounts a fresh tmpfs /dev with the minimal
device nodes, a fresh read-only sysfs, a fresh procfs, a newinstance devpts and
a fresh /dev/shm (runc/moby's default shape). Fresh first, bind as the
fallback: a kernel or SELinux refusal of the tmpfs or the sysfs falls back to
binding the host tree, with a warning. The default mode shares host paths
(/data, home, storage) and mounts in the host's namespace; `CD_USE_NS` turns
the namespaces on and keeps the same mount set (`namespace_session`, holder
not chrooted); `--isolated` or `CD_USE_ISOLATION` binds nothing from the host
and chroots the holder (`max_isolation_session`), where a refused tmpfs /dev
falls back to the container's own /dev populated with nodes, still not a host
bind. `CD_USE_ISOLATION` wins when both env vars are set, and
`resolve_isolated` is the only place the flag and the env var are combined.
`build` has no CLI flag, so for it the env vars are the whole interface. Its
session wrappers retain one state-directory descriptor through holder acquisition,
finalization and teardown, including setup failures.

What a bind needs is decided by `bind_is_recursive`, and each clause is a kernel or
platform fact, not a preference: /run holds nested socket submounts, /apex is a
tmpfs whose entries are separate mounts with the bionic linker under one of them,
and inside a user namespace a non-recursive bind of /sys or /dev is refused outright
because their locked submounts cannot be split off. Host binds stop outbound
propagation before any mounts are added underneath. Child targets on a shared
host /dev must already exist.

Failure policy is per source. A bind listed in *best_effort_sources* warns and is
skipped, anything else re-raises, and a missing mount namespace is not an error at
all: both session wrappers yield None so the caller runs unisolated rather than not
at all. The masked and read-only proc/sys path sets (docker-default's) are applied
after the special mounts in every mode, wherever the guest path resolves.

The fresh tmpfs /dev under maximum isolation is the same shape, since some
Android kernels deny it under SELinux, and falling back to the container's own empty
/dev directory is still not a host bind.

`safe_hostname` exists because container names may hold underscores and hostnames
may not, so the UTS hostname is filtered rather than the name restricted.
"""

from __future__ import annotations

import contextlib
import logging
import os
import stat
from collections.abc import Iterator
from dataclasses import replace
from functools import partial
from typing import TYPE_CHECKING

from chroot_distro import dirfd
from chroot_distro.constants import IS_TERMUX, TERMUX_PREFIX
from chroot_distro.exceptions import MountError, MountRollbackError
from chroot_distro.helpers import holder_state, mount_manager, mount_targets, namespace
from chroot_distro.helpers.namespace import NamespaceError, NamespaceHolder
from chroot_distro.helpers.rootfs import write_resolv_conf
from chroot_distro.message import warn
from chroot_distro.ownership import OwnerMap
from chroot_distro.syscalls._constants import CLONE_NEWUSER

if TYPE_CHECKING:
    from chroot_distro.helpers.namespace import NamespaceProbeResult

log = logging.getLogger(__name__)

# Same truthy set used for CD_USE_NS so the two env vars behave identically.
_TRUTHY_ENV_VALUES = namespace._TRUTHY_ENV_VALUES

# Android system partitions that must be bound recursively: /apex is a tmpfs
# whose entries are separate nested mounts, and the bionic linker lives under
# it, so a plain bind captures only empty stubs.
_ANDROID_SYS_MOUNTS = frozenset({"/apex", "/system", "/vendor", "/odm", "/product", "/system_ext"})


def use_isolation_env_enabled() -> bool:
    """Return True when ``CD_USE_ISOLATION`` requests maximum isolation."""
    return os.environ.get("CD_USE_ISOLATION", "").strip().lower() in _TRUTHY_ENV_VALUES


def resolve_isolated(args) -> bool:
    """Effective isolation state: the ``--isolated`` flag OR ``CD_USE_ISOLATION``.

    The env var wins even when the flag is absent, so a caller can force
    maximum isolation without touching the command line.
    """
    return bool(getattr(args, "isolated", False)) or use_isolation_env_enabled()


def safe_hostname(name: str) -> str:
    """Return *name* if it is a safe hostname token, else "localhost".

    Container names allow underscores (see names.is_valid_name), which are
    not valid in hostnames and are rejected by some consuming tools. Accept
    only alphanumerics, '-' and '.', with each dot-separated label at most
    63 characters; otherwise fall back to a safe default.
    """
    if not name:
        return "localhost"
    for label in name.split("."):
        if not label or len(label) > 63:
            return "localhost"
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return "localhost"
    return name


# Host paths that must be bound recursively when a user namespace is active: a
# non-recursive bind of /sys, /dev or /data is rejected by the kernel inside a
# userns (their submounts cannot be split off there), whereas a recursive bind
# of the whole subtree is permitted. /data (and TERMUX_PREFIX, which sits under
# it) carries dozens of submounts on Android, so it hits the same EINVAL as the
# pseudo-filesystems.
_USERNS_RECURSIVE_BINDS = frozenset({"/sys", "/dev", "/data", TERMUX_PREFIX})


def bind_is_recursive(src: str, dst_real: str, run_root: str, *, use_userns: bool = False) -> bool:
    """Whether a bind of *src* → *dst_real* must be recursive.

    Recurse for /run and anything under it (nested socket submounts), for the
    WSL lib dir, and for the Android system partitions (nested mounts under a
    tmpfs). *run_root* is ``realpath(rootfs/run)``, computed once by the caller.
    When *use_userns* is set, also recurse for /sys and /dev, since a plain bind of
    those is rejected inside a user namespace.
    """
    is_run = dst_real == run_root or dst_real.startswith(run_root + os.sep)
    is_wsl = src == "/usr/lib/wsl"
    is_android_sys = IS_TERMUX and src in _ANDROID_SYS_MOUNTS
    is_userns_pseudo = use_userns and src in _USERNS_RECURSIVE_BINDS
    return is_run or is_wsl or is_android_sys or is_userns_pseudo


def apply_bind_mounts(
    rootfs: str,
    resolved_binds: list[tuple[str, str]],
    *,
    holder: NamespaceHolder | None = None,
    use_userns: bool = False,
    bind_options: dict[str, str] | None = None,
    best_effort_sources: frozenset[str] = frozenset(),
    recursive_targets: tuple[str, ...] = (),
    source_stats: dict[str, os.stat_result] | None = None,
    host_dev: bool = False,
) -> list[str]:
    """Mount every (source, resolved_target) bind, in order.

    Shared by login and the isolation sessions: recursion rules, stale-/dev
    detection and failure policy in one place. Failures re-raise unless the
    source is in *best_effort_sources* (warn + skip).

    *bind_options* maps resolved targets to mount option strings. Return the
    targets applied, skipping optional failures. Reopen and pin the validated
    desktop sources in *source_stats* before mounting them.
    """
    opts_map = bind_options or {}
    run_root = os.path.join(rootfs, "run")
    dev_root = os.path.join(rootfs, "dev")
    applied = []
    for src, dst in resolved_binds:
        holder_state.refuse_shared_authority(src)
        create = not (host_dev and dst.startswith(dev_root + os.sep))
        try:
            with contextlib.ExitStack() as stack:
                source: str | int = src
                expected = source_stats.get(src) if source_stats is not None and dst not in opts_map else None
                if expected is not None:
                    source = mount_targets.open_bind_source(src)
                    stack.callback(os.close, source)
                    info = os.fstat(source)
                    if not os.path.samestat(expected, info) or (expected.st_mode, expected.st_uid, expected.st_gid) != (
                        info.st_mode, info.st_uid, info.st_gid
                    ):
                        raise MountError("Desktop bind source changed before mounting")
                mount_manager.safe_mount(
                    source,
                    dst,
                    rootfs=rootfs,
                    holder=holder,
                    recursive=dst in recursive_targets or bind_is_recursive(src, dst, run_root, use_userns=use_userns),
                    options=opts_map.get(dst, ""),
                    create=create,
                    replace_existing=dst in opts_map,
                )
        except MountRollbackError:
            raise
        except (OSError, MountError) as exc:
            if src in best_effort_sources or not create:
                warn(f"Skipping optional bind {src} -> {dst}: {exc}")
                continue
            raise
        applied.append(dst)
    return applied


def finalize_holder(
    holder: NamespaceHolder, container_key: str, *, hostname: str, state_fd: int | None = None
) -> None:
    """Record the namespace mode, stop outbound propagation and set the hostname.

    The steps every isolated session performs immediately after acquiring (or
    reusing) its holder, regardless of how the holder was created.
    """
    namespace.write_isolation_mode(
        container_key, namespace.ISOLATION_MODE_NAMESPACE, state_fd=state_fd, holder=holder
    )
    if not namespace.make_mount_private(holder):
        raise MountError("Could not stop propagation from the holder's mount namespace")
    # Cosmetic: give the UTS namespace its own hostname; never fatal.
    namespace.set_namespace_hostname(holder, safe_hostname(hostname))


def _ensure_ptmx(rootfs: str, holder: NamespaceHolder | None, *, use_userns: bool, shared_pts: bool) -> None:
    """Provide the multiplexer for the guest's devpts.

    Single-instance kernels use the legacy character device outside devpts.
    Private instances use a relative link to their verified pts/ptmx node.
    """
    from chroot_distro.commands.kernel_config import kernel_version_tuple

    if shared_pts and mount_manager._devpts_single_instance():
        mount_manager.create_dev_nodes(rootfs, (("ptmx", 5, 2, 0o666),), holder=holder, use_userns=use_userns)
        return

    def _open_rootfs() -> int:
        return mount_targets.open_rootfs_fd(rootfs)

    def _relink(rootfs_fd: int = -1) -> bytes:
        ptmx_fd = mount_targets.open_ptmx(rootfs, rootfs_fd=rootfs_fd)
        if ptmx_fd is None:
            log.debug("ptmx at %s/dev/pts/ptmx did not verify; leaving /dev/ptmx alone", rootfs)
            return b""
        try:
            if os.fstat(ptmx_fd).st_mode & 0o666 != 0o666:
                return b""
        finally:
            os.close(ptmx_fd)
        try:
            dev_fd = mount_targets.resolve_mount_target(rootfs, ["dev"], want="dir", create=False, rootfs_fd=rootfs_fd)
        except (mount_targets.MountError, mount_targets.MountRefusedError):
            dev_fd = None
        if dev_fd is None:
            return b""
        try:
            with contextlib.suppress(FileNotFoundError):
                mode = os.stat("ptmx", dir_fd=dev_fd, follow_symlinks=False).st_mode
                if stat.S_ISLNK(mode) and os.readlink("ptmx", dir_fd=dev_fd) == "pts/ptmx":
                    return b"1"
                os.unlink("ptmx", dir_fd=dev_fd)
            os.symlink("pts/ptmx", "ptmx", dir_fd=dev_fd)
        finally:
            os.close(dev_fd)
        return b"1"

    try:
        if (holder.call(_relink, prepare=_open_rootfs) if holder is not None else _relink()) == b"1":
            return
    except OSError as exc:
        log.debug("Failed to create ptmx symlink: %s", exc)
    if shared_pts and kernel_version_tuple() >= (4, 7):
        mount_manager.create_dev_nodes(rootfs, (("ptmx", 5, 2, 0o666),), holder=holder, use_userns=use_userns)
    else:
        warn("Could not provide a usable guest /dev/ptmx.")


def split_dev_binds(
    resolved_binds: list[tuple[str, str]], rootfs: str
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """Split binds into (the rest, those targeting under the guest's /dev).

    The fresh tmpfs /dev is a special mount, applied after the bind pass: a
    bind handed to the bind pass whose target sits under rootfs/dev is
    shadowed by the tmpfs, so the caller applies those after
    apply_special_mounts instead.
    """
    dev_root = os.path.join(rootfs, "dev")
    dev_binds: list[tuple[str, str]] = []
    rest: list[tuple[str, str]] = []
    for src, dst in resolved_binds:
        if dst == dev_root or dst.startswith(dev_root + os.sep):
            dev_binds.append((src, dst))
        else:
            rest.append((src, dst))
    return rest, dev_binds


def _bind_host_sys(rootfs: str, holder: NamespaceHolder | None) -> None:
    """Bind the host /sys where a fresh sysfs is refused or fails.

    The only /sys mount a user namespace permits, and the fallback everywhere
    else. The recursive bind retains the locked submounts and applies
    read-only to the whole tree.
    """
    mount_manager.safe_mount(
        "/sys", os.path.join(rootfs, "sys"), rootfs=rootfs, holder=holder, recursive=True,
        options="ro,nosuid,nodev,noexec", replace_existing=True,
    )


def _ensure_dev_symlinks(rootfs: str, holder: NamespaceHolder | None) -> None:
    """Link fd, stdin, stdout and stderr in the fresh /dev to /proc/self/fd.

    The host /dev bind used to carry these; the fresh tmpfs does not, and
    runc's setupDevSymlinks is the model. Absolute targets on purpose: they
    resolve after the chroot. An existing entry (shipped by the image) wins.
    """
    from chroot_distro.helpers import mount_targets

    links = (
        ("/proc/self/fd", "fd"),
        ("/proc/self/fd/0", "stdin"),
        ("/proc/self/fd/1", "stdout"),
        ("/proc/self/fd/2", "stderr"),
    )

    def _open_rootfs() -> int:
        return mount_targets.open_rootfs_fd(rootfs)

    def _link(rootfs_fd: int = -1) -> None:
        try:
            dev_fd = mount_targets.resolve_mount_target(rootfs, ["dev"], want="dir", create=False, rootfs_fd=rootfs_fd)
        except (mount_targets.MountError, mount_targets.MountRefusedError):
            dev_fd = None
        if dev_fd is None:
            return
        try:
            for target, name in links:
                try:
                    os.lstat(name, dir_fd=dev_fd)
                    continue  # an entry is already there; never clobber it
                except FileNotFoundError:
                    pass
                os.symlink(target, name, dir_fd=dev_fd)
        finally:
            os.close(dev_fd)

    if holder is not None:
        if holder.call(_link, prepare=_open_rootfs) is None:
            log.debug("Failed to create /dev symlinks in the holder's namespaces")
        return
    try:
        _link()
    except OSError as exc:
        log.debug("Failed to create /dev symlinks: %s", exc)


def apply_special_mounts(
    rootfs: str,
    holder: NamespaceHolder | None,
    *,
    max_isolation: bool,
    minimal: bool,
    use_userns: bool = False,
    mapping: OwnerMap | None = None,
) -> bool:
    """Apply the special filesystem mounts (/dev, /sys, /proc, …) into *rootfs*.

    Fresh first, bind as the fallback: a kernel or SELinux refusal of the
    tmpfs /dev, the sysfs or the devpts falls back to binding the host tree
    with a warning, except under maximum isolation, where a refused tmpfs
    leaves the container's own /dev populated with the nodes, still not a
    host bind. Runs inside the holder's mount namespace when *holder* is
    given. Return whether the guest uses a bind of the host's /dev.
    """
    from chroot_distro.commands.login import bindings

    specials = bindings.get_special_mounts(
        rootfs,
        max_isolation=max_isolation,
        use_userns=use_userns,
        enable_usb=not minimal and not max_isolation,
        enable_binfmt=not minimal and not max_isolation,
    )

    if use_userns:
        _bind_host_sys(rootfs, holder)

    binfmt_sm = None
    fresh_dev = False
    host_dev = False
    shared_pts = False
    for special in specials:
        sm = replace(special, mkdir=False) if host_dev and special.target.startswith("/dev/") else special
        if mapping is not None:
            if sm.fstype == "tmpfs":
                sm = replace(sm, options=f"{sm.options},uid={mapping.uid},gid={mapping.gid}")
            elif sm.fstype == "devpts":
                sm = replace(sm, options=sm.options.replace("gid=5,", f"gid={mapping.gid + 5},"))
        # binfmt_misc mounts under /proc/sys; the read-only mask there must
        # land first or it covers the binfmt mount.
        if sm.fstype == "binfmt_misc":
            binfmt_sm = sm
            continue
        if sm.fstype == "tmpfs" and sm.target == "/dev":
            fresh_dev = mount_manager.apply_special_mount(rootfs, sm, holder=holder, force_optional=True)
            if not fresh_dev and not max_isolation:
                warn("Could not mount a fresh tmpfs /dev; falling back to a host /dev bind.")
                host_dev = True
                mount_manager.safe_mount(
                    "/dev",
                    os.path.join(rootfs, "dev"),
                    rootfs=rootfs,
                    holder=holder,
                    recursive=use_userns,
                    # A stale MNT_LOCKED mount can shadow /dev without ptmx;
                    # detect and mount over.
                    required_child="ptmx",
                )
            if not fresh_dev and max_isolation:
                # SELinux on some Android kernels denies the tmpfs; the
                # container's own /dev with the nodes is still not a host
                # bind.
                warn("Could not mount a fresh tmpfs /dev; using the container's own /dev directory.")
            if fresh_dev or max_isolation:
                mount_manager.create_dev_nodes(rootfs, bindings.DEFAULT_DEV_NODES, holder=holder, use_userns=use_userns)
            continue
        if sm.fstype == "sysfs" and sm.target == "/sys":
            if not mount_manager.apply_special_mount(rootfs, sm, holder=holder):
                warn("Could not mount a fresh sysfs; falling back to a host /sys bind.")
                _bind_host_sys(rootfs, holder)
            continue
        if sm.fstype == "devpts":
            shared_pts = mount_manager._devpts_single_instance()
            try:
                if not mount_manager.apply_special_mount(rootfs, sm, holder=holder):
                    raise MountError("devpts unavailable")
            except MountRollbackError:
                raise
            except (OSError, RuntimeError, MountError):
                shared_pts = True
                warn("Could not mount a fresh devpts; falling back to the host /dev/pts bind.")
                mount_manager.safe_mount(
                    "/dev/pts", os.path.join(rootfs, "dev", "pts"), rootfs=rootfs, holder=holder,
                    create=not host_dev, replace_existing=True,
                )
            continue
        if not mount_manager.apply_special_mount(rootfs, sm, holder=holder) and sm.fstype == "proc":
            raise MountError("Could not mount a fresh procfs")

    if fresh_dev or max_isolation:
        _ensure_ptmx(rootfs, holder, use_userns=use_userns, shared_pts=shared_pts)
        _ensure_dev_symlinks(rootfs, holder)

    _apply_masked_paths(rootfs, holder, masked=bindings.masked_paths(), readonly=bindings.READONLY_PATHS)

    if binfmt_sm is not None:
        mount_manager.apply_special_mount(rootfs, binfmt_sm, holder=holder)
    return host_dev


def _apply_masked_paths(
    rootfs: str,
    holder: NamespaceHolder | None,
    masked: list[str],
    readonly: tuple[str, ...],
) -> None:
    """Apply the masked and read-only path sets, wherever they resolve.

    docker-default's lists, every mode: a file is covered by a verified
    /dev/null bind, a directory by a read-only tmpfs, and a read-only entry
    by a self-bind remounted ro. A path the guest's filesystems do not carry
    is skipped quietly (kernels and modes differ). With a holder the work
    runs inside its namespaces, where those filesystems live.
    """
    def _open_rootfs() -> int:
        return mount_targets.open_rootfs_fd(rootfs)

    def _protect(path: str, read_only: bool, rootfs_fd: int = -1) -> bytes:
        parts = path.lstrip("/").split("/")
        try:
            fd = mount_targets.resolve_mount_target(rootfs, parts, create=False, rootfs_fd=rootfs_fd)
            if fd is None:
                return b""
            try:
                is_dir = stat.S_ISDIR(os.fstat(fd).st_mode)
            finally:
                os.close(fd)
            if read_only:
                done = mount_targets.readonly_path(rootfs, parts, rootfs_fd=rootfs_fd)
            else:
                done = mount_targets.mask_path(rootfs, parts, is_dir=is_dir, rootfs_fd=rootfs_fd)
        except (OSError, MountError):
            done = False
        return b"1" if done else b"0"

    for paths, read_only in ((masked, False), (readonly, True)):
        for path in paths:
            def _one(rootfs_fd: int = -1, target: str = path, ro: bool = read_only) -> bytes:
                return _protect(target, ro, rootfs_fd)

            result = _one() if holder is None else holder.call(_one, prepare=_open_rootfs)
            if result in (None, b"0"):
                warn(f"Could not apply the mount protection for {path}.")


def probe_isolation(*, warn_on_gaps: bool = True, shifted: bool = False) -> NamespaceProbeResult:
    """Probe kernel namespace support, optionally emitting warnings for gaps.

    Thin wrapper over :func:`namespace.probe_and_report_namespaces` so callers
    share the "probe, then warn about missing recommended/enhancement
    namespaces" step. Inspect ``.missing_mandatory`` on the result to decide
    whether isolation can proceed at all.
    """
    result = namespace.probe_and_report_namespaces(shifted=True) if shifted else namespace.probe_and_report_namespaces()
    if not result.missing_mandatory:
        # Stay silent when everything is working; only speak up about gaps
        # (missing recommended/enhancement namespaces, or a user namespace whose
        # in-userns mounts were rejected). No "all good" banner in normal runs.
        has_gaps = result.missing_recommended or result.missing_enhancements or not result.userns_mounts_ok
        if warn_on_gaps and has_gaps:
            namespace.emit_isolation_warnings(result)
    return result


def prepare_shifted_mounts(rootfs: str, *, mapping: OwnerMap) -> None:
    """Prepare guest mounts while PID 1 still has its host setup credentials."""
    root = mount_targets.open_rootfs_fd(rootfs)
    try:
        mount_manager.refuse_rootfs_mounts(root)
        owner = (mapping.uid, mapping.gid)
        for parts in (("proc",), ("sys",), ("dev", "pts"), ("dev", "shm")):
            target = dirfd.descend_at(root, parts, create=True, mkdir_mode=0o755, mkdir_owner=owner)
            os.close(target)
    finally:
        os.close(root)
    apply_special_mounts(rootfs, None, max_isolation=True, minimal=True, use_userns=False, mapping=mapping)


def choose_ownership(rootfs: str, current: OwnerMap | None) -> OwnerMap | None:
    """Choose on-disk ownership for an isolated start using the actual rootfs."""
    mapping = namespace._allocated_owners()
    if mapping is None:
        warn("No reserved UID and GID ranges. Continuing without ID remapping.")
        return None
    if current is None and namespace.probe_rootfs_remap(rootfs, mapping, shifted=False):
        return None
    try:
        available = namespace.probe_unshare_flags(shifted=True)
    except NamespaceError as exc:
        warn(f"ID remapping is unavailable: {exc}")
        return None
    if not available & CLONE_NEWUSER:
        warn("A user namespace is unavailable. Continuing without ID remapping.")
        return None
    if current == mapping and not namespace.probe_rootfs_remap(rootfs, mapping, shifted=True):
        warn("Shifted ID mapping is unavailable. Continuing with the remaining isolation.")
        return None
    return mapping


def validate_shifted_rootfs(rootfs: str, mapping: OwnerMap) -> None:
    if not namespace.probe_rootfs_remap(
        rootfs, mapping, shifted=True, prepare=partial(prepare_shifted_mounts, mapping=mapping),
    ):
        raise NamespaceError("the kernel could not start a guest with the shifted IDs")


@contextlib.contextmanager
def max_isolation_session(
    container_key: str,
    rootfs: str,
    *,
    root_fd: int | None = None,
    minimal: bool = False,
    dist_type: str = "normal",
    hostname: str | None = None,
    shift: OwnerMap | None = None,
) -> Iterator[NamespaceHolder | None]:
    """Set up a maximum-isolation namespace holder around *rootfs* and yield it.

    Convenience wrapper that composes the primitives above for callers with no
    richer requirements (currently ``build``): acquire a *chrooted* holder,
    finalize it, write ``/etc/resolv.conf`` so DNS keeps working, bind the
    (max-isolation → empty) host set, then the special mounts.

    Yields the live :class:`NamespaceHolder`, or ``None`` when the kernel lacks
    the mount namespace (the caller should then fall back to a non-isolated
    run). All mounts and the holder are torn down on exit.
    """
    from chroot_distro.commands.login import bindings

    probe_result = probe_isolation(shifted=True) if shift is not None else probe_isolation()
    if probe_result.missing_mandatory:
        if shift is not None:
            raise NamespaceError("A shifted build rootfs requires a mount namespace.")
        warn(
            "Mount namespace (CLONE_NEWNS) is unavailable on this kernel; "
            "cannot isolate this step. Running without isolation."
        )
        yield None
        return

    with namespace._state_dir(container_key, create=True) as state_fd:
        holder: NamespaceHolder | None = None
        try:
            if shift is None:
                holder = namespace.acquire_holder(container_key, rootfs=rootfs, state_fd=state_fd)
            else:
                holder = namespace.acquire_holder(
                    container_key, rootfs=rootfs, state_fd=state_fd, shift=shift,
                    prepare_shifted=partial(prepare_shifted_mounts, mapping=shift),
                )
            finalize_holder(holder, container_key, hostname=hostname or container_key, state_fd=state_fd)
            use_userns = bool(holder.ns_flags & CLONE_NEWUSER)

            if shift is None:
                write_resolv_conf(rootfs, root_fd=root_fd)
            else:
                write_resolv_conf(rootfs, root_fd=root_fd, owner=(shift.uid, shift.gid))

            # Maximum isolation binds nothing from the host, so this set is
            # normally empty.
            resolved_binds, recursive_targets = bindings.get_bindings(
                rootfs=rootfs,
                minimal=minimal,
                isolated=True,
                max_isolation=True,
                use_namespaces=True,
                use_userns=use_userns,
                dist_type=dist_type,
            )
            if shift is None:
                with contextlib.suppress(Exception):
                    mount_manager.unmount_all(rootfs, holder=holder)

            apply_bind_mounts(
                rootfs, resolved_binds, holder=holder, use_userns=use_userns, recursive_targets=tuple(recursive_targets)
            )

            if shift is None:
                apply_special_mounts(rootfs, holder, max_isolation=True, minimal=minimal, use_userns=use_userns)

        except NamespaceError as exc:
            if shift is not None:
                raise
            warn(f"Failed to set up isolation: {exc}. Running without isolation.")
            if holder is not None:
                _teardown(container_key, rootfs, holder, state_fd=state_fd)
                holder = None
            yield None
        else:
            yield holder
        finally:
            if holder is not None:
                _teardown(container_key, rootfs, holder, state_fd=state_fd)


@contextlib.contextmanager
def namespace_session(
    container_key: str,
    rootfs: str,
    *,
    root_fd: int | None = None,
    minimal: bool = True,
    dist_type: str = "normal",
    hostname: str | None = None,
) -> Iterator[NamespaceHolder | None]:
    """Set up a namespace-only (CD_USE_NS) holder around *rootfs* and yield it.

    Sibling of :func:`max_isolation_session` with the *default* mount set:
    the holder is NOT chrooted, the host binds stay (``isolated=False``),
    and only the namespaces (mount/PID/UTS/IPC) separate the step from the
    host. Yields ``None`` when the kernel lacks the mount namespace so the
    caller can fall back to a plain run.
    """
    from chroot_distro.commands.login import bindings

    probe_result = probe_isolation()
    if probe_result.missing_mandatory:
        warn(
            "Mount namespace (CLONE_NEWNS) is unavailable on this kernel; "
            "cannot namespace this step. Running without namespaces."
        )
        yield None
        return

    with namespace._state_dir(container_key, create=True) as state_fd:
        holder: NamespaceHolder | None = None
        try:
            # No rootfs=, so the namespace-only holder is not chrooted, matching
            # login's non-max path.
            holder = namespace.acquire_holder(container_key, state_fd=state_fd, target_rootfs=rootfs)
            finalize_holder(holder, container_key, hostname=hostname or container_key, state_fd=state_fd)
            use_userns = bool(holder.ns_flags & CLONE_NEWUSER)

            write_resolv_conf(rootfs, root_fd=root_fd)

            resolved_binds, recursive_targets = bindings.get_bindings(
                rootfs=rootfs,
                minimal=minimal,
                isolated=False,
                max_isolation=False,
                use_namespaces=True,
                use_userns=use_userns,
                dist_type=dist_type,
            )
            with contextlib.suppress(Exception):
                mount_manager.unmount_all(rootfs, holder=holder)

            apply_bind_mounts(
                rootfs,
                resolved_binds,
                holder=holder,
                use_userns=use_userns,
                best_effort_sources=bindings.best_effort_bind_sources(),
                recursive_targets=tuple(recursive_targets),
            )

            apply_special_mounts(rootfs, holder, max_isolation=False, minimal=minimal, use_userns=use_userns)

        except NamespaceError as exc:
            warn(f"Failed to set up namespaces: {exc}. Running without namespaces.")
            if holder is not None:
                _teardown(container_key, rootfs, holder, state_fd=state_fd)
                holder = None
            yield None
        else:
            yield holder
        finally:
            if holder is not None:
                _teardown(container_key, rootfs, holder, state_fd=state_fd)


def _teardown(
    container_key: str, rootfs: str, holder: NamespaceHolder, *, state_fd: int | None = None
) -> None:
    """Unmount everything in the holder and release it (best-effort)."""
    with contextlib.suppress(Exception):
        mount_manager.unmount_all(rootfs, holder=holder)
    with contextlib.suppress(Exception):
        namespace.release_holder(container_key, holder, state_fd=state_fd)
