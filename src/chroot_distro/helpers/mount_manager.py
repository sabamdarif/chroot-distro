# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Every mount and unmount a container needs, and the policy for when one fails.

Binds, special filesystems, /dev nodes, propagation changes and teardown all pass
through here, so `syscalls/mount.py` stays a thin syscall wrapper and the decisions
live in one file. Every function takes an optional *holder*: with one, the work is
done inside that holder's mount namespace through `holder.do_*` or `holder.call`,
because a mount made from the host's view is not the mount the guest sees, and a
target on a tmpfs that only exists inside the namespace cannot even be created from
outside.

Every mount target is resolved by descriptor (`helpers/mount_targets.py`) rather
than a joined name: the rootfs is untrusted input, and mount(2) resolving a name
through a symlink the image planted is the host-write hole the walk refuses.

An existing mount at a target is normally trusted, since concurrent sessions share
mounts, and the exceptions are what most of the code here is for. A mount left by a
dead namespace is MNT_LOCKED, so umount2 refuses it with EINVAL and the only way past
is to stack the right mount on top: `required_child` (`ptmx` for the /dev bind) and the
devpts `ptmxmode=666` probe are how such a mount is recognised. Before stacking, the
covered mount is made private, or the new mount propagates a copy onto the host
original it shares a peer group with.

The mount table is read, never guessed. `/proc/mounts` lists in mount order, so the
*last* matching line is the visible top of a stack; paths in it are octal-escaped
(`decode_mount_path`) and canonical, which is what lets the prefix scan skip a
realpath per line on Android tables with hundreds of entries.

Failures are graded rather than uniform. A refused unmount falls back to MNT_DETACH,
and for the targets that routinely EBUSY on logout (`_BUSY_PRONE_BASENAMES`) that
fallback is expected and stays at debug level. A special mount marked optional, or
forced optional by the caller, returns False instead of raising. A tmpfs mount can
retry without a size limit, keeping its mode and VFS flags.
`ensure_no_mounts` is the opposite and must stay that way: a leftover mount under a
rootfs about to be deleted is host data, so it raises rather than proceed.

A rootfs on a filesystem that denies suid or exec (Android's `/data`) gets a
self-bind with those flags cleared, `ensure_rootfs_exec`, recorded by a marker in
the container directory and released by `unmount_all` in the host namespace.
Teardown checks mount identity and confirms its absence before clearing its marker.
Remounting the host
filesystem would change the flags for everything on it, not just this container.

Two platform-shaped paths. A single-instance devpts kernel has one global superblock,
so a devpts mount(2) would reconfigure the host's /dev/pts until reboot, and the host
instance is bound instead. Inside a user namespace mknod of a device node is EPERM
even for root, so `create_dev_nodes` binds the host's real node over a stub, which the
kernel does allow. `deep_clean_container_mounts` is the Termux endgame: stale mounts
whose origin is another namespace (magiskd's, after `su --mount-master`) propagate in
as locked slaves, and unmounting a slave never removes its master, so it forks a child
per namespace, setns(2)s in and unmounts at the origin. The fork is not optional: the
caller's own mount namespace must come back unchanged.
"""

from __future__ import annotations

import contextlib
import errno
import functools
import logging
import os
import stat
import sys
from collections.abc import Callable
from functools import partial
from typing import TYPE_CHECKING

from chroot_distro.dirfd import _chmod_fd, _mount_id
from chroot_distro.exceptions import MountError, MountRefusedError, MountRollbackError
from chroot_distro.helpers import mount_targets
from chroot_distro.message import warn
from chroot_distro.paths import container_rootfs_exec_marker
from chroot_distro.syscalls._constants import (
    MS_BIND,
    MS_NOEXEC,
    MS_NOSUID,
    MS_PRIVATE,
    MS_REMOUNT,
    MS_SLAVE,
)
from chroot_distro.syscalls.mount import (
    MountInfo,
    _parse_and_split_mount_options,
    decode_mount_path,
    fd_path,
    native_mount,
    read_mountinfo,
    set_propagation,
)
from chroot_distro.syscalls.umount import native_umount

if TYPE_CHECKING:
    from chroot_distro.helpers.namespace import NamespaceHolder

log = logging.getLogger(__name__)


def _mounts_under_rootfs_from_lines(lines: list[str], rootfs: str, *, include_root: bool = False) -> list[str]:
    rootfs_abs = os.path.realpath(rootfs)
    # Kernel mount paths are canonical, so cheap prefix checks avoid a
    # realpath per line (Android tables have hundreds of entries).
    prefixes = {os.path.normpath(rootfs), rootfs_abs}
    active_mounts: list[str] = []
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        mount_point = decode_mount_path(parts[1])
        if not any(mount_point == p or mount_point.startswith(p + os.sep) for p in prefixes):
            continue
        if mount_point in prefixes:
            if include_root:
                active_mounts.append(mount_point)
            # A mount at the rootfs itself is the Tier B idmapped stack the
            # whole container runs on, not a stale bind to sweep away.
            continue
        active_mounts.append(mount_point)
    active_mounts.reverse()
    active_mounts.sort(key=lambda p: p.count(os.sep), reverse=True)
    return active_mounts


def _read_proc_mounts_lines(holder: NamespaceHolder | None) -> list[str]:
    if holder is not None:
        text = holder.get_proc_mounts()
        if not text:
            raise MountError("Failed to read the holder's mount table")
        return text.splitlines()
    try:
        with open("/proc/self/mounts", errors="surrogateescape") as f:
            return f.readlines()
    except OSError as e:
        raise MountError(f"Failed to read /proc/mounts: {e}") from e


def get_active_mounts(
    rootfs: str, holder: NamespaceHolder | None = None, *, include_root: bool = False
) -> list[str]:
    """Return mount points deepest first, optionally including the rootfs."""
    lines = _read_proc_mounts_lines(holder)
    return _mounts_under_rootfs_from_lines(lines, rootfs, include_root=include_root)


def refuse_rootfs_mounts(rootfs_fd: int) -> None:
    """Require a readable mount table with no mounts at or under the pinned rootfs."""
    rootfs = os.readlink(fd_path(rootfs_fd))
    try:
        table = read_mountinfo()
    except (OSError, ValueError) as exc:
        raise MountError(f"Failed to read mountinfo: {exc}") from exc
    if os.readlink(fd_path(rootfs_fd)) != rootfs:
        raise MountError(f"Rootfs moved while checking mounts at {rootfs}. Retry once it is idle.")
    prefix = rootfs.rstrip("/") + "/"
    mounts = [entry.target for entry in table.values() if entry.target == rootfs or entry.target.startswith(prefix)]
    if mounts:
        raise MountError(f"Active mounts at or under {rootfs}: {mounts}. Unmount them before retrying.")


def rootfs_mount_check(rootfs_fd: int) -> Callable[[int], None]:
    """Check the rootfs mount table and return a guard for opened entries."""
    refuse_rootfs_mounts(rootfs_fd)
    try:
        mount_id = _mount_id(rootfs_fd)
    except OSError as exc:
        if exc.errno != errno.ENOTSUP:
            raise
        device = os.fstat(rootfs_fd).st_dev

        # Older Android kernels lack fdinfo mount IDs. Recheck before descending a directory.
        def check_legacy(fd: int) -> None:
            st = os.fstat(fd)
            if st.st_dev != device:
                raise OSError(errno.EXDEV, "rootfs entry is on another filesystem")
            if stat.S_ISDIR(st.st_mode):
                refuse_rootfs_mounts(fd)

        return check_legacy

    def check(fd: int) -> None:
        if _mount_id(fd) != mount_id:
            raise OSError(errno.EXDEV, "rootfs entry is on another mount")

    return check


def is_mounted(target: str, holder: NamespaceHolder | None = None) -> bool:
    """Check if a specific path is currently a mount point."""
    lines = _read_proc_mounts_lines(holder)
    target_abs = os.path.abspath(target)
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        if decode_mount_path(parts[1]) == target_abs:
            return True
    return False


# Mount options accepted in a --bind spec that are not kernel mount(2)
# options and must not be passed to `mount -o`. `z`/`Z` are Docker/Podman
# SELinux relabel hints; a plain chroot has no label context to apply them,
# so they are silently dropped (with a debug note).
_NON_KERNEL_BIND_OPTIONS = frozenset({"z", "Z"})


def _filter_bind_options(options: str) -> str:
    """Return *options* with non-kernel relabel flags (z/Z) removed."""
    kept: list[str] = []
    for raw_opt in options.split(","):
        opt = raw_opt.strip()
        if not opt:
            continue
        if opt in _NON_KERNEL_BIND_OPTIONS:
            log.debug("Ignoring SELinux relabel bind option '%s' (no label context in chroot)", opt)
            continue
        kept.append(opt)
    return ",".join(kept)


def safe_mount(
    source: str,
    target: str,
    *,
    rootfs: str,
    holder: NamespaceHolder | None = None,
    recursive: bool = False,
    options: str = "",
    required_child: str = "",
    create: bool = True,
    replace_existing: bool = False,
) -> None:
    """Safely bind-mount *source* onto *target* under *rootfs*.

    The target is resolved by descriptor (mount_targets.bind_mount_fd): every
    component is opened O_NOFOLLOW off the rootfs, and mount(2) is handed the
    leaf's procfs fd name, so a symlink the image planted on the target path
    is refused (MountRefusedError) rather than followed to a host location.

    When *required_child* is given (e.g. ``"ptmx"`` for the /dev bind), an
    already-mounted target is only trusted if that child entry exists;
    otherwise the bind is stacked on top. This recovers from stale
    MNT_LOCKED mounts (whose origin namespace died) that shadow the target
    but lack what the guest needs and cannot be unmounted.

    When *options* is given (e.g. ``"ro"`` or ``"ro,nosuid"``), a second
    remount pass applies them, re-resolving the leaf first: a descriptor
    opened before the bind still names the pre-bind mount.
    """
    source_abs = os.path.realpath(source)
    if not os.path.exists(source_abs):
        raise MountError(f"Mount source does not exist: {source}")

    source_is_dir = os.path.isdir(source_abs)

    parts = mount_targets.guest_parts(rootfs, target)
    if not parts:
        raise MountRefusedError("cannot bind over the rootfs")
    want = "dir" if source_is_dir else "any"

    mount_path = os.path.join(os.path.realpath(rootfs), *parts)
    already_mounted = is_mounted(mount_path, holder=holder)
    if already_mounted and not replace_existing:
        # Normally an existing mount is trusted (concurrent sessions share
        # mounts). But a stale mount from a dead namespace can shadow the
        # target while missing what the guest needs, e.g. a leftover
        # MNT_LOCKED tmpfs on /dev without a ptmx node, which umount2
        # cannot remove (EINVAL). When *required_child* is set, probe for
        # it and mount over the stale mount when it is missing.
        if not required_child or holder is not None or os.path.exists(os.path.join(target, required_child)):
            return
        log.debug(
            "Target %s is mounted but missing '%s'; mounting %s over the stale mount",
            target,
            required_child,
            source,
        )

    kernel_options = _filter_bind_options(options)

    def _do_mount(rootfs_fd: int = -1) -> bytes:
        try:
            if already_mounted:
                fd = mount_targets.resolve_mount_target(rootfs, parts, create=False, rootfs_fd=rootfs_fd)
                if fd is None:
                    raise MountError(f"Mounted target disappeared: {target}")
                try:
                    set_propagation(fd_path(fd), MS_SLAVE)
                finally:
                    os.close(fd)
            mount_targets.bind_mount_fd(
                source_abs,
                rootfs,
                parts,
                want=want,
                recursive=recursive,
                options=kernel_options,
                create=create,
                rootfs_fd=rootfs_fd,
                restrict_propagation=True,
            )
        except MountRollbackError as exc:
            return os.fsencode(str(exc))
        except (OSError, MountError) as exc:
            # The child's exception cannot cross holder.call; stderr still
            # reaches the user, matching what the old do_bind_mount child did.
            sys.stderr.write(f"safe_mount: {source} -> {target}: {exc}\n")
            raise
        return b""

    if holder is not None:
        # A mount only reaches the guest from inside the holder's mount
        # namespace, so the walk and the mount both run there. The rootfs is
        # opened before the mapped id is re-asserted, so a subordinate map
        # whose view cannot traverse the path still gets its walk base.
        result = holder.call(_do_mount, prepare=partial(mount_targets.open_rootfs_fd, rootfs))
        if result is None:
            raise MountError(f"Failed to mount {source} to {target} inside the holder's namespaces")
        if result:
            raise MountRollbackError(os.fsdecode(result))
    else:
        try:
            result = _do_mount()
        except (OSError, MountError) as e:
            raise MountError(f"Failed to mount {source} to {target}: {e}") from e
        if result:
            raise MountRollbackError(os.fsdecode(result))


def create_dev_nodes(
    rootfs: str,
    nodes,
    holder: NamespaceHolder | None = None,
    *,
    use_userns: bool = False,
) -> None:
    """Populate the fresh tmpfs ``/dev`` with the minimal device nodes.

    *nodes* is an iterable of ``(name, major, minor, mode)`` tuples. Used for
    the fresh tmpfs ``/dev`` every mode mounts, where the host ``/dev`` is
    intentionally not bind-mounted. On single-instance kernels the caller
    also requests the legacy ``/dev/ptmx`` device node.

    Every path is addressed through the descriptor walk in
    :mod:`chroot_distro.helpers.mount_targets`, so a symlink the image planted
    under ``dev`` cannot redirect a mknod or a bind onto the host. Each made
    node is reopened and inode-verified (type and major:minor) before the
    chmod, so a name swapped in between cannot pass off a lookalike.

    Two strategies:

    * **mknod** (default) creates real device nodes on the new tmpfs. This is
      how a privileged mount namespace without a user namespace works.
    * **bind** (*use_userns*): inside a user namespace the kernel forbids
      ``mknod`` of device nodes (EPERM) even for root, which would leave e.g.
      ``/dev/null`` missing, and a later shell redirect then creates a plain file
      in its place, breaking it for non-root users. So when a user namespace is
      active we instead **bind-mount the host's real device node** (``/dev/null``
      etc.) onto a stub in the tmpfs ``/dev``; binding an existing device node
      is permitted in a user namespace.

    Failures are non-fatal and logged at debug level.
    """

    def _bind_node(name: str, rootfs_fd: int = -1) -> None:
        mount_targets.bind_mount_fd(os.path.join("/dev", name), rootfs, ["dev", name], want="any", rootfs_fd=rootfs_fd)

    def _make_node(name: str, major: int, minor: int, mode: int) -> None:
        dev_fd = mount_targets.resolve_mount_target(rootfs, ["dev"], want="dir", create=True)
        if dev_fd is None:
            # create=True makes this unreachable; the return type does not know.
            raise MountError(f"cannot open {rootfs}/dev")
        try:
            try:
                os.lstat(name, dir_fd=dev_fd)
                return  # an entry is already there; never clobber it
            except FileNotFoundError:
                pass
            os.mknod(name, mode | stat.S_IFCHR, os.makedev(major, minor), dir_fd=dev_fd)
            node_fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dev_fd)
            try:
                if not mount_targets.verify_dev_node(node_fd, major, minor):
                    # Not the node mknod just made: something took the name.
                    raise MountError(f"/dev/{name} did not verify as char {major}:{minor}")
                _chmod_fd(node_fd, mode)
            finally:
                os.close(node_fd)
        finally:
            os.close(dev_fd)

    for name, major, minor, mode in nodes:
        if use_userns:
            source = os.path.join("/dev", name)
            if not os.path.exists(source):
                log.debug("Skipping /dev/%s bind: host node %s missing", name, source)
                continue

            def _bind(n: str = name, rootfs_fd: int = -1) -> bytes:
                _bind_node(n, rootfs_fd)
                return b""

            if holder is not None:
                # The stub target lives on a tmpfs only the holder's mount
                # namespace holds, so the walk and the bind both run there;
                # the rootfs walk base is opened before the mapped id is
                # re-asserted, as in safe_mount.
                if holder.call(_bind, prepare=partial(mount_targets.open_rootfs_fd, rootfs)) is None:
                    log.debug("Could not bind device node %s in the holder's namespaces", name)
                continue
            try:
                _bind_node(name)
            except (OSError, MountError) as exc:
                log.debug("Bind of device node /dev/%s failed: %s", name, exc)
            continue

        def _make(n: str = name, mj: int = major, mn: int = minor, md: int = mode) -> bytes:
            _make_node(n, mj, mn, md)
            return b""

        if holder is not None:
            if holder.call(_make) is None:
                log.debug("Could not create device node %s in the holder's namespaces", name)
            continue
        try:
            _make_node(name, major, minor, mode)
        except (OSError, MountError) as exc:
            log.debug("Could not create device node /dev/%s: %s", name, exc)


# Targets that routinely EBUSY on logout (open ptys/segments, nested
# submounts); the lazy-detach fallback handles them, so log at debug
# instead of warning.
_BUSY_PRONE_BASENAMES = frozenset(
    {"dev", "pts", "shm", "run", "proc", "sys", "apex", "system", "vendor", "odm", "product", "system_ext"}
)


def _is_busy_prone_target(target: str) -> bool:
    base = os.path.basename(os.path.realpath(target).rstrip(os.sep))
    return base in _BUSY_PRONE_BASENAMES


def safe_unmount(target: str, holder: NamespaceHolder | None = None) -> None:
    """Safely unmount a target path.

    Falls back to lazy unmount if normal unmount fails. For recursive bind
    targets the "target is busy" fallback is expected, so it is logged at
    debug level instead of warning the user.
    """
    if holder is not None:
        if not is_mounted(target, holder=holder):
            return
        # Unmount inside the holder's mount namespace. do_umount already retries
        # with a lazy unmount. If even that fails (e.g. a special submount such
        # as sys/firmware/efi/efivars pulled in by a recursive /sys bind under a
        # user namespace), it is non-fatal: the holder's mount namespace is torn
        # down in full when the holder is killed, so nothing leaks.
        try:
            holder.do_umount(target)
        except (MountError, OSError) as e:
            log.debug("Non-fatal: unmount of %s inside namespace failed: %s", target, e)
        return

    try:
        native_umount(target)
    except OSError as e:
        if e.errno in (errno.EINVAL, errno.ENOENT):
            # EINVAL: "not mounted", already gone. ENOENT: the mount point
            # vanished, e.g. a shared-propagation peer was removed when its
            # sibling was unmounted. Either way there is nothing to unmount.
            log.debug("umount reports '%s' is not mounted; treating as already unmounted.", target)
            return
        err_msg = str(e)
        if _is_busy_prone_target(target):
            log.debug("umount of %s failed (%s); detaching lazily (MNT_DETACH).", target, err_msg)
        else:
            warn(f"Unmounting {target} failed ({err_msg}); detaching lazily (MNT_DETACH) instead.")
        try:
            native_umount(target, lazy=True)
        except OSError as e_lazy:
            if e_lazy.errno in (errno.EINVAL, errno.ENOENT):
                log.debug("Lazy umount reports '%s' is not mounted; treating as already unmounted.", target)
                return
            raise MountError(f"Failed to unmount {target} (lazy umount also failed): {e_lazy}") from e_lazy


def _containing_mount_options(path: str) -> str:
    """Return the option field of the deepest mount holding *path*."""
    path_abs = os.path.normpath(os.path.realpath(path))
    best_len = -1
    options = ""
    try:
        with open("/proc/self/mounts") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                mount_point = decode_mount_path(parts[1])
                if path_abs != mount_point and not path_abs.startswith(mount_point.rstrip("/") + os.sep):
                    continue
                if len(mount_point) > best_len:
                    best_len = len(mount_point)
                    options = parts[3]
    except OSError:
        return ""
    return options


def _rootfs_exec_marker(rootfs: str) -> str:
    return container_rootfs_exec_marker(os.path.realpath(rootfs))


def _has_exec_marker(marker: str) -> bool:
    try:
        mode = os.lstat(marker).st_mode
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise MountError(f"Invalid rootfs exec marker at {marker}")
    return True


def _rootfs_mount(rootfs: str, *, require_self_bind: bool = False) -> MountInfo | None:
    try:
        mounts = read_mountinfo()
    except OSError as exc:
        raise MountError(f"Cannot read mount table for {rootfs}: {exc}") from exc
    exact = [entry for entry in mounts.values() if entry.target == rootfs]
    if not exact:
        return None
    entry = exact[-1]
    if not require_self_bind:
        return entry
    parent = mounts.get(entry.parent_id)
    if len(exact) == 1 and parent is not None and entry.device == parent.device:
        relative = os.path.relpath(rootfs, parent.target)
        if relative != "." and relative != ".." and not relative.startswith("../"):
            expected = os.path.normpath(os.path.join(parent.root, relative))
            if entry.root == expected:
                return entry
    raise MountError(f"Cannot identify the rootfs exec bind at {rootfs}")


def ensure_rootfs_exec(rootfs: str) -> bool:
    """Bind the rootfs onto itself with suid and exec when its filesystem denies them.

    Android mounts /data nosuid (some hosts add noexec), so a guest's setuid
    binaries and executables on the rootfs would be refused. Remounting the
    host filesystem would change flags for every mount of that superblock, so
    the rootfs gets a bind of itself with only those two flags cleared. The
    bind is made a slave before mounting anything beneath it. A marker under the
    container's directory records it, and `unmount_all` removes both.
    """
    rootfs_abs = os.path.normpath(os.path.realpath(rootfs))
    marker = _rootfs_exec_marker(rootfs_abs)
    marked = _has_exec_marker(marker)
    mounted = _rootfs_mount(rootfs_abs, require_self_bind=marked)
    denied = MS_NOSUID | MS_NOEXEC
    if mounted is not None:
        flags, _data = _parse_and_split_mount_options(mounted.options)
        if marked and flags & denied:
            raise MountError(f"Rootfs exec bind still denies suid or exec at {rootfs_abs}. Unmount it and retry.")
        return False
    if marked:
        os.unlink(marker)
    flags, _data = _parse_and_split_mount_options(_containing_mount_options(rootfs_abs))
    if not flags & denied:
        return False

    try:
        os.close(os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
    except OSError as exc:
        log.debug("Not creating the rootfs exec mount: %s: %s", marker, exc)
        return False

    rootfs_fd = mount_targets.open_rootfs_fd(rootfs_abs)
    if rootfs_fd < 0:
        with contextlib.suppress(OSError):
            os.unlink(marker)
        return False
    try:
        target = fd_path(rootfs_fd)
        native_mount(target, target, None, MS_BIND, None)
    except OSError as exc:
        log.debug("Could not bind the rootfs %s onto itself: %s", rootfs_abs, exc)
        with contextlib.suppress(OSError):
            os.unlink(marker)
        return False
    finally:
        with contextlib.suppress(OSError):
            os.close(rootfs_fd)

    # A descriptor opened before the bind still names the old mount, so the
    # remount re-resolves the rootfs after the bind has landed.
    remount_fd = mount_targets.open_rootfs_fd(rootfs_abs)
    try:
        if remount_fd < 0:
            raise OSError("cannot reopen the rootfs after the self-bind")
        try:
            set_propagation(fd_path(remount_fd), MS_SLAVE)
        except OSError as exc:
            raise MountError(f"Could not stop mount propagation from {rootfs_abs}: {exc}") from exc
        native_mount("", fd_path(remount_fd), None, MS_REMOUNT | MS_BIND | (flags & ~denied), None)
    except (OSError, MountError) as exc:
        release_rootfs_exec(rootfs_abs)
        if isinstance(exc, MountError):
            raise
        log.debug("Could not enable suid/exec on the rootfs %s: %s", rootfs_abs, exc)
        return False
    finally:
        if remount_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(remount_fd)
    return True


def release_rootfs_exec(rootfs: str, *, clear_marker: bool = True) -> None:
    """Remove the self-bind `ensure_rootfs_exec` made, if it is still there."""
    rootfs_abs = os.path.normpath(os.path.realpath(rootfs))
    marker = _rootfs_exec_marker(rootfs_abs)
    if not _has_exec_marker(marker):
        return
    if _rootfs_mount(rootfs_abs, require_self_bind=True) is not None:
        safe_unmount(rootfs_abs)
        if _rootfs_mount(rootfs_abs) is not None:
            raise MountError(f"Rootfs exec bind remains mounted at {rootfs_abs}")
    if clear_marker:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(marker)


def unmount_all(rootfs: str, holder: NamespaceHolder | None = None) -> None:
    """Unmount all active mount points nested under rootfs in correct order."""
    mounts = get_active_mounts(rootfs, holder=holder)
    while mounts:
        for target in mounts:
            try:
                safe_unmount(target, holder=holder)
            except MountError as exc:
                log.debug("Could not unmount %s: %s", target, exc)
        remaining = get_active_mounts(rootfs, holder=holder)
        if len(remaining) >= len(mounts):
            if holder is None:
                raise MountError(f"Active mounts remain at {rootfs}: {remaining}")
            break
        mounts = remaining
    if holder is None:
        release_rootfs_exec(rootfs)


def _sweep_matching_mounts(marker: str) -> int:
    """Unmount every mount whose mount point contains *marker*, deepest first.

    Matches raw /proc/self/mounts entries by substring so that aliases of
    the same rootfs under different prefixes (/data/data, /data/user/0,
    /data_mirror/...) and recursive rootfs/.../rootfs phantom paths are all
    caught. EINVAL/ENOENT mean the mount is already gone; anything else
    falls back to a lazy unmount. Returns the number of removed mounts.
    """
    try:
        with open("/proc/self/mounts") as f:
            lines = f.readlines()
    except OSError:
        return 0
    targets: list[str] = []
    for line in lines:
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        mount_point = decode_mount_path(parts[1])
        if marker + "/" in mount_point or mount_point.endswith(marker):
            targets.append(mount_point)
    targets.sort(key=lambda p: len(p.split(os.sep)), reverse=True)
    removed = 0
    for target in targets:
        if target.endswith(marker):
            try:
                release_rootfs_exec(target, clear_marker=False)
            except (OSError, MountError):
                log.debug("deep-clean: failed to release rootfs bind at %s", target, exc_info=True)
            continue
        try:
            native_umount(target)
            removed += 1
        except OSError as e:
            if e.errno in (errno.EINVAL, errno.ENOENT):
                continue
            try:
                native_umount(target, lazy=True)
                removed += 1
            except OSError:
                log.debug("deep-clean: failed to unmount %s", target, exc_info=True)
    return removed


def _pids_with_container_mounts(marker: str) -> list[int]:
    """Return one PID per distinct mount namespace whose table contains *marker*.

    Scans /proc/<pid>/ns/mnt symlinks to deduplicate namespaces, skips the
    caller's own namespace, and pre-filters by reading /proc/<pid>/mounts so
    only namespaces that actually hold container mounts are visited.
    """
    seen: set[str] = set()
    pids: list[int] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return pids
    try:
        own_ns = os.readlink("/proc/self/ns/mnt")
    except OSError:
        own_ns = ""
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            ns_id = os.readlink(f"/proc/{pid}/ns/mnt")
        except OSError:
            continue
        if ns_id in seen or ns_id == own_ns:
            continue
        seen.add(ns_id)
        try:
            with open(f"/proc/{pid}/mounts") as f:
                if marker not in f.read():
                    continue
        except OSError:
            continue
        pids.append(pid)
    return pids


def deep_clean_container_mounts(container_name: str) -> None:
    """Remove a container's mounts from the init (global) mount namespace.

    Stale mounts created in the global namespace (e.g. by earlier
    ``su --mount-master`` runs) propagate into app namespaces as slave
    copies. Unmounting a slave never removes its master, so they cannot be
    cleaned from a per-session namespace. Entering PID 1's mount namespace
    and unmounting the origin mounts propagates the removal to every slave,
    which also clears the copies visible inside the Termux app namespace.

    The global-namespace sweep runs in a forked child so the caller's own
    mount namespace is never changed. Requires root; every failure is
    non-fatal and merely logged (a reboot then remains the fallback).
    """
    from chroot_distro.syscalls._constants import CLONE_NEWNS
    from chroot_distro.syscalls.nsenter import enter_namespaces

    if os.getuid() != 0:
        return

    marker = f"/chroot-distro/containers/{container_name}/rootfs"

    # Sweep the caller's namespace first: the substring match catches
    # aliases and phantom paths the rootfs-prefix walk in unmount_all
    # cannot see.
    _sweep_matching_mounts(marker)

    # Sweep every other mount namespace that still holds container mounts.
    # The stale origins are not necessarily in init's namespace:
    # `su --mount-master` enters magiskd's namespace (where /data_mirror
    # lives), and the copies propagated into app namespaces are MNT_LOCKED
    # slaves whose umount2 fails with EINVAL locally. Unmounting at the true
    # origin propagates the removal to every slave, locked ones included.
    for pid in _pids_with_container_mounts(marker):
        child = os.fork()
        if child == 0:
            # --- child: enter the target mount namespace and sweep ---
            try:
                enter_namespaces(pid, CLONE_NEWNS)
                _sweep_matching_mounts(marker)
                os._exit(0)
            except BaseException:
                os._exit(1)
        _, status = os.waitpid(child, 0)
        if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
            log.debug("deep-clean: sweep failed for mount namespace of pid %d", pid)

    # Final pass in the caller's namespace: origin unmounts above may have
    # already cleared everything via propagation.
    _sweep_matching_mounts(marker)

    try:
        with open("/proc/self/mounts") as f:
            still_present = marker in f.read()
    except OSError:
        still_present = False
    if still_present:
        warn(
            "Some stale container mounts could not be removed from their "
            "origin mount namespace; a device reboot may be required."
        )


def ensure_no_mounts(rootfs: str, holder: NamespaceHolder | None = None) -> None:
    """Verify that no mount points exist under rootfs.

    Attempts to clean up if some are found. Raises MountError if any remain.
    """
    mounts = get_active_mounts(rootfs, holder=holder, include_root=holder is None)
    if mounts:
        warn(f"Active mounts found under rootfs: {mounts}. Attempting automatic unmount...")
        with contextlib.suppress(MountError):
            unmount_all(rootfs, holder=holder)

    remaining = get_active_mounts(rootfs, holder=holder, include_root=holder is None) if mounts else mounts
    if remaining:
        raise MountError(
            f"Safety check failed: Active mount points remain under {rootfs}: {remaining}. "
            "Refusing to delete or modify files in this directory to prevent host filesystem data loss."
        )


def _fs_supported(fstype: str) -> bool:
    """Return True if the kernel reports support for the given filesystem type."""
    try:
        with open("/proc/filesystems") as f:
            return fstype in f.read()
    except OSError:
        return False


@functools.lru_cache(maxsize=1)
def _devpts_single_instance() -> bool:
    """Use the host instance unless private devpts support is known."""
    from chroot_distro.commands.kernel_config import kernel_version_tuple

    if kernel_version_tuple() >= (4, 7):
        return False
    fstype, options = _mount_fs_and_options("/dev/pts")
    modes = [option.removeprefix("ptmxmode=") for option in options.split(",") if option.startswith("ptmxmode=")]
    return fstype != "devpts" or not any(mode and not mode.strip("01234567") for mode in modes)


def _mount_fs_and_options(target: str) -> tuple[str, str]:
    """Return (fstype, options) of the topmost mount at *target*.

    /proc/self/mounts lists mounts in mount order, so the last matching
    entry is the visible top of any stack at that path. Returns ("", "")
    when no entry matches.
    """
    target_abs = os.path.abspath(target)
    fstype = ""
    options = ""
    try:
        with open("/proc/self/mounts", errors="surrogateescape") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                mount_point = decode_mount_path(parts[1])
                if mount_point == target_abs:
                    fstype = parts[2]
                    options = parts[3]
    except OSError:
        return ("", "")
    return (fstype, options)


def _matches_special_mount(target: str, sm) -> bool:
    fstype, options = _mount_fs_and_options(target)
    flags, _ = _parse_and_split_mount_options(options)
    required, _ = _parse_and_split_mount_options(sm.options)
    return fstype == sm.fstype and flags & required == required and (
        fstype != "devpts" or bool({"ptmxmode=666", "ptmxmode=0666"}.intersection(options.split(",")))
    )


def apply_special_mount(rootfs: str, sm, holder: NamespaceHolder | None = None, force_optional: bool = False) -> bool:
    """Execute a single SpecialMount inside rootfs.

    The target is resolved by descriptor (mount_targets.mount_filesystem_fd):
    every component is opened O_NOFOLLOW off the rootfs and mount(2) is handed
    the leaf's procfs fd name, so a symlink the image planted on the target
    path is refused rather than followed to a host location. With a holder the
    walk and the mount both run inside that holder's namespaces, which is also
    what covers targets that only exist there (the fresh tmpfs /dev under
    maximum isolation).

    Returns True on success, False on failure (when optional, or when the
    target is missing and *sm.mkdir* is False). Raises RuntimeError on failure
    when not optional. *force_optional* lets the caller treat an
    otherwise-required mount as best-effort (used for the max-isolation /dev
    tmpfs, which falls back to the on-disk /dev).
    """
    optional = sm.optional or force_optional
    if sm.check and not _fs_supported(sm.check):
        log.debug(f"Skipping {sm.fstype} mount: '{sm.check}' not in /proc/filesystems")
        return False

    parts = [p for p in sm.target.split("/") if p not in ("", ".")]

    # On single-instance kernels a devpts mount(2) reconfigures the one global
    # superblock, i.e. the host's /dev/pts, until reboot. Bind it instead.
    if sm.fstype == "devpts" and _devpts_single_instance():
        target = os.path.join(rootfs, *parts)
        try:
            safe_mount("/dev/pts", target, rootfs=rootfs, holder=holder, create=sm.mkdir, replace_existing=True)
        except MountRollbackError:
            raise
        except MountError as exc:
            msg = f"binding host /dev/pts on {target} failed: {exc}"
            if optional:
                log.debug(msg)
                return False
            raise RuntimeError(msg) from exc
        return True

    target = os.path.join(os.path.realpath(rootfs), *parts)
    if (
        holder is not None
        and is_mounted(target, holder=holder)
        and holder.call(lambda: b"1" if _matches_special_mount(target, sm) else b"") == b"1"
    ):
        return True

    # Walk the target once up front (holder=None only): a refusal here is
    # the symlink guard, and the leaf path names the mount for the stale-mount
    # checks below. With a holder the walk runs in do_mount_filesystem's
    # child, so existence is decided where the mount lands.
    leaf = ""
    if holder is None:
        try:
            fd = mount_targets.resolve_mount_target(rootfs, parts, want="dir", create=False)
        except MountRefusedError as e:
            msg = f"mount target {sm.target} refused: {e}"
            if optional:
                log.debug(msg)
                return False
            raise RuntimeError(msg) from e
        if fd is None:
            if not sm.mkdir:
                log.debug(f"Mount target {sm.target} does not exist and mkdir=False, skipping")
                return False
        else:
            try:
                leaf = mount_targets.leaf_path(fd) or ""
                if leaf and is_mounted(leaf):
                    # Trust an existing mount only when it looks like the one
                    # we would create. Stale mounts from dead namespaces are
                    # MNT_LOCKED (umount2 fails with EINVAL) and must be
                    # mounted over instead. For devpts, the host instance (and
                    # binds of it) carries ptmxmode=000, which breaks pty
                    # allocation in the login session; our newinstance devpts
                    # uses ptmxmode=0666, so its presence identifies the
                    # correct mount.
                    if _matches_special_mount(leaf, sm):
                        return True
                    # Fall through: stack the correct mount on top of the
                    # stale one. Make the covered mount private first, or the
                    # new mount propagates a copy onto the host original when
                    # they share a peer group.
                    try:
                        set_propagation(fd_path(fd), MS_PRIVATE)
                    except OSError as exc:
                        if optional:
                            return False
                        raise RuntimeError(f"Could not stop mount propagation at {leaf}: {exc}") from exc
            finally:
                os.close(fd)

    option_attempts: list[str] = []
    if sm.options:
        option_attempts.append(sm.options)
        # size= is the usual reject; keep mode=.
        reduced = ",".join(o for o in sm.options.split(",") if not o.strip().startswith("size="))
        if reduced and reduced != sm.options:
            option_attempts.append(reduced)
    if not option_attempts:
        option_attempts.append("")

    last_err = ""
    for opts in option_attempts:
        if holder is not None:
            try:
                if holder.do_mount_filesystem(sm.source, rootfs, parts, sm.fstype, options=opts, create=sm.mkdir):
                    log.debug("Mounted %s at %s (options=%r) via holder", sm.fstype, sm.target, opts)
                    return True
                log.debug(f"Mount target {sm.target} does not exist in holder NS and mkdir=False, skipping")
                return False
            except OSError as e:
                last_err = str(e)
                log.debug("mount(2) of %s opts=%r failed via holder: %s", sm.fstype, opts, last_err)
        else:
            try:
                if not mount_targets.mount_filesystem_fd(
                    sm.source, rootfs, parts, sm.fstype, options=opts, create=sm.mkdir
                ):
                    log.debug(f"Mount target {sm.target} does not exist and mkdir=False, skipping")
                    return False
                log.debug("Mounted %s at %s (options=%r)", sm.fstype, sm.target, opts)
                return True
            except MountRefusedError as e:
                msg = f"mount target {sm.target} refused: {e}"
                if optional:
                    log.debug(msg)
                    return False
                raise RuntimeError(msg) from e
            except OSError as e:
                last_err = str(e)
                log.debug("mount(2) of %s opts=%r failed (native): %s", sm.fstype, opts, last_err)

    detail = last_err or "(no error output)"
    msg = f"mounting {sm.fstype} on {rootfs}/{sm.target.lstrip('/')} failed: {detail}"
    if optional:
        log.debug(msg)
        return False
    raise RuntimeError(msg)
