# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Create namespaces with unshare(2), and hold them open.

unshare(2) has one rule that shapes everything here: it only puts *children* in a
new PID namespace, never the caller. So `create_holder_process` forks twice, which
is why it returns a `HolderPids` pair: the *holder* is the grandchild whose
namespaces are joined or killed, the *launcher* is this process's own child and
therefore the one to wait for. The launcher stops outbound mount propagation
before the holder can attach an idmapped root or signal readiness.

A holder exists because namespaces die with their last member. Given a *rootfs* it
chroots itself, which closes the `chroot /proc/1/root` escape a namespace whose PID
1 sits on the host root would leave open. It then parks forever as a functioning
PID 1: it reaps the orphans that reparent to it, and it exits on the SIGTERM the
teardown paths send (a plain PID 1 ignores both, which is why a sleeping PID 1
accumulates zombies and only ever dies by SIGKILL). The holder owns the
namespace lifetime across foreground and detached sessions.

Parked holders close inherited descriptors after idmap setup and before chroot,
while the host's procfs is available to kernels without close_range. Only stdio
and the readiness pipe survive until readiness is reported.

A pipe carries the holder's host PID back out. A PID inside a new namespace
means nothing to the parent.

A user namespace needs another pipe: uid_map and gid_map can only be written from
outside, and the child must not proceed until they exist, so the parent writes them
and then sends `M`.

`probe_namespace_support` forks a throw-away child per bit rather than trusting a
kernel version, because whether a flag works depends on the kernel config, the
sysctls and the caller's own privileges.
"""

from __future__ import annotations

import contextlib
import logging
import os
import signal
import time
import typing

from chroot_distro.exceptions import MountError
from chroot_distro.syscalls._constants import (
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWUSER,
    MS_PRIVATE,
    MS_REC,
    MS_SLAVE,
)
from chroot_distro.syscalls._libc import (
    libc_mount,
    py_unshare,
)

log = logging.getLogger(__name__)


def probe_namespace_support(flags: int) -> int:
    """Test which ``CLONE_NEW*`` namespace flags the kernel supports.

    For **each** bit set in *flags* a throw-away child process is forked
    and attempts ``unshare(bit)``.  The child exits with status ``0`` on
    success or ``1`` on failure.  The parent collects the results and
    returns a bitmask of the flags that succeeded.

    Args:
        flags: A bitmask of ``CLONE_NEW*`` constants to probe.

    Returns:
        A bitmask containing only the flags that were successfully
        unshared in the throw-away children.
    """
    supported: int = 0

    bit = 1
    while bit <= flags:
        if not (flags & bit):
            bit <<= 1
            continue

        pid = os.fork()
        if pid == 0:
            try:
                py_unshare(bit)
            except OSError:
                os._exit(1)
            os._exit(0)

        _, status = os.waitpid(pid, 0)
        if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0:
            supported |= bit
            log.debug(
                "namespace flag 0x%08x supported",
                bit,
            )
        else:
            log.debug(
                "namespace flag 0x%08x not supported",
                bit,
            )

        bit <<= 1

    return supported


def _default_id_map() -> tuple[str, str]:
    """Fallback uid/gid map: container uid/gid 0 → the caller's real uid/gid.

    Single-id identity map used when no explicit map is supplied. Kept for
    backward compatibility; the tiered maps are computed by
    :func:`chroot_distro.helpers.namespace.resolve_userns_map`.
    """
    line = f"0 {os.getuid()} 1\n"
    gline = f"0 {os.getgid()} 1\n"
    return line, gline


def _write_id_mappings(child_pid: int, id_map: tuple[str, str] | None = None) -> None:
    """Write uid/gid mappings for a new user namespace.

    *id_map* is a ``(uid_map, gid_map)`` pair of newline-terminated map bodies
    (e.g. ``("0 100000 65536\\n", "0 100000 65536\\n")``). When omitted, a
    single-id identity map (container 0 → caller's real uid) is written.

    Must be called from the **parent** process after the child has called
    ``unshare(CLONE_NEWUSER)`` but before the child calls ``exec``.

    The ordering is mandated by the kernel: (setgroups) → uid_map → gid_map.

    ``setgroups`` handling: writing a gid_map requires ``setgroups`` to be
    ``deny`` *unless* the writer has ``CAP_SETGID`` in the parent user
    namespace. A privileged (root) parent has it, so we leave ``setgroups``
    at ``allow``, or the container's own ``login``/``su`` cannot call
    ``setgroups(2)`` to set supplementary groups (it fails with EPERM). An
    unprivileged parent must write ``deny`` for the gid_map write to succeed.
    """
    uid_map, gid_map = id_map if id_map is not None else _default_id_map()

    if os.getuid() != 0:
        try:
            with open(f"/proc/{child_pid}/setgroups", "w") as fh:
                fh.write("deny")
        except OSError:
            log.debug("Failed to write setgroups deny for pid %d (may not be required)", child_pid)

    with open(f"/proc/{child_pid}/uid_map", "w") as fh:
        fh.write(uid_map)

    with open(f"/proc/{child_pid}/gid_map", "w") as fh:
        fh.write(gid_map)


class HolderIdmapError(RuntimeError):
    """The idmap handshake failed: the rootfs clone could not be idmapped.

    Raised in the parent while creating a Tier B holder, so the caller can
    fall back to the Tier A identity map rather than leave a subordinate
    userns staring at an unmapped (nobody-owned) rootfs.
    """


class HolderPids(typing.NamedTuple):
    """The two PIDs a holder is made of.

    *holder* keeps the namespaces open and is the one to join or kill.
    *launcher* is this process's own child, so it is the one to wait for; with
    a PID namespace the two differ, because unshare(2) only puts *children* in
    the new namespace and the holder therefore has to be a grandchild.
    """

    holder: int
    launcher: int


def create_holder_process(
    flags: int,
    *,
    rootfs: str | None = None,
    ready_fd: int = -1,
    id_map: tuple[str, str] | None = None,
    idmap_tree_fd: int = -1,
) -> HolderPids:
    """Create a long-lived process that holds namespaces open.

    The holder process calls ``unshare(2)`` with *flags*, optionally
    ``chroot``\\ s into *rootfs* for maximum isolation, and then parks
    forever, reaping whatever reparents to it.  Other processes can later
    join its namespaces via ``/proc/<pid>/ns/*``.

    With *idmap_tree_fd* (Tier B) the rootfs is served through an idmapped
    mount: the parent sets ``MOUNT_ATTR_IDMAP`` on the detached clone after
    the user namespace is mapped, and the holder ``move_mount``\\ s it stacked
    over *rootfs* before chrooting. The split is a kernel constraint:
    ``mount_setattr`` needs CAP_SYS_ADMIN in the userns that owns the
    filesystem (the initial one), while ``move_mount`` must run in the
    destination mount namespace. Requires *id_map* (a mapped userns) and a
    *rootfs*; both are the caller's job.

    Synchronisation
    ~~~~~~~~~~~~~~~
    The holder (or launcher) signals readiness and communicates the holder's
    host PID to the parent using an internal pipe.

    * If *ready_fd* ≥ 0 the byte ``b'K'`` is also written there.
    * With *idmap_tree_fd*, an ``b'I'`` byte (idmap applied) is written to a
      third pipe after the maps: the holder stacks the clone only then, so it
      never chroots into an unmapped tree.

    PID namespace handling
    ~~~~~~~~~~~~~~~~~~~~~~
    When ``CLONE_NEWPID`` is included in *flags* an extra fork is
    performed so the actual holder becomes PID 1 inside the new PID
    namespace.  The intermediate "launcher" process waits for the holder
    to signal readiness, sends its host PID back, and reaps the holder on exit.

    Args:
        flags: ``CLONE_NEW*`` bitmask for ``unshare(2)``.
        rootfs: Optional path to a root filesystem.  When given the
            holder calls ``os.chroot(rootfs)`` followed by ``os.chdir('/')``.
        ready_fd: File descriptor to write the ready byte to.  When set
            to ``-1`` (the default) an internal pipe is created.
        idmap_tree_fd: Detached ``open_tree(CLONE)`` fd of *rootfs*. The
            parent idmaps it and the holder stacks it over *rootfs* before
            the chroot; the holder closes it either way.

    Returns:
        The holder's host PID and this process's own child's PID; see
        :class:`HolderPids`.

    Raises:
        OSError: If ``unshare(2)`` or ``fork(2)`` fails, or if the
            holder process exits before signalling readiness.
        RuntimeError: If the holder fails to start.
        HolderIdmapError: If *idmap_tree_fd* was given but the idmap could
            not be applied; the clone fd is left for the caller to close.
    """
    # Pipe to send the actual holder's host PID back to the parent.
    pid_r, pid_w = os.pipe()

    # A user namespace needs a second pipe for id-mapping synchronisation:
    # the parent writes 'M' after writing uid/gid maps, and the child waits
    # for it before proceeding.
    has_userns = bool(flags & CLONE_NEWUSER)
    map_r = map_w = -1
    if has_userns:
        map_r, map_w = os.pipe()

    # Tier B: a third pipe for the idmap handshake ('I' = idmap applied).
    idmap_r = idmap_w = -1
    if idmap_tree_fd >= 0:
        idmap_r, idmap_w = os.pipe()

    launcher_pid = os.fork()
    if launcher_pid > 0:
        # ---- Original (parent) process ----
        os.close(pid_w)
        if map_r >= 0:
            os.close(map_r)  # Parent only writes map_w.
        if idmap_r >= 0:
            os.close(idmap_r)  # Parent only writes idmap_w.

        if has_userns:
            # The child unshares CLONE_NEWUSER and reports its PID, which
            # is what the mappings below are written against.
            try:
                data = os.read(pid_r, 64)
            except OSError:
                data = b""

            if not data:
                os.close(pid_r)
                if map_w >= 0:
                    os.close(map_w)
                if idmap_w >= 0:
                    os.close(idmap_w)
                _reap_child(launcher_pid)
                raise RuntimeError("namespace holder process failed to start (no readiness signal received)")

            decoded = data.decode().strip()

            if decoded == "P":
                os.close(pid_r)
                if map_w >= 0:
                    os.close(map_w)
                if idmap_w >= 0:
                    os.close(idmap_w)
                _reap_child(launcher_pid)
                raise MountError("Could not stop propagation from the new mount namespace")

            if decoded.startswith("MAP:"):
                try:
                    child_pid = int(decoded.split(":")[1])
                except (IndexError, ValueError) as exc:
                    os.close(pid_r)
                    if map_w >= 0:
                        os.close(map_w)
                    if idmap_w >= 0:
                        os.close(idmap_w)
                    _reap_child(launcher_pid)
                    raise RuntimeError(f"Invalid MAP request from child: {decoded!r}") from exc

                try:
                    _write_id_mappings(child_pid, id_map)
                except OSError as exc:
                    log.warning("Failed to write id mappings for pid %d: %s", child_pid, exc)

                if map_w >= 0:
                    with contextlib.suppress(OSError):
                        os.write(map_w, b"M")
                    os.close(map_w)
                    map_w = -1

                if idmap_w >= 0:
                    # The idmap needs a mapped user namespace, so it goes
                    # after the 'M'. EOF (not b'I') tells the holder to give
                    # up rather than chroot into an unmapped tree.
                    try:
                        _apply_idmap_to_clone(idmap_tree_fd, child_pid)
                        with contextlib.suppress(OSError):
                            os.write(idmap_w, b"I")
                    except OSError as exc:
                        raise HolderIdmapError(
                            f"mount_setattr(MOUNT_ATTR_IDMAP) on the rootfs clone failed: {exc}"
                        ) from exc
                    finally:
                        os.close(idmap_w)
                        idmap_w = -1

                try:
                    data2 = os.read(pid_r, 32)
                except OSError:
                    data2 = b""
                os.close(pid_r)

                if not data2:
                    _reap_child(launcher_pid)
                    raise RuntimeError("namespace holder failed after id mapping")
                if data2 == b"P":
                    _reap_child(launcher_pid)
                    raise MountError("Could not stop propagation from the new mount namespace")

                try:
                    holder_pid = int(data2.decode().strip())
                except ValueError as exc:
                    _reap_child(launcher_pid)
                    raise RuntimeError(f"holder sent invalid PID after mapping: {data2!r}") from exc
            else:
                # Child decided not to use user namespace (fallback).
                os.close(pid_r)
                if map_w >= 0:
                    os.close(map_w)
                    map_w = -1
                if idmap_w >= 0:
                    # No user namespace, so the Tier B map is off the table;
                    # EOF makes the holder proceed without the idmapped rootfs.
                    os.close(idmap_w)
                    idmap_w = -1
                try:
                    holder_pid = int(decoded)
                except ValueError as exc:
                    _reap_child(launcher_pid)
                    raise RuntimeError(f"namespace holder sent invalid PID: {data!r}") from exc
        else:
            try:
                data = os.read(pid_r, 32)
            finally:
                os.close(pid_r)

            if not data:
                _reap_child(launcher_pid)
                raise RuntimeError("namespace holder process failed to start (no readiness signal received)")
            if data == b"P":
                _reap_child(launcher_pid)
                raise MountError("Could not stop propagation from the new mount namespace")

            try:
                holder_pid = int(data.decode().strip())
            except ValueError as exc:
                _reap_child(launcher_pid)
                raise RuntimeError(f"namespace holder process sent invalid PID: {data!r}") from exc

        if ready_fd >= 0:
            try:
                os.write(ready_fd, b"K")
            except OSError:
                log.exception("failed to write to caller ready_fd")

        return HolderPids(holder=holder_pid, launcher=launcher_pid)

    # ---- Launcher (child) process ----
    os.close(pid_r)
    if map_w >= 0:
        os.close(map_w)  # Child only reads map_r.
    if idmap_w >= 0:
        os.close(idmap_w)  # Child only reads idmap_r.

    try:
        py_unshare(flags)
    except OSError:
        if has_userns:
            log.warning(
                "unshare with CLONE_NEWUSER failed; retrying without user "
                "namespace. Container root will have real host capabilities."
            )
            flags &= ~CLONE_NEWUSER
            has_userns = False
            if map_r >= 0:
                os.close(map_r)
                map_r = -1
            if idmap_r >= 0:
                os.close(idmap_r)
                idmap_r = -1
            if idmap_tree_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(idmap_tree_fd)
                idmap_tree_fd = -1
            try:
                py_unshare(flags)
            except OSError:
                log.exception("unshare failed in launcher (second attempt)")
                os._exit(1)
        else:
            log.exception("unshare failed in launcher")
            os._exit(1)

    if has_userns:
        # Tell the parent our PID so it can write uid/gid mappings.
        launcher_pid_val = os.getpid()
        try:
            os.write(pid_w, f"MAP:{launcher_pid_val}\n".encode())
        except OSError:
            log.exception("failed to send MAP request to parent")
            os._exit(1)

        if map_r >= 0:
            try:
                signal_byte = os.read(map_r, 1)
            except OSError:
                signal_byte = b""
            finally:
                os.close(map_r)
                map_r = -1

            if signal_byte != b"M":
                log.error("Parent did not confirm id mapping write")
                os._exit(1)

    if flags & CLONE_NEWNS:
        for mode in (MS_PRIVATE, MS_SLAVE):
            try:
                libc_mount(None, b"/", None, MS_REC | mode, None)
                break
            except OSError:
                continue
        else:
            with contextlib.suppress(OSError):
                os.write(pid_w, b"P")
            os._exit(1)

    if flags & CLONE_NEWPID:
        # Fork again so the grandchild becomes PID 1 in the new PID
        # namespace; sync_r/sync_w carry its readiness signal back here.
        sync_r, sync_w = os.pipe()

        grandchild_pid = os.fork()
        if grandchild_pid > 0:
            os.close(sync_w)
            if idmap_r >= 0:
                os.close(idmap_r)
                idmap_r = -1
            if idmap_tree_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(idmap_tree_fd)
                idmap_tree_fd = -1
            try:
                ready_signal = os.read(sync_r, 1)
            except OSError:
                ready_signal = b""
            finally:
                os.close(sync_r)

            if ready_signal == b"K":
                with contextlib.suppress(OSError):
                    os.write(pid_w, str(grandchild_pid).encode())
            os.close(pid_w)

            status = 0
            with contextlib.suppress(ChildProcessError):
                _, status = os.waitpid(grandchild_pid, 0)
            if os.WIFEXITED(status):
                os._exit(os.WEXITSTATUS(status))
            os._exit(128 + os.WTERMSIG(status) if os.WIFSIGNALED(status) else 1)

        # Grandchild - this is the actual holder (PID 1).
        os.close(sync_r)
        os.close(pid_w)
        _run_holder(sync_w, rootfs, idmap_r=idmap_r, idmap_tree_fd=idmap_tree_fd)
    else:
        # No PID namespace: the launcher itself is the holder.
        _run_holder(pid_w, rootfs, idmap_r=idmap_r, idmap_tree_fd=idmap_tree_fd, ready=str(os.getpid()).encode())

    # Should never be reached.
    os._exit(1)


def _reap_children(*_args: object) -> None:
    """SIGCHLD handler: drain every dead child, if any exist.

    In a PID namespace the holder is PID 1, so any container process that
    double-forks or outlives its parent is reparented here. A sleeping PID 1
    that never wait(2)s would keep them as zombies forever.
    """
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid == 0:
            return


def _install_holder_signals() -> None:
    """Make the sleeping holder a functioning PID 1: reap, and exit on SIGTERM.

    The launcher has its own waitpid for the holder and needs no SIGCHLD handler.
    """
    signal.signal(signal.SIGCHLD, _reap_children)
    signal.signal(signal.SIGTERM, lambda *_: os._exit(0))


def _apply_idmap_to_clone(idmap_tree_fd: int, userns_pid: int) -> None:
    """Set ``MOUNT_ATTR_IDMAP`` on the detached rootfs clone, in the parent.

    *userns_pid* is the process whose user namespace the idmap is taken from
    (the launcher, whose namespace the holder shares). Runs at the caller's
    privilege: the kernel requires CAP_SYS_ADMIN in the userns that owns the
    filesystem, which only the pre-fork parent holds.
    """
    from chroot_distro.syscalls import idmap

    userns_fd = os.open(f"/proc/{userns_pid}/ns/user", os.O_RDONLY)
    try:
        attr = idmap.MountAttr(attr_set=idmap.MOUNT_ATTR_IDMAP, attr_clr=0, propagation=0, userns_fd=userns_fd)
        idmap.mount_setattr(idmap_tree_fd, "", idmap.AT_EMPTY_PATH, attr)
    finally:
        with contextlib.suppress(OSError):
            os.close(userns_fd)


def _stack_idmapped_rootfs(idmap_r: int, idmap_tree_fd: int, rootfs: str) -> None:
    """Wait for the 'I' byte and stack the idmapped clone over *rootfs*.

    Runs in the holder, after the propagation is private and before the
    chroot: ``move_mount`` must land in the destination mount namespace, and
    every later mount (specials, binds) must land on top of the idmapped
    layer. EOF instead of ``b'I'`` means the parent could not idmap the
    clone; a Tier B map without an idmapped rootfs would show the rootfs as
    nobody-owned, so the holder refuses to continue.
    """
    from chroot_distro.syscalls import idmap

    try:
        byte = os.read(idmap_r, 1)
    except OSError:
        byte = b""
    finally:
        with contextlib.suppress(OSError):
            os.close(idmap_r)
    try:
        if byte == b"I":
            idmap.move_mount(idmap_tree_fd, "", -100, rootfs, idmap.MOVE_MOUNT_F_EMPTY_PATH)
            return
        log.error("holder: no idmap confirmation for %s; refusing to chroot", rootfs)
    except OSError:
        log.exception("holder: stacking the idmapped rootfs at %s failed", rootfs)
    finally:
        with contextlib.suppress(OSError):
            os.close(idmap_tree_fd)
    os._exit(1)


def _run_holder(
    notify_fd: int,
    rootfs: str | None,
    *,
    idmap_r: int = -1,
    idmap_tree_fd: int = -1,
    ready: bytes = b"K",
) -> None:
    """Execute the holder loop: attach the rootfs, chroot, signal, then wait.


    Args:
        notify_fd: File descriptor to write the readiness byte to.
        rootfs: Optional root filesystem to ``chroot`` into.
        idmap_r: Read end of the idmap handshake; stacked with
            *idmap_tree_fd* before the chroot when set.
        idmap_tree_fd: Detached clone of *rootfs* to stack idmapped.
    """
    if rootfs is not None and idmap_r >= 0 and idmap_tree_fd >= 0:
        _stack_idmapped_rootfs(idmap_r, idmap_tree_fd, rootfs)

    from chroot_distro.syscalls.chroot import _close_fds_above

    _close_fds_above((notify_fd,))

    if rootfs is not None:
        try:
            os.chroot(rootfs)
            os.chdir("/")
        except OSError:
            log.exception("chroot into %s failed", rootfs)
            os._exit(1)

    try:
        os.write(notify_fd, ready)
    except OSError:
        log.exception("failed to write readiness signal")
        os._exit(1)
    finally:
        os.close(notify_fd)

    # Parking is the point: the namespaces live as long as this process does.
    # PEP 475 restarts the sleep across every SIGCHLD the reaper wakes for.
    _install_holder_signals()
    log.debug("holder process %d parking with zombie reaping", os.getpid())
    try:
        while True:
            time.sleep(2147483647)
    except (KeyboardInterrupt, SystemExit) as exc:
        log.debug("Holder process interrupted: %s", exc)
    os._exit(0)


def _reap_child(pid: int) -> None:
    """Wait for *pid* without raising on unexpected statuses.

    Args:
        pid: The child PID to reap.
    """
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)
