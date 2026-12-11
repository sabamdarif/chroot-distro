# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Create namespaces with unshare(2), and hold them open.

unshare(2) has one rule that shapes everything here: it only puts *children* in a
new PID namespace, never the caller. So `create_holder_process` forks twice, which
is why it returns a `HolderPids` pair: the *holder* is the grandchild whose
namespaces are joined or killed, the *launcher* is this process's own child and
therefore the one to wait for. The launcher stops outbound mount propagation
before the holder can attach an idmapped root or signal readiness.
With shifted on-disk ownership, the holder sets up mounts first, adopts the
mapped host IDs and then creates its user namespace.

A holder exists because namespaces die with their last member. Given a *rootfs* it
chroots itself, which closes the `chroot /proc/1/root` escape a namespace whose PID
1 sits on the host root would leave open. It then parks forever as a functioning
PID 1: it reaps the orphans that reparent to it, and it exits on the SIGTERM the
teardown paths send (a plain PID 1 ignores both, which is why a sleeping PID 1
accumulates zombies and only ever dies by SIGKILL). The holder owns the
namespace lifetime across foreground and detached sessions.

The launcher starts a separate session. The holder closes inherited
descriptors before chroot, while host procfs is available on older kernels.
Both processes close inherited stdio before parking.

A socketpair carries map requests and the holder's host PID. The launcher
keeps the PID reserved until the caller acknowledges readiness. On abort the
launcher kills and reaps its own child. A parent-death signal covers an
abruptly terminated launcher.

`probe_namespace_support` forks a throw-away child per bit rather than trusting a
kernel version, because whether a flag works depends on the kernel config, the
sysctls and the caller's own privileges.
"""

from __future__ import annotations

import contextlib
import logging
import os
import select
import signal
import socket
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
    check_syscall,
    libc_mount,
    libc_prctl,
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


_START_TIMEOUT = 10.0
_PID_WIDTH = 10
_PR_SET_PDEATHSIG = 1


def create_holder_process(
    flags: int,
    *,
    rootfs: str | None = None,
    ready_fd: int = -1,
    id_map: tuple[str, str] | None = None,
    idmap_tree_fd: int = -1,
    control_fd: int = -1,
    on_ready: typing.Callable[[int], None] | None = None,
    shifted_ids: tuple[int, int] | None = None,
    prepare_shifted: typing.Callable[[str], None] | None = None,
) -> HolderPids:
    """Start a parked holder and acknowledge only after verifying its host PID.

    The caller owns the idmap clone until successful return. The holder
    inherits its own copy of the optional control FIFO across the fork.
    """
    parent, child = socket.socketpair()
    with parent, child:
        launcher = os.fork()
        if launcher == 0:
            parent.close()
            try:
                os.setsid()
                if shifted_ids is None:
                    _launch_holder(child, flags, rootfs, idmap_tree_fd, control_fd)
                else:
                    _launch_holder(child, flags, rootfs, idmap_tree_fd, control_fd, shifted_ids, prepare_shifted)
            except BaseException:
                log.debug("namespace launcher failed", exc_info=True)
            os._exit(1)

        child.close()
        try:
            deadline = time.monotonic() + _START_TIMEOUT
            status = _read_startup(parent.fileno(), 1, deadline)
            if status == b"U":
                _write_id_mappings(launcher, id_map)
                if idmap_tree_fd >= 0:
                    try:
                        _apply_idmap_to_clone(idmap_tree_fd, launcher)
                    except OSError as exc:
                        raise HolderIdmapError(f"could not idmap the rootfs clone: {exc}") from exc
                os.write(parent.fileno(), b"M")
                status = _read_startup(parent.fileno(), 1, deadline)
            if status == b"S":
                mapped_pid = _read_holder_pid(parent.fileno(), deadline)
                _write_id_mappings(mapped_pid, id_map)
                os.write(parent.fileno(), b"M")
                status = _read_startup(parent.fileno(), 1, deadline)
            if status == b"P":
                raise MountError("Could not stop propagation from the new mount namespace")
            if status == b"I":
                raise HolderIdmapError("could not attach the idmapped rootfs in the mount namespace")
            if status != b"H":
                raise RuntimeError("namespace holder exited before readiness")
            holder = _read_holder_pid(parent.fileno(), deadline)
            if holder != launcher and not flags & CLONE_NEWPID:
                raise RuntimeError("namespace holder sent an invalid PID")
            if on_ready is not None:
                on_ready(holder)
            os.write(parent.fileno(), b"A")
        except BaseException:
            parent.close()
            _cancel_launcher(launcher)
            raise

    if idmap_tree_fd >= 0:
        os.close(idmap_tree_fd)
    if ready_fd >= 0:
        with contextlib.suppress(OSError):
            os.write(ready_fd, b"K")
    return HolderPids(holder, launcher)


def _read_holder_pid(fd: int, deadline: float) -> int:
    payload = b""
    while len(payload) < _PID_WIDTH:
        chunk = _read_startup(fd, _PID_WIDTH - len(payload), deadline)
        if not chunk:
            raise RuntimeError("namespace holder did not send a complete PID")
        payload += chunk
    if not payload.isdigit() or int(payload) <= 1:
        raise RuntimeError("namespace holder sent an invalid PID")
    return int(payload)


def _read_startup(fd: int, size: int, deadline: float) -> bytes:
    poll = select.poll()
    poll.register(fd, select.POLLIN)
    if not poll.poll(max(0, int((deadline - time.monotonic()) * 1000))):
        raise TimeoutError("namespace holder readiness timed out")
    return os.read(fd, size)


def _launch_holder(
    link: socket.socket, flags: int, rootfs: str | None, idmap_tree_fd: int, control_fd: int,
    shifted_ids: tuple[int, int] | None = None,
    prepare_shifted: typing.Callable[[str], None] | None = None,
) -> None:
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    if shifted_ids is not None:
        if rootfs is None or not flags & CLONE_NEWUSER or idmap_tree_fd >= 0:
            raise ValueError("invalid shifted namespace request")
        flags &= ~CLONE_NEWUSER
    try:
        py_unshare(flags)
    except OSError:
        if not flags & CLONE_NEWUSER:
            raise
        flags &= ~CLONE_NEWUSER
        log.warning("Could not create the user namespace. Retrying without it.")
        if idmap_tree_fd >= 0:
            os.close(idmap_tree_fd)
            idmap_tree_fd = -1
        py_unshare(flags)

    if flags & CLONE_NEWUSER:
        os.write(link.fileno(), b"U")
        if os.read(link.fileno(), 1) != b"M":
            return

    if flags & CLONE_NEWNS:
        for mode in (MS_PRIVATE, MS_SLAVE):
            try:
                libc_mount(None, b"/", None, MS_REC | mode, None)
                break
            except OSError:
                continue
        else:
            os.write(link.fileno(), b"P")
            return

    if idmap_tree_fd >= 0:
        try:
            if rootfs is None:
                raise HolderIdmapError("missing rootfs for idmapped mount")
            _stack_idmapped_rootfs(idmap_tree_fd, rootfs)
        except (OSError, HolderIdmapError):
            os.write(link.fileno(), b"I")
            return
        finally:
            os.close(idmap_tree_fd)

    if not flags & CLONE_NEWPID:
        if shifted_ids is not None:
            assert rootfs is not None
            _prepare_mapped_root(rootfs, shifted_ids, link.fileno(), link.fileno(), b"U", prepare_shifted)
            rootfs = os.curdir
        _run_holder(link.fileno(), rootfs, control_fd=control_fd, acknowledgement=link)
        return

    with contextlib.ExitStack() as stack:
        ready_r, ready_w = os.pipe()
        stack.callback(os.close, ready_r)
        stack.callback(os.close, ready_w)
        parent_r, parent_w = os.pipe2(os.O_NONBLOCK)
        stack.callback(os.close, parent_r)
        stack.callback(os.close, parent_w)
        holder = os.fork()
        if holder == 0:
            os.close(ready_r)
            os.close(parent_w)
            try:
                if shifted_ids is not None:
                    assert rootfs is not None
                    _prepare_mapped_root(rootfs, shifted_ids, ready_w, link.fileno(), b"S", prepare_shifted)
                    rootfs = os.curdir
                link.close()
                check_syscall(libc_prctl(_PR_SET_PDEATHSIG, signal.SIGKILL), "prctl(PR_SET_PDEATHSIG)")
                try:
                    os.read(parent_r, 1)
                except BlockingIOError:
                    os.close(parent_r)
                    _run_holder(ready_w, rootfs, control_fd=control_fd)
            finally:
                os._exit(1)

        # No waitpid until the caller has pinned the reported process.
        os.close(ready_w)
        os.close(parent_r)
        try:
            status = os.read(ready_r, 1)
            if status == b"S" and shifted_ids is not None:
                os.write(link.fileno(), b"S" + f"{holder:010d}".encode("ascii"))
                status = os.read(ready_r, 1)
            if status != b"K":
                return
            os.write(link.fileno(), b"H" + f"{holder:010d}".encode("ascii"))
            if os.read(link.fileno(), 1) == b"A":
                link.close()
                from chroot_distro.syscalls.chroot import _close_fds_above

                _close_fds_above((parent_w,))
                _close_holder_stdio(parent_w)
                os.waitpid(holder, 0)
                os._exit(0)
        finally:
            with contextlib.suppress(ProcessLookupError):
                os.kill(holder, signal.SIGKILL)
            _reap_child(holder)
            os._exit(1)


def adopt_host_ids(uid: int, gid: int) -> None:
    """Adopt the namespace owner's identity while still in the host user namespace."""
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)


def require_mapped_root() -> None:
    """Require the full mapped root identity before exposing a guest."""
    if os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0) or os.getgroups():
        raise PermissionError("the subordinate IDs did not map to guest root")


def _prepare_mapped_root(
    rootfs: str, ids: tuple[int, int], notify: int, reply: int, message: bytes,
    prepare: typing.Callable[[str], None] | None,
) -> None:
    root_fd = os.open(rootfs, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        if prepare is not None:
            prepare(rootfs)
        os.fchdir(root_fd)
    finally:
        os.close(root_fd)
    adopt_host_ids(*ids)
    py_unshare(CLONE_NEWUSER)
    os.write(notify, message)
    if os.read(reply, 1) != b"M":
        raise PermissionError("the parent did not install the subordinate ID mappings")
    require_mapped_root()


def _cancel_launcher(pid: int) -> None:
    """Give the launcher time to reap its own child after a startup abort."""
    for _ in range(20):
        try:
            if os.waitpid(pid, os.WNOHANG)[0] == pid:
                return
        except ChildProcessError:
            return
        time.sleep(0.01)
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    _reap_child(pid)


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


def _stack_idmapped_rootfs(idmap_tree_fd: int, rootfs: str) -> None:
    """Attach the detached clone after mapping and stopping mount propagation."""
    from chroot_distro.syscalls import idmap

    idmap.move_mount(idmap_tree_fd, "", -100, rootfs, idmap.MOVE_MOUNT_F_EMPTY_PATH)


def _run_holder(
    notify_fd: int,
    rootfs: str | None,
    *,
    control_fd: int = -1,
    acknowledgement: socket.socket | None = None,
) -> None:
    """Chroot if requested, report readiness and park until shutdown."""
    from chroot_distro.syscalls.chroot import _close_fds_above

    _close_fds_above(tuple(fd for fd in (notify_fd, control_fd) if fd >= 0))
    if rootfs is not None:
        os.chroot(rootfs)
        os.chdir("/")

    _install_holder_signals()
    if acknowledgement is None:
        try:
            os.write(notify_fd, b"K")
        finally:
            os.close(notify_fd)
    else:
        os.write(notify_fd, b"H" + f"{os.getpid():010d}".encode("ascii"))
        if os.read(notify_fd, 1) != b"A":
            os._exit(1)
        acknowledgement.close()

    _close_holder_stdio(control_fd)
    if control_fd >= 0:
        while os.read(control_fd, 1) not in (b"", b"Q"):
            pass
    else:
        while True:
            signal.pause()
    os._exit(0)


def _close_holder_stdio(keep: int) -> None:
    for fd in range(3):
        if fd != keep:
            with contextlib.suppress(OSError):
                os.close(fd)


def _reap_child(pid: int) -> None:
    """Wait for *pid* without raising on unexpected statuses.

    Args:
        pid: The child PID to reap.
    """
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)
