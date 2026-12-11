# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Join an existing process's namespaces with setns(2), in place of nsenter(1).

A namespace is joined by opening `/proc/<pid>/ns/<name>` and handing that
descriptor to setns(2). The whole of nsenter(1) this program needs is here, in
three shapes: `enter_namespaces` moves the current process, `enter_and_run_with_pty`
supervises a foreground command, and `call_in_namespaces` forks and runs a
*Python* callable, which is what most callers actually want, since the work is a
handful of syscalls and the only reason to leave this process was to be somewhere
else when they run.

The order matters, and one pass is not enough. Entering the mount or PID namespace
of a process inside a user namespace fails until the user namespace itself has been
joined, so `enter_namespaces` mirrors util-linux nsenter.c: pass 1 tries every
non-user namespace and swallows the failures, pass 2 enters what is left, user
namespace included, and raises. Every descriptor is opened before either pass, since
`/proc/<pid>/ns/*` stops being reachable the moment the caller changes namespace.

`call_in_namespaces` returns bytes down a pipe because *fn* runs in a forked copy:
nothing it does to memory reaches the parent. The parent reads to EOF before
reaping, or output larger than the pipe buffer leaves the child blocked in write(2)
and never waited for.

`filter_accessible_namespaces` exists so a caller can degrade instead of failing:
whether a namespace file can be opened depends on the kernel, its config and the
caller's privileges, not on a version number.
"""

from __future__ import annotations

import contextlib
import logging
import os
import typing

from chroot_distro.syscalls._constants import (
    CLONE_NEWCGROUP,
    CLONE_NEWIPC,
    CLONE_NEWNET,
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWTIME,
    CLONE_NEWUSER,
    CLONE_NEWUTS,
    NS_FILE_MAP,
)
from chroot_distro.syscalls._libc import py_setns

log = logging.getLogger(__name__)

# User namespace last, so de-privileging happens only after every other
# namespace has been entered.
_NS_ORDER: list[int] = [
    CLONE_NEWNS,
    CLONE_NEWPID,
    CLONE_NEWUTS,
    CLONE_NEWIPC,
    CLONE_NEWCGROUP,
    CLONE_NEWNET,
    CLONE_NEWTIME,
    CLONE_NEWUSER,
]


def _ns_path(pid: int, nstype: int) -> str:
    """Return the ``/proc/<pid>/ns/<name>`` path for *nstype*.

    Args:
        pid: Target process ID.
        nstype: One of the ``CLONE_NEW*`` constants.

    Returns:
        Absolute path to the namespace file.

    Raises:
        KeyError: If *nstype* is not in :data:`NS_FILE_MAP`.
    """
    return f"/proc/{pid}/ns/{NS_FILE_MAP[nstype]}"


def check_ns_accessible(pid: int, nstype: int) -> bool:
    """Return ``True`` if the namespace file for *nstype* can be opened.

    Attempts to open ``/proc/<pid>/ns/<name>`` with ``O_RDONLY``.  On
    success the file descriptor is closed immediately and ``True`` is
    returned.  On :class:`OSError` (e.g. ``EACCES``, ``ENOENT``) the
    function returns ``False``.

    Args:
        pid: Target process ID whose namespace to probe.
        nstype: A ``CLONE_NEW*`` constant identifying the namespace type.

    Returns:
        ``True`` if the namespace file is accessible, ``False`` otherwise.
    """
    path = _ns_path(pid, nstype)
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        log.debug("namespace file not accessible: %s", path)
        return False
    os.close(fd)
    return True


def enter_namespaces(
    target_pid: int, namespaces: int, *, regain_ids: bool = True, proc_fd: int | None = None,
    namespace_ids: dict[int, tuple[int, int]] | None = None,
    shifted_entry: tuple[str, tuple[int, int], tuple[int, int]] | None = None,
) -> None:
    """Enter one or more namespaces of *target_pid*.

    For each bit set in *namespaces*, the corresponding
    ``/proc/<target_pid>/ns/<name>`` file is opened and passed to
    ``setns(2)``.

    A two-pass strategy (modeled on ``util-linux nsenter.c``) is used:

    * **Pass 1** attempts to enter every requested *non-user* namespace.
      Errors are suppressed because some namespaces (e.g. mount, PID)
      may require the caller to be inside the target user namespace
      first.
    * **Pass 2** enters any namespaces that were not joined in pass 1,
      including the user namespace.  Errors in this pass are fatal and
      result in an :class:`OSError`.

    All file descriptors are closed after use regardless of success or
    failure.

    Args:
        target_pid: PID of the process whose namespaces to enter.
        namespaces: Bitmask of ``CLONE_NEW*`` flags indicating which
            namespaces to join.
        regain_ids: Re-assert the caller's ids in the entered user namespace
            (see :func:`_regain_mapped_root`). A caller that needs to open
            paths by their host location first (mount work under a
            subordinate map, whose entered view cannot traverse a 0700
            ``$HOME``) passes False and calls it itself once done.

    Raises:
        OSError: If a namespace cannot be entered in pass 2.
    """
    requested: list[int] = [ns for ns in _NS_ORDER if namespaces & ns]
    fds: dict[int, int] = {}
    try:
        for nstype in requested:
            if proc_fd is None:
                fds[nstype] = os.open(_ns_path(target_pid, nstype), os.O_RDONLY)
            else:
                fds[nstype] = os.open(f"ns/{NS_FILE_MAP[nstype]}", os.O_RDONLY, dir_fd=proc_fd)
            if namespace_ids is not None:
                info = os.fstat(fds[nstype])
                if (info.st_dev, info.st_ino) != namespace_ids.get(nstype):
                    raise ProcessLookupError("namespace holder changed during entry")

        entered: set[int] = set()

        for nstype in requested:
            if nstype == CLONE_NEWUSER:
                continue
            try:
                py_setns(fds[nstype], nstype)
                entered.add(nstype)
                log.debug(
                    "pass 1: entered %s namespace of pid %d",
                    NS_FILE_MAP[nstype],
                    target_pid,
                )
            except OSError as exc:
                log.debug(
                    "pass 1: deferred %s namespace of pid %d (%s)",
                    NS_FILE_MAP[nstype],
                    target_pid,
                    exc,
                )

        if CLONE_NEWUSER in requested:
            if shifted_entry is not None:
                from chroot_distro.syscalls.unshare import adopt_host_ids

                rootfs, expected, ids = shifted_entry
                if len(entered) != len(requested) - 1:
                    raise PermissionError("could not join the host-owned guest namespaces")
                root_fd = os.open(rootfs, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    info = os.fstat(root_fd)
                    if (info.st_dev, info.st_ino) != expected:
                        raise ProcessLookupError("shifted rootfs changed during entry")
                    os.fchdir(root_fd)
                finally:
                    os.close(root_fd)
                adopt_host_ids(*ids)
            py_setns(fds[CLONE_NEWUSER], CLONE_NEWUSER)
            entered.add(CLONE_NEWUSER)
            if shifted_entry is not None:
                from chroot_distro.syscalls.unshare import require_mapped_root

                require_mapped_root()

        for nstype in requested:
            if nstype in entered:
                continue
            py_setns(fds[nstype], nstype)
            entered.add(nstype)
            log.debug(
                "pass 2: entered %s namespace of pid %d",
                NS_FILE_MAP[nstype],
                target_pid,
            )

        if CLONE_NEWUSER in entered and regain_ids and shifted_entry is None:
            _regain_mapped_root()
    finally:
        for fd in fds.values():
            with contextlib.suppress(OSError):
                os.close(fd)


def _regain_mapped_root() -> None:
    """Re-assert the caller's uid inside a just-entered user namespace.

    setns(2) into a user namespace leaves a root caller as the overflow uid
    (nobody) until it re-asserts an id the namespace maps: a Tier B map maps
    container uid 0, and the manager entering it needs that id to keep
    working on the (idmapped) rootfs it mounts into. Idempotent and harmless
    under Tier A, where the caller is already uid 0.
    """
    # getuid() reads through the new namespace's map, so an unmapped caller
    # shows as the overflow uid even though its kernel uid is unchanged.
    # setresuid(0) is idempotent for a caller already at that id, and both
    # ids must be re-asserted: file creation stamps fsgid, so an unmapped
    # gid fails it with EOVERFLOW even when the uid is fine.
    for target in (0, os.getuid()):
        try:
            os.setresuid(target, target, target)
            break
        except OSError:
            continue
    for target in (0, os.getgid()):
        try:
            os.setresgid(target, target, target)
            break
        except OSError:
            continue


def call_in_namespaces(
    target_pid: int,
    namespaces: int,
    fn: typing.Callable[..., bytes | None],
    prepare: typing.Callable[[], int] | None = None,
    *,
    proc_fd: int | None = None,
    namespace_ids: dict[int, tuple[int, int]] | None = None,
) -> bytes | None:
    """Run *fn* inside *target_pid*'s namespaces and return what it produced.

    This is what a coreutils argv was standing in for: the work is a few
    syscalls, and the only reason to leave this process was to be in another
    namespace when they run. A fork plus setns(2) gets that, so *fn* is
    ordinary Python and its bytes come back down a pipe. ``None`` means the
    child raised or died, which the caller reads as failure.

    *fn* runs in a forked copy of this process. Nothing it does to memory
    reaches the parent, so anything it has to say belongs in its return value.

    *prepare*, when given, runs between entering the namespaces and
    re-asserting the caller's mapped ids, and its return value is passed to
    *fn* as the ``rootfs_fd`` keyword: mount-shaped work opens the rootfs by
    path while the kernel uid is still 0 (it can traverse what the mapped
    subordinate id cannot), then mounts with the regained id's capabilities.
    """
    read_fd, write_fd = os.pipe()
    child_pid = os.fork()

    if child_pid == 0:
        # --- Child ---
        rootfs_fd = -1
        try:
            os.close(read_fd)
            if proc_fd is None:
                enter_namespaces(target_pid, namespaces, regain_ids=prepare is None)
            else:
                enter_namespaces(
                    target_pid, namespaces, regain_ids=prepare is None, proc_fd=proc_fd, namespace_ids=namespace_ids
                )
            if prepare is not None:
                rootfs_fd = prepare()
                _regain_mapped_root()
            data = fn(rootfs_fd=rootfs_fd) if prepare is not None else fn()
            if data:
                os.write(write_fd, data)
            os.close(write_fd)
            os._exit(0)
        except BaseException:
            os._exit(1)
        finally:
            if rootfs_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(rootfs_fd)

    # --- Parent ---
    # Read to EOF before reaping: fn's output can exceed the pipe buffer, and
    # a child blocked in write(2) would never be waited for.
    os.close(write_fd)
    try:
        chunks = []
        while True:
            chunk = os.read(read_fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError:
        chunks = []
    finally:
        os.close(read_fd)

    _, status = os.waitpid(child_pid, 0)
    if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
        return None
    return b"".join(chunks)


def filter_accessible_namespaces(pid: int, namespaces: int) -> int:
    """Return only the namespace bits whose ``/proc`` files are accessible.

    Iterates over each ``CLONE_NEW*`` bit set in *namespaces* and calls
    :func:`check_ns_accessible` for each.  Bits for which the namespace
    file cannot be opened are cleared.

    This is useful for gracefully degrading when certain namespace types
    are not available (e.g. ``CLONE_NEWTIME`` on older kernels or
    ``CLONE_NEWUSER`` in restricted environments).

    Args:
        pid: Target process ID.
        namespaces: Bitmask of ``CLONE_NEW*`` flags to test.

    Returns:
        A bitmask containing only the accessible namespace flags.
    """
    result = 0
    for nstype in _NS_ORDER:
        if namespaces & nstype and check_ns_accessible(pid, nstype):
            result |= nstype
    return result


def enter_and_run_with_pty(
    target_pid: int,
    namespaces: int,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    fork_for_pid: bool = True,
    drop_caps: bool = False,
    setup: typing.Callable[[], None] | None = None,
    join: typing.Callable[[int], None] | None = None,
    escalate: typing.Callable[[], None] | None = None,
    on_ready: typing.Callable[[int], None] | None = None,
) -> int:
    """Enter namespaces via native ``setns(2)`` and exec *command* with a PTY.

    *setup* runs in the guest child after namespace entry, immediately before
    exec. When supplied, it owns the chroot, guest privileges and identity.
    *join* can pin and verify a managed holder before each namespace entry.

    *escalate* is the caller's force-exit for a stuck wait, passed to the
    relay and the signal-aware wait unchanged.

    When stdin is a terminal, allocates a fresh PTY pair so the child has
    its own controlling terminal (enabling job control, ``ttyname()``,
    ``tcsetpgrp()``, etc.).  The parent runs a raw-mode relay loop that
    forwards data between the original terminal and the PTY master.

    Falls back to a plain fork+exec when stdin is not a tty.

    This replaces the old pattern of building an ``nsenter`` binary argv
    and exec'ing it: everything is done via direct syscalls.

    Returns the child's exit code (0-255).
    """
    from chroot_distro.syscalls.chroot import _apply_guest_privileges, _try_exec
    from chroot_distro.syscalls.foreground import run_foreground

    join_pid = fork_for_pid and bool(namespaces & CLONE_NEWPID)
    worker_flags = namespaces & ~CLONE_NEWPID if join_pid else namespaces

    def _join(flags: int) -> None:
        if join is None:
            enter_namespaces(target_pid, flags, regain_ids=False)
        else:
            join(flags)

    def _enter_pid() -> None:
        _join(CLONE_NEWPID)

    def _launch(ready: typing.Callable[[], None] | None) -> None:
        # The chroot path can require the host UID until the chroot completes.
        _join(worker_flags)
        if setup is None:
            _apply_guest_privileges(drop_caps=drop_caps)
        else:
            setup()
        if ready is not None:
            ready()
        _try_exec(command, env if env is not None else dict(os.environ))

    return run_foreground(
        _launch, enter_pid_namespace=_enter_pid if join_pid else None, escalate=escalate, on_ready=on_ready,
    )
