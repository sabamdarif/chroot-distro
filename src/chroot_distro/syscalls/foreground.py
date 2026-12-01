# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Supervise one foreground command and reap the children it leaves behind.

The subreaper lives in the command's PID namespace and keeps its host
credentials. Only the command enters the other namespaces and chroots.
Every descendant signal is addressed to a child this process alone can reap.
"""

from __future__ import annotations

import contextlib
import os
import signal
import time
from collections import deque
from collections.abc import Callable, Iterable
from functools import partial

from chroot_distro.syscalls._constants import PR_SET_CHILD_SUBREAPER, PR_SET_DUMPABLE
from chroot_distro.syscalls._libc import check_syscall, libc_prctl
from chroot_distro.syscalls.chroot import (
    _ESCALATE_GRACE_SECS,
    _RELAY_SIGNALS,
    _close_fds_above,
    _copy_terminal_size,
    _decode_status,
    _pty_relay,
    _report_guest_launch_failure,
    _setup_child_pty,
    _signal_child,
    _wait_for_child_with_signals,
)
from chroot_distro.syscalls.launch_gate import LaunchGate, reap_cancelled_launch

# Linux __WALL includes clone children.
_WAIT = os.WNOHANG | 0x40000000
_POLL_SECS = 0.05
_KILL_WAIT_SECS = 2.0
_PID_MAX_LIMIT = 1 << 22


def _proc_identity(proc_fd: int, name: str) -> tuple[int, list[int]]:
    fd = os.open(f"{name}/status", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=proc_fd)
    ppid = 0
    with os.fdopen(fd, "rb") as status:
        for line in status:
            if line.startswith(b"PPid:\t"):
                ppid = int(line.split()[1])
            elif line.startswith(b"NStgid:\t"):
                return ppid, [int(pid) for pid in line.split()[1:]]
    return ppid, []


def _proc_children(proc_fd: int) -> Iterable[int]:
    if proc_fd < 0:
        return
    try:
        _, ids = _proc_identity(proc_fd, "self")
        names = os.listdir(proc_fd) if ids and ids[-1] == os.getpid() else ()
    except (OSError, ValueError, IndexError):
        return
    for name in names:
        if not name.isdigit():
            continue
        try:
            ppid, child_ids = _proc_identity(proc_fd, name)
            if ppid == ids[0] and len(child_ids) >= len(ids):
                yield child_ids[len(ids) - 1]
        except (OSError, ValueError, IndexError):
            continue


def _signal_children(pids: Iterable[int], signum: int) -> bool:
    # SIGCHLD is default and there is no other waiter to release a live child's PID.
    found = False
    for pid in pids:
        if pid <= 1:
            continue
        try:
            waited, _ = os.waitpid(pid, _WAIT)
        except ChildProcessError:
            continue
        if waited == 0:
            found = True
            with contextlib.suppress(OSError):
                os.kill(pid, signum)
    return found


def _pid_max(proc_fd: int) -> int:
    if proc_fd >= 0:
        with contextlib.suppress(OSError, ValueError):
            fd = os.open("sys/kernel/pid_max", os.O_RDONLY, dir_fd=proc_fd)
            with os.fdopen(fd, "rb") as value:
                return min(int(value.read(32)), _PID_MAX_LIMIT)
    return _PID_MAX_LIMIT


def _has_children() -> bool:
    for _ in range(64):
        try:
            waited, _ = os.waitpid(-1, _WAIT)
        except ChildProcessError:
            return False
        if waited == 0:
            break
    return True


def _reap_descendants(proc_fd: int) -> None:
    grace = time.monotonic() + _ESCALATE_GRACE_SECS
    deadline = grace + _KILL_WAIT_SECS
    scanned = False
    while _has_children():
        now = time.monotonic()
        signum = signal.SIGTERM if now < grace else signal.SIGKILL
        found = _signal_children(_proc_children(proc_fd), signum)
        if not found and signum == signal.SIGKILL and (not scanned or now < deadline):
            limit = _pid_max(proc_fd)
            for start in range(2, limit, 4096):
                if not _has_children():
                    return
                _signal_children(range(start, min(start + 4096, limit)), signal.SIGKILL)
            scanned = True
            continue
        if now >= deadline:
            _report_guest_launch_failure(RuntimeError("some foreground guest processes could not be stopped"))
            return
        time.sleep(_POLL_SECS)


def _wait_for_guest(pid: int, pending: deque[int], timeout: int | None) -> int:
    deadline = None if timeout is None else time.monotonic() + timeout
    while True:
        for _ in range(64):
            waited, status = os.waitpid(-1, _WAIT)
            if waited == pid and (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                return _decode_status(status)
            if waited == 0:
                break
        for _ in range(len(pending)):
            _signal_child(pid, pending.popleft())
            grace = time.monotonic() + _ESCALATE_GRACE_SECS
            deadline = grace if deadline is None else min(deadline, grace)
        if deadline is not None and time.monotonic() >= deadline:
            _signal_child(pid, signal.SIGKILL)
        time.sleep(_POLL_SECS)


def _close_pty(master: int, slave: int) -> None:
    if master >= 0:
        os.close(master)
        os.close(slave)


def _supervise(
    launch: Callable[[Callable[[], None] | None], None],
    master: int,
    slave: int,
    mask: Iterable[int],
    timeout: int | None,
    gate: LaunchGate | None,
) -> None:
    check_syscall(libc_prctl(PR_SET_CHILD_SUBREAPER, 1), "prctl")
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    proc_fd = -1
    with contextlib.suppress(OSError):
        proc_fd = os.open("/proc", os.O_DIRECTORY | os.O_RDONLY)
    pending: deque[int] = deque()
    for sig in _RELAY_SIGNALS:
        signal.signal(sig, lambda signum, _: pending.append(signum))

    pid = os.fork()
    if pid == 0:
        for sig in _RELAY_SIGNALS:
            signal.signal(sig, signal.SIG_DFL)
        if master >= 0:
            _setup_child_pty(master, slave)
        else:
            os.setsid()
        _close_fds_above(gate.child_end() if gate is not None else ())
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        ready = partial(gate.ready, int(os.readlink("/proc/self"))) if gate is not None else None
        launch(ready)
        os._exit(127)

    if gate is not None:
        gate.close_child_end()
    _close_pty(master, slave)
    signal.pthread_sigmask(signal.SIG_SETMASK, mask)
    try:
        code = _wait_for_guest(pid, pending, timeout)
    finally:
        _reap_descendants(proc_fd)
    os._exit(code)


def run_foreground(
    launch: Callable[[Callable[[], None] | None], None],
    *,
    enter_pid_namespace: Callable[[], None] | None = None,
    timeout: int | None = None,
    escalate: Callable[[], None] | None = None,
    on_ready: Callable[[int], None] | None = None,
) -> int:
    """Fork a session supervisor and relay the terminal and exit status."""
    gate = LaunchGate() if on_ready is not None else None
    try:
        master, slave = os.openpty() if os.isatty(0) else (-1, -1)
    except BaseException:
        if gate is not None:
            gate.close()
        raise
    if master >= 0:
        _copy_terminal_size(0, master)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, _RELAY_SIGNALS)
    try:
        try:
            pid = os.fork()
        except BaseException:
            _close_pty(master, slave)
            raise
        if pid == 0:
            try:
                os.setsid()
                gate_fds = gate.child_end() if gate is not None else ()
                _close_fds_above((master, slave, *gate_fds))
                check_syscall(libc_prctl(PR_SET_DUMPABLE, 0), "prctl")
                if enter_pid_namespace is not None:
                    enter_pid_namespace()
                    inner_pid = os.fork()
                    if inner_pid:
                        if gate is not None:
                            gate.close_child_end()
                        _close_pty(master, slave)
                        os._exit(_wait_for_child_with_signals(inner_pid, supervised=True, restore_sigmask=mask))
                    os.setsid()
                _supervise(launch, master, slave, mask, timeout, gate)
            except BaseException as exc:
                _report_guest_launch_failure(exc)
            os._exit(127)

        if master >= 0:
            os.close(slave)
        if gate is not None and on_ready is not None:
            try:
                gate.commit(on_ready)
            except BaseException:
                if master >= 0:
                    os.close(master)
                reap_cancelled_launch(pid)
                raise
        if master >= 0:
            return _pty_relay(master, pid, escalate=escalate, supervised=True, restore_sigmask=mask)
        return _wait_for_child_with_signals(pid, escalate=escalate, supervised=True, restore_sigmask=mask)
    finally:
        if gate is not None:
            gate.close()
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
