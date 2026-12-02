# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Read and signal a process through a pinned proc directory."""

import ctypes
import errno
import os
import signal

from chroot_distro.syscalls._libc import check_syscall, syscall_libc

PID_LIMIT = 1 << 22
_NR_PIDFD_SEND_SIGNAL = 424


def parse_pid(value: str) -> int | None:
    """Parse an ASCII PID without converting an unbounded decimal string."""
    if not value.isascii() or not value.isdecimal():
        return None
    digits = value.lstrip("0")
    if not digits or len(digits) > 7:
        return None
    pid = int(digits)
    return pid if 1 < pid < PID_LIMIT else None


def open_process(pid: int, *, proc_fd: int | None = None) -> int:
    if not 1 < pid < PID_LIMIT:
        raise ProcessLookupError(errno.ESRCH, "invalid PID")
    path = f"/proc/{pid}" if proc_fd is None else str(pid)
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=proc_fd)


def start_ticks(proc_fd: int) -> int:
    """Return field 22 of stat for a non-zombie process."""
    fd = os.open("stat", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=proc_fd)
    with os.fdopen(fd, "rb") as stream:
        fields = stream.read(4096).rpartition(b")")[2].split()
    if len(fields) <= 19 or not fields[19].isdigit():
        raise OSError(errno.EIO, "invalid proc stat")
    if fields[0] in (b"Z", b"X", b"x"):
        raise ProcessLookupError(errno.ESRCH, "process has exited")
    return int(fields[19])


# Android Python can omit the wrapper even when the kernel accepts a pinned proc directory.
def send_signal(proc_fd: int, signum: int) -> None:
    """Signal the process identified by this proc directory, even if its PID was recycled."""
    send = getattr(signal, "pidfd_send_signal", None)
    if send is not None:
        send(proc_fd, signum)
        return

    if os.uname().machine not in {"aarch64", "armv7l", "armv8l", "i686", "x86_64", "riscv64"}:
        raise OSError(errno.ENOSYS, "descriptor-based process signaling is unavailable")
    result = syscall_libc().syscall(ctypes.c_long(_NR_PIDFD_SEND_SIGNAL), proc_fd, signum, ctypes.c_void_p(), 0)
    if result == -1 and ctypes.get_errno() == errno.ENOSYS:
        raise OSError(errno.ENOSYS, "descriptor-based process signaling is unavailable")
    check_syscall(result, "pidfd_send_signal")
