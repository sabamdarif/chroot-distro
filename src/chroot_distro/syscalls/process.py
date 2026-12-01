# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Read and signal a process through a pinned proc directory."""

import errno
import os
import signal

PID_LIMIT = 1 << 22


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


def send_signal(proc_fd: int, signum: int) -> None:
    """Signal the process identified by this proc directory, even if its PID was recycled."""
    send = getattr(signal, "pidfd_send_signal", None)
    if send is None:
        raise OSError(errno.ENOSYS, "descriptor-based process signaling is unavailable")
    send(proc_fd, signum)
