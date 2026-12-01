# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Keep a guest at the end of chroot setup until the host commits its session."""

import errno
import fcntl
import os
import select
import time
from collections.abc import Callable

_READY_TIMEOUT = 30


def reap_cancelled_launch(pid: int) -> None:
    """Give a child that lost its startup gate time to exit."""
    deadline = time.monotonic() + 0.25
    while True:
        try:
            if os.waitpid(pid, os.WNOHANG)[0]:
                return
        except ChildProcessError:
            return
        if time.monotonic() >= deadline:
            return
        time.sleep(0.01)


class LaunchGate:
    def __init__(self) -> None:
        self._fds: list[int] = []
        try:
            for _ in range(2):
                self._fds.extend(os.pipe())
            for index, fd in enumerate(self._fds):
                if fd <= 2:
                    self._fds[index] = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 3)
                    os.close(fd)
        except BaseException:
            self.close()
            raise

    def _close(self, *indices: int) -> None:
        for index in indices:
            fd = self._fds[index]
            if fd >= 0:
                self._fds[index] = -1
                os.close(fd)

    def close(self) -> None:
        self._close(*range(len(self._fds)))

    def child_end(self) -> tuple[int, int]:
        self._close(0, 3)
        return self._fds[1], self._fds[2]

    def close_child_end(self) -> None:
        self._close(1, 2)

    def ready(self, host_pid: int) -> None:
        """A host exit closes the gate without allowing guest exec."""
        try:
            os.write(self._fds[1], str(host_pid).encode("ascii"))
            if os.read(self._fds[2], 1) != b"C":
                raise OSError(errno.ECANCELED, "guest startup was cancelled")
        finally:
            self.close_child_end()

    def commit(self, publish: Callable[[int], None]) -> bool:
        self.close_child_end()
        try:
            if not select.select([self._fds[0]], [], [], _READY_TIMEOUT)[0]:
                raise OSError(errno.ETIMEDOUT, "guest startup did not reach chroot")
            pid = os.read(self._fds[0], 16)
            if not pid.isdigit():
                return False
            publish(int(pid))
            os.write(self._fds[3], b"C")
            return True
        finally:
            self.close()
