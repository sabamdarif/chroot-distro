# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Find numbered display sockets whose pinned inodes accept local connections."""

import contextlib
import os
import re
import socket
import stat
from collections.abc import Collection

from chroot_distro import dirfd
from chroot_distro.helpers.mount_targets import open_bind_source
from chroot_distro.syscalls.mount import fd_path


def find_display_socket(
    directory: str,
    prefix: str,
    owners: Collection[int],
    *,
    aliases: bool = False,
) -> tuple[str, os.stat_result] | None:
    """Check numbered entries in numeric order, stopping at the first listener."""
    if not directory or not owners:
        return None
    digits = r"0|[1-9][0-9]*" if prefix == "X" else r"[0-9]+"
    pattern = re.compile(rf"{re.escape(prefix)}({digits})")
    try:
        with contextlib.ExitStack() as stack:
            pin = open_bind_source(directory)
            stack.callback(os.close, pin)
            directory_fd = dirfd.reopen(pin)
            stack.callback(os.close, directory_fd)
            with os.scandir(directory_fd) as entries:
                names = sorted(
                    (int(match[1]), entry.name) for entry in entries if (match := pattern.fullmatch(entry.name))
                )
            for _, name in names:
                try:
                    if info := _probe(directory, directory_fd, name, owners, aliases):
                        return name, info
                except (OSError, ValueError):
                    continue
    except (OSError, ValueError):
        pass
    return None


def _probe(
    directory: str, directory_fd: int, name: str, owners: Collection[int], aliases: bool,
) -> os.stat_result | None:
    fd = dirfd.open_entry_at(directory_fd, name)
    try:
        info = os.fstat(fd)
        if aliases and stat.S_ISLNK(info.st_mode):
            target = open_bind_source(os.path.realpath(os.path.join(directory, name)))
            os.close(fd)
            fd = target
            info = os.fstat(fd)
        if info.st_uid not in owners or not stat.S_ISSOCK(info.st_mode):
            return None
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.setblocking(False)
            if client.connect_ex(fd_path(fd)):
                return None
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=aliases)
        return info if os.path.samestat(info, current) else None
    finally:
        os.close(fd)
