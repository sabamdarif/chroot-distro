# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Resolve a user or group name against the rootfs's own /etc/passwd and /etc/group.

Never the host's databases: a USER line or a `--chown` spec names an identity
that exists in the image, and `pwd.getpwnam` would answer with whatever the host
happens to have under that name.

Both files are image content, and so is every directory component leading to
them, so the walk follows the path the way the guest sees it: one descriptor per
level, an absolute symlink target re-anchored at the rootfs, `..` clamped there
the way a chroot clamps it, and the hop count bounded. Anything that is not a
regular file, or that leads out, reads as absent.

Nothing bounds how large an image's passwd file is, so the read is capped and a
line the cap cut in half is dropped rather than parsed.

Named users and groups must exist. COPY uses the UID as the GID for a
numeric owner without a group. RUN uses the passwd entry when available.
"""

import contextlib
import logging
import os
import stat
import typing

from chroot_distro import dirfd
from chroot_distro.helpers.build_engine.errors import BuildError

log = logging.getLogger(__name__)

# Same budget paths._resolve_within_root and tar_extract._safe_resolve use.
_MAX_SYMLINK_HOPS = 40

# Nothing bounds how large an image's passwd or group file is, and the whole
# point of reading it is that it was not written by us. A megabyte is thousands
# of entries; past that the file is not a passwd file, and reading it (or one
# arbitrarily long line of it) into memory is how a build gets killed rather
# than failed.
_MAX_ID_FILE_BYTES = 1 << 20


def _open_guest_file(rootfs_dir: str, guest_path: str, root_fd: int | None = None) -> typing.IO[str] | None:
    """Open the absolute guest path *guest_path* under *rootfs_dir*.

    Returns a text-mode file object for a regular file, or None when the path
    does not exist, names something other than a regular file, or leads out of
    the rootfs. Undecodable bytes are replaced rather than raised: the content
    is the image's, and a UnicodeDecodeError is not an OSError, so no caller's
    net would have caught one.

    Components are consumed one at a time off a directory descriptor, so the
    resolve and the open are a single walk with no window between them, and
    every hop is clamped: an absolute symlink target restarts at the rootfs
    (the guest's "/"), a relative one continues from the directory holding the
    link, and ".." stops at the rootfs the way a chroot does.

    *root_fd* is the rootfs when the caller has pinned it; the walk then
    starts from that inode instead of resolving the name again.
    """
    try:
        root_fd = dirfd.reopen(root_fd) if root_fd is not None else dirfd.opendir(rootfs_dir)
    except OSError:
        return None
    # One fd per level of the current path; ".." pops rather than opening a
    # name that would climb out of the rootfs.
    stack = [root_fd]
    pending = guest_path.split("/")
    hops = 0
    try:
        while pending:
            part = pending.pop(0)
            if part in ("", os.curdir):
                continue
            if part == os.pardir:
                if len(stack) > 1:
                    os.close(stack.pop())
                continue
            cur = stack[-1]
            try:
                st = dirfd.lstat_at(cur, part)
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    return None
                try:
                    target = os.readlink(part, dir_fd=cur)
                except OSError:
                    return None
                if target.startswith("/"):
                    while len(stack) > 1:
                        os.close(stack.pop())
                pending[:0] = target.split("/")
                continue
            if stat.S_ISDIR(st.st_mode):
                try:
                    stack.append(dirfd.opendir_at(cur, part))
                except OSError:
                    return None
                continue
            if any(p not in ("", os.curdir) for p in pending):
                # A non-directory in the middle of the path.
                return None
            try:
                fd, _st = dirfd.open_regular_at(cur, part, os.O_RDONLY)
            except OSError:
                return None
            return open(fd, encoding="utf-8", errors="replace")
        # The path named a directory, not a file.
        return None
    finally:
        for fd in stack:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_capped(fh: typing.IO[str]) -> str:
    """Read at most _MAX_ID_FILE_BYTES, dropping a line the cap cut in half."""
    data = fh.read(_MAX_ID_FILE_BYTES + 1)
    if len(data) <= _MAX_ID_FILE_BYTES:
        return data
    data = data[:_MAX_ID_FILE_BYTES]
    return data[: data.rfind("\n") + 1]


def resolve_id(rootfs_dir: str, name: str, is_group: bool, default: int, *, root_fd: int | None = None) -> int:
    """Translate a user or group name into a numeric ID.

    Numeric strings pass through. Otherwise the name is looked up in
    the rootfs's own /etc/passwd or /etc/group (not the host's). Falls
    back to *default* on missing files or unknown names.
    """
    if not name:
        return default
    if name.isdigit():
        return int(name)
    guest_path = "/etc/group" if is_group else "/etc/passwd"
    fh = _open_guest_file(rootfs_dir, guest_path, root_fd)
    if fh is None:
        return default
    try:
        with fh:
            data = _read_capped(fh)
    except OSError as exc:
        log.debug("Failed to read user/group database at %s: %s", guest_path, exc)
        return default
    for line in data.splitlines():
        parts = line.split(":")
        if parts and parts[0] == name and len(parts) > 2:
            try:
                return int(parts[2])
            except ValueError:
                return default
    return default


def _account_id(value: str) -> int | None:
    if value.isascii() and value.isdecimal() and len(value.lstrip("0")) <= 10:
        number = int(value.lstrip("0") or "0")
        if number < 2**32 - 1:
            return number
    return None


def _read_accounts(rootfs: str, path: str, root_fd: int | None) -> list[list[str]]:
    stream = _open_guest_file(rootfs, path, root_fd)
    if stream is None:
        return []
    with stream:
        return [line.split(":") for line in _read_capped(stream).splitlines()]


def _identity(
    rootfs: str, spec: str, root_fd: int | None, *, for_copy: bool,
) -> tuple[int, int, list[str]]:
    user, separator, group = spec.partition(":")
    uid = _account_id(user)
    username = ""
    if uid is None and (not user or user.isdecimal()):
        raise BuildError(f"Invalid build user {user!r}.")
    if separator and not group:
        raise BuildError(f"Missing group in build identity {spec!r}.")

    if uid is None or not for_copy:
        for row in _read_accounts(rootfs, "/etc/passwd", root_fd):
            if len(row) < 4:
                continue
            account_uid = _account_id(row[2])
            if (uid is None and row[0] == user) or (uid is not None and account_uid == uid):
                uid = account_uid
                primary = _account_id(row[3])
                if uid is None or primary is None:
                    raise BuildError(f"Invalid IDs for build user {user!r}.")
                username = row[0]
                break
        else:
            primary = 0
    else:
        primary = uid
    if uid is None:
        raise BuildError(f"Build user {user!r} was not found in the image.")

    if group:
        gid = _account_id(group)
        if gid is None and not group.isdecimal():
            for row in _read_accounts(rootfs, "/etc/group", root_fd):
                if len(row) >= 3 and row[0] == group:
                    gid = _account_id(row[2])
                    break
        if gid is None:
            raise BuildError(f"Build group {group!r} is invalid or missing from the image.")
        return uid, gid, []

    groups: list[str] = []
    if username and not for_copy:
        for row in _read_accounts(rootfs, "/etc/group", root_fd):
            if len(row) < 4 or username not in row[3].split(","):
                continue
            gid = _account_id(row[2])
            if gid is not None and gid != primary and str(gid) not in groups:
                groups.append(str(gid))
    return uid, primary, groups


def resolve_chown(rootfs_dir: str, chown: str, *, root_fd: int | None = None) -> tuple[int, int]:
    """Resolve a COPY or ADD ownership override."""
    uid, gid, _ = _identity(rootfs_dir, chown, root_fd, for_copy=True)
    return uid, gid


def resolve_run_identity(rootfs_dir: str, user_spec: str, *, root_fd: int | None = None) -> tuple[int, int, list[str]]:
    """Resolve RUN UID, primary GID and supplementary groups through the pinned image."""
    if not user_spec:
        return 0, 0, []
    return _identity(rootfs_dir, user_spec, root_fd, for_copy=False)


def resolve_user_for_chroot(rootfs_dir: str, user_spec: str, *, root_fd: int | None = None) -> tuple[int, int]:
    """Resolve the owner of a directory created by WORKDIR."""
    uid, gid, _ = resolve_run_identity(rootfs_dir, user_spec, root_fd=root_fd)
    return uid, gid
