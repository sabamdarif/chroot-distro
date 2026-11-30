# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Bind mounts, filesystem mounts and propagation changes, through mount(2).

The whole of mount(1) this program needs, in three shapes: a bind mount that
mirrors a host path into a rootfs, a filesystem mount for the pseudo-filesystems
a container expects (proc, sysfs, devpts, tmpfs), and a propagation change that
decides whether mount events cross a namespace boundary.

An option string is split, not just parsed. mount(2) takes generic VFS options as
*flags* and everything else as the filesystem's own *data*, and a token in the
wrong argument is either ignored or an EINVAL, so `_parse_and_split_mount_options`
sorts each token by whether `_OPTION_FLAG_MAP` knows it and hands the rest on as
data. `tmpfs size=64m` is why: it means nothing as a flag and everything as data.

A bind mount cannot apply options in one call. The initial bind keeps the
source's flags. Changes use mount_setattr(2) or an individual remount of each
affected mount on older kernels, preserving inherited restrictions.

A mount target can also be a descriptor: `fd_path` names one through procfs, and
mount(2) resolving that name lands the mount on the descriptor's inode, immune
to symlinks in a path the guest controls. The descriptor must be opened in the
same mount namespace the mount lands in, and re-opened after any mount on it,
since an older descriptor still names the mount it was opened on.
"""

from __future__ import annotations

import errno
import os
import re
import stat
from typing import NamedTuple

from chroot_distro import dirfd
from chroot_distro.syscalls._constants import (
    MS_BIND,
    MS_DIRSYNC,
    MS_I_VERSION,
    MS_LAZYTIME,
    MS_MANDLOCK,
    MS_NOATIME,
    MS_NODEV,
    MS_NODIRATIME,
    MS_NOEXEC,
    MS_NOSUID,
    MS_NOSYMFOLLOW,
    MS_PRIVATE,
    MS_RDONLY,
    MS_REC,
    MS_RELATIME,
    MS_REMOUNT,
    MS_SHARED,
    MS_SLAVE,
    MS_SYNCHRONOUS,
)
from chroot_distro.syscalls._libc import libc_mount
from chroot_distro.syscalls.idmap import AT_EMPTY_PATH, AT_RECURSIVE, MountAttr, mount_setattr

__all__ = [
    "MS_BIND",
    "MS_NODEV",
    "MS_NOEXEC",
    "MS_NOSUID",
    "MS_PRIVATE",
    "MS_RDONLY",
    "MS_REC",
    "MS_REMOUNT",
    "MS_SHARED",
    "MS_SLAVE",
    "bind_mount",
    "fd_path",
    "mount_filesystem",
    "native_mount",
    "remount_bind",
    "set_propagation",
]

# Every VFS option name the kernel prints in the option field of
# /proc/mounts, so an option string read back from there translates whole and
# nothing generic is left to be mistaken for a filesystem's own option. "rw"
# is the absence of MS_RDONLY, and is here to be recognised rather than
# forwarded.
_OPTION_FLAG_MAP: dict[str, int] = {
    "ro": MS_RDONLY,
    "rw": 0,
    "nosuid": MS_NOSUID,
    "nodev": MS_NODEV,
    "noexec": MS_NOEXEC,
    "remount": MS_REMOUNT,
    "sync": MS_SYNCHRONOUS,
    "dirsync": MS_DIRSYNC,
    "mand": MS_MANDLOCK,
    "noatime": MS_NOATIME,
    "nodiratime": MS_NODIRATIME,
    "relatime": MS_RELATIME,
    "lazytime": MS_LAZYTIME,
    "nosymfollow": MS_NOSYMFOLLOW,
    "i_version": MS_I_VERSION,
}


def _encode(value: str | None) -> bytes | None:
    """Encode a string to UTF-8 bytes, passing ``None`` through unchanged."""
    return value.encode() if value is not None else None


def fd_path(fd: int) -> str:
    """The procfs name for *fd*, so mount(2) acts on the descriptor's inode.

    The kernel resolves this name to the descriptor itself, so a symlink the
    guest planted at the path the fd came from cannot redirect the mount. The
    caller needs CAP_SYS_ADMIN and the fd must be open in the mount namespace
    the mount targets: one opened before a mount landed there still names the
    older mount, so re-open after any stacking.
    """
    return f"/proc/self/fd/{fd}"


class MountInfo(NamedTuple):
    mount_id: int
    parent_id: int
    device: str
    root: str
    target: str
    options: str


def decode_mount_path(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), path)


def read_mountinfo() -> dict[int, MountInfo]:
    """Read the kernel's mount topology and per-mount options."""
    with open("/proc/self/mountinfo", errors="surrogateescape", newline="\n") as stream:
        mounts = {}
        for line in stream:
            mount_id, parent_id, device, root, target, options, _ = line.split(" ", 6)
            entry = MountInfo(
                int(mount_id), int(parent_id), device, decode_mount_path(root), decode_mount_path(target), options
            )
            mounts[entry.mount_id] = entry
    return mounts


def _parse_mount_options(options: str) -> int:
    """Parse a comma-separated mount option string into a flag bitmask.

    Options named in :data:`_OPTION_FLAG_MAP` are mapped to their ``MS_*``
    constants.  Unknown options (e.g. ``"size=64m"``) are silently ignored: they
    belong in the *data* argument of ``mount(2)``, not the *flags*.

    Args:
        options: Comma-separated option string, e.g. ``"ro,nosuid,noexec"``.
            An empty string produces a bitmask of ``0``.

    Returns:
        Combined ``MS_*`` bitmask for all recognised options.
    """
    if not options:
        return 0

    flags = 0
    for raw_token in options.split(","):
        token = raw_token.strip()
        bit = _OPTION_FLAG_MAP.get(token)
        if bit is not None:
            flags |= bit
    return flags


def _parse_and_split_mount_options(options: str, initial_flags: int = 0) -> tuple[int, str]:
    """Parse comma-separated mount options.

    Generic VFS options are parsed into flags, while unknown or filesystem-specific
    options are kept as a comma-separated string for filesystem-specific data.

    Returns:
        A tuple of (combined_MS_flags, filesystem_specific_options_string).
    """
    if not options:
        return initial_flags, ""

    flags = initial_flags
    data_tokens = []
    for raw_token in options.split(","):
        token = raw_token.strip()
        bit = _OPTION_FLAG_MAP.get(token)
        if bit is not None:
            flags |= bit
        else:
            data_tokens.append(token)
    return flags, ",".join(data_tokens)


def native_mount(
    source: str | None,
    target: str,
    fstype: str | None = None,
    flags: int = 0,
    data: str | None = None,
) -> None:
    """Perform a low-level ``mount(2)`` syscall.

    This is the thinnest wrapper around :func:`libc_mount`: it encodes
    Python strings to bytes and forwards the call.  Prefer the
    higher-level helpers (:func:`bind_mount`, :func:`mount_filesystem`,
    :func:`set_propagation`) unless you need full control over every
    argument.

    Args:
        source: Source device or directory path (may be ``None`` for
            pseudo-filesystems or propagation changes).
        target: Mount-point path.
        fstype: Filesystem type string (e.g. ``"proc"``, ``"tmpfs"``).
            Pass ``None`` for bind mounts or propagation changes.
        flags: ``MS_*`` flag bitmask.  Defaults to ``0``.
        data: Filesystem-specific option string (e.g. ``"mode=0755"``).
            Pass ``None`` if not needed.

    Raises:
        OSError: If the underlying ``mount(2)`` call fails.
    """
    libc_mount(
        _encode(source),
        target.encode(),
        _encode(fstype),
        flags,
        _encode(data),
    )


def bind_mount(
    source: str,
    target: str,
    *,
    recursive: bool = False,
    readonly: bool = False,
    options: str = "",
) -> None:
    """Create a bind mount from *source* to *target*.

    A bind mount makes a directory (or file) visible at a second location
    in the filesystem tree.  This is the primary mechanism used to expose
    host paths inside a chroot.

    Args:
        source: The existing path to bind.
        target: The mount-point where *source* will appear.
        recursive: If ``True``, all sub-mounts under *source* are also
            replicated (``MS_REC``).
        readonly: Convenience flag, equivalent to passing ``"ro"`` in
            *options*.
        options: Comma-separated mount options applied via a remount
            after the initial bind.  Recognised tokens are the generic VFS
            ones (:data:`_OPTION_FLAG_MAP`); unknown tokens are silently
            ignored.

    Raises:
        OSError: If any ``mount(2)`` call fails.

    Example:
        >>> bind_mount("/dev", "/chroot/dev", recursive=True, readonly=True)
    """
    bind_flags = MS_BIND
    if recursive:
        bind_flags |= MS_REC

    native_mount(source, target, None, bind_flags, None)

    extra_flags = _parse_mount_options(options)
    if readonly:
        extra_flags |= MS_RDONLY

    if extra_flags:
        remount_bind(target, flags=extra_flags, recursive=recursive)


def mount_filesystem(
    source: str,
    target: str,
    fstype: str,
    *,
    flags: int = 0,
    options: str = "",
) -> None:
    """Mount a virtual or real filesystem.

    Use this for pseudo-filesystems commonly required inside a chroot:
    ``proc``, ``sysfs``, ``tmpfs``, ``devpts``, etc.

    Generic VFS options found in *options* (:data:`_OPTION_FLAG_MAP`) are
    automatically parsed and merged into the VFS
    *flags*, while filesystem-specific options are forwarded to the driver's
    *data* parameter. This avoids ``EINVAL`` failures from drivers that do
    not recognise generic options.

    Args:
        source: Source device name (often the same as *fstype* for
            pseudo-filesystems, e.g. ``"proc"``).
        target: Mount-point path.
        fstype: Filesystem type (e.g. ``"proc"``, ``"sysfs"``,
            ``"tmpfs"``, ``"devpts"``).
        flags: ``MS_*`` flag bitmask.  Defaults to ``0``.
        options: Mount options string.  Pass an empty string if not needed.

    Raises:
        OSError: If the underlying ``mount(2)`` call fails.

    Example:
        >>> mount_filesystem("proc", "/chroot/proc", "proc", flags=MS_NOSUID | MS_NODEV | MS_NOEXEC)
        >>> mount_filesystem("tmpfs", "/chroot/tmp", "tmpfs", options="size=64m,mode=1777")
    """
    parsed_flags, data = _parse_and_split_mount_options(options, flags)
    native_mount(source, target, fstype, parsed_flags, data or None)


def set_propagation(target: str, propagation: int) -> None:
    """Change mount propagation type for *target*.

    Mount propagation controls whether mount/unmount events under a
    mount-point are visible to peer or slave mounts.  This is essential
    when setting up mount namespaces for chroot isolation.

    Args:
        target: The mount-point whose propagation type to change.
        propagation: One of :data:`MS_PRIVATE`, :data:`MS_SLAVE`, or
            :data:`MS_SHARED`, optionally OR'd with :data:`MS_REC` to
            apply recursively to all sub-mounts.

    Raises:
        OSError: If the underlying ``mount(2)`` call fails.

    Example:
        >>> set_propagation("/", MS_PRIVATE | MS_REC)
    """
    native_mount("none", target, None, propagation, None)


_BIND_ATTRIBUTES = {
    MS_RDONLY: 0x00000001,
    MS_NOSUID: 0x00000002,
    MS_NODEV: 0x00000004,
    MS_NOEXEC: 0x00000008,
    MS_NOSYMFOLLOW: 0x00200000,
}


def _match_mount_fd(fd: int, mounts: dict[int, MountInfo]) -> MountInfo:
    target = os.readlink(fd_path(fd))
    try:
        mount_id = dirfd._mount_id(fd)
    except OSError as exc:
        if exc.errno != errno.ENOTSUP:
            raise
        # Android 3.10 has mountinfo but no mnt_id field in fdinfo.
        candidates = [entry for entry in mounts.values() if entry.target == target]
        if len(candidates) == 1:
            return candidates[0]
    else:
        entry = mounts.get(mount_id)
        if entry is not None and entry.target == target:
            return entry
    raise OSError(errno.EINVAL, "could not identify mount", target)


def _remount_bind_legacy(fd: int, flags: int, *, recursive: bool) -> None:
    mounts = read_mountinfo()
    root = _match_mount_fd(fd, mounts)
    selected = [root]
    if recursive:
        children: dict[int, list[MountInfo]] = {}
        for entry in mounts.values():
            if entry.mount_id != entry.parent_id:
                children.setdefault(entry.parent_id, []).append(entry)
        for entry in selected:
            selected.extend(children.get(entry.mount_id, ()))

    expected_flags = {}
    for entry in selected:
        if entry == root:
            child_fd = os.dup(fd)
        else:
            rel = os.path.relpath(entry.target, root.target)
            if rel == "." or rel == ".." or rel.startswith("../"):
                raise OSError(errno.EINVAL, "ambiguous recursive bind mount", entry.target)
            parts = rel.split(os.sep)
            parent = dirfd.descend_at(fd, parts[:-1])
            try:
                child_fd = os.open(parts[-1], os.O_PATH | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
            finally:
                os.close(parent)
        try:
            current = _match_mount_fd(child_fd, read_mountinfo())
            if current.mount_id != entry.mount_id or stat.S_ISLNK(os.fstat(child_fd).st_mode):
                raise OSError(errno.EINVAL, "bind mount changed during remount", entry.target)
            old_flags = _parse_mount_options(current.options)
            native_mount("", fd_path(child_fd), None, MS_REMOUNT | MS_BIND | flags | old_flags, None)
            expected_flags[entry.mount_id] = (flags | old_flags) & sum(_BIND_ATTRIBUTES)
        finally:
            os.close(child_fd)

    checked = read_mountinfo()
    for entry in selected:
        updated = checked.get(entry.mount_id)
        required = expected_flags[entry.mount_id]
        if (
            updated is None
            or updated[:-1] != entry[:-1]
            or _parse_mount_options(updated.options) & required != required
        ):
            raise OSError(errno.EINVAL, "bind mount flags could not be verified", entry.target)


def remount_bind(target: str, *, flags: int = MS_RDONLY, recursive: bool = False) -> None:
    """Add per-mount flags, including on submounts when recursive."""
    fd = os.open(target, os.O_PATH | os.O_CLOEXEC)
    try:
        attr_flags = 0
        remaining = flags
        for flag, attr in _BIND_ATTRIBUTES.items():
            if flags & flag:
                attr_flags |= attr
                remaining &= ~flag
        if not remaining:
            try:
                mount_setattr(
                    fd, "", AT_EMPTY_PATH | (AT_RECURSIVE if recursive else 0), MountAttr(attr_set=attr_flags)
                )
                return
            except OSError as exc:
                if exc.errno not in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EPERM):
                    raise
        _remount_bind_legacy(fd, flags, recursive=recursive)
    finally:
        os.close(fd)
