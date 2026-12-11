# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Single libc handle, the errno check every wrapper uses, Python backports and
the raw syscall(2) path.

One `ctypes.CDLL` is built per process with `use_errno=True`, under a lock, so
`ctypes.get_errno()` reads the thread-local errno of the call that just returned.
Libc lookup goes directly through the dynamic loader even during PID namespace
startup. `check_syscall` turns the libc
convention (-1 plus errno) into an OSError that names the raw syscall,
`mount(2)` rather than `mount`, so a failure can never be read as the output of a
command-line tool this program does not run. `libc_prctl` is the deliberate
exception: prctl(2) returns meaningful non-negative values, so it hands the raw
result back unchecked and the caller interprets it. `syscall_libc` types
`libc.syscall` to return `c_long`, for the syscalls glibc has no wrapper for
(open_tree, move_mount, keyctl).

os.unshare and os.setns arrived in Python 3.12. Below that they are called through
ctypes here, so nothing above this file needs a version check.
"""

from __future__ import annotations

import ctypes
import errno as _errno_mod
import os
import sys
import threading

_libc_lock = threading.Lock()
_libc_handle: ctypes.CDLL | None = None


# An external library lookup could start and exit as PID 1 before the holder forks.
def get_libc() -> ctypes.CDLL:
    """Return a process-wide cached ``ctypes.CDLL`` handle for libc.

    The handle is created with ``use_errno=True`` so that ``ctypes.get_errno()``
    returns the thread-local errno after each call.
    """
    global _libc_handle  # noqa: PLW0603
    if _libc_handle is not None:
        return _libc_handle
    with _libc_lock:
        if _libc_handle is not None:
            return _libc_handle  # type: ignore[unreachable]
        last_exc: OSError | None = None
        for candidate in ("libc.so.6", "libc.so", None):
            try:
                _libc_handle = ctypes.CDLL(candidate, use_errno=True)
                return _libc_handle
            except OSError as exc:
                last_exc = exc
        raise last_exc if last_exc is not None else OSError("no libc candidate")


def supports_linux32_personality() -> bool:
    """Check ARM compat support and restore the caller's personality."""
    try:
        personality = get_libc().personality
        previous = personality(0x0008)
        if previous == -1:
            return False
        check_syscall(personality(previous), "personality")
        return True
    except AttributeError:
        return False


def check_syscall(result: int, func_name: str) -> None:
    """Raise :class:`OSError` if *result* indicates a failed syscall.

    Conventional libc wrappers return ``-1`` on failure and set ``errno``.
    This helper reads the thread-local errno via ``ctypes.get_errno()``
    and raises a descriptive :class:`OSError`.

    The message names the raw syscall (``mount(2)``, ``umount2(2)``, …) and
    the symbolic errno so failures are never mistaken for output of the
    corresponding command-line tools, which chroot-distro does not use.
    """
    if result == -1:
        err = ctypes.get_errno()
        code = _errno_mod.errorcode.get(err, f"errno {err}")
        raise OSError(err, f"{func_name}(2): {os.strerror(err)} ({code})")


def chown_fd(fd: int, uid: int, gid: int) -> None:
    """Set ownership through an O_PATH descriptor, including for symlinks."""
    result = get_libc().fchownat(fd, b"", ctypes.c_uint(uid), ctypes.c_uint(gid), 0x1000 | 0x100)
    check_syscall(result, "fchownat")


# Android Python can omit os.link even when Bionic provides linkat.
def link_at(src_fd: int | None, src: str, dst_fd: int | None, dst: str) -> None:
    """Link the source entry itself without following a final symlink."""
    link = getattr(os, "link", None)
    if link is not None:
        link(src, dst, src_dir_fd=src_fd, dst_dir_fd=dst_fd, follow_symlinks=False)
        return
    at_fdcwd = -100
    result = get_libc().linkat(
        at_fdcwd if src_fd is None else src_fd,
        os.fsencode(src),
        at_fdcwd if dst_fd is None else dst_fd,
        os.fsencode(dst),
        0,
    )
    check_syscall(result, "linkat")


# Bionic before API 30 lacks the wrapper. Use the process ABI's syscall number.
def _renameat2_number() -> int | None:
    if sys.platform not in ("linux", "android"):
        return None
    abi = getattr(sys.implementation, "_multiarch", "")
    machine = abi.split("-", 1)[0] or os.uname().machine
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        if machine.startswith(("arm", "aarch64")):
            return 382
        if machine == "x86_64" and abi.endswith("x32"):
            return 0x40000000 | 316
        if machine == "x86_64" or machine in ("i386", "i486", "i586", "i686"):
            return 353
    return {"aarch64": 276, "riscv64": 276, "x86_64": 316}.get(machine)


def rename_noreplace_at(src_fd: int, src: str, dst_fd: int, dst: str) -> None:
    """Move an entry while preserving any entry at the destination name."""
    rename = getattr(get_libc(), "renameat2", None)
    if rename is not None:
        result = rename(src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), 1)
    else:
        number = _renameat2_number()
        if number is None:
            raise OSError(_errno_mod.ENOSYS, "renameat2 is unavailable")
        result = syscall_libc().syscall(ctypes.c_long(number), src_fd, os.fsencode(src), dst_fd, os.fsencode(dst), 1)
    check_syscall(result, "renameat2")


def get_xattr(fd: int, name: str, *, leaf: str | None = None) -> bytes:
    """Read an extended attribute from an open file on Linux or Android."""
    encoded = os.fsencode(name)
    buffer = ctypes.create_string_buffer(65536)
    libc = get_libc()
    if leaf is None:
        result = libc.fgetxattr(fd, encoded, buffer, ctypes.c_size_t(len(buffer)))
    else:
        path = os.fsencode(f"/proc/self/fd/{fd}/{leaf}")
        result = libc.lgetxattr(path, encoded, buffer, ctypes.c_size_t(len(buffer)))
    check_syscall(result, "fgetxattr")
    return buffer.raw[:result]


def list_xattrs(fd: int, *, leaf: str | None = None) -> list[str]:
    """List the extended attributes of an open file."""
    buffer = ctypes.create_string_buffer(65536)
    libc = get_libc()
    if leaf is None:
        result = libc.flistxattr(fd, buffer, ctypes.c_size_t(len(buffer)))
    else:
        path = os.fsencode(f"/proc/self/fd/{fd}/{leaf}")
        result = libc.llistxattr(path, buffer, ctypes.c_size_t(len(buffer)))
    check_syscall(result, "flistxattr")
    return [os.fsdecode(name) for name in buffer.raw[:result].split(b"\0") if name]


def set_xattr(fd: int, name: str, value: bytes, *, leaf: str | None = None) -> None:
    """Write an extended attribute to an open file."""
    libc = get_libc()
    if leaf is None:
        result = libc.fsetxattr(fd, os.fsencode(name), value, ctypes.c_size_t(len(value)), 0)
    else:
        path = os.fsencode(f"/proc/self/fd/{fd}/{leaf}")
        result = libc.lsetxattr(path, os.fsencode(name), value, ctypes.c_size_t(len(value)), 0)
    check_syscall(result, "fsetxattr")


def remove_xattr(fd: int, name: str) -> None:
    """Remove an extended attribute from an open file."""
    check_syscall(get_libc().fremovexattr(fd, os.fsencode(name)), "fremovexattr")


# Python 3.10-3.11 backports for os.unshare / os.setns

if sys.version_info >= (3, 12):
    from os import setns as py_setns
    from os import unshare as py_unshare
else:

    def py_unshare(flags: int) -> None:
        """Call ``unshare(2)`` directly using ctypes."""
        libc = get_libc()
        result = libc.unshare(ctypes.c_int(flags))
        check_syscall(result, "unshare")

    def py_setns(fd: int, nstype: int) -> None:
        """Call ``setns(2)`` directly using ctypes."""
        libc = get_libc()
        result = libc.setns(ctypes.c_int(fd), ctypes.c_int(nstype))
        check_syscall(result, "setns")


def libc_mount(
    source: bytes | None,
    target: bytes,
    fstype: bytes | None,
    flags: int,
    data: bytes | None,
) -> None:
    """Call Linux ``mount(2)`` via ctypes."""
    libc = get_libc()
    result = libc.mount(
        source,
        target,
        fstype,
        ctypes.c_ulong(flags),
        data,
    )
    check_syscall(result, "mount")


def libc_umount2(target: bytes, flags: int) -> None:
    """Call Linux ``umount2(2)`` via ctypes."""
    libc = get_libc()
    result = libc.umount2(target, ctypes.c_int(flags))
    check_syscall(result, "umount2")


def libc_sethostname(name: str) -> None:
    """Call Linux ``sethostname(2)`` via ctypes."""
    libc = get_libc()
    name_bytes = name.encode()
    result = libc.sethostname(name_bytes, len(name_bytes))
    check_syscall(result, "sethostname")


def syscall_libc() -> ctypes.CDLL:
    """Return the shared libc handle with ``syscall`` typed to return long."""
    libc = get_libc()
    libc.syscall.restype = ctypes.c_long
    return libc


def libc_prctl(option: int, *args: int) -> int:
    """Call ``prctl(2)`` via ctypes.

    Returns the raw integer result (interpretation is option-dependent).
    Does **not** call :func:`check_syscall` because some prctl operations
    return non-negative values on success.
    """
    libc = get_libc()
    # prctl takes up to 5 unsigned long arguments after the option.
    padded = list(args) + [0] * (4 - len(args))
    return int(
        libc.prctl(
            ctypes.c_int(option),
            ctypes.c_ulong(padded[0]),
            ctypes.c_ulong(padded[1]),
            ctypes.c_ulong(padded[2]),
            ctypes.c_ulong(padded[3]),
        )
    )
