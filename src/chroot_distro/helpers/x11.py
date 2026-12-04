# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Recover the invoking user's X11 settings and share a display-scoped cookie.

Canonical cookie sources must be inside the invoking user's home or runtime
directory. Open the checked path without following symlinks. Local copies
live in the guest's verified private /dev tmpfs, with a unique filename and
the guest user's ownership. Unmounting the generation removes those copies.
"""

from __future__ import annotations

import contextlib
import glob
import logging
import os
import pwd
import socket
import stat
import uuid
from dataclasses import replace
from functools import partial
from typing import TYPE_CHECKING

from chroot_distro import dirfd
from chroot_distro.constants import INVOKING_UID_ENV
from chroot_distro.helpers import mount_manager, mount_targets
from chroot_distro.helpers.xauthority import (
    FAMILY_LOCAL,
    FAMILY_WILD,
    XauthEntry,
    local_display_number,
    match_display,
    read_xauthority,
    write_xauthority,
)

if TYPE_CHECKING:
    from chroot_distro.helpers.namespace import NamespaceHolder

log = logging.getLogger(__name__)

GUEST_XAUTHORITY_PREFIX = "/dev/.chroot-distro-xauthority-"


def resolve_invoking_uid() -> int:
    """Return the UID of the user who invoked chroot-distro (not root via sudo)."""
    for key in (INVOKING_UID_ENV, "SUDO_UID"):
        uid = os.environ.get(key, "")
        if uid.isascii() and uid.isdecimal() and len(uid) <= 10 and int(uid) < 2**32 - 1:
            return int(uid)
    return os.getuid()


class _EnvCache:
    """Module-level cache for invoking environment."""

    value: dict[str, str] | None = None


def _get_ppid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
        rpar = stat.rfind(")")
        if rpar == -1:
            return None
        fields = stat[rpar + 2 :].split()
        return int(fields[1])
    except Exception:
        return None


def get_invoking_env() -> dict[str, str]:
    """Walk up process tree to find first process owned by invoking UID, return its env."""
    if _EnvCache.value is not None:
        return _EnvCache.value

    invoking_uid = resolve_invoking_uid()
    pid: int | None = os.getpid()
    while pid and pid > 1:
        try:
            uid = os.stat(f"/proc/{pid}").st_uid
            if uid == invoking_uid:
                with open(f"/proc/{pid}/environ", "rb") as f:
                    content = f.read()
                env = {}
                for line in content.split(b"\0"):
                    if b"=" in line:
                        k, v = line.split(b"=", 1)
                        env[k.decode("utf-8", errors="replace")] = v.decode("utf-8", errors="replace")
                _EnvCache.value = env
                return env
        except Exception as exc:
            log.debug("Failed to read environment from process %s: %s", pid, exc)
        pid = _get_ppid(pid)
    _EnvCache.value = {}
    return {}


def get_host_env_var(var: str, fallback: str = "") -> str:
    """Get env var from current environment, or invoking shell's environment if running under sudo."""
    val = os.environ.get(var, "")
    if val:
        return val
    invoking_env = get_invoking_env()
    return invoking_env.get(var, "") or fallback


def _invoking_home(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_dir
    except (KeyError, OSError):
        return None


def socket_exists(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def _is_safe_auth_path(path: str, uid: int, home: str | None, runtime: str = "") -> bool:
    """Check an already canonical auth path against the invoking user's directories."""
    roots = (os.path.realpath(home) if home else "", f"/run/user/{uid}", runtime)
    return any(path.startswith(root + "/") for root in roots if root and root != "/")


def _authorized_source(path: str, runtime: str) -> str:
    if not path or "\0" in path:
        return ""
    source = os.path.realpath(path)
    uid = resolve_invoking_uid()
    return source if _is_safe_auth_path(source, uid, _invoking_home(uid), runtime) else ""


def _read_host_authority(path: str, runtime: str) -> list[XauthEntry]:
    if not (source := _authorized_source(path, runtime)):
        return []
    try:
        with contextlib.ExitStack() as stack:
            host_fd = dirfd.opendir("/")
            stack.callback(os.close, host_fd)
            *parts, name = source.lstrip("/").split("/")
            parent = dirfd.descend_at(host_fd, parts)
            stack.callback(os.close, parent)
            fd, _ = dirfd.open_regular_at(parent, name, os.O_RDONLY)
            return read_xauthority(fd)
    except (OSError, ValueError):
        return []


def read_display_cookie(path: str, runtime: str, display: str) -> list[XauthEntry]:
    """Select a local X11 cookie on the host before entering guest namespaces."""
    if (number := local_display_number(display)) is None:
        return []
    hostname = os.fsencode(get_host_env_var("XAUTHLOCALHOSTNAME") or socket.gethostname())
    matches = [entry for entry in _read_host_authority(path, runtime) if match_display(entry, display, hostname)]
    matches.sort(key=lambda entry: (entry.number != number, entry.family != FAMILY_LOCAL))
    return [replace(entry, family=FAMILY_WILD, address=b"", number=number) for entry in matches]


def _discover_runtime_xauthority(runtime: str, display: str) -> str:
    candidates = []
    if not runtime:
        return ""
    for pattern in (".mutter-Xwaylandauth.*", ".X11-Xwaylandauth.*", "xauth_*", ".xauth*"):
        for path in glob.glob(os.path.join(runtime, pattern)):
            try:
                info = os.stat(path)
                if stat.S_ISREG(info.st_mode):
                    candidates.append((info.st_mtime_ns, path))
            except OSError:
                continue
    for _, path in sorted(candidates, reverse=True):
        if read_display_cookie(path, runtime, display):
            return path
    return ""


def resolve_host_display(socket_dir: str) -> str:
    return get_host_env_var("DISPLAY") or (":0" if socket_exists(os.path.join(socket_dir, "X0")) else "")


def resolve_host_x11_env(runtime: str, *, include_auth: bool = True) -> dict[str, str]:
    """Resolve the host display and discover a suitable Xauthority source."""
    display = resolve_host_display("/tmp/.X11-unix")
    if not display:
        return {}
    env = {"DISPLAY": display}
    if not include_auth:
        return env
    if auth := get_host_env_var("XAUTHORITY"):
        env["XAUTHORITY"] = auth
        return env

    home = _invoking_home(resolve_invoking_uid())
    fallback = os.path.join(home, ".Xauthority") if home else ""
    if local_display_number(display) is not None:
        auth = _discover_runtime_xauthority(runtime, display)
        if not auth and read_display_cookie(fallback, runtime, display):
            auth = fallback
    elif fallback and os.path.isfile(fallback):
        auth = fallback
    if auth:
        env["XAUTHORITY"] = auth
    return env


def remote_xauthority_source(path: str, runtime: str) -> str:
    """Return the approved canonical auth name for a network display."""
    return _authorized_source(path, runtime)


def provision_guest_xauthority(
    rootfs: str,
    holder: NamespaceHolder | None,
    *,
    entries: list[XauthEntry],
    guest_uid: int,
    guest_gid: int,
) -> str | None:
    """Publish a unique owner-only copy inside the guest's private /dev tmpfs."""
    filename = os.path.basename(GUEST_XAUTHORITY_PREFIX) + uuid.uuid4().hex
    try:
        host_dev = os.stat("/dev")
    except OSError:
        return None

    def write(root_fd: int) -> bytes:
        if root_fd < 0:
            return b""
        with contextlib.ExitStack() as stack:
            dev_fd = dirfd.opendir_at(root_fd, "dev")
            stack.callback(os.close, dev_fd)
            info = os.fstat(dev_fd)
            target = os.path.join(os.path.realpath(rootfs), "dev")
            if info.st_dev in (host_dev.st_dev, os.fstat(root_fd).st_dev):
                return b""
            if mount_manager._mount_fs_and_options(target)[0] != "tmpfs":
                return b""
            write_xauthority(filename, entries, dir_fd=dev_fd, owner=(guest_uid, guest_gid), replace=False)
        return b"1"

    try:
        if holder is not None:
            result = holder.call(write, prepare=partial(mount_targets.open_rootfs_fd, rootfs))
        else:
            root_fd = mount_targets.open_rootfs_fd(rootfs)
            if root_fd < 0:
                return None
            try:
                result = write(root_fd)
            finally:
                os.close(root_fd)
    except OSError:
        return None
    return f"/dev/{filename}" if result == b"1" else None
