# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Discover desktop settings and plan verified host display mounts.

Bind the private XDG runtime directory as a whole so socket replacements inside
it stay visible. Outside it, share only individual socket inodes. The mount
caller reopens each selected source without following links and verifies its
identity before mounting. Inferred displays carry the socket identity to check
in the guest after mounting. Guest environment overrides never select host binds.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Collection
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING
from urllib.parse import quote_from_bytes, unquote_to_bytes

from chroot_distro import dirfd
from chroot_distro.helpers.android import termux_home_owner_ids
from chroot_distro.helpers.display_socket import find_display_socket
from chroot_distro.helpers.mount_targets import open_bind_source, open_rootfs_fd
from chroot_distro.helpers.sound import resolve_sound_env
from chroot_distro.helpers.tar_extract import safe_resolve_parts_at
from chroot_distro.helpers.wayland import resolve_wayland_env
from chroot_distro.helpers.x11 import (
    X11_SOCKET_DIR,
    get_host_env_var,
    resolve_host_x11_env,
    resolve_invoking_uid,
    socket_exists,
)

if TYPE_CHECKING:
    from chroot_distro.helpers.namespace import NamespaceHolder

_SYSTEM_BUS = "/run/dbus/system_bus_socket"
_DBUS_PATH = re.compile(r"(?:[-0-9A-Za-z_/.*]|%[0-9A-Fa-f]{2})+")
_TERMUX_WAYLAND_TARGET = "/run/chroot-distro/wayland"


@dataclass
class DisplaySetup:
    env: dict[str, str] = field(default_factory=dict)
    binds: dict[tuple[str, str], os.stat_result] = field(default_factory=dict)
    endpoints: dict[str, tuple[str, os.stat_result]] = field(default_factory=dict)
    runtime_source: str = ""


def _source_info(path: str) -> os.stat_result | None:
    try:
        fd = open_bind_source(path)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


def visible_display_endpoints(
    rootfs: str, holder: NamespaceHolder | None, endpoints: dict[str, tuple[str, os.stat_result]],
) -> set[str]:
    """Return the selected sockets that the guest's mount namespace exposes."""
    if not endpoints:
        return set()

    def check(rootfs_fd: int) -> bytes:
        visible = []
        if rootfs_fd < 0:
            return b""
        for key, (path, expected) in endpoints.items():
            try:
                parts = safe_resolve_parts_at(rootfs_fd, path.split("/"))
                if not parts:
                    continue
                parent = dirfd.descend_at(rootfs_fd, parts[:-1])
                try:
                    info = dirfd.lstat_at(parent, parts[-1])
                    if stat.S_ISSOCK(info.st_mode) and os.path.samestat(info, expected):
                        visible.append(key)
                finally:
                    os.close(parent)
            except OSError:
                continue
        return " ".join(visible).encode("ascii")

    if holder is not None:
        result = holder.call(check, prepare=partial(open_rootfs_fd, rootfs))
    else:
        fd = open_rootfs_fd(rootfs)
        try:
            result = check(fd)
        finally:
            if fd >= 0:
                os.close(fd)
    return set((result or b"").decode("ascii").split())


def _encode_dbus_path(path: str) -> str:
    return quote_from_bytes(os.fsencode(path), safe="/.*").replace("~", "%7E")


def _resolve_dbus_env(runtime: str) -> dict[str, str]:
    env = {}
    session = get_host_env_var("DBUS_SESSION_BUS_ADDRESS")
    if not session and runtime and socket_exists(path := os.path.join(runtime, "bus")):
        session = f"unix:path={_encode_dbus_path(path)}"
    if session:
        env["DBUS_SESSION_BUS_ADDRESS"] = session
    system = get_host_env_var("DBUS_SYSTEM_BUS_ADDRESS")
    if not system:
        for path in (_SYSTEM_BUS, "/var" + _SYSTEM_BUS):
            if socket_exists(path):
                system = f"unix:path={path}"
                break
    if system:
        env["DBUS_SYSTEM_BUS_ADDRESS"] = system
    return env


def _map_dbus_paths(address: str, expose: Callable[[str], str]) -> str:
    addresses = address.split(";")
    for index, part in enumerate(addresses):
        transport, _, fields = part.partition(":")
        if transport != "unix":
            continue
        options = fields.split(",")
        for item, option in enumerate(options):
            key, _, value = option.partition("=")
            if key != "path" or not _DBUS_PATH.fullmatch(value):
                continue
            path = os.fsdecode(unquote_to_bytes(value))
            if path.startswith("/") and "\0" not in path:
                target = expose(path)
                if target != path:
                    options[item] = f"path={_encode_dbus_path(target)}"
        addresses[index] = transport + ":" + ",".join(options)
    return ";".join(addresses)


def _map_pulse_paths(server: str, expose: Callable[[str], str]) -> str:
    def replace(endpoint: re.Match[str]) -> str:
        value = endpoint[0]
        tag, close, address = value.partition("}") if value.startswith("{") else ("", "", value)
        prefix = "unix:" if address.startswith("unix:") else ""
        path = address.removeprefix(prefix)
        if path.startswith("/"):
            return tag + close + prefix + expose(path)
        return value

    return re.sub(r"[^ \t\r\n]+", replace, server)


def _runtime_source(uid: int, *, termux: bool) -> tuple[str, str, os.stat_result] | None:
    configured = get_host_env_var("XDG_RUNTIME_DIR")
    for value in (configured, "" if termux else f"/run/user/{uid}"):
        if not value.startswith("/") or "\0" in value:
            continue
        target = os.path.normpath("/" + value.lstrip("/"))
        source = os.path.realpath(value)
        if source.count("/") < 2 or target.count("/") < 2:
            continue
        info = _source_info(source)
        if info is not None and stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700:
            return source, target, info
    return None


def resolve_display_env(
    overrides: Collection[str] = (),
    *,
    termux_prefix: str = "",
    shared_tmp: bool = False,
) -> DisplaySetup:
    """Select host display settings and the guest paths that expose them."""
    uid: int | None = resolve_invoking_uid()
    if termux_prefix and uid == 0:
        try:
            uid = termux_home_owner_ids()[0]
        except OSError:
            uid = None
    tmp = os.path.realpath(os.path.join(termux_prefix, "tmp") if termux_prefix else "/tmp")
    runtime = None
    if uid is not None and not (termux_prefix and "WAYLAND_DISPLAY" in overrides):
        runtime = _runtime_source(uid, termux=bool(termux_prefix))
    if termux_prefix and runtime is not None and runtime[0] == tmp:
        runtime = None
    source_dir, runtime_dir = runtime[:2] if runtime is not None else ("", "")
    setup = DisplaySetup(runtime_source=source_dir)
    env, binds = setup.env, setup.binds
    if runtime is not None:
        binds[(source_dir, runtime_dir)] = runtime[2]

    def expose(path: str, *, system: bool = False, expected: os.stat_result | None = None) -> str:
        if not path.startswith("/") or "\0" in path:
            return path
        target = os.path.normpath("/" + path.lstrip("/"))
        source = os.path.realpath(path)
        if source_dir and source.startswith(source_dir + "/"):
            return runtime_dir + source[len(source_dir):]
        info = _source_info(source)
        if info is None or not stat.S_ISSOCK(info.st_mode) or (not system and info.st_uid != uid):
            return path
        if expected is not None and not os.path.samestat(info, expected):
            return path
        if target.startswith(runtime_dir + "/") and runtime_dir:
            target = source
        binds[(source, target)] = info
        return target

    display = get_host_env_var("DISPLAY")
    if not display and "DISPLAY" not in overrides:
        socket_dir = os.path.join(tmp, os.path.basename(X11_SOCKET_DIR))
        directory_info = _source_info(socket_dir)
        if directory_info is not None and stat.S_ISDIR(directory_info.st_mode):
            owners = {0} if uid is None else {0, uid}
            if found := find_display_socket(socket_dir, "X", owners):
                name, info = found
                display = ":" + name[1:]
                binds[(socket_dir, X11_SOCKET_DIR)] = directory_info
                setup.endpoints["DISPLAY"] = (os.path.join(X11_SOCKET_DIR, name), info)
    if termux_prefix:
        if display:
            env["DISPLAY"] = display
        if wayland := get_host_env_var("WAYLAND_DISPLAY"):
            env["WAYLAND_DISPLAY"] = wayland
    else:
        env.update(resolve_host_x11_env(source_dir, display=display, include_auth="XAUTHORITY" not in overrides))
        env.update(resolve_wayland_env())
        env.update(resolve_sound_env(runtime_dir))
        env.update(_resolve_dbus_env(runtime_dir))
    if runtime_dir:
        env["XDG_RUNTIME_DIR"] = runtime_dir
    for key in overrides:
        env.pop(key, None)

    wayland = env.get("WAYLAND_DISPLAY", "")
    wayland_info = None
    temp_socket = None
    if "WAYLAND_DISPLAY" not in overrides and uid is not None:
        if not wayland:
            if found := find_display_socket(source_dir, "wayland-", (uid,), aliases=True):
                wayland, wayland_info = found
            elif termux_prefix and tmp != source_dir and (found := find_display_socket(tmp, "wayland-", (uid,))):
                name, info = found
                temp_socket = os.path.join(tmp, name), info
        if termux_prefix and wayland:
            configured = get_host_env_var("XDG_RUNTIME_DIR")
            relative_tmp = not os.path.isabs(wayland) and not runtime_dir and (
                not configured or (os.path.isabs(configured) and "\0" not in configured and os.path.realpath(configured) == tmp)
            )
            path = os.path.join(tmp if relative_tmp else runtime_dir, wayland)
            source = os.path.realpath(path) if path.startswith("/") and "\0" not in path else ""
            if os.path.dirname(source) == tmp:
                socket_info = _source_info(source)
                if (
                    socket_info is not None and stat.S_ISSOCK(socket_info.st_mode) and socket_info.st_uid == uid
                    and (wayland_info is None or os.path.samestat(wayland_info, socket_info))
                ):
                    temp_socket = source, socket_info

    if temp_socket is not None:
        source, info = temp_socket
        target = os.path.join("/tmp", os.path.basename(source)) if shared_tmp else _TERMUX_WAYLAND_TARGET
        binds[(source, target)] = info
        env["WAYLAND_DISPLAY"] = target
        setup.endpoints["WAYLAND_DISPLAY"] = (target, info)
    elif wayland:
        path = os.path.join(runtime_dir, wayland)
        mapped = expose(path, expected=wayland_info)
        if wayland.startswith("/") or (runtime_dir and (mapped != path or "XDG_RUNTIME_DIR" in overrides)):
            wayland = mapped
        env["WAYLAND_DISPLAY"] = wayland
        if wayland_info is not None:
            setup.endpoints["WAYLAND_DISPLAY"] = (mapped, wayland_info)
    if termux_prefix:
        return setup
    if pulse := env.get("PULSE_SERVER"):
        env["PULSE_SERVER"] = _map_pulse_paths(pulse, expose)
    if bus := env.get("DBUS_SESSION_BUS_ADDRESS"):
        env["DBUS_SESSION_BUS_ADDRESS"] = _map_dbus_paths(bus, expose)
    if bus := env.get("DBUS_SYSTEM_BUS_ADDRESS"):
        env["DBUS_SYSTEM_BUS_ADDRESS"] = _map_dbus_paths(bus, lambda path: expose(path, system=path in {
            _SYSTEM_BUS, "/var" + _SYSTEM_BUS,
        }))

    if not {"PIPEWIRE_RUNTIME_DIR", "PIPEWIRE_REMOTE"}.intersection(overrides):
        remote = get_host_env_var("PIPEWIRE_REMOTE")
        pipewire_runtime = get_host_env_var("PIPEWIRE_RUNTIME_DIR") or runtime_dir
        if remote == "internal":
            env["PIPEWIRE_REMOTE"] = remote
        elif pipewire_runtime or remote.startswith("/"):
            path = os.path.join(pipewire_runtime, remote or "pipewire-0")
            mapped = expose(path)
            if remote.startswith("/") or mapped != path:
                env["PIPEWIRE_REMOTE"] = mapped
            elif remote:
                env["PIPEWIRE_REMOTE"] = remote
            if pipewire_runtime and (pipewire_runtime != runtime_dir or "XDG_RUNTIME_DIR" in overrides):
                env["PIPEWIRE_RUNTIME_DIR"] = pipewire_runtime
    return setup
