# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Discover the invoking user's desktop environment and the host paths it needs.

Bind the private XDG runtime directory as a whole so socket replacements inside
it stay visible. Outside it, share only individual socket inodes. The mount
caller reopens each selected source without following links and verifies its
identity before mounting. Guest environment overrides never select host sources.
"""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Callable, Collection
from urllib.parse import quote_from_bytes, unquote_to_bytes

from chroot_distro.helpers.mount_targets import open_bind_source
from chroot_distro.helpers.sound import resolve_sound_env
from chroot_distro.helpers.wayland import resolve_wayland_env
from chroot_distro.helpers.x11 import (
    get_host_env_var,
    resolve_host_x11_env,
    resolve_invoking_uid,
    socket_exists,
)

_SYSTEM_BUS = "/run/dbus/system_bus_socket"
_DBUS_PATH = re.compile(r"(?:[-0-9A-Za-z_/.*]|%[0-9A-Fa-f]{2})+")


def _source_info(path: str) -> os.stat_result | None:
    try:
        fd = open_bind_source(path)
        try:
            return os.fstat(fd)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return None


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


def _runtime_source(uid: int) -> tuple[str, str, os.stat_result] | None:
    for value in (get_host_env_var("XDG_RUNTIME_DIR"), f"/run/user/{uid}"):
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
) -> tuple[dict[str, str], dict[tuple[str, str], os.stat_result]]:
    """Return forwarded host defaults and validated (source, guest target) binds."""
    uid = resolve_invoking_uid()
    runtime = _runtime_source(uid)
    source_dir, runtime_dir = runtime[:2] if runtime is not None else ("", "")
    binds = {}
    if runtime is not None:
        binds[(source_dir, runtime_dir)] = runtime[2]

    def expose(path: str, *, system: bool = False) -> str:
        if not path.startswith("/") or "\0" in path:
            return path
        target = os.path.normpath("/" + path.lstrip("/"))
        source = os.path.realpath(path)
        if source_dir and source.startswith(source_dir + "/"):
            return runtime_dir + source[len(source_dir):]
        info = _source_info(source)
        if info is None or not stat.S_ISSOCK(info.st_mode) or (not system and info.st_uid != uid):
            return path
        if target.startswith(runtime_dir + "/") and runtime_dir:
            target = source
        binds[(source, target)] = info
        return target

    env = resolve_host_x11_env(source_dir, include_auth="XAUTHORITY" not in overrides)
    if runtime_dir:
        env["XDG_RUNTIME_DIR"] = runtime_dir
    env.update(resolve_wayland_env(runtime_dir))
    env.update(resolve_sound_env(runtime_dir))
    env.update(_resolve_dbus_env(runtime_dir))
    for key in overrides:
        env.pop(key, None)

    if wayland := env.get("WAYLAND_DISPLAY"):
        path = os.path.join(runtime_dir, wayland)
        mapped = expose(path)
        if wayland.startswith("/") or (runtime_dir and (mapped != path or "XDG_RUNTIME_DIR" in overrides)):
            env["WAYLAND_DISPLAY"] = mapped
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
    return env, binds
