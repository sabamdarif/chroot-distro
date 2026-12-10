# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Recover Wayland and desktop session values from the invoking environment."""

from __future__ import annotations

from chroot_distro.helpers.x11 import get_host_env_var


def resolve_wayland_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for var in ("WAYLAND_DISPLAY", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION"):
        val = get_host_env_var(var)
        if val:
            env[var] = val

    return env
