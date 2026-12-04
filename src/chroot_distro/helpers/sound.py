# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Resolve the host PulseAudio server for display sharing.

An explicit server string may contain multiple endpoints. A fallback names
the native socket only if it exists. The display helper prepares the binds
and handles PipeWire's runtime directory and remote name.
"""

from __future__ import annotations

import os

from chroot_distro.helpers.x11 import get_host_env_var, socket_exists


def resolve_sound_env(runtime: str) -> dict[str, str]:
    """Return the explicit PulseAudio server or a socket-backed default."""
    if server := get_host_env_var("PULSE_SERVER"):
        return {"PULSE_SERVER": server}
    if runtime and socket_exists(path := os.path.join(runtime, "pulse", "native")):
        return {"PULSE_SERVER": f"unix:{path}"}
    return {}
