# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Decide the environment a session runs with, and read the image's own.

Layering is fixed: everything derived (the image's Env, host variables, session
defaults) is computed first and `apply_user_env` puts `--env` and `CD_ENV` on top
last, so an explicit request always wins. `user_env_keys` is how the rest of the
login knows which names the caller set, since nothing derived afterwards may
overwrite one.

`persistable_env` and `inherited_env_entries` are the two halves of handing that
set to a session that starts later: an interactive login records what it was given
in the container's options record, and a session joining a live container layers
the record in *below* its own `--env`. A secret-shaped name is kept out of the
record, which is a file, and a `run` reads it without adding to it.

`IMAGE_ENV_BLOCKED` is the one thing the image does not get to decide. A display,
sound, D-Bus or GPU variable belongs to the session that is starting now, and a
value baked into the image would point the guest at a socket or device that is not
this host's.

`inject_env_profile` exists because exec is not the last word: a login shell
sources the guest's `/etc/profile`, which pins PATH and whatever else the distro
sets *after* the session env was handed over, and profile.d runs later still. The
snippet is therefore the only place a value can be made to stick.
`_PROFILE_INJECT_SKIP` keeps per-session names (HOME, USER, TERM, the display set)
out of a file that outlives the session, `force_keys` re-admits the ones the caller
asked for by name, and `is_sensitive_env_key` keeps a secret out of it entirely:
the snippet is a mode 0600 file in the guest, not a variable that dies with the
process. Normal Termux logins also write a PATH append for the host bin directory when
the user supplied no PATH. The `run` command applies overrides to its process.

Profile parents resolve inside the caller's pinned rootfs and are re-walked
without following links or crossing mounts. Cleanup and atomic replacement use
the opened directory. The staging descriptor sets the snippet's mode and owner.

The `read_manifest_*` readers supply image defaults from `manifest.json` to
login and run.
"""

import json
import logging
import os
import re
from typing import TypeGuard

from chroot_distro import dirfd
from chroot_distro.atomic import atomic_write
from chroot_distro.constants import ANDROID_HOST_ENV_VARS, TERMUX_PREFIX
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.helpers.tar_extract import safe_resolve_parts_at
from chroot_distro.message import quote_path, warn
from chroot_distro.paths import container_manifest, open_container_dir

log = logging.getLogger(__name__)

# Conservative identifier syntax for env var names.
_VALID_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(^|_)(password|passwd|secret|token|api[_-]?key|auth|credential|private[_-]?key)($|_)"
)


# Vars that must never be logged or written to profile snippets.
_SENSITIVE_ENV_KEYS = frozenset(
    {
        "CD_DOCKER_AUTH",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    }
)


# Vars the image Env must not override.
IMAGE_ENV_BLOCKED = frozenset(
    {
        *ANDROID_HOST_ENV_VARS,
        "MOZ_FAKE_NO_SANDBOX",
        "PULSE_SERVER",
        "TERM",
        "COLORTERM",
        # Display, Wayland, sound and D-Bus: session-specific, from the host.
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "PIPEWIRE_RUNTIME_DIR",
        "PIPEWIRE_REMOTE",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        # NVIDIA and GPU: set at login time from auto-detection.
        "GALLIUM_DRIVER",
        "MESA_D3D12_DEFAULT_DEVICE_TYPE",
        "LIBGL_ALWAYS_SOFTWARE",
        "__NV_PRIME_RENDER_OFFLOAD",
        "__GLX_VENDOR_LIBRARY_NAME",
    }
)


# Per-session vars (HOME, USER, TERM, COLORTERM) belong to the spawning
# shell. Keys the caller set explicitly are passed as *force_keys* to
# inject_env_profile() and bypass this list.
_PROFILE_INJECT_SKIP = frozenset(
    {
        "HOME",
        "USER",
        "TERM",
        "COLORTERM",
        "PATH",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        # Display, Wayland, sound and D-Bus: per-session, not for the profile.
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "DBUS_SYSTEM_BUS_ADDRESS",
        "PIPEWIRE_RUNTIME_DIR",
        "PIPEWIRE_REMOTE",
        "PULSE_SERVER",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "DESKTOP_SESSION",
        # NVIDIA and GPU: per-session, set by auto-detection.
        "GALLIUM_DRIVER",
        "MESA_D3D12_DEFAULT_DEVICE_TYPE",
        "LIBGL_ALWAYS_SOFTWARE",
        "__NV_PRIME_RENDER_OFFLOAD",
        "__GLX_VENDOR_LIBRARY_NAME",
    }
)


def is_sensitive_env_key(key: str) -> bool:
    """Return True when an env var name likely carries a secret value."""
    if key in _SENSITIVE_ENV_KEYS:
        return True
    return bool(_SENSITIVE_ENV_KEY_RE.search(key))


def image_config_from_manifest(data: object) -> dict:
    if not isinstance(data, dict):
        raise ValueError("manifest must be an object")
    image = data.get("image_config")
    if image is None:
        return {}
    if not isinstance(image, dict):
        raise ValueError("image_config must be an object")
    config = image.get("config")
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ValueError("image_config.config must be an object")
    return config


def read_runtime_manifest(container_name: str, *, required: bool = False) -> tuple[dict, dict]:
    """Read the installed execution settings before any guest setup runs."""
    try:
        parent_fd = open_container_dir(container_name)
        try:
            leaf = os.path.basename(container_manifest(container_name))
            fd, _ = dirfd.open_regular_at(parent_fd, leaf, os.O_RDONLY)
        finally:
            os.close(parent_fd)
        with os.fdopen(fd, encoding="utf-8") as fh:
            data = json.load(fh)
        return data, image_config_from_manifest(data)
    except FileNotFoundError:
        if required:
            raise ChrootDistroError(f"no image manifest found for container '{container_name}', required by 'run'.") from None
        return {}, {}
    except (OSError, ValueError) as exc:
        raise ChrootDistroError(f"cannot read image manifest for '{container_name}': {quote_path(str(exc))}") from None


def _read_manifest_config(container_dir: str) -> dict:
    try:
        with open(os.path.join(container_dir, "manifest.json"), encoding="utf-8") as fh:
            return image_config_from_manifest(json.load(fh))
    except (OSError, ValueError):
        return {}


def valid_exec_string(value: object) -> TypeGuard[str]:
    if not isinstance(value, str) or "\0" in value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def runtime_string(config: dict, key: str) -> str | None:
    value = config.get(key)
    if value is not None and not valid_exec_string(value):
        raise ChrootDistroError(f"malformed image manifest: {key} must be a string usable by the guest process.")
    return value


def runtime_string_list(config: dict, key: str) -> list[str]:
    value = config.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(valid_exec_string(item) for item in value):
        raise ChrootDistroError(f"malformed image manifest: {key} must contain strings usable by the guest process.")
    return value


def resolve_override(flag_value: str | None, env_var_name: str) -> str | None:
    """CLI flag wins, else the CD_* env var, else None."""
    if flag_value:
        return flag_value
    val = os.environ.get(env_var_name, "").strip()
    return val or None


def read_cd_env() -> list[str]:
    """Return newline-separated ``CD_ENV`` as ``VAR=VALUE`` entries."""
    raw = os.environ.get("CD_ENV", "")
    return [line.strip() for line in raw.splitlines() if "=" in line]


def user_env_keys(extra_env: list[str]) -> set[str]:
    """Return the var names the caller set explicitly via ``--env``/``CD_ENV``."""
    return {entry.partition("=")[0] for entry in extra_env if "=" in entry}


def apply_user_env(env: dict, extra_env: list[str]) -> None:
    """Layer ``--env``/``CD_ENV`` entries onto *env*, last so they win.

    Every value chroot-distro derives itself (image Env, host vars, session
    defaults) is computed first; an explicit request always overrides it.
    """
    for entry in extra_env:
        key, _, val = entry.partition("=")
        if key:
            env[key] = val


def persistable_env(entries: list[str]) -> dict[str, str]:
    """Return the ``--env``/``CD_ENV`` entries a later session may inherit.

    A malformed name is dropped and so is a secret-shaped one. The retained
    values are available to later sessions in this mount generation.
    """
    persistable: dict[str, str] = {}
    for entry in entries:
        key, sep, val = entry.partition("=")
        if not sep or not _VALID_ENV_KEY_RE.fullmatch(key) or is_sensitive_env_key(key):
            continue
        persistable[key] = val
    return persistable


def inherited_env_entries(stored: object) -> list[str]:
    """Turn a stored ``custom_env`` mapping back into ``VAR=VALUE`` entries.

    Layered before this session's own `--env`, so a value the caller gave by
    hand still wins over the one it inherits.
    """
    if not isinstance(stored, dict):
        return []
    return [
        f"{key}={val}"
        for key, val in stored.items()
        if isinstance(key, str) and isinstance(val, str) and _VALID_ENV_KEY_RE.fullmatch(key)
    ]


def read_manifest_arch(container_dir: str) -> str:
    """Return the arch the manifest records, or "" when it records none.

    A top-level field of this program's own manifest rather than an OCI image
    config one, with `image_config.architecture` as the fallback for a manifest
    written before the field was. Normalized, so a pulled Docker name reads in
    this program's spelling, and a manifest that is not an object or holds a
    field of another type reads as no claim at all rather than raising.
    """
    try:
        with open(os.path.join(container_dir, "manifest.json")) as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        log.debug("Could not read the manifest's architecture: %s", exc)
        return ""
    if not isinstance(data, dict):
        return ""
    return manifest_arch(data)


def manifest_arch(data: dict) -> str:
    from chroot_distro.arch import normalize_arch

    image = data.get("image_config")
    raw = data.get("arch") or (image.get("architecture", "") if isinstance(image, dict) else "")
    if not isinstance(raw, str) or not raw:
        return ""
    return normalize_arch(raw) or raw


def runtime_env(config: dict) -> list[str]:
    values = runtime_string_list(config, "Env")
    if any("=" not in value or value.startswith("=") for value in values):
        raise ChrootDistroError("malformed image manifest: Env entries must use NAME=VALUE.")
    return values


def manifest_shell(config: dict) -> str | None:
    """Return the image Shell's interpreter path (e.g. ``"sh"``), or None."""
    shell = config.get("Shell")
    if isinstance(shell, list) and shell and isinstance(shell[0], str):
        return shell[0]
    return None


def read_manifest_has_command(container_dir: str) -> bool:
    """True when the image defines an Entrypoint or Cmd that `run` can execute.

    The shape rules are `run`'s own, a non-empty string (shell form) or a list
    of strings, so a declared field of any other type reads as absent rather
    than promising a command `run` would refuse.
    """
    return manifest_has_command(_read_manifest_config(container_dir))


def manifest_has_command(config: dict) -> bool:
    for key in ("Entrypoint", "Cmd"):
        value = config.get(key)
        if isinstance(value, str) and value and valid_exec_string(value):
            return True
        if isinstance(value, list) and value and value[0] and all(valid_exec_string(item) for item in value):
            return True
    return False


def runtime_keys(config: dict, key: str) -> list[str]:
    value = config.get(key)
    if value is None:
        return []
    if not isinstance(value, dict) or not all(valid_exec_string(item) for item in value):
        raise ChrootDistroError(f"malformed image manifest: {key} must be an object with valid names.")
    return sorted(value)


def inject_env_profile(
    root_fd: int,
    env: dict,
    *,
    force_keys: frozenset[str] | set[str] = frozenset(),
    guest_prefix: str = "",
    owner_uid: int | None = None,
    owner_gid: int | None = None,
    append_termux_bin: bool = False,
) -> None:
    """Write a profile.d snippet that re-applies the login-time environment.

    A login shell sources the guest's own ``/etc/profile``, which resets PATH
    (and whatever else the distro pins) *after* the session env is handed to
    ``exec``; profile.d runs later, so exporting there is what makes a value
    stick. *force_keys* are exported even when listed in
    _PROFILE_INJECT_SKIP, since the caller asked for them explicitly.

    *append_termux_bin* prepends a case-guarded PATH append of the host
    ``TERMUX_PREFIX/bin`` so guest tools can invoke host Termux utilities
    even after ``/etc/profile`` re-initialises PATH (skipped in isolated and
    minimal modes, where TERMUX_PREFIX is not bound into the guest).

    *guest_prefix* locates ``etc/profile.d`` under a prefix inside the rootfs
    (termux-type containers keep theirs in ``$PREFIX``). The opened profile
    directory must be on the caller's pinned rootfs mount. An earlier snippet
    is removed when there is nothing left to export.
    """
    lines: list[str] = []
    if append_termux_bin:
        termux_bin = f"{TERMUX_PREFIX}/bin"
        lines.append('case ":${PATH}:" in')
        lines.append(f'  *":{termux_bin}:"*) ;;')
        lines.append(f'  *) export PATH="${{PATH}}:{termux_bin}" ;;')
        lines.append("esac")
    for key in sorted(env):
        if key not in force_keys and key in _PROFILE_INJECT_SKIP:
            continue
        if is_sensitive_env_key(key):
            continue
        if not _VALID_ENV_KEY_RE.fullmatch(key):
            continue
        val = env[key]
        escaped = str(val).replace("'", "'\\''")
        lines.append(f"export {key}='{escaped}'")

    try:
        parts = safe_resolve_parts_at(root_fd, [*guest_prefix.split("/"), "etc", "profile.d"])
        if parts is None:
            return
        profile_fd = dirfd.descend_at(root_fd, parts, same_mount=True)
    except OSError:
        return

    try:
        for name in ("termux-profile.sh", "termux-prefix.sh"):
            dirfd.unlink_quietly(profile_fd, name)
        if not lines:
            dirfd.unlink_quietly(profile_fd, "chroot-profile.sh")
            return

        try:
            with atomic_write("chroot-profile.sh", dir_fd=profile_fd, mode=0o600) as fh:
                if owner_uid is not None and owner_gid is not None:
                    os.fchown(fh.fileno(), owner_uid, owner_gid)
                fh.write("\n".join(lines) + "\n")
        except OSError as exc:
            warn(f"Failed to write environment snippet file: {exc}")
    finally:
        os.close(profile_fd)


def resolve_term(rootfs: str, term: str | None) -> str:
    """Return *term* if the rootfs has its terminfo, else 'xterm-256color'."""
    if not term:
        return "xterm-256color"

    # Terminfo dirs key on the first character, or its hex ord on some
    # systems.
    first_char = term[0]
    if not first_char.isalnum() and first_char != "_":
        return "xterm-256color"

    first_char_hex = f"{ord(first_char):02x}"

    termux_usr = TERMUX_PREFIX.lstrip("/")

    terminfo_dirs = [
        "usr/share/terminfo",
        "lib/terminfo",
        "etc/terminfo",
        "usr/lib/terminfo",
        os.path.join(termux_usr, "share", "terminfo"),
        os.path.join(termux_usr, "lib", "terminfo"),
    ]

    for d in terminfo_dirs:
        path1 = os.path.join(rootfs, d, first_char, term)
        path2 = os.path.join(rootfs, d, first_char_hex, term)
        try:
            if os.path.isfile(path1) or os.path.isfile(path2):
                return term
        except OSError as exc:
            log.debug("Failed to check terminfo path: %s", exc)

    return "xterm-256color"
