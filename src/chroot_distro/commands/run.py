# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro run`: build the argv the image declares, then hand it to `login`.

A shared container lock covers manifest reading through login handoff. This file
sets `args._run_inner` and calls
`command_login`, so the session, mount and isolation path is all `login`'s, and
`run_inner is not None` is what tells that code it is not an interactive login.

Docker's Entrypoint/Cmd rules are the contract: `--entrypoint` replaces the
Entrypoint and clears Cmd, trailing args after `--` replace Cmd and keep the
Entrypoint, a shell-form Entrypoint ignores Cmd and trailing arguments, and
precedence for the user and the workdir is CLI flag, then `CD_*`, then the image.

`manifest.json` contains image-supplied configuration, so every field is held to
the type OCI says it has and a wrong one ends the command as a malformed image.
Coercing would be worse than refusing: these four fields decide what runs, where,
and as whom.
"""

import sys
import typing

from chroot_distro.commands.login import ShiftedStartupError, command_login, prepare_container_ownership
from chroot_distro.commands.login.env import read_runtime_manifest, valid_exec_string
from chroot_distro.commands.login.env import resolve_override as _resolve_override
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.locking import ContainerLock
from chroot_distro.message import crit_error, warn
from chroot_distro.names import require_valid_name
from chroot_distro.paths import container_is_installed


def _read_image_config(container_name: str) -> tuple[dict, dict]:
    try:
        return read_runtime_manifest(container_name, required=True)
    except ChrootDistroError as exc:
        crit_error(str(exc))
        sys.exit(1)


def _malformed(container_name: str, what: str) -> typing.NoReturn:
    """Report a manifest field this command cannot build a command out of."""
    crit_error(f"the image manifest for '{container_name}' declares a {what}; the image is malformed.")
    sys.exit(1)


def _normalize_argv(val, key: str, container_name: str) -> tuple[list[str], bool]:
    """Normalize an image Entrypoint/Cmd value into an argv list.

    Returns ``(argv, is_shell_form)``:
    - a JSON array of strings (exec form) becomes ``(list, False)``;
    - a non-empty string (shell form) becomes ``(["/bin/sh", "-c", val], True)``
      rather than being character-split by ``list()``;
    - absent, JSON null or the empty string is "not set": ``([], False)``.

    Anything else is a malformed image and is refused. Coercing each item with
    ``str()`` invented an argv out of whatever JSON held (``[5]`` ran ``5``),
    and dropping a field of another type quietly is worse still, since `run`
    would then execute a different command than the image names.
    """
    if val is None or val == "":
        return [], False
    if isinstance(val, str):
        if not valid_exec_string(val):
            _malformed(container_name, f"{key} with an invalid string")
        return ["/bin/sh", "-c", val], True
    if not isinstance(val, list) or not all(valid_exec_string(item) for item in val):
        _malformed(container_name, f"{key} that must be a string or a list of strings usable by the guest")
    return list(val), False


def _string_field(img_cfg: dict, key: str, container_name: str) -> str:
    """The image config's *key* as a string, or "" when it is not set.

    `WorkingDir` becomes the session's cwd and `User` the identity it resolves,
    so a value of another type used to reach an argv through an f-string and
    name a directory, or a user, no image meant.
    """
    value = img_cfg.get(key)
    if value is None:
        return ""
    if not valid_exec_string(value):
        _malformed(container_name, f"{key} that must be a string usable by the guest")
    return value


def command_run(args) -> None:
    """Execute the container image's Entrypoint/Cmd inside chroot."""
    try:
        _command_run_once(args)
    except ShiftedStartupError as exc:
        warn(f"Could not start with shifted IDs: {exc}. Retrying with ordinary file ownership.")
        args._disable_shifted_storage = True
        _command_run_once(args)


def _command_run_once(args) -> None:
    container_name = args.container_name
    run_args = getattr(args, "run_args", []) or []

    require_valid_name(container_name)
    prepare_container_ownership(container_name, args)

    with ContainerLock(container_name, exclusive=False, command="run"):
        if not container_is_installed(container_name):
            crit_error(f"container '{container_name}' is not installed.")
            sys.exit(1)

        # Resolve the override surface with precedence: CLI flag > CD_* env var >
        # image config default (applied further below). This must run before the
        # image-default fallbacks so the env vars can take effect.
        args.user = _resolve_override(getattr(args, "user", None), "CD_USER")
        args.work_dir = _resolve_override(getattr(args, "work_dir", None), "CD_WORKDIR")
        entrypoint_override = _resolve_override(getattr(args, "entrypoint", None), "CD_ENTRYPOINT")

        manifest, img_cfg = _read_image_config(container_name)

        image_ep, ep_is_shell = _normalize_argv(img_cfg.get("Entrypoint"), "Entrypoint", container_name)
        image_cmd, _ = _normalize_argv(img_cfg.get("Cmd"), "Cmd", container_name)

        if entrypoint_override is not None:
            # An explicit entrypoint replaces the image Entrypoint entirely and
            # clears Cmd (Docker semantics); trailing run args become its args.
            inner = [entrypoint_override, *run_args]
        elif ep_is_shell:
            inner = image_ep
        elif run_args:
            inner = image_ep + run_args
        elif image_ep or image_cmd:
            inner = image_ep + image_cmd
        else:
            crit_error(
                f"the image manifest for '{container_name}' defines neither "
                f"Entrypoint nor Cmd, and no command was given after "
                f"'--'."
            )
            sys.exit(1)

        if not inner or not inner[0]:
            crit_error(f"resolved command is empty for container '{container_name}'.")
            sys.exit(1)

        if not getattr(args, "work_dir", None):
            args.work_dir = _string_field(img_cfg, "WorkingDir", container_name) or "/"

        # Default to the image's User when no explicit --user (or CD_USER) was given.
        if getattr(args, "user", None) is None:
            img_user = _string_field(img_cfg, "User", container_name)
            if img_user:
                args.user = img_user

        args._run_inner = inner
        args._run_manifest = (manifest, img_cfg)
        args.login_cmd = []
        command_login(args)
