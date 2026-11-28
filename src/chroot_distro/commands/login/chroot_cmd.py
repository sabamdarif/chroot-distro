# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Describe a chroot as data: who, where, and what to run.

The login and run commands pass their guest argv and working directory to the
native chroot helpers. Login supplies a fallback working directory. Dockerfile
RUN steps still use the existing shell wrapper for their workdir handling.
"""

import contextlib
import logging
import os
import shlex
from dataclasses import dataclass, field

from chroot_distro.commands.login.passwd import resolve_rootfs_path
from chroot_distro.constants import TERMUX_PREFIX

log = logging.getLogger(__name__)


@dataclass
class ChrootConfig:
    """Chroot invocation parameters for
    :func:`chroot_distro.syscalls.chroot.chroot_and_run`."""

    rootfs: str
    command: list[str] = field(default_factory=list)
    uid: int | None = None
    gid: int | None = None
    groups: list[int] | None = None
    workdir: str = "/"
    fallback_workdir: str | None = None
    env: dict[str, str] | None = None


def _find_rootfs_shell(rootfs: str) -> str | None:
    """Find a usable shell in the rootfs, returning its guest path.

    Symlinks are resolved within the rootfs namespace (Alpine's
    ``/bin/sh → /bin/busybox``), and a shell only visible via a bind-mounted
    host ``$PREFIX`` is rejected: the chroot could not exec it.
    """
    rootfs_real = os.path.realpath(rootfs)
    for guest_path in ("/bin/sh", f"{TERMUX_PREFIX}/bin/sh", f"{TERMUX_PREFIX}/bin/bash"):
        sh_path = os.path.join(rootfs, guest_path.lstrip("/"))
        # Fast path: regular file, no symlink resolution needed.
        if os.path.isfile(sh_path) and not os.path.islink(sh_path):
            return guest_path
        try:
            resolved = resolve_rootfs_path(rootfs, guest_path)
        except OSError:
            continue
        # Accept only a real file inside the rootfs.
        if os.path.isfile(resolved) and os.path.commonpath([rootfs_real, resolved]) == rootfs_real:
            return guest_path
    return None


def build_chroot_config(
    rootfs: str,
    login_uid: str | None = None,
    login_gid: str | None = None,
    groups: list[str] | None = None,
    workdir: str = "",
    inner_cmd: list[str] | None = None,
    is_run: bool = False,
    fallback_workdir: str | None = None,
) -> ChrootConfig:
    """Build a :class:`ChrootConfig` for native chroot execution.

    When *workdir* is set the inner command is wrapped with
    ``sh -c 'cd <dir> && exec ...'`` so the chdir happens inside the chroot,
    where the path means what the Dockerfile or the user meant by it. Images
    without a shell run from ``/``, and a ``run`` command (image
    Entrypoint/Cmd) is never wrapped: the image may have no usable shell.
    """
    uid: int | None = None
    gid: int | None = None
    parsed_groups: list[int] | None = None

    if login_uid is not None:
        with contextlib.suppress(ValueError, TypeError):
            uid = int(login_uid)

    if login_gid is not None:
        with contextlib.suppress(ValueError, TypeError):
            gid = int(login_gid)

    if groups is not None:
        parsed_groups = []
        for g in groups:
            with contextlib.suppress(ValueError, TypeError):
                parsed_groups.append(int(g))

    cmd = list(inner_cmd) if inner_cmd else []
    effective_wd = workdir if workdir else "/"

    if workdir and workdir != "/" and not is_run and fallback_workdir is None:
        shell_path = _find_rootfs_shell(rootfs)
        if shell_path:
            quoted_workdir = shlex.quote(workdir)
            wrapped = (
                f"cd {quoted_workdir} 2>/dev/null || cd /; exec {shlex.join(cmd)}"
                if cmd
                else f"cd {quoted_workdir} 2>/dev/null || cd /"
            )
            cmd = [shell_path, "-c", wrapped]
            effective_wd = "/"  # cd is handled inside the shell wrapper
        else:
            log.debug(
                "No usable shell in rootfs %s; skipping workdir cd to %s",
                rootfs,
                workdir,
            )
            effective_wd = "/"

    return ChrootConfig(
        rootfs=rootfs,
        command=cmd,
        uid=uid,
        gid=gid,
        groups=parsed_groups,
        workdir=effective_wd,
        fallback_workdir=fallback_workdir,
    )
