#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Cleanup: shared guest binds must not detach the source's submounts.
# Needs: no containers; all mounts live in a disposable private namespace.

set -e

sudo "$(command -v python)" - <<'PY'
import os
import traceback
from pathlib import Path
from tempfile import TemporaryDirectory

from chroot_distro.helpers import mount_manager
from chroot_distro.syscalls import CLONE_NEWNS, MS_BIND, MS_PRIVATE, MS_REC, MS_SHARED
from chroot_distro.syscalls.mount import native_mount, read_mountinfo, set_propagation
from chroot_distro.syscalls._libc import py_unshare


def run(scratch):
    py_unshare(CLONE_NEWNS)
    set_propagation("/", MS_REC | MS_PRIVATE)
    native_mount("tmpfs", scratch, "tmpfs", 0, None)
    for layers in (1, 2):
        base = Path(scratch) / str(layers)
        source = base / "host-system"
        rootfs = base / "rootfs"
        target = rootfs / "system"
        source.mkdir(parents=True)
        target.mkdir(parents=True)
        native_mount("tmpfs", str(source), "tmpfs", 0, None)
        (source / "bin").mkdir()
        set_propagation(str(source), MS_SHARED)
        native_mount("tmpfs", str(source / "bin"), "tmpfs", 0, None)
        (source / "bin/keep").write_text("host partition")
        for _ in range(layers):
            native_mount(str(source), str(target), None, MS_BIND | MS_REC, None)
        before = {key for key, entry in read_mountinfo().items() if entry.target == str(source) or entry.target.startswith(str(source) + "/")}
        assert mount_manager.get_active_mounts(str(rootfs))
        mount_manager.unmount_all(str(rootfs))
        assert not mount_manager.get_active_mounts(str(rootfs))
        after = {key for key, entry in read_mountinfo().items() if entry.target == str(source) or entry.target.startswith(str(source) + "/")}
        assert before == after, (layers, before, after)
        assert (source / "bin/keep").read_text() == "host partition"
        print(f"PASS: cleanup of {layers} shared bind layer(s) preserved host mounts", flush=True)


with TemporaryDirectory(prefix="cd-mount-propagation-") as scratch:
    pid = os.fork()
    if pid == 0:
        try:
            run(scratch)
        except BaseException:
            traceback.print_exc()
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise SystemExit("FAIL: mount propagation cleanup")
PY
