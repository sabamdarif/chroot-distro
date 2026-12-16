#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Active teardown: unmount stops a live detached session; remove stops and deletes one.

set -e

sudo chroot-distro install alpine:latest --name lifecycle-tmp

sudo chroot-distro run --detach --entrypoint /bin/sleep lifecycle-tmp -- 60 >/dev/null 2>&1
sleep 1
sudo chroot-distro ps 2>&1 | grep -q "lifecycle-tmp"
sudo chroot-distro unmount lifecycle-tmp
if sudo chroot-distro ps 2>&1 | grep -q "lifecycle-tmp"; then
	echo "FAIL: lifecycle-tmp session still listed after unmount"
	sudo chroot-distro kill lifecycle-tmp >/dev/null 2>&1 || true
	exit 1
fi
echo "PASS: unmount stopped an active detached session cleanly"

sudo chroot-distro run --detach --entrypoint /bin/sleep lifecycle-tmp -- 60 >/dev/null 2>&1
sleep 1
sudo chroot-distro remove lifecycle-tmp
if sudo chroot-distro list -q 2>&1 | grep -qx "lifecycle-tmp"; then
	echo "FAIL: lifecycle-tmp still listed after remove"
	exit 1
fi
echo "PASS: remove stopped an active session and removed the container"
