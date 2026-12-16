#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Run: --entrypoint, CD_ENTRYPOINT and --get-chroot-cmd.
# Needs: 01-install/01-debian.sh (debian installed).

set -e

out=$(sudo chroot-distro run --entrypoint /bin/echo debian -- hello-entrypoint)
[ "$out" = "hello-entrypoint" ] || {
	echo "FAIL: --entrypoint produced '$out'"
	exit 1
}
echo "PASS: run --entrypoint overrides image Entrypoint"

out=$(sudo env CD_ENTRYPOINT=/bin/echo chroot-distro run debian -- hello-cd-ep)
[ "$out" = "hello-cd-ep" ] || {
	echo "FAIL: CD_ENTRYPOINT produced '$out'"
	exit 1
}
echo "PASS: CD_ENTRYPOINT overrides image Entrypoint"

cmd_out=$(sudo chroot-distro run --get-chroot-cmd --entrypoint /bin/touch debian -- /tmp/no-run)
echo "$cmd_out" | grep -q "chroot" || {
	echo "FAIL: run --get-chroot-cmd did not print chroot command: $cmd_out"
	exit 1
}
if sudo chroot-distro login debian -- test -e /tmp/no-run; then
	echo "FAIL: run --get-chroot-cmd executed the command"
	exit 1
fi
echo "PASS: run --get-chroot-cmd prints the command without running it"
