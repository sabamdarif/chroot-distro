#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Everything the suite leaves on the runner, removed. The workflow runs this
# under `if: always()`, which is why the two cleanups that used to sit mid-suite
# are here: a script in a loop cannot run after an earlier failure, and nothing
# between them and the end of the job reads the host account, the /tmp/chown-*
# files or port 8099.

set -e

echo "=== Removing the host account 08-chown/07-host-side.sh created ==="
sudo userdel hostonly 2>/dev/null || true
# /tmp is sticky, and chown-host.txt now belongs to uid 4321,
# so the runner's own account can no longer unlink it.
sudo rm -rf /tmp/chown-src.txt /tmp/chown-host.txt /tmp/chown-tree \
	/tmp/scratch-login.out /tmp/scratch-login.err \
	/tmp/mock-registry.log /tmp/mock-registry.pid /tmp/token-test.* \
	/tmp/badurl* /tmp/badref* /tmp/ceiling* /tmp/diroverfile* /tmp/chmod* \
	/tmp/badauth* /tmp/ratelimit* /tmp/short-install* /tmp/sync-single* \
	/tmp/e2e-*
rm -rf /tmp/scratch-build

echo "=== Killing all sessions ==="
sudo chroot-distro kill httpd 2>/dev/null || true
pkill -f lying-server.py 2>/dev/null || true
pkill -f mock-registry.py 2>/dev/null || true
pkill -f mock-oci-registry.py 2>/dev/null || true
echo "=== Unmounting all containers ==="
containers=(
	httpd debian alpine alpine-test test-build test-build-adv
	test-build-out test-build-out2 test-build-add debian-sec
	termux-docker test-build-multi test-build-multi-arm
	test-build-cache scratch-test scratch-exec test-chmod test-diroverfile
	test-badurl test-badfrom test-badcopy test-badauth
	test-ratelim test-truncated-install lifecycle-tmp
	xfer-a xfer-b xfer-from-backup xfer-plain-local xfer-plain-url
	bfeat-stage1 bfeat-tag2 bfeat-onbuild bfeat-ns bfeat-iso bfeat-still-cached
	reg-pulled reg-unauth reg-bad-redir reg-cached-app reg-alpine-warm
)
for name in "${containers[@]}"; do
	sudo chroot-distro unmount "$name" 2>/dev/null || true
done
echo "=== Removing all containers ==="
for name in "${containers[@]}"; do
	sudo chroot-distro remove "$name" 2>/dev/null || true
done
echo "=== Final state ==="
if command -v chroot-distro >/dev/null 2>&1; then
	sudo chroot-distro list
	echo "=== Cleanup complete ==="
	output=$(sudo chroot-distro list -q 2>&1)
	echo "Remaining containers: '$output'"
else
	echo "chroot-distro not installed; skipping list"
	echo "=== Cleanup complete ==="
fi
