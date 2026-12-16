#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Transfer: copy -r, cross-container copy and sync, sync --delete, container-to-host sync.
# Needs: 25-backup-transfer/00-setup.sh.

set -e

rm -rf /tmp/e2e-rcopy-src /tmp/e2e-sync-host
mkdir -p /tmp/e2e-rcopy-src/nested
echo "hello-rcopy" >/tmp/e2e-rcopy-src/nested/file.txt
chmod 0750 /tmp/e2e-rcopy-src/nested/file.txt
ln -s nested/file.txt /tmp/e2e-rcopy-src/link.txt

sudo chroot-distro copy -r /tmp/e2e-rcopy-src xfer-a:/tmp/rcopy
sudo chroot-distro login xfer-a -- sh -c '
set -e
[ "$(cat /tmp/rcopy/nested/file.txt)" = "hello-rcopy" ]
[ "$(stat -c "%a" /tmp/rcopy/nested/file.txt)" = "750" ]
[ -L /tmp/rcopy/link.txt ]
[ "$(readlink /tmp/rcopy/link.txt)" = "nested/file.txt" ]
'
echo "PASS: copy -r preserved tree, mode and symlink"

sudo chroot-distro copy -r xfer-a:/tmp/rcopy xfer-b:/tmp/rcopy
out=$(sudo chroot-distro login xfer-b -- cat /tmp/rcopy/nested/file.txt)
[ "$out" = "hello-rcopy" ] || {
	echo "FAIL: cross-container copy -r content mismatch: $out"
	exit 1
}
echo "PASS: cross-container copy -r works"

sudo chroot-distro sync xfer-a:/tmp/rcopy xfer-b:/tmp/rsync
sudo chroot-distro login xfer-b -- sh -c 'echo stale > /tmp/rsync/orphan.txt'
sudo chroot-distro sync --delete xfer-a:/tmp/rcopy xfer-b:/tmp/rsync
if sudo chroot-distro login xfer-b -- test -e /tmp/rsync/orphan.txt; then
	echo "FAIL: sync --delete left orphan file behind"
	exit 1
fi
[ "$(sudo chroot-distro login xfer-b -- cat /tmp/rsync/nested/file.txt)" = "hello-rcopy" ]
echo "PASS: cross-container sync and sync --delete work"

sudo chroot-distro sync xfer-a:/tmp/rcopy /tmp/e2e-sync-host
[ "$(cat /tmp/e2e-sync-host/nested/file.txt)" = "hello-rcopy" ] || {
	echo "FAIL: container-to-host sync failed"
	exit 1
}
[ -L /tmp/e2e-sync-host/link.txt ] || {
	echo "FAIL: container-to-host sync dropped symlink"
	exit 1
}
echo "PASS: container-to-host sync works"

sudo rm -rf /tmp/e2e-rcopy-src /tmp/e2e-sync-host
