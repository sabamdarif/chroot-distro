#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Backup and restore: compression modes, overwrite refusals, backup-as-install, stdout/stdin.
# Needs: 25-backup-transfer/00-setup.sh.

set -eo pipefail

sudo chroot-distro login xfer-a -- sh -c 'echo backup-sentinel > /backup-marker.txt'
sudo chroot-distro unmount xfer-a >/dev/null 2>&1 || true

sudo rm -f /tmp/e2e-xfer.tar /tmp/e2e-xfer.tar.xz /tmp/e2e-xfer.tar.bz2 /tmp/e2e-xfer-stream.tar.gz

sudo chroot-distro backup xfer-a -c none -o /tmp/e2e-xfer.tar
sudo chroot-distro backup xfer-a -c xz -o /tmp/e2e-xfer.tar.xz
sudo chroot-distro backup xfer-a -c bzip2 -o /tmp/e2e-xfer.tar.bz2
echo "PASS: backup created uncompressed, xz and bzip2 archives"

if sudo chroot-distro backup xfer-a -o /tmp/e2e-xfer.tar 2>/dev/null; then
	echo "FAIL: backup overwrote an existing output file"
	exit 1
fi
echo "PASS: backup refused to overwrite an existing file"

if sudo chroot-distro restore /tmp/e2e-xfer.tar 2>/dev/null; then
	echo "FAIL: restore overwrote an already-installed container"
	exit 1
fi
echo "PASS: restore refused to overwrite an installed container"

sudo chroot-distro install /tmp/e2e-xfer.tar.xz --name xfer-from-backup
out=$(sudo chroot-distro login xfer-from-backup -- cat /backup-marker.txt)
[ "$out" = "backup-sentinel" ] || {
	echo "FAIL: install from backup archive lost marker: $out"
	exit 1
}
echo "PASS: install brought in backup archive under a new name"

sudo chroot-distro remove xfer-a
sudo chroot-distro restore /tmp/e2e-xfer.tar.bz2
out=$(sudo chroot-distro login xfer-a -- cat /backup-marker.txt)
[ "$out" = "backup-sentinel" ] || {
	echo "FAIL: restore from bzip2 archive lost marker: $out"
	exit 1
}
echo "PASS: restore auto-detected bzip2 compression"

sudo chroot-distro unmount xfer-a >/dev/null 2>&1 || true
sudo chroot-distro backup xfer-a -c gzip | tee /tmp/e2e-xfer-stream.tar.gz >/dev/null
sudo chroot-distro remove xfer-a
sudo sh -c 'chroot-distro restore </tmp/e2e-xfer-stream.tar.gz'
out=$(sudo chroot-distro login xfer-a -- cat /backup-marker.txt)
[ "$out" = "backup-sentinel" ] || {
	echo "FAIL: stdout backup + stdin restore lost marker: $out"
	exit 1
}
echo "PASS: stdout backup and stdin restore round-trip works"

sudo rm -f /tmp/e2e-xfer.tar /tmp/e2e-xfer.tar.xz /tmp/e2e-xfer.tar.bz2 /tmp/e2e-xfer-stream.tar.gz
