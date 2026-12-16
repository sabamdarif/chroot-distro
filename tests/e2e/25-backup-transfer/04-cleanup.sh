#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Cleanup: remove containers created by 25-backup-transfer.

set -e

for name in xfer-a xfer-b xfer-from-backup xfer-plain-local xfer-plain-url; do
	sudo chroot-distro unmount "$name" >/dev/null 2>&1 || true
	sudo chroot-distro remove "$name" >/dev/null 2>&1 || true
done
echo "PASS: 25-backup-transfer cleanup complete"
