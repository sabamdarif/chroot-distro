#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Cleanup: remove containers and temp files created by 26-build-features.

set -e

for name in bfeat-stage1 bfeat-tag2 bfeat-onbuild bfeat-ns bfeat-iso bfeat-still-cached; do
	sudo chroot-distro unmount "$name" >/dev/null 2>&1 || true
	sudo chroot-distro remove "$name" >/dev/null 2>&1 || true
done
rm -rf /tmp/e2e-bfeat
echo "PASS: 26-build-features cleanup complete"
