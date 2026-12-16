#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Verify: debian works after reset and pre-reset guest changes are gone.

set -e

output=$(sudo chroot-distro login debian -- cat /etc/os-release)
echo "$output"
echo "$output" | grep -qi "debian"
if sudo chroot-distro login debian -- test -e /reset-sentinel.txt; then
	echo "FAIL: /reset-sentinel.txt survived reset"
	exit 1
fi
echo "PASS: Debian container works after reset and prior changes were wiped"
