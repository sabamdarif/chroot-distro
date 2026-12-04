#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Needs: 08-chown/00-guest-account.sh and 09-backup-restore/00-unmount.sh.

set -eo pipefail

output=$(sudo chroot-distro diff alpine-test 2>&1)
printf '%s\n' "$output" | grep -Fq "C /etc/passwd"

sudo chroot-distro diff alpine-test --json |
	python3 -c '
import json, sys

result = json.load(sys.stdin)
assert result["schema"] == 1, result
assert result["command"] == "diff", result
assert result["container"] == "alpine-test", result
assert "/etc/passwd" in result["modified"], result
'
echo "PASS: Diff reports the changed guest account database"
