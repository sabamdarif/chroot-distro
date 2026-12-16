#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Diff: alpine-test human and JSON output for added, modified and deleted files.
# Needs: 08-chown/00-guest-account.sh and 09-backup-restore/01-backup.sh
# (backup already taken; 03-remove.sh removes alpine-test next).

set -eo pipefail

del_file=$(sudo chroot-distro login alpine-test -- sh -c '
set -e
echo "diff-added" > /diff-added.txt
echo "diff-modified" >> /etc/alpine-release
for candidate in /etc/motd /etc/issue /etc/services; do
	if [ -f "$candidate" ]; then
		rm -f "$candidate"
		echo "$candidate"
		exit 0
	fi
done
exit 1
')
echo "Deleted image file for diff check: $del_file"

human=$(sudo env CD_FORCE_NO_COLORS=1 chroot-distro diff alpine-test 2>&1)
printf '%s\n' "$human"
printf '%s\n' "$human" | grep -Fq "C /etc/passwd"
printf '%s\n' "$human" | grep -Fq "A /diff-added.txt"
printf '%s\n' "$human" | grep -Fq "C /etc/alpine-release"
printf '%s\n' "$human" | grep -Fq "D $del_file"
echo "PASS: diff reported added, modified and deleted paths"

sudo chroot-distro diff alpine-test --json 2>/dev/null |
	python3 -c '
import json, sys

del_file = sys.argv[1]
doc = json.load(sys.stdin)
assert doc["schema"] == 1, doc
assert doc["command"] == "diff", doc
assert doc["container"] == "alpine-test", doc
assert "/etc/passwd" in doc["modified"], doc["modified"]
assert "/diff-added.txt" in doc["added"], doc["added"]
assert "/etc/alpine-release" in doc["modified"], doc["modified"]
assert del_file in doc["deleted"], doc["deleted"]
' "$del_file"
echo "PASS: diff --json reported added, modified and deleted paths"
