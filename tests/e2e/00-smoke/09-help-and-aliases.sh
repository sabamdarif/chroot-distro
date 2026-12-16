#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Smoke: help subpages, command aliases, search flags, no-color and XDG paths.

set -e

chroot-distro help login 2>&1 | grep -q -- "--isolated"
chroot-distro help build 2>&1 | grep -q -- "--target"
chroot-distro h 2>&1 | grep -q "USAGE"
echo "PASS: help subpages and alias work"

chroot-distro search alpine -l 3 2>&1 | grep -qi "alpine"
quiet_out=$(chroot-distro search alpine -l 3 -q 2>&1)
if [ -n "$quiet_out" ]; then
	echo "FAIL: search -q printed output: $quiet_out"
	exit 1
fi
chroot-distro find alpine -l 2 2>&1 | grep -qi "alpine"
echo "PASS: search --limit, --quiet and find alias work"

sudo chroot-distro ls >/dev/null 2>&1
sudo chroot-distro nf >/dev/null 2>&1
echo "PASS: ls and nf aliases work"

no_color=$(CD_FORCE_NO_COLORS=1 chroot-distro help 2>&1)
if printf '%s' "$no_color" | grep -q $'\033\['; then
	echo "FAIL: CD_FORCE_NO_COLORS=1 still emitted ANSI escapes"
	exit 1
fi
echo "PASS: CD_FORCE_NO_COLORS=1 disables ANSI colors"

xdg_data="/tmp/e2e-xdg-data"
xdg_cache="/tmp/e2e-xdg-cache"
rm -rf "$xdg_data" "$xdg_cache"
sudo env XDG_DATA_HOME="$xdg_data" XDG_CACHE_HOME="$xdg_cache" \
	chroot-distro info --json 2>/dev/null |
	python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["schema"] == 1, doc
assert doc["program"]["data_location"] == sys.argv[1] + "/chroot-distro", doc["program"]
assert doc["program"]["cache_location"] == sys.argv[2] + "/chroot-distro", doc["program"]
' "$xdg_data" "$xdg_cache"
sudo rm -rf "$xdg_data" "$xdg_cache"
echo "PASS: XDG_DATA_HOME and XDG_CACHE_HOME move storage roots"
