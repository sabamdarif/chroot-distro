#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Session tracking: ps -q, ps --json with a live detached session, and kill by PID.
# Needs: 01-install/01-debian.sh (debian installed).

set -e

sudo chroot-distro run --detach --entrypoint /bin/sleep debian -- 60 >/dev/null 2>&1
sleep 1

pid=$(sudo chroot-distro ps -q | head -n1 | tr -d '[:space:]')
echo "Detached session PID from ps -q: $pid"
case "$pid" in
	''|*[!0-9]*)
		echo "FAIL: ps -q did not return a numeric PID: '$pid'"
		sudo chroot-distro kill debian >/dev/null 2>&1 || true
		exit 1
		;;
esac
echo "PASS: ps -q returned numeric PID"

sudo chroot-distro ps --json 2>/dev/null |
	python3 -c '
import json, sys
pid = int(sys.argv[1])
doc = json.load(sys.stdin)
assert doc["schema"] == 1, doc
assert doc["command"] == "ps", doc
matches = [s for s in doc["sessions"] if s.get("pid") == pid and s.get("container") == "debian"]
assert len(matches) == 1, doc["sessions"]
assert matches[0]["detached"] is True, matches[0]
assert matches[0]["kind"] == "run", matches[0]
assert isinstance(matches[0]["uptime_seconds"], (int, float)), matches[0]
' "$pid"
echo "PASS: ps --json reported the active detached session"

set +e
bad_err=$(sudo chroot-distro kill 999999 2>&1)
bad_rc=$?
set -e
[ "$bad_rc" -ne 0 ] || {
	echo "FAIL: kill accepted a non-container PID"
	sudo chroot-distro kill debian >/dev/null 2>&1 || true
	exit 1
}
echo "$bad_err" | grep -qi "No running container found"
echo "PASS: kill refused a non-container PID"

sudo chroot-distro kill "$pid"
sleep 0.5
after=$(sudo chroot-distro ps -q | tr -d '[:space:]')
if [ -n "$after" ]; then
	echo "FAIL: session still listed after kill by PID: $after"
	sudo chroot-distro kill debian >/dev/null 2>&1 || true
	exit 1
fi
echo "PASS: kill by session PID stopped the detached container"
