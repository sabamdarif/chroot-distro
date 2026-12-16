#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Self-elevation: unprivileged invocation re-execs via sudo and forwards XDG_*,
# CD_* and anonymous handoff secrets.
# Needs: 01-install/01-debian.sh (debian installed).

set -e

if [ "$(id -u)" -eq 0 ]; then
	echo "NOTE: already running as root; self-elevation check skipped"
	exit 0
fi

if ! sudo -n true 2>/dev/null; then
	echo "NOTE: passwordless sudo unavailable; self-elevation check skipped"
	exit 0
fi

data_dir=$(sudo chroot-distro info --json 2>/dev/null |
	python3 -c 'import json, sys; print(json.load(sys.stdin)["program"]["data_location"])')
cache_dir=$(sudo chroot-distro info --json 2>/dev/null |
	python3 -c 'import json, sys; print(json.load(sys.stdin)["program"]["cache_location"])')
xdg_data=$(dirname "$data_dir")
xdg_cache=$(dirname "$cache_dir")

XDG_DATA_HOME="$xdg_data" XDG_CACHE_HOME="$xdg_cache" \
	chroot-distro list -q 2>&1 | grep -qx "debian"
echo "PASS: unprivileged chroot-distro self-elevated via sudo and kept XDG roots"

nnp=$(XDG_DATA_HOME="$xdg_data" XDG_CACHE_HOME="$xdg_cache" CD_NO_NEW_PRIVS=1 \
	chroot-distro login debian -- grep '^NoNewPrivs:' /proc/self/status)
echo "$nnp" | awk -F': *' '$1=="NoNewPrivs" && $2==1 {found=1} END {exit !found}' || {
	echo "FAIL: CD_NO_NEW_PRIVS not forwarded across self-elevation: $nnp"
	exit 1
}
echo "PASS: CD_NO_NEW_PRIVS forwarded across self-elevation"

secret_val=$(XDG_DATA_HOME="$xdg_data" XDG_CACHE_HOME="$xdg_cache" \
	CD_ENV="ELEV_SECRET=via-handoff" \
	chroot-distro login debian -- printenv ELEV_SECRET)
[ "$secret_val" = "via-handoff" ] || {
	echo "FAIL: CD_ENV not forwarded via elevation handoff: '$secret_val'"
	exit 1
}
echo "PASS: CD_ENV forwarded through elevation handoff"
