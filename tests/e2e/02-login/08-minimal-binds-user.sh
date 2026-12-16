#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Login: --minimal, --bind (rw, ro, /dev node), --shared-*, --get-chroot-cmd, non-root --user.
# Needs: 01-install/00-alpine.sh and 01-install/01-debian.sh.

set -e

out=$(sudo chroot-distro login alpine --minimal -- sh -c 'test -d /proc && test -c /dev/null && echo MINIMAL_OK')
[ "$out" = "MINIMAL_OK" ] || {
	echo "FAIL: --minimal failed: $out"
	exit 1
}
echo "PASS: --minimal mode works"

rm -rf /tmp/e2e-bind-rw /tmp/e2e-bind-ro /tmp/e2e-xdg-runtime /tmp/e2e-shared-tmp.txt
mkdir -p /tmp/e2e-bind-rw /tmp/e2e-bind-ro /tmp/e2e-xdg-runtime
chmod 0700 /tmp/e2e-xdg-runtime
echo "from-host-rw" >/tmp/e2e-bind-rw/host.txt
echo "from-host-ro" >/tmp/e2e-bind-ro/ro.txt
echo "shared-tmp-val" >/tmp/e2e-shared-tmp.txt
echo "display-sock-probe" >/tmp/e2e-xdg-runtime/probe

sudo chroot-distro login alpine \
	-b /tmp/e2e-bind-rw:/mnt/custom \
	-b /tmp/e2e-bind-ro:/mnt/ro:ro \
	-b /dev/zero:/dev/custom-zero -- sh -c '
set -e
[ "$(cat /mnt/custom/host.txt)" = "from-host-rw" ]
echo "from-guest-rw" > /mnt/custom/guest.txt
[ "$(cat /mnt/ro/ro.txt)" = "from-host-ro" ]
if touch /mnt/ro/denied 2>/dev/null; then
	echo "FAIL: ro bind accepted a write" >&2
	exit 1
fi
[ -c /dev/custom-zero ]
'
[ "$(cat /tmp/e2e-bind-rw/guest.txt)" = "from-guest-rw" ] || {
	echo "FAIL: guest write did not land on host bind source"
	exit 1
}
echo "PASS: --bind rw, ro and /dev device node work"

if sudo chroot-distro login alpine -- test -f /tmp/e2e-shared-tmp.txt; then
	echo "FAIL: host /tmp leaked without --shared-tmp"
	exit 1
fi
got=$(sudo chroot-distro login alpine --shared-tmp -- cat /tmp/e2e-shared-tmp.txt)
[ "$got" = "shared-tmp-val" ] || {
	echo "FAIL: --shared-tmp did not expose host /tmp: $got"
	exit 1
}
echo "PASS: --shared-tmp isolates /tmp by default and shares when requested"

home_marker="$HOME/.e2e-shared-home-marker"
echo "shared-home-val" >"$home_marker"
got=$(sudo chroot-distro login alpine --shared-home -- cat /root/.e2e-shared-home-marker)
rm -f "$home_marker"
[ "$got" = "shared-home-val" ] || {
	echo "FAIL: --shared-home did not mount invoking user home: $got"
	exit 1
}
echo "PASS: --shared-home works"

got=$(sudo env DISPLAY=:99 XDG_RUNTIME_DIR=/tmp/e2e-xdg-runtime \
	chroot-distro login alpine --shared-display -- sh -c 'printf "%s|%s" "$DISPLAY" "$(cat /tmp/e2e-xdg-runtime/probe)"')
[ "$got" = ":99|display-sock-probe" ] || {
	echo "FAIL: --shared-display did not forward DISPLAY and XDG_RUNTIME_DIR: $got"
	exit 1
}
echo "PASS: --shared-display forwards DISPLAY and binds XDG_RUNTIME_DIR"

cmd_out=$(sudo chroot-distro login alpine --get-chroot-cmd -- touch /tmp/should-not-run)
echo "$cmd_out" | grep -q "chroot" || {
	echo "FAIL: --get-chroot-cmd did not print chroot command: $cmd_out"
	exit 1
}
if sudo chroot-distro login alpine -- test -e /tmp/should-not-run; then
	echo "FAIL: --get-chroot-cmd executed the command"
	exit 1
fi
echo "PASS: --get-chroot-cmd prints the command without running it"

sudo chroot-distro login debian -- sh -c 'id e2euser >/dev/null 2>&1 || useradd -m -s /bin/sh e2euser'
who=$(sudo chroot-distro login debian --user e2euser -- id -un)
[ "$who" = "e2euser" ] || {
	echo "FAIL: --user e2euser ran as $who"
	exit 1
}
ids=$(sudo chroot-distro login debian --user 1234:1235 -- sh -c 'printf "%s:%s" "$(id -u)" "$(id -g)"')
[ "$ids" = "1234:1235" ] || {
	echo "FAIL: --user 1234:1235 ran as $ids"
	exit 1
}
echo "PASS: non-root named and numeric --user work"

sudo rm -rf /tmp/e2e-bind-rw /tmp/e2e-bind-ro /tmp/e2e-xdg-runtime /tmp/e2e-shared-tmp.txt
