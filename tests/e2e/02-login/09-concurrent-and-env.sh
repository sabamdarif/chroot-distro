#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Login: CD_USER, CD_WORKDIR, CD_ENV, CD_USE_ISOLATION and concurrent session join.
# Needs: 01-install/01-debian.sh.

set -e

sudo chroot-distro login debian -- sh -c 'id e2euser >/dev/null 2>&1 || useradd -m -s /bin/sh e2euser'
cd_env=$(printf 'CD_ONE=alpha\nCD_TWO=beta\nCD_OVERRIDE=from-env\n')
out=$(sudo env CD_USER=e2euser CD_WORKDIR=/tmp CD_ENV="$cd_env" \
	chroot-distro login debian -e CD_OVERRIDE=from-flag -- \
	sh -c 'printf "%s|%s|%s|%s|%s" "$(id -un)" "$(pwd)" "$CD_ONE" "$CD_TWO" "$CD_OVERRIDE"')
[ "$out" = "e2euser|/tmp|alpha|beta|from-flag" ] || {
	echo "FAIL: CD_USER/CD_WORKDIR/CD_ENV override mismatch: $out"
	exit 1
}
echo "PASS: CD_USER, CD_WORKDIR and CD_ENV work with --env precedence"

host_mnt=$(readlink /proc/self/ns/mnt)
cont_mnt=$(sudo env CD_USE_ISOLATION=1 chroot-distro login debian -- readlink /proc/self/ns/mnt)
[ "$host_mnt" != "$cont_mnt" ] || {
	echo "FAIL: CD_USE_ISOLATION=1 did not isolate the mount namespace"
	exit 1
}
echo "PASS: CD_USE_ISOLATION=1 isolates the container"

rm -rf /tmp/e2e-join-bind
mkdir -p /tmp/e2e-join-bind
echo "joined-bind-val" >/tmp/e2e-join-bind/data.txt

sudo chroot-distro login debian -- sh -c 'sleep 15' >/dev/null 2>&1 &
keeper=$!
sleep 1

joined=$(sudo chroot-distro login debian -b /tmp/e2e-join-bind:/mnt/join -e JOIN_VAR=ok -- \
	sh -c 'printf "%s|%s" "$(cat /mnt/join/data.txt)" "$JOIN_VAR"')
[ "$joined" = "joined-bind-val|ok" ] || {
	sudo chroot-distro kill debian >/dev/null 2>&1 || true
	wait "$keeper" 2>/dev/null || true
	echo "FAIL: joining session did not get extra bind/env: $joined"
	exit 1
}
echo "PASS: second login joined live container with extra --bind and --env"

set +e
err=$(sudo chroot-distro login debian --isolated -- true 2>&1)
rc=$?
set -e
sudo chroot-distro kill debian >/dev/null 2>&1 || true
wait "$keeper" 2>/dev/null || true
sudo chroot-distro unmount debian >/dev/null 2>&1 || true

[ "$rc" -ne 0 ] || {
	echo "FAIL: --isolated was accepted while a non-isolated session was active"
	exit 1
}
echo "$err" | grep -qi "isolated" || {
	echo "FAIL: missing isolation mismatch error: $err"
	exit 1
}
echo "PASS: --isolated refused when container has an active non-isolated session"

sudo chroot-distro login debian -- userdel -r e2euser >/dev/null 2>&1 || true
sudo rm -rf /tmp/e2e-join-bind
