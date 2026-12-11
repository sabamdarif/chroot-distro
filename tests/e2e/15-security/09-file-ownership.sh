#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Security: Verify ownership of container-created files (finding #7)

set -e

sudo chroot-distro login debian-sec --isolated -- sh -c 'touch /root/uidtest_ci'
read -r owner expected < <(sudo python3 - <<'PY'
import os
from chroot_distro import dirfd
from chroot_distro.ownership import read_owner_map
from chroot_distro.paths import open_container_rootfs

fd = open_container_rootfs("debian-sec")
try:
    owner_map = read_owner_map(fd)
    root = dirfd.opendir_at(fd, "root")
    try:
        print(dirfd.lstat_at(root, "uidtest_ci").st_uid, owner_map.uid if owner_map else 0)
    finally:
        os.close(root)
finally:
    os.close(fd)
PY
)
echo "Host-side owner uid of the container-root-created file: $owner"
if [ "$owner" != "$expected" ]; then
	echo "FAIL: disk owner is $owner, expected $expected for the selected ownership mode"
	exit 1
fi
uid_map=$(sudo chroot-distro login debian-sec --isolated -- \
	sh -c 'tr -s " " < /proc/self/uid_map | sed "s/^ *//"')
base=$(echo "$uid_map" | awk '{print $2}')
count=$(echo "$uid_map" | awk '{print $3}')
echo "uid_map: '$uid_map'"
if [ -n "$count" ] && [ "$count" != "4294967295" ] && [ "$base" != "0" ]; then
	echo "PASS: remapped root wrote a file with the expected disk owner $owner"

	# The containment property: the guest runs as the subordinate host uid.
	# /proc/<pid>/status read from the host shows the kernel uid, which must
	# match the uid_map base; reading it inside the namespace would only echo
	# the mapped view (uid 0).
	sudo chroot-distro login debian-sec --isolated -- sleep 2 >/dev/null 2>&1 &
	sleep 1
	host_uid=$(sudo sh -c 'for p in $(ls /proc | grep -E "^[0-9]+$"); do
		[ "$(cat /proc/$p/comm 2>/dev/null)" = sleep ] || continue
		awk "/^Uid:/ {print \$2; exit}" /proc/$p/status && break
	done' | head -n1)
	wait
	echo "Guest process kernel (host) uid: $host_uid"
	if [ -z "$host_uid" ]; then
		echo "FAIL: no guest process found to check the host uid"
		exit 1
	fi
	if [ "$host_uid" != "$base" ]; then
		echo "FAIL: guest host uid is $host_uid, want the map base $base"
		exit 1
	fi
	echo "PASS: guest runs as unprivileged host uid $host_uid (finding #7's containment half)"
else
	# Tier A (identity userns) or Tier C: uid remap not active, so the file
	# is owned by host root. Capability scoping (finding #3) is the active
	# mitigation in this mode.
	echo "NOTE: uid remap not active (Tier A/C); file owned by uid $owner (expected)."
	echo "      Subordinate remapping is unavailable on this kernel or run."
fi
