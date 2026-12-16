#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Install: plain rootfs tarball from disk and from HTTP URL with download env vars.

set -e

rm -rf /tmp/e2e-tar-ctx /tmp/e2e-tar-serve
mkdir -p /tmp/e2e-tar-ctx /tmp/e2e-tar-serve
cat >/tmp/e2e-tar-ctx/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN echo "plain-tar-marker" > /plain-marker.txt
DOCKERFILE

sudo chroot-distro build /tmp/e2e-tar-ctx \
	-t e2e-plain-tar:latest \
	--export type=tar,dest=/tmp/e2e-tar-serve/rootfs.tar.gz \
	--progress plain
sudo chmod 0644 /tmp/e2e-tar-serve/rootfs.tar.gz

sudo chroot-distro install /tmp/e2e-tar-serve/rootfs.tar.gz --name xfer-plain-local
out=$(sudo chroot-distro login xfer-plain-local -- cat /plain-marker.txt)
[ "$out" = "plain-tar-marker" ] || {
	echo "FAIL: local plain tarball install lost marker: $out"
	exit 1
}
echo "PASS: install from local plain rootfs tarball works"

python3 -m http.server 8098 --bind 127.0.0.1 --directory /tmp/e2e-tar-serve >/tmp/e2e-tar-server.log 2>&1 &
srv_pid=$!
trap 'kill "$srv_pid" 2>/dev/null || true' EXIT

for _ in $(seq 1 20); do
	if curl -sfI http://127.0.0.1:8098/rootfs.tar.gz >/dev/null 2>&1; then
		break
	fi
	sleep 0.5
done

sudo env CD_DOWNLOAD_WORKERS=2 CD_DOWNLOAD_RATE_LIMIT=50M CD_DOWNLOAD_MAX_RETRIES=2 \
	chroot-distro install http://127.0.0.1:8098/rootfs.tar.gz --name xfer-plain-url
out=$(sudo chroot-distro login xfer-plain-url -- cat /plain-marker.txt)
[ "$out" = "plain-tar-marker" ] || {
	echo "FAIL: URL plain tarball install lost marker: $out"
	exit 1
}
echo "PASS: install from HTTP URL tarball with download env vars works"

rm -rf /tmp/e2e-tar-ctx /tmp/e2e-tar-serve /tmp/e2e-tar-server.log
