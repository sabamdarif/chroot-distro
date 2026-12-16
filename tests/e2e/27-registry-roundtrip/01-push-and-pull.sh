#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Registry round-trip: push (chunked + dedup + foreign arch), TLS refusal,
# authenticated pull and unauthenticated 401 refusal.
# Needs: 27-registry-roundtrip/00-start-registry.sh.

set -eo pipefail

rm -rf /tmp/e2e-reg-ctx
mkdir -p /tmp/e2e-reg-ctx
cat >/tmp/e2e-reg-ctx/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN echo "pushed-and-pulled-ok" > /registry-marker.txt
DOCKERFILE

ref="127.0.0.1:8095/private/myapp:v1"
sudo chroot-distro build /tmp/e2e-reg-ctx -t "$ref" --progress plain

set +e
tls_err=$(sudo env CD_DOCKER_AUTH="user:pass" chroot-distro push "$ref" 2>&1)
tls_rc=$?
set -e
[ "$tls_rc" -ne 0 ] || {
	echo "FAIL: push to plain HTTP registry succeeded without --allow-insecure"
	exit 1
}
echo "$tls_err" | grep -q -- "--allow-insecure" || {
	echo "FAIL: missing --allow-insecure hint: $tls_err"
	exit 1
}
echo "PASS: plain HTTP push refused without --allow-insecure"

# Use a small chunk size to exercise the resumable PATCH chunked upload path.
sudo env CD_DOCKER_AUTH="user:pass" CD_PUSH_CHUNK_SIZE=4096 \
	chroot-distro push "$ref" --allow-insecure 2>&1 | tee /tmp/e2e-push-1.log
grep -q "Push complete" /tmp/e2e-push-1.log
echo "PASS: chunked authenticated push succeeded"

# Re-push must HEAD-skip every already-present blob.
sudo env CD_DOCKER_AUTH="user:pass" \
	chroot-distro push "$ref" --allow-insecure 2>&1 | tee /tmp/e2e-push-2.log
grep -q "already exists on registry, skipping upload" /tmp/e2e-push-2.log
echo "PASS: re-push skipped existing layers on registry"

# Multi-platform build + single-arch push -a arm64.
rm -rf /tmp/e2e-reg-arm
mkdir -p /tmp/e2e-reg-arm
cat >/tmp/e2e-reg-arm/Dockerfile <<'DOCKERFILE'
FROM --platform=$BUILDPLATFORM alpine:latest AS prep
RUN echo "arm-marker" > /arm.txt

FROM alpine:latest
COPY --from=prep /arm.txt /arm.txt
DOCKERFILE

arm_ref="127.0.0.1:8095/private/myapp-arm:v1"
sudo chroot-distro build /tmp/e2e-reg-arm -t "$arm_ref" --platform linux/arm64 --progress plain
sudo env CD_DOCKER_AUTH="user:pass" \
	chroot-distro push "$arm_ref" -a arm64 --allow-insecure 2>&1 | tee /tmp/e2e-push-arm.log
grep -q "Push complete" /tmp/e2e-push-arm.log
echo "PASS: push -a arm64 uploaded foreign-arch image"

# Clear cache so install must pull from the mock registry over the network.
sudo chroot-distro clear-cache

set +e
unauth_err=$(sudo chroot-distro install "$ref" --allow-insecure --name reg-unauth 2>&1)
unauth_rc=$?
set -e
[ "$unauth_rc" -ne 0 ] || {
	echo "FAIL: unauthenticated pull from private repo succeeded"
	exit 1
}
echo "$unauth_err" | grep -qiE "Unauthorized|Access denied|401" || {
	echo "FAIL: unexpected unauthenticated error: $unauth_err"
	exit 1
}
echo "PASS: unauthenticated pull from private repo refused"

sudo env CD_DOCKER_AUTH="user:pass" \
	chroot-distro install "$ref" --allow-insecure --name reg-pulled
out=$(sudo chroot-distro login reg-pulled -- cat /registry-marker.txt)
[ "$out" = "pushed-and-pulled-ok" ] || {
	echo "FAIL: pulled image missing marker: $out"
	exit 1
}
echo "PASS: authenticated pull from mock registry installed and ran"

sudo chroot-distro unmount reg-pulled >/dev/null 2>&1 || true
sudo chroot-distro remove reg-pulled
rm -rf /tmp/e2e-reg-ctx /tmp/e2e-reg-arm /tmp/e2e-push-1.log /tmp/e2e-push-2.log /tmp/e2e-push-arm.log
