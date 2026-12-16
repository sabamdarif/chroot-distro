#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Build cache pruning: clear-cache --build-cache --keep, clear-cache --build-cache,
# and CD_BUILD_CACHE_MAX auto-pruning while keeping downloaded base images cached.

set -eo pipefail

rm -rf /tmp/e2e-prune-ctx
mkdir -p /tmp/e2e-prune-ctx
cat >/tmp/e2e-prune-ctx/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN dd if=/dev/urandom of=/step1.bin bs=1024 count=8 2>/dev/null
RUN dd if=/dev/urandom of=/step2.bin bs=1024 count=8 2>/dev/null
DOCKERFILE

sudo chroot-distro build /tmp/e2e-prune-ctx -t e2e-prune-a:latest --no-cache --progress plain

sudo chroot-distro clear-cache --build-cache --keep 1K 2>&1 | tee /tmp/e2e-prune-keep.log
grep -qE "Pruned|Reclaimed" /tmp/e2e-prune-keep.log
echo "PASS: clear-cache --build-cache --keep pruned build cache"

sudo chroot-distro clear-cache --build-cache 2>&1 | tee /tmp/e2e-prune-all.log
grep -qE "Removed the build cache index|Reclaimed|already empty" /tmp/e2e-prune-all.log
echo "PASS: clear-cache --build-cache dropped the build index"

# Base image alpine:latest must remain in the download cache.
sudo chroot-distro install alpine:latest --name bfeat-still-cached 2>&1 | tee /tmp/e2e-prune-base.log
grep -qiE "found in the cache|is cached" /tmp/e2e-prune-base.log
echo "PASS: clear-cache --build-cache preserved downloaded base images"

sudo env CD_BUILD_CACHE_MAX=1K chroot-distro build /tmp/e2e-prune-ctx \
	-t e2e-prune-max:latest --no-cache --progress plain
echo "PASS: build with CD_BUILD_CACHE_MAX completed cleanly"

rm -rf /tmp/e2e-prune-ctx /tmp/e2e-prune-keep.log /tmp/e2e-prune-all.log /tmp/e2e-prune-base.log
