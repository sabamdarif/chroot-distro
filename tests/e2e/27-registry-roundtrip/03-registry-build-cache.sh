#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Registry build cache: --cache-to type=registry and --cache-from type=registry.
# Needs: 27-registry-roundtrip/00-start-registry.sh.

set -eo pipefail

rm -rf /tmp/e2e-regcache-ctx
mkdir -p /tmp/e2e-regcache-ctx
cat >/tmp/e2e-regcache-ctx/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN echo "registry-cache-content" > /reg-cached.txt
DOCKERFILE

cache_ref="127.0.0.1:8095/private/buildcache:v1"

sudo env CD_DOCKER_AUTH="user:pass" chroot-distro build /tmp/e2e-regcache-ctx \
	-t e2e-regcache:latest \
	--cache-to "type=registry,ref=$cache_ref" \
	--allow-insecure \
	--progress plain 2>&1 | tee /tmp/e2e-regcache-export.log
grep -q "Exported" /tmp/e2e-regcache-export.log
echo "PASS: exported build cache to registry"

sudo chroot-distro clear-cache
# Re-cache alpine:latest anonymously so CD_DOCKER_AUTH is only sent to the mock registry.
sudo chroot-distro install alpine:latest --name reg-alpine-warm
sudo chroot-distro remove reg-alpine-warm

sudo env CD_DOCKER_AUTH="user:pass" chroot-distro build /tmp/e2e-regcache-ctx \
	-t e2e-regcache:latest \
	--cache-from "type=registry,ref=$cache_ref" \
	--allow-insecure \
	--progress plain \
	--install-as reg-cached-app 2>&1 | tee /tmp/e2e-regcache-import.log
grep -q "Imported 1 cached step(s)" /tmp/e2e-regcache-import.log
grep -q "CACHED" /tmp/e2e-regcache-import.log

out=$(sudo chroot-distro login reg-cached-app -- cat /reg-cached.txt)
[ "$out" = "registry-cache-content" ] || {
	echo "FAIL: registry-cached container missing marker: $out"
	exit 1
}
echo "PASS: imported build cache from registry and served CACHED step"

sudo chroot-distro unmount reg-cached-app >/dev/null 2>&1 || true
sudo chroot-distro remove reg-cached-app
rm -rf /tmp/e2e-regcache-ctx /tmp/e2e-regcache-export.log /tmp/e2e-regcache-import.log
