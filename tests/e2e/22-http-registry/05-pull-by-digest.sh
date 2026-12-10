#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Registry: install and reset a pinned image, then reject a mismatched manifest
# Needs: 00-start-server.sh (mock-registry.py on port 8097).

set -eo pipefail

scratch=$(mktemp -d)
trap 'sudo rm -rf -- "$scratch"' EXIT

cd_test() {
	sudo env XDG_DATA_HOME="$scratch/data" XDG_CACHE_HOME="$scratch/cache" \
		CD_DOCKER_AUTH=user:pass CD_DOWNLOAD_WORKERS=1 chroot-distro "$@"
}

repo=127.0.0.1:8097/test/digest-fixture
checksum=$(curl -fsS --max-time 5 --user user:pass "http://${repo%%/*}/v2/${repo#*/}/manifests/source" | sha256sum)
digest="sha256:${checksum%% *}"

cd_test install --allow-insecure "$repo:missing@$digest"
printf 'from the pinned image\n' >"$scratch/expected"
cd_test copy digest-fixture:/pinned.txt "$scratch/installed"
cmp "$scratch/expected" "$scratch/installed"

printf 'edited after install\n' >"$scratch/edited"
cd_test copy "$scratch/edited" digest-fixture:/pinned.txt
cd_test copy digest-fixture:/pinned.txt "$scratch/before-reset"
cmp "$scratch/edited" "$scratch/before-reset"
cd_test reset --allow-insecure digest-fixture
cd_test copy digest-fixture:/pinned.txt "$scratch/reset"
cmp "$scratch/expected" "$scratch/reset"

printf -v wrong_digest 'sha256:%064d' 0
if cd_test install --allow-insecure --name digest-mismatch "$repo@$wrong_digest" >"$scratch/mismatch.log" 2>&1; then
	echo "FAIL: install accepted a mismatched manifest"
	exit 1
fi
grep -F 'Manifest digest mismatch' "$scratch/mismatch.log" || {
	cat "$scratch/mismatch.log"
	exit 1
}

echo "PASS: digest-pinned install and reset succeeded and a mismatched manifest was rejected"
