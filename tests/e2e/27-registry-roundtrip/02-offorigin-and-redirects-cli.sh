#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# CLI security checks: off-origin upload strips Authorization during real push,
# and ftp:// redirect is refused during real install.
# Needs: 27-registry-roundtrip/00-start-registry.sh.

set -eo pipefail

rm -rf /tmp/e2e-offorigin-ctx /tmp/e2e-offorigin-auth.log
mkdir -p /tmp/e2e-offorigin-ctx
cat >/tmp/e2e-offorigin-ctx/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN echo "offorigin-payload" > /offorigin.txt
DOCKERFILE

ref="127.0.0.1:8095/offorigin/app:v1"
sudo chroot-distro build /tmp/e2e-offorigin-ctx -t "$ref" --progress plain

sudo env CD_DOCKER_AUTH="user:pass" \
	chroot-distro push "$ref" --allow-insecure 2>&1 | tee /tmp/e2e-offorigin-push.log
grep -q "Push complete" /tmp/e2e-offorigin-push.log

[ -s /tmp/e2e-offorigin-auth.log ] || {
	echo "FAIL: off-origin upload server recorded no requests"
	exit 1
}
if grep -q "LEAKED" /tmp/e2e-offorigin-auth.log; then
	cat /tmp/e2e-offorigin-auth.log
	echo "FAIL: Authorization header leaked to off-origin upload host"
	exit 1
fi
grep -q "STRIPPED" /tmp/e2e-offorigin-auth.log
echo "PASS: CLI push stripped Authorization on off-origin upload Location"

set +e
redir_err=$(sudo chroot-distro install http://127.0.0.1:8095/redirect/ftp --name reg-bad-redir 2>&1)
redir_rc=$?
set -e
[ "$redir_rc" -ne 0 ] || {
	echo "FAIL: ftp:// redirect was accepted by install"
	exit 1
}
echo "$redir_err" | grep -q "refused a redirect without a valid HTTP or HTTPS destination" || {
	echo "FAIL: missing redirect refusal message: $redir_err"
	exit 1
}
echo "PASS: CLI install refused ftp:// redirect cleanly"

rm -rf /tmp/e2e-offorigin-ctx /tmp/e2e-offorigin-push.log /tmp/e2e-offorigin-auth.log
