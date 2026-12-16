#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Registry round-trip: start the in-memory OCI v2 mock registry on 8095/8094.

set -e

here=$(cd "$(dirname "$0")" && pwd)
rm -f /tmp/e2e-offorigin-auth.log /tmp/e2e-oci-registry.log

nohup python3 "$here/mock-oci-registry.py" >/tmp/e2e-oci-registry.log 2>&1 &

for i in $(seq 1 20); do
	if curl -sf --max-time 5 http://127.0.0.1:8095/health | grep -q "OK"; then
		echo "mock OCI registry answering on attempt $i"
		break
	fi
	sleep 0.5
done

curl -sf --max-time 5 http://127.0.0.1:8095/health | grep -q "OK"
echo "PASS: mock OCI registry started"
