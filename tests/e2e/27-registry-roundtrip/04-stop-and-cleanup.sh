#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Cleanup: stop the mock OCI registry started by 27-registry-roundtrip.

set -e

pkill -f mock-oci-registry.py 2>/dev/null || true
rm -f /tmp/e2e-oci-registry.log /tmp/e2e-offorigin-auth.log
echo "PASS: mock OCI registry stopped"
