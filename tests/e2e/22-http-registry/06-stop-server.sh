#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Registry: stop mock registry server
# Needs: 05-pull-by-digest.sh (last test using the server from 00-start-server.sh).

set -e

pkill -f mock-registry.py 2>/dev/null || true
echo "PASS: mock registry stopped"
