#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Kill: httpd by the host PID in ps

set -e

pid=$(sudo chroot-distro ps --json | python3 -c '
import json
import sys

session, = (
    row for row in json.load(sys.stdin)["sessions"]
    if row["container"] == "httpd" and row["detached"]
)
print(session["pid"])
')
sudo chroot-distro kill "$pid"
