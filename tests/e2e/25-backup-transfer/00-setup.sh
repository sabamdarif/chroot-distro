#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Setup: install two Alpine containers for transfer and backup tests.

set -e

sudo chroot-distro install alpine:latest --name xfer-a
sudo chroot-distro install alpine:latest --name xfer-b
echo "PASS: xfer-a and xfer-b installed"
