#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Reset: plant a sentinel inside debian, then reset it.

set -e

sudo chroot-distro login debian -- sh -c 'echo before-reset > /reset-sentinel.txt'
sudo chroot-distro unmount debian >/dev/null 2>&1 || true
sudo chroot-distro reset debian
