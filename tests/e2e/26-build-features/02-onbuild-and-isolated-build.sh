#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Build features: ONBUILD triggers (single-generation), -a/--architecture,
# and build under CD_USE_NS=1 and CD_USE_ISOLATION=1.

set -e

rm -rf /tmp/e2e-onbuild
mkdir -p /tmp/e2e-onbuild/base /tmp/e2e-onbuild/child /tmp/e2e-onbuild/grandchild

cat >/tmp/e2e-onbuild/base/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
ONBUILD RUN echo onbuild-fired > /onbuild.txt
DOCKERFILE

cat >/tmp/e2e-onbuild/child/Dockerfile <<'DOCKERFILE'
FROM e2e-onbuild-base:latest
RUN mv /onbuild.txt /from-child.txt
DOCKERFILE

cat >/tmp/e2e-onbuild/grandchild/Dockerfile <<'DOCKERFILE'
FROM e2e-onbuild-child:latest
RUN echo grandchild-ok > /grandchild.txt
DOCKERFILE

sudo chroot-distro build /tmp/e2e-onbuild/base -t e2e-onbuild-base:latest --progress plain
sudo chroot-distro build /tmp/e2e-onbuild/child -t e2e-onbuild-child:latest --progress plain
sudo chroot-distro build /tmp/e2e-onbuild/grandchild -t e2e-onbuild-grandchild:latest \
	--progress plain --install-as bfeat-onbuild

[ "$(sudo chroot-distro login bfeat-onbuild -- cat /from-child.txt)" = "onbuild-fired" ] || {
	echo "FAIL: ONBUILD trigger did not fire in child image"
	exit 1
}
if sudo chroot-distro login bfeat-onbuild -- test -e /onbuild.txt; then
	echo "FAIL: ONBUILD trigger leaked to grandchild image"
	exit 1
fi
echo "PASS: ONBUILD fired once for child and did not propagate to grandchild"

host_arch=$(uname -m)
rm -rf /tmp/e2e-isobuild
mkdir -p /tmp/e2e-isobuild
cat >/tmp/e2e-isobuild/Dockerfile <<'DOCKERFILE'
FROM alpine:latest
RUN echo "iso-build-ok" > /iso-build.txt
DOCKERFILE

sudo env CD_USE_NS=1 chroot-distro build /tmp/e2e-isobuild \
	-t e2e-build-ns:latest \
	-a "$host_arch" \
	--no-cache \
	--progress plain \
	--install-as bfeat-ns
[ "$(sudo chroot-distro login bfeat-ns -- cat /iso-build.txt)" = "iso-build-ok" ]
echo "PASS: build under CD_USE_NS=1 and --architecture works"

sudo env CD_USE_ISOLATION=1 chroot-distro build /tmp/e2e-isobuild \
	-t e2e-build-iso:latest \
	--no-cache \
	--progress plain \
	--install-as bfeat-iso
[ "$(sudo chroot-distro login bfeat-iso -- cat /iso-build.txt)" = "iso-build-ok" ]
echo "PASS: build under CD_USE_ISOLATION=1 works"

rm -rf /tmp/e2e-onbuild /tmp/e2e-isobuild
