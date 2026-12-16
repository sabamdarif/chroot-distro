#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Scratch with Entrypoint/Cmd: login refuses (pointing at run), run executes it.

set -e

rm -rf /tmp/e2e-scratch-exec
mkdir -p /tmp/e2e-scratch-exec
cat >/tmp/e2e-scratch-exec/Dockerfile <<'DOCKERFILE'
FROM alpine:latest AS bins
RUN mkdir -p /export/lib && cp /bin/busybox /export/busybox && cp /lib/ld-musl-*.so.1 /export/lib/

FROM scratch
COPY --from=bins /export/busybox /app/busybox
COPY --from=bins /export/lib/ /lib/
ENTRYPOINT ["/app/busybox", "echo"]
CMD ["hello-from-scratch"]
DOCKERFILE

sudo chroot-distro build /tmp/e2e-scratch-exec \
	-t scratch-exec:latest \
	--progress plain \
	--install-as scratch-exec

set +e
login_err=$(sudo chroot-distro login scratch-exec 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ] || {
	echo "FAIL: login entered a shell-less scratch container"
	exit 1
}
echo "$login_err" | grep -qi "use 'chroot-distro run scratch-exec' instead" || {
	echo "FAIL: login did not point at run: $login_err"
	exit 1
}
echo "PASS: login refused shell-less image and pointed at run"

out=$(sudo chroot-distro run scratch-exec)
[ "$out" = "hello-from-scratch" ] || {
	echo "FAIL: run scratch-exec printed '$out'"
	exit 1
}

out2=$(sudo chroot-distro run scratch-exec -- custom-arg)
[ "$out2" = "custom-arg" ] || {
	echo "FAIL: run scratch-exec -- custom-arg printed '$out2'"
	exit 1
}
echo "PASS: run executed Entrypoint/Cmd inside a shell-less scratch image"

sudo chroot-distro unmount scratch-exec >/dev/null 2>&1 || true
sudo chroot-distro remove scratch-exec
rm -rf /tmp/e2e-scratch-exec
