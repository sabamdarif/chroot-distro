#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Build features: --target, multiple -t, --no-cache, --progress rawjson,
# env --secret, --ssh, Dockerfile instructions and image config metadata.
# Needs: 26-build-features/00-context.sh.

set -eo pipefail

sock="/tmp/e2e-ssh.sock"
rm -f "$sock"
python3 -c '
import os, socket, sys, time
path = sys.argv[1]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(path)
os.chmod(path, 0o666)
s.listen(1)
time.sleep(120)
' "$sock" >/dev/null 2>&1 &
sock_pid=$!
trap 'kill "$sock_pid" 2>/dev/null || true; rm -f "$sock"' EXIT

for _ in $(seq 1 20); do
	[ -S "$sock" ] && break
	sleep 0.1
done
[ -S "$sock" ] || {
	echo "FAIL: test UNIX socket did not appear"
	exit 1
}

sudo env ENV_SECRET=from-env-secret-value chroot-distro build /tmp/e2e-bfeat \
	--target stage1 \
	-t bfeat-stage1:latest \
	-t bfeat-stage1:v1 \
	--no-cache \
	--progress rawjson \
	--secret id=ENV_SECRET \
	--ssh "default=$sock" \
	--install-as bfeat-stage1 | tee /tmp/e2e-bfeat-rawjson.jsonl >/dev/null

python3 - <<'PY'
import json

events = []
with open("/tmp/e2e-bfeat-rawjson.jsonl", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line:
            events.append(json.loads(line))

assert events, "no rawjson events emitted"
kinds = {ev["kind"] for ev in events}
assert "step_started" in kinds and "step_finished" in kinds, kinds
assert "cache_hit" not in kinds, f"--no-cache still hit cache: {events}"
PY
echo "PASS: --progress rawjson emitted valid JSON events with no cache hits"

run() { sudo chroot-distro login bfeat-stage1 -- "$@"; }

if run test -e /final.txt; then
	echo "FAIL: --target stage1 built past stage1"
	exit 1
fi
echo "PASS: --target stopped at stage1"

if run test -e /ctx/skip.ignored; then
	echo "FAIL: main context .dockerignore did not exclude skip.ignored"
	exit 1
fi
[ "$(run cat /ctx/keep.ignored)" = "should-be-kept" ] || {
	echo "FAIL: .dockerignore negation !keep.ignored failed"
	exit 1
}
echo "PASS: main context .dockerignore exclusions and negations work"

[ "$(run stat -c '%u:%g' /owned.txt)" = "1000:1001" ] || {
	echo "FAIL: COPY --chown did not set 1000:1001"
	exit 1
}
[ "$(run head -n1 /heredoc.txt)" = "heredoc-line-1" ]
[ "$(run tail -n1 /heredoc.txt)" = "heredoc-line-2" ]
[ "$(run cat /unpacked/from-tar.txt)" = "from-tar-archive" ]
[ "$(run cat /from-env-secret.txt)" = "from-env-secret-value" ]
if run test -e /run/secrets/ENV_SECRET; then
	echo "FAIL: env secret leaked into final image"
	exit 1
fi
[ "$(run cat /from-ssh.txt)" = "ssh-socket-ok" ]
[ "$(run cat /continued.txt)" = "line-two" ]
echo "PASS: COPY --chown, COPY heredoc, ADD tar unpack, env --secret, --ssh and # escape work"

[ "$(sudo chroot-distro run bfeat-stage1)" = "default-cmd" ] || {
	echo "FAIL: ENTRYPOINT + CMD did not print default-cmd"
	exit 1
}

data=$(sudo chroot-distro info --json 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["program"]["data_location"])')
sudo python3 - "$data/containers/bfeat-stage1/manifest.json" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as fh:
    doc = json.load(fh)
cfg = doc["image_config"]["config"]
assert "8080/tcp" in cfg.get("ExposedPorts", {}), cfg
assert "/data" in cfg.get("Volumes", {}), cfg
assert cfg.get("StopSignal") == "SIGINT", cfg
assert cfg.get("Shell") == ["/bin/sh", "-ec"], cfg
hc = cfg.get("Healthcheck", {})
assert hc.get("Test") == ["CMD-SHELL", "true"], hc
assert hc.get("Interval") == 30_000_000_000, hc
assert hc.get("Retries") == 3, hc
PY
echo "PASS: EXPOSE, VOLUME, STOPSIGNAL, SHELL and HEALTHCHECK recorded in image config"

sudo chroot-distro install bfeat-stage1:v1 --name bfeat-tag2
[ "$(sudo chroot-distro run bfeat-tag2)" = "default-cmd" ]
echo "PASS: second -t tag installed from local cache"

sudo rm -f /tmp/e2e-bfeat-rawjson.jsonl
