#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
# Build features: context with .dockerignore, tar ADD, heredoc COPY, --chown,
# # escape directive, SHELL, EXPOSE, VOLUME, STOPSIGNAL, HEALTHCHECK, multi-stage.

set -e

rm -rf /tmp/e2e-bfeat /tmp/e2e-bfeat-tar
mkdir -p /tmp/e2e-bfeat /tmp/e2e-bfeat-tar

echo "should-be-ignored" >/tmp/e2e-bfeat/skip.ignored
echo "should-be-kept" >/tmp/e2e-bfeat/keep.ignored
echo "owned-payload" >/tmp/e2e-bfeat/owned.txt
cat >/tmp/e2e-bfeat/.dockerignore <<'IGNORE'
*.ignored
!keep.ignored
IGNORE

echo "from-tar-archive" >/tmp/e2e-bfeat-tar/from-tar.txt
tar -czf /tmp/e2e-bfeat/bundle.tar.gz -C /tmp/e2e-bfeat-tar from-tar.txt
rm -rf /tmp/e2e-bfeat-tar

cat >/tmp/e2e-bfeat/Dockerfile <<'DOCKERFILE'
# escape=`
FROM alpine:latest AS stage1
SHELL ["/bin/sh", "-ec"]
COPY . /ctx/
COPY --chown=1000:1001 owned.txt /owned.txt
COPY <<'EOF' /heredoc.txt
heredoc-line-1
heredoc-line-2
EOF
ADD bundle.tar.gz /unpacked/
RUN --mount=type=secret,id=ENV_SECRET cat /run/secrets/ENV_SECRET > /from-env-secret.txt
RUN --mount=type=ssh test -S "$SSH_AUTH_SOCK" && echo ssh-socket-ok > /from-ssh.txt
RUN echo line-one `
	&& echo line-two > /continued.txt
EXPOSE 8080/tcp
VOLUME /data
STOPSIGNAL SIGINT
HEALTHCHECK --interval=30s --retries=3 CMD true
ENTRYPOINT ["/bin/echo"]
CMD ["default-cmd"]

FROM alpine:latest AS final
RUN echo final-only > /final.txt
DOCKERFILE

echo "PASS: build feature context ready"
