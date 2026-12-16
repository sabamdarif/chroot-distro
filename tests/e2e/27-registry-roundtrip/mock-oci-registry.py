# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""In-memory OCI/Distribution v2 mock registry for e2e push/pull/cache tests."""

import hashlib
import http.server
import socketserver
import threading
import urllib.parse
import uuid

BASIC_AUTH = "Basic dXNlcjpwYXNz"
OFFORIGIN_LOG = "/tmp/e2e-offorigin-auth.log"

_LOCK = threading.Lock()
_BLOBS: dict[tuple[str, str], bytes] = {}
_MANIFESTS: dict[tuple[str, str], tuple[bytes, str, str]] = {}
_UPLOADS: dict[str, tuple[str, bytearray]] = {}


def _send(
    handler: http.server.BaseHTTPRequestHandler,
    status: int,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    *,
    head_only: bool = False,
) -> None:
    handler.send_response(status)
    for k, v in (headers or {}).items():
        handler.send_header(k, v)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    if not head_only and body:
        handler.wfile.write(body)


def _read_body(handler: http.server.BaseHTTPRequestHandler) -> bytes:
    raw_len = handler.headers.get("Content-Length")
    if not raw_len:
        return b""
    length = int(raw_len)
    return handler.rfile.read(length) if length > 0 else b""


def _split_v2_path(path: str) -> tuple[str, str, str] | None:
    """Parse `/v2/<repo>/(blobs|manifests)/<rest>` -> (repo, kind, rest)."""
    if not path.startswith("/v2/"):
        return None
    tail = path[4:]
    for marker in ("/blobs/", "/manifests/"):
        idx = tail.find(marker)
        if idx > 0:
            repo = tail[:idx]
            kind = marker.strip("/")
            rest = tail[idx + len(marker) :]
            return repo, kind, rest
    return None


def _needs_auth(repo: str) -> bool:
    return repo.startswith(("private/", "offorigin/"))


def _check_auth(handler: http.server.BaseHTTPRequestHandler, repo: str) -> bool:
    if not _needs_auth(repo):
        return True
    if handler.headers.get("Authorization") == BASIC_AUTH:
        return True
    _send(
        handler,
        401,
        b'{"errors":[{"code":"UNAUTHORIZED"}]}',
        {"WWW-Authenticate": 'Basic realm="mock-oci-registry"', "Content-Type": "application/json"},
    )
    return False


class RegistryHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_HEAD(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            _send(self, 200, b"OK\n", {"Content-Type": "text/plain"}, head_only=True)
            return
        route = _split_v2_path(parsed.path)
        if not route:
            _send(self, 404, b"", head_only=True)
            return
        repo, kind, rest = route
        if not _check_auth(self, repo):
            return
        with _LOCK:
            if kind == "blobs":
                data = _BLOBS.get((repo, rest))
                if data is None:
                    _send(self, 404, b"", head_only=True)
                else:
                    _send(
                        self,
                        200,
                        data,
                        {
                            "Content-Type": "application/octet-stream",
                            "Docker-Content-Digest": rest,
                            "Accept-Ranges": "bytes",
                        },
                        head_only=True,
                    )
                return
            entry = _MANIFESTS.get((repo, rest))
            if entry is None:
                _send(self, 404, b"", head_only=True)
            else:
                body, ct, digest = entry
                _send(
                    self,
                    200,
                    body,
                    {"Content-Type": ct, "Docker-Content-Digest": digest},
                    head_only=True,
                )

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            _send(self, 200, b"OK\n", {"Content-Type": "text/plain"})
            return
        if parsed.path == "/redirect/ftp":
            _send(self, 302, b"", {"Location": "ftp://127.0.0.1/file.tar"})
            return
        if parsed.path in ("/v2", "/v2/"):
            auth = self.headers.get("Authorization")
            if auth == BASIC_AUTH:
                _send(self, 200, b"{}", {"Content-Type": "application/json"})
            else:
                _send(
                    self,
                    401,
                    b'{"errors":[{"code":"UNAUTHORIZED"}]}',
                    {"WWW-Authenticate": 'Basic realm="mock-oci-registry"', "Content-Type": "application/json"},
                )
            return

        route = _split_v2_path(parsed.path)
        if not route:
            _send(self, 404, b"not found")
            return
        repo, kind, rest = route
        if not _check_auth(self, repo):
            return

        with _LOCK:
            if kind == "blobs":
                data = _BLOBS.get((repo, rest))
                if data is None:
                    _send(self, 404, b'{"errors":[{"code":"BLOB_UNKNOWN"}]}')
                    return
                range_hdr = self.headers.get("Range", "")
                if range_hdr.startswith("bytes=") and "-" in range_hdr:
                    spec = range_hdr[6:].split(",", 1)[0]
                    start_s, end_s = spec.split("-", 1)
                    start = int(start_s) if start_s else 0
                    end = int(end_s) if end_s else len(data) - 1
                    end = min(end, len(data) - 1)
                    chunk = data[start : end + 1]
                    _send(
                        self,
                        206,
                        chunk,
                        {
                            "Content-Type": "application/octet-stream",
                            "Content-Range": f"bytes {start}-{end}/{len(data)}",
                            "Accept-Ranges": "bytes",
                            "Docker-Content-Digest": rest,
                        },
                    )
                else:
                    _send(
                        self,
                        200,
                        data,
                        {
                            "Content-Type": "application/octet-stream",
                            "Accept-Ranges": "bytes",
                            "Docker-Content-Digest": rest,
                        },
                    )
                return

            entry = _MANIFESTS.get((repo, rest))
            if entry is None:
                _send(self, 404, b'{"errors":[{"code":"MANIFEST_UNKNOWN"}]}')
                return
            body, ct, digest = entry
            _send(self, 200, body, {"Content-Type": ct, "Docker-Content-Digest": digest})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        route = _split_v2_path(parsed.path)
        if not route:
            _send(self, 404, b"")
            return
        repo, kind, rest = route
        if kind != "blobs" or rest.rstrip("/") != "uploads":
            _send(self, 404, b"")
            return
        if not _check_auth(self, repo):
            return
        _read_body(self)
        uid = uuid.uuid4().hex
        with _LOCK:
            _UPLOADS[uid] = (repo, bytearray())
        if repo.startswith("offorigin/"):
            location = f"http://127.0.0.1:8094/upload/{uid}"
        else:
            location = f"/v2/{repo}/blobs/uploads/{uid}"
        _send(
            self,
            202,
            b"",
            {"Location": location, "Range": "0-0", "Docker-Upload-UUID": uid},
        )

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        route = _split_v2_path(parsed.path)
        if not route:
            _send(self, 404, b"")
            return
        repo, kind, rest = route
        if kind != "blobs" or not rest.startswith("uploads/"):
            _send(self, 404, b"")
            return
        if not _check_auth(self, repo):
            return
        uid = rest.split("/", 1)[1]
        data = _read_body(self)
        with _LOCK:
            entry = _UPLOADS.get(uid)
            if entry is None:
                _send(self, 404, b"")
                return
            entry[1].extend(data)
            end = max(0, len(entry[1]) - 1)
        _send(
            self,
            202,
            b"",
            {
                "Location": f"/v2/{repo}/blobs/uploads/{uid}",
                "Range": f"0-{end}",
                "Docker-Upload-UUID": uid,
            },
        )

    def do_PUT(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        route = _split_v2_path(parsed.path)
        if not route:
            _send(self, 404, b"")
            return
        repo, kind, rest = route
        if not _check_auth(self, repo):
            return
        data = _read_body(self)

        if kind == "blobs" and rest.startswith("uploads/"):
            uid = rest.split("/", 1)[1]
            qs = urllib.parse.parse_qs(parsed.query)
            digest = (qs.get("digest") or [""])[0]
            with _LOCK:
                entry = _UPLOADS.pop(uid, None)
            if entry is None:
                _send(self, 404, b"")
                return
            entry[1].extend(data)
            blob = bytes(entry[1])
            actual = "sha256:" + hashlib.sha256(blob).hexdigest()
            if digest and actual != digest:
                _send(self, 400, b'{"errors":[{"code":"DIGEST_INVALID"}]}')
                return
            with _LOCK:
                _BLOBS[(repo, actual)] = blob
            _send(self, 201, b"", {"Docker-Content-Digest": actual})
            return

        if kind == "manifests":
            ct = self.headers.get("Content-Type", "application/vnd.oci.image.manifest.v1+json")
            digest = "sha256:" + hashlib.sha256(data).hexdigest()
            with _LOCK:
                _MANIFESTS[(repo, rest)] = (data, ct, digest)
                _MANIFESTS[(repo, digest)] = (data, ct, digest)
            _send(self, 201, b"", {"Docker-Content-Digest": digest})
            return

        _send(self, 404, b"")

    def log_message(self, *args) -> None:
        pass


class OffOriginUploadHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _record_auth(self) -> None:
        auth = self.headers.get("Authorization")
        with open(OFFORIGIN_LOG, "a", encoding="utf-8") as fh:
            fh.write(f"LEAKED: {auth}\n" if auth else "STRIPPED\n")

    def do_PATCH(self) -> None:
        self._record_auth()
        parsed = urllib.parse.urlsplit(self.path)
        uid = parsed.path.rsplit("/", 1)[-1]
        data = _read_body(self)
        with _LOCK:
            entry = _UPLOADS.get(uid)
            if entry is None:
                _send(self, 404, b"")
                return
            entry[1].extend(data)
            end = max(0, len(entry[1]) - 1)
        _send(
            self,
            202,
            b"",
            {"Location": f"http://127.0.0.1:8094/upload/{uid}", "Range": f"0-{end}", "Docker-Upload-UUID": uid},
        )

    def do_PUT(self) -> None:
        self._record_auth()
        parsed = urllib.parse.urlsplit(self.path)
        uid = parsed.path.rsplit("/", 1)[-1]
        qs = urllib.parse.parse_qs(parsed.query)
        digest = (qs.get("digest") or [""])[0]
        data = _read_body(self)
        with _LOCK:
            entry = _UPLOADS.pop(uid, None)
        if entry is None:
            _send(self, 404, b"")
            return
        repo, buf = entry
        buf.extend(data)
        blob = bytes(buf)
        actual = "sha256:" + hashlib.sha256(blob).hexdigest()
        if digest and actual != digest:
            _send(self, 400, b'{"errors":[{"code":"DIGEST_INVALID"}]}')
            return
        with _LOCK:
            _BLOBS[(repo, actual)] = blob
        _send(self, 201, b"", {"Docker-Content-Digest": actual})

    def log_message(self, *args) -> None:
        pass


class ReusableServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    off_origin = ReusableServer(("127.0.0.1", 8094), OffOriginUploadHandler)
    threading.Thread(target=off_origin.serve_forever, daemon=True).start()
    ReusableServer(("127.0.0.1", 8095), RegistryHandler).serve_forever()
