# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The HTTP layer: retry policy, TLS diagnosis, and the segmented downloader.

Everything that fetches bytes over the network shares this module, including the
registry transport, which imports `retry_http` and `is_retryable_http_error` rather
than keeping its own copy, so a plain URL and a registry blob fail the same way.

Only a failure a repeat request could fix is retried. A 4xx other than 408 and 429, a
certificate verification failure, and a plaintext reply to an https:// URL are
deterministic, so they are re-raised at once and the caller turns them into an
explanation instead of the loop burning five attempts on them.

The two TLS failures are told apart on purpose. A peer that speaks TLS with a
certificate this host does not trust is answered with the `--allow-insecure` hint; a
peer not speaking TLS at all is answered with "use the http:// scheme", and OpenSSL's
own handshake reason proves which it is, so no second probe is needed.

Every request goes through `http_opener()`, the one place an opener is built: HTTP and
HTTPS and nothing else, with a redirect handler that refuses a step down from HTTPS to
plain HTTP. No manifest, `install <url>` archive or `ADD <url>` file is pinned to a
digest, so a plaintext hop would let whoever sits on it choose what is installed.
Archive download diagnostics use the original endpoint and structured failure
details. URLs sent in requests and text supplied by servers can contain credentials.

Ranges require exact response framing. URL ranges also require a strong
validator for the same resource. Verified registry blobs can use their expected
digest instead. A one-byte GET probes the resource that serves the body, since
HEAD can stop at a registry while GET redirects to a CDN. Finished workers split
the largest unfinished range, retaining at least MIN_SEGMENT_BYTES on each side.
Segments resume on anonymous files. On fallback or cancellation every worker
exits before its files and cache locks are released.
Socket shutdown wakes blocked readers without taking the buffer lock held by read().
"""

import contextlib
import datetime
import email.utils
import functools
import hashlib
import http.client
import logging
import math
import os
import re
import socket
import ssl
import tempfile
import threading
import time
import typing
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from http.client import HTTPResponse

from chroot_distro.atomic import atomic_write
from chroot_distro.constants import (
    MIN_SEGMENT_BYTES,
    PROGRAM_NAME,
    PROGRAM_VERSION,
)
from chroot_distro.message import log_info, quote_path
from chroot_distro.progress import (
    AggregateByteProgress,
    clear_bar,
    draw_bytes_bar,
    loading_line,
)
from chroot_distro.rate_limit import TokenBucket, _Abort

log = logging.getLogger(__name__)

__all__ = (
    "MAX_METADATA_BYTES",
    "MAX_RETRY_AFTER",
    "NETWORK_ERRORS",
    "NETWORK_TIMEOUT",
    "IncompleteResponse",
    "InvalidRequest",
    "RedirectPolicyHandler",
    "RedirectRefused",
    "_LiveResponses",
    "certificate_error_msg",
    "check_redirect",
    "declared_length",
    "download_file",
    "http_opener",
    "insecure_ssl_context",
    "is_cert_verification_error",
    "is_plaintext_http_tls_error",
    "is_retryable_http_error",
    "new_request",
    "require_complete_body",
    "retry_after",
    "retry_http",
    "sha256_file",
)


# What a failed HTTP request raises, in one name. urllib wraps what it can
# into URLError (itself an OSError), and a socket failure is an OSError
# outright, but http.client raises its own family for a response that is
# malformed or cut short: a chunked body whose peer disappears mid-chunk
# raises IncompleteRead, which is not an OSError.
NETWORK_ERRORS = (urllib.error.URLError, OSError, http.client.HTTPException)

# How large a metadata response may be before it is refused. Manifests,
# manifest indexes, image configs, token grants and search pages are all
# small documents and none of them streams.
MAX_METADATA_BYTES = 16 * 1024 * 1024


class IncompleteResponse(http.client.HTTPException):
    """A response body that ended before the length it declared.

    Raised by require_complete_body(). An HTTPException so it travels with
    the rest of them, caught by every net and retried by retry_http.
    """


def declared_length(resp) -> int:
    """The body length *resp* declares, or 0 when it declares none.

    A header is a string the server chose, so an unparsable length answers
    the same way http.client itself treats it: as absent.
    """
    try:
        value = int(resp.headers.get("Content-Length", 0))
    except (TypeError, ValueError):
        return 0
    return value if value > 0 else 0


def require_complete_body(received: int, declared: int, what: str = "") -> None:
    """Raise IncompleteResponse when less arrived than *declared*.

    A cut Content-Length body raises nothing on its own, so the short bytes
    were simply what the caller got. Callers pass the length they already
    read; one that deliberately reads part of a body must not call this.
    """
    if declared and received < declared:
        prefix = f"{what}: " if what else ""
        raise IncompleteResponse(f"{prefix}the response ended after {received} of {declared} bytes.")


class InvalidRequest(http.client.HTTPException):
    """A request that cannot be built or put on the wire as it stands.

    urllib and http.client answer much of what is wrong with a URL by
    raising ValueError, or its UnicodeError subclass, out of the middle of
    the request rather than a URLError: brackets that do not close a valid
    IPv6 address (`http://[`, the registry of a `[:5000/img` reference), a
    host the IDNA codec refuses (an empty label as in `..example`, a label
    past 63 characters), a path that is not ASCII, a header value with a
    line break in it. None of those is an OSError or an HTTPException, so
    each walked through every net in the program and ended `install`,
    `build` or `push` in a traceback. new_request() and the opener's open()
    turn all of it into this: an HTTPException, so every net catches it,
    and never retried, since the same request fails the same way again.
    """


def _reason(exc: BaseException) -> str:
    """What urllib or a codec said was wrong, safe to print.

    Their messages already repr() whatever they quote, and escaping that
    again would only double the backslashes. The exception is the NFKC
    check, which names the host raw, so a message holding a character that
    is not printable is escaped whole.
    """
    text = str(exc)
    return text if text.isprintable() else quote_path(text)


def new_request(url: str, **kwargs) -> urllib.request.Request:
    """urllib.request.Request(*url*, ...), a malformed URL as InvalidRequest.

    The constructor already parses the URL's host (for origin_req_host), so
    a malformed one fails here, before any opener sees it. Every request in
    the program is built through this.
    """
    try:
        return urllib.request.Request(url, **kwargs)
    except ValueError as exc:
        raise InvalidRequest(f"'{quote_path(url)}' is not a valid URL: {_reason(exc)}") from exc


def insecure_ssl_context() -> ssl.SSLContext:
    """Return an SSL context that skips certificate and hostname checks.

    Used only when the caller explicitly opts in via ``--allow-insecure``,
    so an HTTPS endpoint with an untrusted/expired/self-signed certificate
    (or a hostname mismatch) can still be reached. This disables the
    protection TLS provides against impersonation, and is never the default.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# How long a request waits for a peer that says nothing. It is a socket
# timeout, so it bounds each step (connect, handshake, every send, every
# read) and not the whole transfer. Two minutes without a byte is a dead
# peer rather than a slow one, and long enough for a mobile link to come
# back from a gap.
NETWORK_TIMEOUT = 120.0

# Stands for "the caller named no timeout" in _Opener.open(), so the
# default is looked up when the request is made.
_DEFAULT_TIMEOUT = object()


class _Opener(urllib.request.OpenerDirector):
    """An OpenerDirector that gives every request a timeout by default.

    urllib's default is the socket module's, which is none at all, so a
    peer that accepted the connection and then said nothing blocked for
    good and retry_http never got to act.
    """

    def open(self, fullurl, data=None, timeout=_DEFAULT_TIMEOUT):
        """Open *fullurl*, reporting a request that cannot be sent as one.

        What new_request() does for the constructor, done for everything
        after it: a URL handed over as a string is parsed in here, a host
        is IDNA-encoded on the way to the resolver, a path and the headers
        are encoded on the way to the socket, and a redirect's target goes
        through all of it again, each of them a ValueError when it fails.
        """
        if timeout is _DEFAULT_TIMEOUT:
            timeout = NETWORK_TIMEOUT
        if isinstance(fullurl, str):
            # What OpenerDirector.open() would build, built the way every
            # other request is, so a URL that does not parse says so.
            fullurl, data = new_request(fullurl, data=data), None
        try:
            return super().open(fullurl, data, timeout)
        except ValueError as exc:
            url = getattr(fullurl, "full_url", fullurl)
            raise InvalidRequest(
                f"cannot send a request for '{quote_path(str(url))}': {_reason(exc)}"
            ) from exc


class RedirectRefused(http.client.HTTPException):
    """A redirect this program will not follow.

    Raised by check_redirect(). An HTTPException so every net catches it
    through NETWORK_ERRORS, and one retry_http never repeats, since the
    server gives the same answer every time. *plaintext* is True when the
    refusal is a step down from HTTPS to plain HTTP, the one kind insecure
    transport permits.
    """

    def __init__(self, message: str, plaintext: bool = False):
        super().__init__(message)
        self.plaintext = plaintext


# The schemes a redirect may lead to: the same two every URL this program
# accepts from the user is held to.
_FOLLOWED_SCHEMES = ("http", "https")


def check_redirect(from_url: str, location: str, *, allow_plaintext: bool = False) -> None:
    """Raise RedirectRefused unless a redirect to *location* may be followed.

    *location* is the header as the server sent it, relative or not, and is
    resolved against *from_url* the way the redirect itself will be. A target
    that is not a URL, any scheme but http or https, one naming no host, and
    (unless *allow_plaintext*) a step down from HTTPS to plain HTTP are all
    refusals. Nothing pins a tag's manifest, an `install <url>` archive or an
    `ADD <url>` file to a digest, so whoever sat on the plaintext hop decides
    what is installed or built.
    """
    try:
        target = urllib.parse.urljoin(from_url, location)
        src = urllib.parse.urlsplit(from_url)
        dst = urllib.parse.urlsplit(target)
    except ValueError:
        raise RedirectRefused(
            f"Refusing to follow a redirect from '{quote_path(from_url)}': "
            f"its target '{quote_path(location)}' is not a valid URL."
        ) from None
    if dst.scheme not in _FOLLOWED_SCHEMES or not dst.hostname:
        raise RedirectRefused(
            f"Refusing to follow a redirect from '{quote_path(from_url)}' "
            f"to '{quote_path(target)}': only http:// and https:// URLs "
            f"naming a host are followed."
        )
    if src.scheme == "https" and dst.scheme == "http" and not allow_plaintext:
        raise RedirectRefused(
            f"Refusing to follow a redirect from '{quote_path(from_url)}' "
            f"to '{quote_path(target)}': it leaves HTTPS for plain HTTP, "
            f"so what arrives would no longer be protected by TLS.",
            plaintext=True,
        )


class RedirectPolicyHandler(urllib.request.HTTPRedirectHandler):
    """urllib's redirect handler, following only what check_redirect allows.

    The check runs twice on purpose. http_error_30x runs it on the raw
    Location before urllib's own handling touches it, because that handling
    answers a malformed header with a bare ValueError and a scheme it
    dislikes with an HTTPError whose 3xx code retry_http reads as transient.
    redirect_request runs it on the absolute URL the new request is built
    for, which is what a subclass calls directly.
    """

    def __init__(self, allow_plaintext: bool = False):
        super().__init__()
        self.allow_plaintext = allow_plaintext

    def _refuse(self, fp, from_url: str, location: str) -> None:
        try:
            check_redirect(from_url, location, allow_plaintext=self.allow_plaintext)
        except RedirectRefused:
            if fp is not None:
                fp.close()
            raise

    def http_error_302(self, req, fp, code, msg, headers):
        location = headers.get("location")
        if location is None:
            location = headers.get("uri")
        if location is not None:
            self._refuse(fp, req.full_url, location)
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_302
    http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self._refuse(fp, req.full_url, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def http_opener(
    *,
    insecure: bool = False,
    redirect: urllib.request.HTTPRedirectHandler | None = None,
    opener_class: type[_Opener] = _Opener,
) -> urllib.request.OpenerDirector:
    """Return an opener for HTTP(S) requests with a default timeout.

    urllib.request.urlopen() and build_opener() also install handlers for
    ftp://, file:// and data:, and a redirect handler that follows HTTPS to
    plain HTTP without a word. Nothing this program fetches is legitimately
    anything but HTTP(S), so this opener has the default set minus those
    three and a RedirectPolicyHandler in place of urllib's.

    With *insecure* the HTTPS handler skips certificate verification and the
    redirect policy lets HTTPS step down to plain HTTP: both are what
    --allow-insecure means. *redirect* substitutes a handler of the caller's
    own, which is how the registry transport adds credential stripping.
    """
    if redirect is None:
        redirect = RedirectPolicyHandler(allow_plaintext=insecure)
    context = insecure_ssl_context() if insecure else None
    opener = opener_class()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.UnknownHandler(),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=context),
        urllib.request.HTTPDefaultErrorHandler(),
        redirect,
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def is_cert_verification_error(exc: urllib.error.URLError) -> bool:
    """Return True if *exc* is a TLS certificate verification failure.

    Covers an untrusted CA, an expired or self-signed certificate, and a
    hostname mismatch: the server *does* speak TLS, but its
    certificate is not trusted. Distinct from is_plaintext_http_tls_error,
    which means the peer is not speaking TLS at all.
    """
    reason = getattr(exc, "reason", None)
    if isinstance(reason, ssl.SSLCertVerificationError):
        return True
    return isinstance(reason, ssl.SSLError) and getattr(reason, "reason", None) == "CERTIFICATE_VERIFY_FAILED"


def certificate_error_msg(target: str) -> str:
    """Return the error shown when *target* presents an untrusted certificate."""
    return (
        f"TLS certificate verification failed for '{target}': the server's "
        f"certificate is untrusted, expired, self-signed, or issued for a "
        f"different hostname. If you trust this endpoint, re-run with "
        f"'--allow-insecure' to skip certificate verification."
    )


# OpenSSL handshake-failure reasons that mean the peer answered our TLS
# ClientHello with plaintext bytes, the signature of a server that only
# speaks plain HTTP reached over an https:// URL. WRONG_VERSION_NUMBER is what
# modern OpenSSL reports; the others cover older or edge builds. These are
# *not* emitted for genuine TLS problems (expired/untrusted cert,
# protocol-version mismatch), so matching them does not misclassify a real
# HTTPS endpoint.
_PLAINTEXT_HTTP_TLS_REASONS = frozenset(
    {
        "WRONG_VERSION_NUMBER",
        "UNKNOWN_PROTOCOL",
        "HTTP_REQUEST",
    }
)


def is_plaintext_http_tls_error(exc: urllib.error.URLError) -> bool:
    """Return True if *exc* is a TLS handshake failure caused by the peer
    replying with plaintext HTTP rather than a genuine TLS error.

    ``urlopen`` of an https:// URL against a server that only speaks plain
    HTTP raises ``URLError`` whose ``reason`` is an ``ssl.SSLError`` with a
    telltale reason string (e.g. WRONG_VERSION_NUMBER). That alone proves the
    peer is HTTP-only, so no second network probe is needed. Shared by the
    Docker registry transport and the generic URL downloader.
    """
    reason = getattr(exc, "reason", None)
    if not isinstance(reason, ssl.SSLError):
        return False
    return (getattr(reason, "reason", None) or "") in _PLAINTEXT_HTTP_TLS_REASONS


# The longest Retry-After this program waits out, in seconds.
#
# A 429 or 503 may say when to come back (RFC 6585 section 4, RFC 9110
# section 10.2.3), and coming back sooner only earns the same refusal.
# A longer wait is not one a command should sit through in silence -- a
# quota that refills in an hour is for the user to wait out -- so such an
# answer is reported at once.
MAX_RETRY_AFTER = 60

# Where a server reports what is left of its request quota: the IETF
# draft's header and its de facto X- predecessor. Docker Hub sends both,
# as `0;w=3600` -- nothing left in a one-hour window.
_QUOTA_REMAINING_HEADERS = ("RateLimit-Remaining", "X-RateLimit-Remaining")
_QUOTA_SPENT_RE = re.compile(r"0+[ \t]*(?:;|\Z)")
_DELTA_SECONDS_RE = re.compile(r"[0-9]+")

# The statuses whose Retry-After decides the retry. The header is the
# server's text on any answer, but these two are the ones defined to mean
# "come back then"; on a 500 it decides nothing.
_RETRY_LATER_CODES = (429, 503)


def retry_after(exc: BaseException) -> float | None:
    """Seconds the Retry-After of HTTP error *exc* asks to wait, or None.

    Both forms of the header are read: delta-seconds, and an HTTP-date
    (one already past is a wait of 0). None is a server that said nothing
    about when, which is not the same as a server that said "now". A
    number too large for a float is infinity, never an exception: the
    header is the server's text.
    """
    if not isinstance(exc, urllib.error.HTTPError) or exc.headers is None:
        return None
    value = exc.headers.get("Retry-After")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if _DELTA_SECONDS_RE.fullmatch(value):
        return float(value)
    try:
        when = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.timezone.utc)
    now = datetime.datetime.now(datetime.timezone.utc)
    return max(0.0, (when - now).total_seconds())


def _quota_spent(exc: urllib.error.HTTPError) -> bool:
    """Whether HTTP error *exc* reports its request quota used up."""
    headers = getattr(exc, "headers", None)
    if headers is None:
        return False
    for name in _QUOTA_REMAINING_HEADERS:
        value = headers.get(name)
        if isinstance(value, str) and _QUOTA_SPENT_RE.match(value.strip()):
            return True
    return False


def is_retryable_http_error(exc: BaseException) -> bool:
    """Return True if a failed HTTP request is worth retrying.

    Deterministic failures are not retried, since they cannot succeed on a repeat
    request: an HTTP client error (4xx, except 408 Request Timeout and 429 Too
    Many Requests, which mean "retry later"), a TLS certificate verification
    failure, or a plaintext-HTTP reply to an https:// URL. Everything else
    (5xx server errors, connection resets, timeouts, DNS failures) is treated
    as transient and retried.

    "Later" is the server's to say. A 429 or 503 whose Retry-After asks for
    more than MAX_RETRY_AFTER is not retried, and neither is a 429 that names
    no time but reports its quota spent: a registry's pull quota refills over
    hours, so retrying it seconds apart only delays the same failure.
    """
    if isinstance(exc, urllib.error.HTTPError):
        if exc.code in _RETRY_LATER_CODES:
            wait = retry_after(exc)
            if wait is not None:
                return wait <= MAX_RETRY_AFTER
            return not (exc.code == 429 and _quota_spent(exc))
        return not (400 <= exc.code < 500 and exc.code != 408)
    if isinstance(exc, urllib.error.URLError):
        return not (is_cert_verification_error(exc) or is_plaintext_http_tls_error(exc))
    if isinstance(exc, (FileNotFoundError, PermissionError)):
        return False
    if isinstance(exc, RedirectRefused):
        # The server's answer, and it will be the same one next time.
        return False
    if isinstance(exc, (InvalidRequest, InvalidBody)):
        return False
    return isinstance(exc, (OSError, ssl.SSLError, http.client.HTTPException))


def retry_http(
    operation,
    *,
    what: str,
    max_retries: int = 5,
    retry_delay: float = 5,
    retry_status: int | None = None,
    abort_event: "_Abort | None" = None,
) -> typing.Any:
    """Run *operation* (a zero-arg callable performing one HTTP request),
    retrying transient failures with a delay and a logged notice.

    This is the single retry policy shared by the plain URL downloader and the
    Docker/OCI registry transport, so both behave identically. A deterministic
    failure (see is_retryable_http_error) is re-raised immediately, without
    retrying or logging, so the caller can translate it into a meaningful
    message. The original exception is likewise re-raised once every attempt is
    spent. *what* is a short label for the retry log line.

    When *retry_status* is given, only that HTTP status is eligible for retry.

    When *abort_event* is given, an abort (Ctrl+C) is honoured between
    attempts and during the retry delay: a force-closed socket surfaces as a
    retryable OSError, and without this check the loop would sleep and then
    open a brand-new connection after the user already cancelled.

    The wait between attempts is *retry_delay*, or the Retry-After of a 429
    or 503 when that is longer. is_retryable_http_error has already refused
    one past MAX_RETRY_AFTER, and the wait is held to it anyway.
    """
    for attempt in range(max_retries):
        if abort_event is not None and abort_event.is_set():
            raise KeyboardInterrupt
        try:
            return operation()
        except KeyboardInterrupt:
            raise
        except NETWORK_ERRORS as exc:
            if abort_event is not None and abort_event.is_set():
                raise KeyboardInterrupt from exc
            if retry_status is not None and (not isinstance(exc, urllib.error.HTTPError) or exc.code != retry_status):
                raise
            if not is_retryable_http_error(exc) or attempt >= max_retries - 1:
                raise
            delay = retry_delay
            wait = None
            if isinstance(exc, urllib.error.HTTPError) and exc.code in _RETRY_LATER_CODES:
                wait = retry_after(exc)
            if wait is not None:
                delay = max(retry_delay, math.ceil(min(wait, MAX_RETRY_AFTER)))
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            failure = _download_failure(exc)
            log_info(f"{what}: attempt {attempt + 1}/{max_retries} failed ({failure}); retrying in {delay}s...")
            if abort_event is not None:
                _interruptible_sleep(delay, abort_event)
            else:
                time.sleep(delay)
    return None


_READ_CHUNK = 262144
_SOCKET_TIMEOUT = 30
_MAX_BODY_LENGTH = (1 << 63) - 1
_CONTENT_RANGE = re.compile(r"bytes ([0-9]+)-([0-9]+)/([0-9]+)", re.IGNORECASE)
_STRONG_ETAG = re.compile(r'"[!#-~\x80-\xff]*"')


class InvalidBody(http.client.HTTPException):
    """An HTTP response with unsupported or contradictory body framing."""


def _ua_headers() -> dict[str, str]:
    return {"User-Agent": f"{PROGRAM_NAME}/{PROGRAM_VERSION}"}


@dataclass
class _SegmentAbort:
    local: threading.Event
    parent: _Abort | None

    def is_set(self) -> bool:
        return self.local.is_set() or (self.parent is not None and self.parent.is_set())


@dataclass(frozen=True)
class _ProbeResult:
    content_length: int
    final_url: str
    range_ok: bool
    etag: str | None = None


@dataclass
class _Segment:
    start: int
    end: int
    received: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @property
    def remaining(self) -> int:
        with self.lock:
            return self.end - self.start + 1 - self.received

    def split(self) -> "_Segment | None":
        with self.lock:
            remaining = self.end - self.start + 1 - self.received
            if remaining < 2 * MIN_SEGMENT_BYTES:
                return None
            start = self.end - remaining // 2 + 1
            other = _Segment(start, self.end)
            self.end = start - 1
            return other


class _SegmentCompleteError(Exception):
    """A worker reached a boundary shortened by another worker."""


class _RangeNotSupportedError(Exception):
    """The server did not honor the requested range or representation."""


class _FallbackToSingleError(Exception):
    """A ranged transfer could not be completed."""


def _header_length(value: str) -> int:
    try:
        if not value.isascii() or not value.isdecimal():
            raise ValueError
        length = int(value)
        if length <= _MAX_BODY_LENGTH:
            return length
    except ValueError:
        pass
    raise InvalidBody("invalid Content-Length.")


def _body_length(resp) -> int | None:
    get_all = getattr(resp.headers, "get_all", None)
    lengths = get_all("Content-Length", []) if get_all is not None else []
    encodings = get_all("Transfer-Encoding", []) if get_all is not None else []
    length = resp.headers.get("Content-Length", None)
    transfer = resp.headers.get("Transfer-Encoding", None)
    if len(lengths) > 1 or len(encodings) > 1 or (
        transfer is not None and (length is not None or transfer.strip().lower() != "chunked")
    ):
        raise InvalidBody("ambiguous HTTP body length.")
    return _header_length(length.strip()) if length is not None else None


def _strong_etag(resp) -> str | None:
    value = _single_header(resp, "ETag").strip()
    return value if _STRONG_ETAG.fullmatch(value) else None


def _content_range(resp) -> tuple[int, int, int] | None:
    match = _CONTENT_RANGE.fullmatch(_single_header(resp, "Content-Range").strip())
    if match is None:
        return None
    try:
        first, last, total = (_header_length(value) for value in match.groups())
    except InvalidBody:
        return None
    return (first, last, total) if first <= last < total else None


def _range_probe(url: str, headers: dict[str, str], open_fn) -> _ProbeResult | None:
    request = new_request(url, headers={**headers, "Range": "bytes=0-0", "Accept-Encoding": "identity"})
    with open_fn(request) as resp:
        if resp.status != 206:
            return _ProbeResult(declared_length(resp), resp.url, False)
        interval = _content_range(resp)
        if interval is None or interval[:2] != (0, 0) or not _identity_encoding(resp):
            return None
        if _body_length(resp) not in (None, 1) or len(resp.read(2)) != 1:
            return None
        return _ProbeResult(interval[2], resp.url, True, _strong_etag(resp))


def _probe_url(
    url: str,
    headers: dict[str, str],
    open_fn: Callable[..., contextlib.AbstractContextManager[HTTPResponse]] | None = None,
) -> _ProbeResult | None:
    """Use a one-byte GET to discover the size, range support and validator."""
    if open_fn is None:
        open_fn = functools.partial(urllib.request.urlopen, timeout=_SOCKET_TIMEOUT)
    try:
        return _range_probe(url, headers, open_fn)
    except (RedirectRefused, InvalidRequest):
        raise
    except NETWORK_ERRORS as exc:
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        return None


def _probe_server(url: str, headers: dict[str, str], insecure: bool = False) -> _ProbeResult | None:
    return _probe_url(url, headers, functools.partial(http_opener(insecure=insecure).open, timeout=_SOCKET_TIMEOUT))


def _compute_segments(total: int, connections: int) -> list[_Segment]:
    count = min(connections, max(1, total // MIN_SEGMENT_BYTES))
    width = total // count
    return [_Segment(i * width, (i + 1) * width - 1 if i + 1 < count else total - 1) for i in range(count)]


def _interruptible_sleep(seconds: float, abort_event: _Abort) -> None:
    end = time.monotonic() + seconds
    while (remaining := end - time.monotonic()) > 0:
        _check_abort(abort_event)
        time.sleep(min(remaining, 0.1))
    _check_abort(abort_event)


def _check_abort(abort_event: _Abort | None) -> None:
    if abort_event is not None and abort_event.is_set():
        raise KeyboardInterrupt


def _response_socket(resp) -> socket.socket | None:
    """Find urllib's socket without taking the buffered reader's lock."""
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None)
    sock = getattr(raw, "_sock", None)
    return sock if isinstance(sock, socket.socket) else None


@dataclass
class _LiveResponses:
    """Track responses whose owning worker may be blocked in a read."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    responses: set = field(default_factory=set)

    def add(self, resp) -> None:
        with self.lock:
            self.responses.add(resp)

    def discard(self, resp) -> None:
        with self.lock:
            self.responses.discard(resp)

    @contextlib.contextmanager
    def track(self, resp):
        self.add(resp)
        try:
            yield resp
        finally:
            self.discard(resp)

    def close_all(self) -> None:
        with self.lock:
            responses = tuple(self.responses)
            self.responses.clear()
        for resp in responses:
            sock = _response_socket(resp)
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.shutdown(socket.SHUT_RDWR)


def _identity_encoding(resp: HTTPResponse) -> bool:
    return _single_header(resp, "Content-Encoding", "identity").strip().lower() == "identity"


def _single_header(resp: HTTPResponse, name: str, default: str = "") -> str:
    get_all = getattr(resp.headers, "get_all", None)
    if get_all is not None and len(get_all(name, [])) > 1:
        return ""
    return resp.headers.get(name, default)


def _copy_body(
    resp,
    write: Callable[[bytes], object],
    length: int | None,
    *,
    bucket: TokenBucket | None,
    abort_event: _Abort | None,
) -> int:
    received = 0
    chunk_size = _READ_CHUNK if bucket is None else min(_READ_CHUNK, max(1, bucket.rate))
    read = resp.read1 if isinstance(resp, HTTPResponse) else resp.read
    while True:
        _check_abort(abort_event)
        limit = chunk_size if length is None else min(chunk_size, length - received + 1)
        chunk = read(limit)
        _check_abort(abort_event)
        if not chunk:
            break
        received += len(chunk)
        if length is not None and received > length:
            raise InvalidBody("the response exceeded its expected length.")
        if bucket is not None:
            bucket.consume(len(chunk), abort_event=abort_event)
        write(chunk)
    if length is not None:
        require_complete_body(received, length)
    return received


def _download_segment(
    segment: _Segment,
    scratch: typing.BinaryIO,
    probe: _ProbeResult,
    headers: dict[str, str],
    opener_factory: Callable[[], urllib.request.OpenerDirector],
    abort_event: _Abort,
    live: _LiveResponses,
    parent_live: _LiveResponses | None,
    bucket: TokenBucket | None,
    max_retries: int,
    retry_delay: float,
    progress: Callable[[int], None],
) -> None:
    opener = opener_factory()

    def attempt() -> None:
        with segment.lock:
            start = segment.start + segment.received
            end = segment.end
        if start > end:
            return
        request = new_request(probe.final_url, headers={**headers, "Range": f"bytes={start}-{end}"})
        try:
            response = opener.open(request, timeout=_SOCKET_TIMEOUT)
        except urllib.error.HTTPError as exc:
            if exc.code == 416:
                exc.close()
                raise _RangeNotSupportedError from exc
            raise
        with response, live.track(response), (
            parent_live.track(response) if parent_live is not None else contextlib.nullcontext()
        ):
            _check_abort(abort_event)
            if (
                response.status != 206
                or _content_range(response) != (start, end, probe.content_length)
                or not _identity_encoding(response)
                or (probe.etag is not None and (response.url != probe.final_url or _strong_etag(response) != probe.etag))
            ):
                raise _RangeNotSupportedError
            length = end - start + 1
            try:
                if _body_length(response) not in (None, length):
                    raise InvalidBody("range length disagrees with Content-Length.")
                def write(chunk: bytes) -> None:
                    with segment.lock:
                        chunk = chunk[:segment.end - segment.start + 1 - segment.received]
                        scratch.write(chunk)
                        segment.received += len(chunk)
                        complete = segment.end < end and segment.received == segment.end - segment.start + 1
                    progress(len(chunk))
                    if complete:
                        raise _SegmentCompleteError
                _copy_body(response, write, length, bucket=bucket, abort_event=abort_event)
            except _SegmentCompleteError:
                return
            except InvalidBody as exc:
                raise _RangeNotSupportedError from exc
            except NETWORK_ERRORS:
                with segment.lock:
                    complete = segment.received == end - segment.start + 1
                    if complete:
                        scratch.seek(start - segment.start)
                        scratch.truncate()
                        segment.received = scratch.tell()
                if complete:
                    progress(-length)
                raise

    retry_http(
        attempt, what="Downloading range", max_retries=max_retries + 1,
        retry_delay=retry_delay, abort_event=abort_event,
    )


def _download_ranges(
    probe: _ProbeResult,
    connections: int,
    headers: dict[str, str],
    write: Callable[[bytes], object],
    *,
    opener_factory: Callable[[], urllib.request.OpenerDirector],
    bucket: TokenBucket | None,
    max_retries: int,
    retry_delay: float,
    progress: AggregateByteProgress,
    abort_event: _Abort | None = None,
    live_responses: _LiveResponses | None = None,
    scratch_dir: str | None = None,
) -> None:
    segments = _compute_segments(probe.content_length, connections)
    if len(segments) < 2:
        raise _FallbackToSingleError
    headers = {**headers, "Accept-Encoding": "identity"}
    if probe.etag is not None:
        headers["If-Range"] = probe.etag
    abort = _SegmentAbort(threading.Event(), abort_event)
    live = _LiveResponses()

    def fetch(segment: _Segment, scratch: typing.BinaryIO) -> None:
        _download_segment(
            segment, scratch, probe, headers, opener_factory, abort, live, live_responses,
            bucket, max_retries, retry_delay, progress.add,
        )

    with contextlib.ExitStack() as stack:
        files: list[tuple[_Segment, typing.BinaryIO]] = []
        pool = ThreadPoolExecutor(max_workers=len(segments))
        try:
            def submit(segment: _Segment):
                scratch = stack.enter_context(tempfile.TemporaryFile(dir=scratch_dir))
                files.append((segment, scratch))
                return pool.submit(fetch, segment, scratch)

            futures = {submit(segment): segment for segment in segments}
            while futures:
                done, _ = wait(futures, return_when=FIRST_COMPLETED)
                for future in done:
                    future.result()
                    del futures[future]
                for _ in done:
                    for donor in sorted(futures.values(), key=lambda segment: segment.remaining, reverse=True):
                        if (segment := donor.split()) is not None:
                            futures[submit(segment)] = segment
                            break
        except BaseException as exc:
            abort.local.set()
            live.close_all()
            pool.shutdown(wait=True, cancel_futures=True)
            progress.add(-sum(scratch.tell() for _, scratch in files))
            if isinstance(exc, _RangeNotSupportedError) or (
                isinstance(exc, NETWORK_ERRORS) and is_retryable_http_error(exc)
            ):
                if isinstance(exc, urllib.error.HTTPError):
                    exc.close()
                raise _FallbackToSingleError from exc
            raise
        else:
            pool.shutdown(wait=True)
        for _, scratch in sorted(files, key=lambda item: item[0].start):
            scratch.seek(0)
            while chunk := scratch.read(_READ_CHUNK):
                _check_abort(abort)
                write(chunk)


def _download_whole(
    req: urllib.request.Request,
    open_fn,
    write: Callable[[bytes], object],
    *,
    bucket: TokenBucket | None,
    abort_event: _Abort | None = None,
    live_responses: _LiveResponses | None = None,
    expected_size: int | None = None,
    on_length: Callable[[int | None], None] | None = None,
) -> int:
    _check_abort(abort_event)
    with open_fn(req, timeout=_SOCKET_TIMEOUT) as resp, (
        live_responses.track(resp) if live_responses is not None else contextlib.nullcontext()
    ):
        if resp.status != 200 or resp.headers.get("Content-Range", ""):
            raise InvalidBody("expected a complete HTTP response.")
        length = _body_length(resp)
        if expected_size is not None:
            if length is not None and length != expected_size:
                raise InvalidBody(f"Layer size mismatch: expected {expected_size} bytes.")
            length = expected_size
        if on_length is not None:
            on_length(length)
        return _copy_body(resp, write, length, bucket=bucket, abort_event=abort_event)


def _download_stream(
    url: str,
    out: typing.IO[bytes],
    connections: int,
    max_retries: int,
    retry_delay: float,
    *,
    insecure: bool,
    scratch_dir: str | None,
) -> None:
    from chroot_distro.constants import download_rate_limit

    rate = download_rate_limit()
    bucket = TokenBucket(rate) if rate > 0 else None
    headers = {**_ua_headers(), "Accept-Encoding": "identity"}
    if connections > 1:
        with loading_line("Connecting..."):
            probe = _probe_server(url, headers, insecure=insecure)
        if probe is not None and probe.range_ok and probe.etag is not None and (
            len(_compute_segments(probe.content_length, connections)) > 1
        ):
            progress = AggregateByteProgress(probe.content_length, label="download")
            try:
                _download_ranges(
                    probe, connections, headers, out.write,
                    opener_factory=functools.partial(http_opener, insecure=insecure),
                    bucket=bucket, max_retries=max_retries, retry_delay=retry_delay, progress=progress,
                    scratch_dir=scratch_dir,
                )
                return
            except _FallbackToSingleError:
                log_info("Falling back to a single connection.")
            finally:
                progress.clear()

    request = new_request(url, headers=headers)
    transport = http_opener(insecure=insecure)

    def attempt() -> None:
        progress: AggregateByteProgress | None = None
        out.seek(0)
        out.truncate()

        def set_length(length: int | None) -> None:
            nonlocal progress
            progress = AggregateByteProgress(length or 0, label="download")

        def write(chunk: bytes) -> None:
            out.write(chunk)
            if progress is not None:
                progress.add(len(chunk))

        try:
            _download_whole(request, transport.open, write, bucket=bucket, on_length=set_length)
        finally:
            if progress is not None:
                progress.clear()

    retry_http(attempt, what="Downloading file", max_retries=max_retries + 1, retry_delay=retry_delay)


def _download_failure(exc: BaseException | None) -> str:
    """Describe a download error without printing server or request text."""
    if isinstance(exc, urllib.error.HTTPError):
        return f"HTTP {exc.code}"
    if isinstance(exc, (InvalidRequest, http.client.InvalidURL)):
        return "archive URL is not a valid URL or HTTP request"
    if isinstance(exc, RedirectRefused):
        return "refused a redirect without a valid HTTP or HTTPS destination"
    if isinstance(exc, (IncompleteResponse, InvalidBody)):
        return str(exc)
    if isinstance(exc, urllib.error.URLError):
        exc = exc.reason if isinstance(exc.reason, OSError) else None
    if isinstance(exc, TimeoutError):
        return "connection timed out"
    if isinstance(exc, socket.gaierror):
        return "could not resolve the server name"
    if isinstance(exc, ssl.SSLError):
        return "TLS connection failed"
    if isinstance(exc, OSError) and exc.errno is not None:
        return os.strerror(exc.errno)
    if isinstance(exc, http.client.HTTPException):
        return "invalid or incomplete HTTP response"
    return "download failed"


def _download_error(url: str, exc: Exception, *, insecure: bool) -> RuntimeError:
    target = "archive URL"
    with contextlib.suppress(ValueError):
        source = urllib.parse.urlsplit(url)
        _ = source.port
        if source.scheme in _FOLLOWED_SCHEMES and source.hostname:
            authority = source.netloc.rsplit("@", 1)[-1]
            target = f"{source.scheme}://{quote_path(authority)}"

    if isinstance(exc, urllib.error.URLError):
        if not insecure and is_cert_verification_error(exc):
            return RuntimeError(certificate_error_msg(target))
        if is_plaintext_http_tls_error(exc):
            return RuntimeError(
                f"The HTTPS download from '{target}' received a plain HTTP response. "
                "If you trust this source, retry using the 'http://' scheme."
            )
    if isinstance(exc, RedirectRefused) and exc.plaintext:
        return RuntimeError(
            f"Cannot download from '{target}': refused a redirect from HTTPS to plain HTTP. "
            "If you trust this source and the network path to it, re-run with "
            "'--allow-insecure' to follow the redirect."
        )
    return RuntimeError(f"Cannot download from '{target}': {_download_failure(exc)}")


def download_file(
    url: str,
    dest: str | os.PathLike[str] | typing.BinaryIO,
    max_retries: int | None = None,
    retry_delay: float | None = None,
    insecure: bool = False,
    *,
    connections: int | None = None,
    scratch_dir: str | None = None,
) -> None:
    """Download to a seekable stream or atomically replace a destination path."""
    from chroot_distro.constants import download_max_retries, layer_download_workers

    workers = layer_download_workers() if connections is None else connections
    retries = download_max_retries() if max_retries is None else max(0, max_retries)
    delay = 1 if retry_delay is None else max(0, retry_delay)
    try:
        if isinstance(dest, (str, os.PathLike)):
            with atomic_write(os.fspath(dest), binary_mode=True) as out:
                _download_stream(url, out, workers, retries, delay, insecure=insecure, scratch_dir=scratch_dir)
        else:
            dest.seek(0)
            dest.truncate()
            _download_stream(url, dest, workers, retries, delay, insecure=insecure, scratch_dir=scratch_dir)
            dest.seek(0)
    except Exception as exc:
        error = _download_error(url, exc, insecure=insecure)
        if isinstance(exc, urllib.error.HTTPError):
            exc.close()
        raise error from exc


def sha256_file(path: str) -> str:
    """Compute and return the SHA-256 hex digest of *path*, with a progress bar."""
    h = hashlib.sha256()
    total = os.path.getsize(path)
    processed = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            processed += len(chunk)
            draw_bytes_bar(processed, total, noun="processed")
    clear_bar()
    return h.hexdigest()
