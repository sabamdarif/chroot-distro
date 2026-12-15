# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Resolve an image reference to one platform's manifest, then fill the rootfs.

`resolve_image` verifies metadata before a caller creates container state. Install
can refresh tags and pass the resolved metadata to `pull_image` without resolving
them again. Other pulls check the manifest cache for tagged references. Pinned
references fetch metadata and verify the requested digest. Both download
missing layers in parallel and apply layers in order into a rootfs the caller has
already validated. The whole platform selects a manifest from an index and addresses
the manifest cache.

The rootfs arrives as a *descriptor*, not a path. `install` walks
`containers/<name>/rootfs` with O_NOFOLLOW and hands the result straight down, so no
name between that check and the last tar member written is resolved a second time.

The Accept header asks for all four manifest types. Nested indexes can supply
platform fields inherited by their children. The chosen image must match the
requested Linux architecture, with an exact variant preferred over an omitted
one. The `Content-Type` header wins over
the body's own `mediaType` for deciding which shape arrived, kept as `_ct` on the
parsed dict, and the digest of the bytes that arrived is kept beside it as `_digest`,
which is what a build records as the base image it resolved to. Both are private keys
a caller strips before a manifest goes back to a registry (`push._strip_private_keys`).
A digest request verifies the SHA-256 of the response bytes before JSON parsing.
Selected child manifests and config blobs must also match their descriptor sizes.
All metadata must pass before the cache is updated.

Each missing digest gets one download, up to `layer_download_workers()` in
parallel. Every manifest position is applied in order, including repeated layers.
Spare connections go to layers with the largest ranges, leaving small blobs on
one connection.

Failures are translated where the HTTP status is known and left alone otherwise: 401
and 403 become the credential message, 404 becomes "does not exist", and a cache miss
that then fails to reach the network says how many layers were missing, so a user can
tell an offline problem from a wrong reference. A failed config fetch stops the pull.
"""

import hashlib
import json
import threading
import typing
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

from chroot_distro.arch import Platform
from chroot_distro.constants import download_rate_limit, layer_download_workers
from chroot_distro.helpers.docker.cache import (
    CachedBlobError,
    has_blob_file,
    layer_cache_path,
    load_manifest_cache,
    save_manifest_cache,
)
from chroot_distro.helpers.docker.layers import apply_layer, download_blob
from chroot_distro.helpers.docker.media import (
    DOCKER_MANIFEST_LIST_MEDIA,
    DOCKER_MANIFEST_MEDIA,
    OCI_INDEX_MEDIA,
    OCI_MANIFEST_MEDIA,
    manifest_layers,
    normalized_variant,
    read_descriptor,
)
from chroot_distro.helpers.docker.refs import parse_reference
from chroot_distro.helpers.docker.transport import (
    _ua,
    auth_denied_msg,
    auth_note,
    get_auth_token,
    insecure_for,
    opener,
    rate_limited_msg,
    registry_failure,
)
from chroot_distro.helpers.download import (
    MAX_METADATA_BYTES,
    NETWORK_ERRORS,
    _compute_segments,
    _LiveResponses,
    declared_length,
    new_request,
    require_complete_body,
    retry_http,
)
from chroot_distro.message import log_error, log_info, quote_path
from chroot_distro.progress import AggregateByteProgress, fmt_size
from chroot_distro.rate_limit import TokenBucket

_MANIFEST_LIST_TYPES = (DOCKER_MANIFEST_LIST_MEDIA, OCI_INDEX_MEDIA)
_INDEX_ENTRY_TYPES = (*_MANIFEST_LIST_TYPES, OCI_MANIFEST_MEDIA, DOCKER_MANIFEST_MEDIA)
_MAX_INDEX_DEPTH = 16
_MAX_INDEX_FETCHES = 128
_PLATFORM_FIELDS = ("os", "architecture", "variant")

_ACCEPT_HEADER = ", ".join(
    [
        OCI_INDEX_MEDIA,
        DOCKER_MANIFEST_LIST_MEDIA,
        OCI_MANIFEST_MEDIA,
        DOCKER_MANIFEST_MEDIA,
    ]
)


def _layer_short_id(digest: str) -> str:
    return digest.rsplit(":", maxsplit=1)[-1][:12]


def _download_layers_parallel(
    repo: str,
    layers: list[dict[str, typing.Any]],
    sizes: dict[str, int | None],
    auth: str,
    base: str,
    image_ref: str,
    insecure: bool = False,
) -> None:
    """Download uncached layers, using a thread pool when more than one is missing."""
    n_layers = len(layers)
    pending: list[tuple[int, str]] = []
    seen: set[str] = set()

    for i, layer in enumerate(layers):
        digest = layer["digest"]
        if digest in seen:
            continue
        seen.add(digest)
        short_id = _layer_short_id(digest)
        if has_blob_file(layer_cache_path(digest)):
            log_info(f"{short_id}: Layer {i + 1}/{n_layers} found in the cache.")
        else:
            pending.append((i, digest))

    if not pending:
        return

    parallel = len(pending) > 1
    total_bytes = sum(sizes[digest] or 0 for _, digest in pending) if parallel else 0
    aggregate = AggregateByteProgress(total_bytes, label="layers") if parallel else None
    abort_event = threading.Event()
    # Shared registry of in-flight HTTP responses. On SIGINT we force-close
    # every live socket so worker threads blocked in resp.read() unblock
    # immediately, rather than hanging until the socket timeout expires.
    live_responses = _LiveResponses()
    rate = download_rate_limit()
    bucket = TokenBucket(rate) if rate > 0 else None

    workers_limit = layer_download_workers()
    connections_per_layer = {digest: 1 for _, digest in pending}
    for _ in range(max(0, workers_limit - len(pending))):
        digest = max(connections_per_layer, key=lambda digest: (sizes[digest] or 0) / (connections_per_layer[digest] + 1))
        count = connections_per_layer[digest] + 1
        size = sizes[digest]
        if size is not None and len(_compute_segments(size, count)) < count:
            break
        connections_per_layer[digest] = count

    def _download_one(item: tuple[int, str]) -> None:
        i, digest = item
        short_id = _layer_short_id(digest)
        size = sizes[digest]
        size_str = f" ({fmt_size(size)})" if size else ""
        log_info(f"{short_id}: Downloading layer {i + 1}/{n_layers}{size_str}...")
        try:
            download_blob(
                repo,
                digest,
                auth,
                base=base,
                byte_progress=aggregate,
                abort_event=abort_event,
                live_responses=live_responses,
                connections=connections_per_layer[digest],
                insecure=insecure,
                expected_size=size,
                bucket=bucket,
            )
        except urllib.error.HTTPError as dl_err:
            if dl_err.code in (401, 403):
                raise RuntimeError(auth_denied_msg(image_ref, dl_err.code)) from dl_err
            if dl_err.code == 429:
                parsed = parse_reference(image_ref)
                ref = (parsed.registry, parsed.repo, parsed.manifest_ref)
                raise RuntimeError(rate_limited_msg(image_ref, ref, dl_err)) from dl_err
            raise RuntimeError(f"Could not download layer {i + 1}/{n_layers}: {registry_failure(dl_err)}") from dl_err
        except NETWORK_ERRORS as dl_err:
            failure = registry_failure(dl_err)
            raise RuntimeError(f"Network error downloading layer {i + 1}/{n_layers} ({short_id}): {failure}") from dl_err

    try:
        if len(pending) == 1:
            _download_one(pending[0])
            return

        workers = min(workers_limit, len(pending))
        log_info(f"Downloading {len(pending)} layer(s) with {workers} workers...")
        executor = ThreadPoolExecutor(max_workers=workers)
        try:
            futures = [executor.submit(_download_one, item) for item in pending]
            for future in as_completed(futures):
                future.result()
        except BaseException:
            abort_event.set()
            live_responses.close_all()
            executor.shutdown(wait=True, cancel_futures=True)
            raise
        else:
            executor.shutdown(wait=True)
    finally:
        if aggregate is not None:
            aggregate.clear()


def _fetch_metadata(
    req: urllib.request.Request,
    label: str,
    insecure: bool,
    *,
    expected_digest: str | None = None,
    expected_size: int | None = None,
) -> tuple[dict[str, typing.Any], str, str]:

    def _attempt():
        with opener(insecure).open(req) as resp:
            body = resp.read(MAX_METADATA_BYTES + 1)
            declared = declared_length(resp)
            content_type = resp.headers.get("Content-Type", "")
        if len(body) > MAX_METADATA_BYTES:
            raise RuntimeError(f"{label} is larger than {MAX_METADATA_BYTES} bytes.")
        require_complete_body(len(body), declared, label)
        return body, content_type

    body, content_type = typing.cast(tuple[bytes, str], retry_http(_attempt, what=f"Fetching {label}"))
    digest = "sha256:" + hashlib.sha256(body).hexdigest()
    if expected_size is not None and len(body) != expected_size:
        raise RuntimeError(f"{label} size mismatch (expected {expected_size}, got {len(body)} bytes).")
    if expected_digest is not None and digest != expected_digest:
        raise RuntimeError(f"{label} digest mismatch (expected {expected_digest}).")
    try:
        data = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise RuntimeError(f"{label} is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"{label} must be a JSON object.")
    return data, content_type, digest


def _get_manifest(
    repo: str, ref: str, auth: str, base: str, insecure: bool = False, *, expected_size: int | None = None
) -> dict[str, typing.Any]:
    url = f"{base}/v2/{repo}/manifests/{ref}"
    headers = {**_ua(), "Accept": _ACCEPT_HEADER}
    if auth:
        headers["Authorization"] = auth
    req = new_request(url, headers=headers)
    label = "Child manifest" if expected_size is not None else "Manifest"
    data, content_type, digest = _fetch_metadata(
        req, label, insecure,
        expected_digest=ref if ref.startswith("sha256:") else None, expected_size=expected_size,
    )
    media_type = content_type.split(";")[0].strip() or data.get("mediaType", "")
    if not isinstance(media_type, str):
        raise RuntimeError(f"{label} mediaType must be a string.")
    data["_ct"] = media_type
    data["_digest"] = digest
    return data


def _index_entries(entries: object) -> list[dict[str, typing.Any]]:
    if not isinstance(entries, list):
        raise RuntimeError("Manifest index field 'manifests' must be a list.")
    for entry in entries:
        if not isinstance(entry, dict):
            raise RuntimeError("Manifest index entries must be objects.")
    return entries


def _platform_fields(data: object, label: str) -> dict[str, str]:
    if not isinstance(data, dict):
        raise RuntimeError(f"{label} must be an object with string fields.")
    for key in _PLATFORM_FIELDS:
        if key in data and not isinstance(data[key], str):
            raise RuntimeError(f"{label} must be an object with string fields (invalid {key}).")
    return {key: data[key] for key in _PLATFORM_FIELDS if data.get(key)}


def _merge_platform(
    inherited: dict[str, str], declared: dict[str, str], platform: Platform, label: str
) -> dict[str, str]:
    fields = inherited | declared
    arch = fields.get("architecture", platform.architecture)
    for key in inherited.keys() & declared.keys():
        old, new = inherited[key], declared[key]
        if key == "variant":
            old, new = normalized_variant(arch, old), normalized_variant(arch, new)
        if old != new:
            raise RuntimeError(f"{label} disagrees with its index platform on {key}.")
    return fields


def _matches_platform(fields: dict[str, str], platform: Platform) -> bool:
    variant = fields.get("variant")
    return (
        fields.get("os", platform.os) == platform.os
        and fields.get("architecture", platform.architecture) == platform.architecture
        and (variant is None or normalized_variant(platform.architecture, variant) == platform.variant)
    )


def _is_index(manifest: dict[str, typing.Any]) -> bool:
    return manifest["_ct"] in _MANIFEST_LIST_TYPES or "manifests" in manifest


class _Image(typing.NamedTuple):
    manifest: dict[str, typing.Any]
    config: dict[str, typing.Any]
    layers: list[dict[str, typing.Any]]
    sizes: dict[str, int | None]


ResolvedImage = tuple[_Image, str, str | None]


def resolve_image(
    image_ref: str, platform: Platform, insecure: bool = False, *, refresh: bool = False,
) -> ResolvedImage:
    """Resolve metadata only, refreshing registry tags when requested.

    Locally built manifests have no registry response digest and stay local.
    """
    parsed = parse_reference(image_ref)
    manifest = None
    if not parsed.digest:
        manifest, _, config = load_manifest_cache(image_ref, platform)
        if manifest is not None and (not refresh or "_digest" not in manifest):
            layers, sizes = manifest_layers(manifest, size_optional=True)
            return _Image(manifest, config, layers, sizes), "", None
    insecure = insecure_for(parsed.registry, insecure)
    try:
        image, auth, base = _resolve_image(image_ref, platform, insecure=insecure)
    except NETWORK_ERRORS as exc:
        if isinstance(exc, urllib.error.HTTPError):
            if exc.code in (401, 403):
                raise RuntimeError(auth_denied_msg(image_ref, exc.code)) from exc
            if exc.code == 429:
                ref = (parsed.registry, parsed.repo, parsed.manifest_ref)
                raise RuntimeError(rate_limited_msg(image_ref, ref, exc)) from exc
            if exc.code == 404:
                raise RuntimeError(f"Image not found: '{image_ref}' does not exist on the registry.") from exc
        if not parsed.digest and manifest is None:
            log_error(f"No cached manifest found for '{image_ref}' ({platform}).")
        raise RuntimeError(f"Network error: {registry_failure(exc)}") from exc
    save_manifest_cache(image_ref, platform, image.manifest, parsed.repo, image.config)
    return image, auth, base


def _resolve_image(image_ref: str, platform: Platform, insecure: bool = False) -> tuple[_Image, str, str]:
    """Resolve and verify the selected manifest and config."""
    parsed = parse_reference(image_ref)
    registry, repo, selector = parsed.registry, parsed.repo, parsed.manifest_ref

    log_info(f"Authenticating with registry{auth_note()}...")
    auth, base = get_auth_token(repo, registry, insecure=insecure)

    def _read_image(manifest: dict[str, typing.Any]) -> _Image:
        layers, sizes = manifest_layers(manifest, size_optional=True)
        try:
            config = _fetch_config_blob(repo, manifest.get("config"), auth, base, insecure=insecure)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                raise RuntimeError(auth_denied_msg(image_ref, exc.code)) from exc
            if exc.code == 429:
                ref = (registry, repo, selector)
                raise RuntimeError(rate_limited_msg(image_ref, ref, exc)) from exc
            raise RuntimeError(f"Could not fetch image config for '{image_ref}': {registry_failure(exc)}") from exc
        except NETWORK_ERRORS as exc:
            raise RuntimeError(f"Could not fetch image config for '{image_ref}': {registry_failure(exc)}") from exc
        return _Image(manifest, config, layers, sizes)

    log_info(f"Fetching manifest for '{image_ref}'...")
    manifest = _get_manifest(repo, selector, auth, base, insecure=insecure)
    if manifest.get("artifactType"):
        raise RuntimeError(f"'{image_ref}' is an artifact rather than an image.")
    if not _is_index(manifest):
        image = _read_image(manifest)
        if not _matches_platform(_platform_fields(image.config, "Image config"), platform):
            raise RuntimeError(f"Image config does not match the requested platform '{platform}'.")
        return image, auth, base

    seen: set[tuple[str, int, tuple[tuple[str, str], ...]]] = set()
    available: dict[str, None] = {}

    def _candidates(
        index: dict[str, typing.Any], inherited: dict[str, str], depth: int
    ) -> typing.Iterator[tuple[_Image, dict[str, str]]]:
        if depth >= _MAX_INDEX_DEPTH:
            raise RuntimeError("Registry image index nesting is too deep.")
        candidates = []
        for entry in _index_entries(index.get("manifests")):
            media = entry.get("mediaType")
            if entry.get("artifactType") or (media is not None and media not in _INDEX_ENTRY_TYPES):
                continue
            declared = _platform_fields(entry.get("platform", {}), "Manifest index platform")
            fields = _merge_platform(inherited, declared, platform, "Nested descriptor")
            arch, variant = fields.get("architecture"), fields.get("variant")
            if arch and fields.get("os", "linux") == "linux" and len(available) < 20:
                available.setdefault(f"{arch}/{variant}" if variant else arch, None)
            if _matches_platform(fields, platform):
                candidates.append((entry, fields, media))
        if platform.variant:
            candidates.sort(key=lambda candidate: "variant" not in candidate[1])

        for entry, fields, media in candidates:
            digest, size = read_descriptor(entry, "Child manifest", max_size=MAX_METADATA_BYTES)
            assert size is not None
            key = (digest, size, tuple(sorted(fields.items())))
            if key in seen:
                continue
            if len(seen) >= _MAX_INDEX_FETCHES:
                raise RuntimeError("Registry image index contains too many candidate manifests.")
            seen.add(key)
            log_info(f"Fetching {platform} manifest...")
            child = _get_manifest(repo, digest, auth, base, insecure=insecure, expected_size=size)
            if child.get("artifactType"):
                continue
            if _is_index(child) or media in _MANIFEST_LIST_TYPES:
                yield from _candidates(child, fields, depth + 1)
                continue
            image = _read_image(child)
            config_fields = _platform_fields(image.config, "Image config")
            resolved = _merge_platform(fields, config_fields, platform, "Image config")
            if resolved.get("architecture") and _matches_platform(resolved, platform):
                yield image, resolved

    fallback = None
    for image, fields in _candidates(manifest, {}, 0):
        if not platform.variant or fields.get("variant"):
            return image, auth, base
        if fallback is None:
            fallback = image
    if fallback is not None:
        return fallback, auth, base
    platforms = ", ".join(quote_path(item) for item in available) or "none"
    raise RuntimeError(
        f"No image found for '{platform}' in '{image_ref}'. Available Linux platforms: {platforms}"
    )


def _fetch_config_blob(
    repo: str, descriptor: object, auth: str, base: str, insecure: bool = False
) -> dict[str, typing.Any]:
    """Fetch and verify the config named by an image manifest."""
    digest, size = read_descriptor(descriptor, "Image config", max_size=MAX_METADATA_BYTES)
    assert size is not None
    headers = _ua()
    if auth:
        headers["Authorization"] = auth
    req = new_request(f"{base}/v2/{repo}/blobs/{digest}", headers=headers)
    config, _, _ = _fetch_metadata(req, "Image config", insecure, expected_digest=digest, expected_size=size)
    if config.get("config") is not None and not isinstance(config["config"], dict):
        raise RuntimeError("Image config field 'config' must be an object or null.")
    return config


def pull_image(
    image_ref: str,
    rootfs_fd: int,
    platform: Platform,
    insecure: bool = False,
    *,
    before_apply: typing.Callable[[], None] | None = None,
    resolved: ResolvedImage | None = None,
) -> dict[str, typing.Any]:
    """Pull an OCI/Docker image and extract all layers into the *rootfs_fd* tree.

    The rootfs is a **descriptor**, not a path: `install` validates
    containers/<name>/rootfs with an O_NOFOLLOW walk and hands the result
    straight down, so nothing between that check and the last member written
    resolves the name a second time.

    *platform* is the whole platform, not an architecture: it picks the manifest
    out of an index and it addresses the manifest cache, so an `arm` variant is a
    cache entry of its own rather than one shared with every other `arm`.

    The parsed manifest cache cannot prove which bytes supplied it, so a digest
    reference always fetches metadata. *before_apply* runs after metadata and
    missing layers are fetched, including for images with no layers. *resolved*
    reuses a caller's validated metadata without another mutable tag lookup.
    """
    parsed = parse_reference(image_ref)
    registry, repo = parsed.registry, parsed.repo
    ref = (registry, repo, parsed.manifest_ref)
    image, auth, base = resolved if resolved is not None else resolve_image(image_ref, platform, insecure=insecure)
    manifest, image_config, layers, sizes = image
    # Docker Hub is verified HTTPS whatever --allow-insecure says; decided
    # here, once, so no request below can use the insecure opener for it.
    insecure = insecure_for(registry, insecure)

    def authenticate_cached(missing: int) -> tuple[str, str]:
        try:
            log_info(f"Authenticating with registry{auth_note()}...")
            return get_auth_token(repo, registry, insecure=insecure)
        except NETWORK_ERRORS as net_err:
            if isinstance(net_err, urllib.error.HTTPError):
                if net_err.code in (401, 403):
                    raise RuntimeError(auth_denied_msg(image_ref, net_err.code)) from net_err
                if net_err.code == 429:
                    raise RuntimeError(rate_limited_msg(image_ref, ref, net_err)) from net_err
                if net_err.code == 404:
                    raise RuntimeError(
                        f"Image not found: '{image_ref}' does not exist on the registry."
                    ) from net_err
            log_error(f"{missing} of {len(sizes)} cached layer blob(s) for '{image_ref}' ({platform}) need a download.")
            raise RuntimeError(f"Network error: {registry_failure(net_err)}") from net_err

    if base is None:
        missing = sum(not has_blob_file(layer_cache_path(digest)) for digest in sizes)
        if missing:
            log_info(f"Downloading {missing} missing layer(s) for '{image_ref}' ({platform})...")
            auth, base = authenticate_cached(missing)

    n_layers = len(layers)
    if base is not None:
        _download_layers_parallel(repo, layers, sizes, auth, base, image_ref, insecure=insecure)
    if before_apply is not None:
        before_apply()

    for i, layer in enumerate(layers):
        digest = layer["digest"]
        short_id = _layer_short_id(digest)
        layer_path = layer_cache_path(digest)
        log_info(f"{short_id}: Applying layer {i + 1}/{n_layers}...")
        try:
            apply_layer(layer_path, rootfs_fd, digest=digest, size=sizes[digest])
        except CachedBlobError:
            log_info(f"{short_id}: Replacing an unavailable or invalid cached layer.")
            if base is None:
                auth, base = authenticate_cached(1)
            try:
                download_blob(
                    repo, digest, auth, base=base,
                    connections=layer_download_workers(), insecure=insecure, expected_size=sizes[digest],
                )
            except NETWORK_ERRORS as exc:
                raise RuntimeError(f"Could not recover layer {short_id}: {registry_failure(exc)}") from exc
            apply_layer(layer_path, rootfs_fd, digest=digest, size=sizes[digest])

    if base is None:
        log_info(f"Image '{image_ref}' ({platform}) is cached.")

    return {
        "manifest": manifest,
        "image_config": image_config,
    }
