# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro diff`: what a container's rootfs holds that its image did not.

The image side is reconstructed from a baseline recorded under the container
directory, which `clear-cache` does not touch, so a diff keeps working after the
layer tars are gone. The blobs are only read when no valid baseline exists yet,
and a container whose layers *and* baseline are both missing is told so rather
than shown a diff against nothing.

`_EXCLUDED_TOP` drops the top-level directories that are mounts at login time and
never image content, so the output is the user's own changes, as `docker diff`
reads. A shared container lock pins the installed image while the command runs. The CLI
also takes the cache activity lock before it starts.

Every failure raises a `ChrootDistroError` rather than exiting here, so `cli.main`
turns it into both the stderr line and, under `--json`, the error document.
Human output escapes paths from the guest. JSON preserves the original paths.
"""

import contextlib
import os

from chroot_distro import dirfd
from chroot_distro.exceptions import ChrootDistroError, ContainerNotFoundError
from chroot_distro.helpers.docker import layer_cache_path
from chroot_distro.helpers.docker.cache import CachedBlobError, _read_manifest_record
from chroot_distro.helpers.docker.media import manifest_layers
from chroot_distro.helpers.layer_diff import (
    cached_baseline_from_layers,
    diff_against_baseline,
    snapshot,
)
from chroot_distro.locking import ContainerLock
from chroot_distro.message import C, emit_json, msg, quote_path
from chroot_distro.names import require_valid_name
from chroot_distro.paths import container_is_installed, container_manifest, container_rootfs, open_container_dir
from chroot_distro.progress import loading_line

# Top-level directories that are bind/pseudo mounts at login time and never
# part of the image's own filesystem; excluding them keeps `diff` focused on
# real user changes (matches the spirit of `docker diff`).
_EXCLUDED_TOP = frozenset({"dev", "proc", "sys", "run", "tmp"})


def _is_excluded(rel: str) -> bool:
    top = rel.split("/", 1)[0]
    return top in _EXCLUDED_TOP


def _load_layer_digests(directory: int, name: str) -> tuple[list[str], dict[str, int | None]]:
    data = _read_manifest_record(directory, name)
    if not isinstance(data, dict) or "manifest" not in data:
        raise ValueError("Invalid image manifest record.")
    if data["manifest"] == {}:
        return [], {}
    layers, sizes = manifest_layers(data["manifest"], size_optional=True)
    return [layer["digest"] for layer in layers], sizes


def _json_paths(paths: list[str]) -> list[str]:
    """Absolute, sorted, exclusion-free paths, matching what the human rows show."""
    return [f"/{p}" for p in sorted(paths) if not _is_excluded(p)]


def command_diff(args) -> None:
    """Show files/directories changed in a container relative to its image."""
    container_name = args.container_name
    require_valid_name(container_name)

    rootfs = container_rootfs(container_name)
    manifest_path = container_manifest(container_name)

    with ContainerLock(container_name, exclusive=False, command="diff"), contextlib.ExitStack() as pins:
        if not container_is_installed(container_name):
            raise ContainerNotFoundError(f"container '{container_name}' is not installed.")
        try:
            directory = open_container_dir(container_name)
            pins.callback(os.close, directory)
            rootfs_fd = dirfd.opendir_at(directory, os.path.basename(rootfs))
            pins.callback(os.close, rootfs_fd)
            digests, sizes = _load_layer_digests(directory, os.path.basename(manifest_path))
        except FileNotFoundError as exc:
            raise ChrootDistroError(
                f"container '{container_name}' has no image manifest. "
                "Diff is available for containers installed from an OCI/Docker image."
            ) from exc
        except (OSError, ValueError, RuntimeError, RecursionError) as exc:
            raise ChrootDistroError(f"failed to read manifest for '{container_name}': {exc}") from exc

        if not digests:
            raise ChrootDistroError(f"container '{container_name}' manifest lists no image layers.")

        try:
            with loading_line("Reconstructing image baseline..."):
                baseline = cached_baseline_from_layers(
                    [layer_cache_path(digest) for digest in digests], digests, "diff_baseline.json",
                    directory=directory, sizes=sizes,
                )
        except CachedBlobError as exc:
            raise ChrootDistroError(
                f"cannot diff '{container_name}': {exc} The original image layers are needed "
                "to reconstruct its baseline. Restore the original layers or reinstall to rebuild the cache."
            ) from exc
        except (OSError, RuntimeError) as exc:
            raise ChrootDistroError(f"cannot reconstruct the image baseline for '{container_name}': {exc}") from exc
        with loading_line("Scanning container filesystem..."):
            live = snapshot(rootfs, rootfs_fd=rootfs_fd)

    added, modified, deleted = diff_against_baseline(baseline, live)

    if getattr(args, "json", False):
        emit_json(
            "diff",
            {
                "container": container_name,
                "added": _json_paths(added),
                "modified": _json_paths(modified),
                "deleted": _json_paths(deleted),
            },
        )
        return

    rows: list[tuple[str, str, str]] = []
    for path in modified:
        if not _is_excluded(path):
            rows.append(("C", C["YELLOW"], path))
    for path in added:
        if not _is_excluded(path):
            rows.append(("A", C["GREEN"], path))
    for path in deleted:
        if not _is_excluded(path):
            rows.append(("D", C["RED"], path))

    if not rows:
        msg()
        msg(f"{C['CYAN']}No changes in container '{container_name}'.{C['RST']}")
        msg()
        return

    rows.sort(key=lambda r: r[2])
    for marker, color, path in rows:
        msg(f"{color}{marker} /{quote_path(path)}{C['RST']}")


__all__ = ("command_diff",)
