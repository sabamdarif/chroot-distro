# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro diff`: what a container's rootfs holds that its image did not.

The first comparison reconstructs the image from verified layers. The baseline
is recorded under the container directory for reuse after `clear-cache`.

The shared container lock protects installed metadata while the CLI cache
activity lock protects the blobs. The live walk skips pseudo-filesystem paths
and mounts visible in the caller's mount namespace. The same exclusions apply
to the cached image for this comparison only.

Expected failures reach the CLI's human and JSON error paths. Human output
escapes guest paths and JSON preserves them.
"""

import contextlib
import os

from chroot_distro.exceptions import ChrootDistroError, ContainerNotFoundError, MountError
from chroot_distro.helpers.diff_snapshot import excluded_path, snapshot_live
from chroot_distro.helpers.docker import layer_cache_path
from chroot_distro.helpers.docker.cache import CachedBlobError, _read_manifest_record
from chroot_distro.helpers.docker.media import manifest_layers
from chroot_distro.helpers.layer_diff import (
    cached_baseline_from_layers,
    diff_snapshots,
)
from chroot_distro.locking import ContainerLock
from chroot_distro.message import C, emit_json, msg, quote_path
from chroot_distro.names import require_valid_name
from chroot_distro.paths import _container_state_at, container_manifest, container_rootfs, open_container_dir
from chroot_distro.progress import loading_line


def _load_layer_digests(directory: int, name: str) -> tuple[list[str], dict[str, int | None]] | None:
    data = _read_manifest_record(directory, name)
    if not isinstance(data, dict) or "manifest" not in data:
        raise ValueError("Invalid image manifest record.")
    if data["manifest"] == {}:
        return None
    layers, sizes = manifest_layers(data["manifest"], size_optional=True)
    return [layer["digest"] for layer in layers], sizes


def _json_paths(paths: list[str]) -> list[str]:
    return [f"/{path}" for path in paths]


def command_diff(args) -> None:
    """Show files/directories changed in a container relative to its image."""
    container_name = args.container_name
    require_valid_name(container_name)

    rootfs = container_rootfs(container_name)
    manifest_path = container_manifest(container_name)

    with ContainerLock(container_name, exclusive=False, command="diff"), contextlib.ExitStack() as pins:
        missing = ContainerNotFoundError(f"container '{container_name}' is not installed.")
        try:
            directory = open_container_dir(container_name)
            pins.callback(os.close, directory)
            if _container_state_at(directory, container_name) != "installed":
                raise missing
        except FileNotFoundError:
            raise missing from None
        except OSError as exc:
            raise ChrootDistroError(f"cannot open container '{container_name}': {exc}") from exc

        try:
            image_layers = _load_layer_digests(directory, os.path.basename(manifest_path))
        except FileNotFoundError:
            image_layers = None
        except (OSError, ValueError, RuntimeError) as exc:
            raise ChrootDistroError(f"failed to read manifest for '{container_name}': {exc}") from exc
        if image_layers is None:
            raise ChrootDistroError(
                f"container '{container_name}' has no image manifest. "
                "Diff is available for containers installed from an OCI/Docker image."
            )
        digests, sizes = image_layers

        try:
            baseline = cached_baseline_from_layers(
                [layer_cache_path(digest) for digest in digests], digests, "diff_baseline.json",
                directory=directory, sizes=sizes,
            )
        except CachedBlobError as exc:
            raise ChrootDistroError(
                f"cannot diff '{container_name}': {exc} The original image layers are needed "
                "to reconstruct its baseline. Restore the original layers or reinstall to rebuild the cache."
            ) from exc
        except (OSError, RuntimeError, MountError) as exc:
            raise ChrootDistroError(f"cannot reconstruct the image baseline for '{container_name}': {exc}") from exc
        try:
            with loading_line("Scanning container filesystem..."):
                live, mounts = snapshot_live(directory, os.path.basename(rootfs))
        except (OSError, ValueError, MountError) as exc:
            raise ChrootDistroError(f"cannot scan container '{container_name}': {exc}") from exc

    visible_baseline = {path: value for path, value in baseline.items() if not excluded_path(path, mounts)}
    added, modified, deleted = diff_snapshots(visible_baseline, live)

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

    rows = [("C", C["YELLOW"], path) for path in modified]
    rows.extend(("A", C["GREEN"], path) for path in added)
    rows.extend(("D", C["RED"], path) for path in deleted)

    if not rows:
        msg()
        msg(f"{C['CYAN']}No changes in container '{container_name}'.{C['RST']}")
        msg()
        return

    rows.sort(key=lambda r: r[2])
    for marker, color, path in rows:
        msg(f"{color}{marker} /{quote_path(path)}{C['RST']}")


__all__ = ("command_diff",)
