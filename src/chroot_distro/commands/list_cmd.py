# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""`chroot-distro list`: what is installed, how big it is, whether it is in use.

`list` runs unelevated on Termux. It probes visible locks and reads advisory
holder details without creating state.

Any entry at `.install-incomplete` makes a directory unavailable for execution.
It is listed separately even if no rootfs was created. Invalid container names
and storage that fails the guarded walk are excluded.

Rootfs sizes are apparent sizes on the root filesystem's device. An unreadable
manifest yields an error for that container.

`_read_manifest_info` opens the manifest once and both the table row and the
`--json` document read that one record, so the SOURCE column and the JSON `source`
field cannot drift. Older manifests may store a download URL as their image
reference. Both outputs describe those as URL archives. `--json` carries the
detail `-v` prints. The human output escapes controls in names and metadata
at display time.
With `CD_JSON=1`, quiet mode puts the names in a JSON document.
"""

import errno
import os
import typing
from dataclasses import dataclass

from chroot_distro import dirfd
from chroot_distro.commands.login.env import image_config_from_manifest, manifest_arch, manifest_has_command
from chroot_distro.constants import PROGRAM_NAME
from chroot_distro.locking import container_busy_status
from chroot_distro.message import C, emit_json, escape_controls, msg, quote_path, stdout_output, warn
from chroot_distro.paths import discover_containers as _iter_container_names
from chroot_distro.paths import open_container_rootfs, read_container_manifest
from chroot_distro.progress import fmt_size, loading_line


@dataclass(frozen=True)
class _ManifestInfo:
    """What `manifest.json` says about one container, read once per row.

    `source` is the display string `list`'s SOURCE column shows, kept here so
    the column and the JSON field cannot disagree: `"ref (arch)"` for an image
    reference, `"URL archive"` for a legacy URL reference, `"local archive"`
    when the manifest names none, `"unknown"` when it could not be parsed.
    """

    source: str = "local archive"
    image_ref: str = ""
    arch: str = ""
    source_url: str = ""
    image_type: str = ""
    user: str = ""
    workdir: str = ""
    ports: tuple[str, ...] = ()
    present: bool = False
    reported_arch: str = ""
    has_command: bool = False
    error: str | None = None


@dataclass(frozen=True)
class _ContainerRow:
    name: str
    size: str
    source: str
    status: str
    size_bytes: int = 0
    manifest: _ManifestInfo = _ManifestInfo()


def _rootfs_size_bytes(root_fd: int) -> int:
    return dirfd.count_tree_at(root_fd, apparent_size=True)


def _read_manifest_info(name: str) -> _ManifestInfo:
    """Read the manifest once and resolve both the display source and the fields.

    A manifest that cannot be read is not a failure of `list`: the container is
    still installed, so the row reports what it knows and the reason goes to a
    warning.
    """
    try:
        data = read_container_manifest(name)
    except FileNotFoundError:
        return _ManifestInfo()
    except OSError as exc:
        source = name if exc.errno in (errno.EACCES, errno.EPERM) else "unknown"
        return _ManifestInfo(source=source, present=True, error=f"cannot read manifest.json: {exc}")
    except (ValueError, RecursionError) as exc:
        return _ManifestInfo(source="unknown", present=True, error=f"invalid manifest.json: {exc}")

    issues: list[str] = []

    def string(fields: dict, key: str) -> str:
        value = fields.get(key)
        if value is None:
            return ""
        if not isinstance(value, str):
            issues.append(f"{key} must be a string")
            return ""
        return value

    def mapping(fields: dict, key: str) -> dict:
        value = fields.get(key)
        if value is None:
            return {}
        if not isinstance(value, dict):
            issues.append(f"{key} must be an object")
            return {}
        return value

    try:
        cfg = image_config_from_manifest(data)
    except ValueError as exc:
        issues.append(str(exc))
        cfg = {}
    labels = mapping(cfg, "Labels")
    image_ref = string(data, "image_ref")
    arch = string(data, "arch")
    image = data.get("image_config")
    image_arch = string(image, "architecture") if isinstance(image, dict) and not arch else ""
    if image_ref.lower().startswith(("http://", "https://")):
        source = "URL archive"
        image_ref = ""
    elif not image_ref:
        source = "local archive"
    elif arch:
        source = f"{image_ref} ({arch})"
    else:
        source = image_ref
    source_url = string(labels, "org.opencontainers.image.source")
    image_type = string(labels, "IMAGE_TYPE")
    user = string(cfg, "User")
    workdir = string(cfg, "WorkingDir")
    ports = tuple(sorted(mapping(cfg, "ExposedPorts")))
    return _ManifestInfo(
        source=source,
        image_ref=image_ref,
        arch=arch,
        source_url=source_url,
        image_type=image_type,
        user=user,
        workdir=workdir,
        ports=ports,
        present=True,
        reported_arch=manifest_arch({"arch": arch or image_arch}),
        has_command=manifest_has_command(cfg),
        error="invalid manifest.json: " + ", ".join(issues) if issues else None,
    )


def _container_row(name: str) -> _ContainerRow:
    size_bytes = 0
    try:
        root_fd = open_container_rootfs(name)
        try:
            size_bytes = _rootfs_size_bytes(root_fd)
        finally:
            os.close(root_fd)
        size = fmt_size(size_bytes)
    except OSError as exc:
        warn(f"Failed to calculate rootfs size for '{quote_path(name)}': {escape_controls(str(exc))}")
        size = "?"
    manifest = _read_manifest_info(name)
    if manifest.error:
        warn(f"Container '{name}': {escape_controls(manifest.error)}")
    return _ContainerRow(
        name=name,
        size=size,
        source=manifest.source,
        status=container_busy_status(name),
        size_bytes=size_bytes,
        manifest=manifest,
    )


def _format_table(rows: list[_ContainerRow]) -> list[str]:
    cells = [(quote_path(row.name), row.size, escape_controls(row.source), escape_controls(row.status)) for row in rows]
    name_w = max(len("NAME"), *(len(name) for name, _, _, _ in cells))
    size_w = max(len("SIZE"), *(len(size) for _, size, _, _ in cells))
    source_w = max(len("SOURCE"), *(len(source) for _, _, source, _ in cells))
    status_w = max(len("STATUS"), *(len(status) for _, _, _, status in cells))

    lines = [
        f"  {C['BCYAN']}{'NAME':<{name_w}}  {'SIZE':>{size_w}}  {'SOURCE':<{source_w}}  {'STATUS':<{status_w}}{C['RST']}",
    ]
    for name, size, source, status in cells:
        status_color = "YELLOW" if status.startswith("in use") else "GREEN"
        lines.append(
            f"  {C['GREEN']}{name:<{name_w}}{C['RST']}  "
            f"{C['CYAN']}{size:>{size_w}}{C['RST']}  "
            f"{source:<{source_w}}  "
            f"{C[status_color]}{status:<{status_w}}{C['RST']}"
        )
    return lines


def _row_document(row: _ContainerRow) -> dict[str, typing.Any]:
    """One container as `--json` shows it: numbers stay numbers, flags stay booleans."""
    m = row.manifest
    return {
        "name": row.name,
        "size": row.size,
        "size_bytes": row.size_bytes,
        "status": row.status,
        "in_use": row.status.startswith("in use"),
        "source": row.source,
        "image_ref": m.image_ref or None,
        "arch": m.arch or None,
        "source_url": m.source_url or None,
        "image_type": m.image_type or None,
        "user": m.user or None,
        "workdir": m.workdir or None,
        "ports": list(m.ports),
        "metadata_error": m.error,
    }


def command_list(args) -> None:
    """List every container directory that contains a rootfs/."""
    quiet = getattr(args, "quiet", False)
    verbose = getattr(args, "verbose", False)
    json_mode = getattr(args, "json", False)
    entries, incomplete = _iter_container_names()

    if quiet:
        if json_mode:
            emit_json("list", {"names": entries})
        elif entries:
            with stdout_output() as stream:
                for name in entries:
                    print(name, file=stream)
        return

    if json_mode:
        documents = [_row_document(_container_row(name)) for name in entries]
        emit_json("list", {"containers": documents, "incomplete": incomplete})
        return

    msg()
    if not entries:
        msg(f"{C['YELLOW']}No containers are installed.{C['RST']}")
        msg()
        msg(f"{C['CYAN']}Install one with: {C['GREEN']}{PROGRAM_NAME} install ubuntu:25.10{C['RST']}")
    else:
        rows: list[_ContainerRow] = []
        total = len(entries)
        with loading_line("Gathering container info...") as update:
            for index, name in enumerate(entries, start=1):
                update(f"Scanning {quote_path(name)} ({index}/{total})...")
                rows.append(_container_row(name))
        msg(f"{C['CYAN']}Installed containers:{C['RST']}")
        msg()
        for line in _format_table(rows):
            msg(line)
        if verbose:
            msg()
            for row in rows:
                info = row.manifest
                has_detail = any(
                    [
                        info.source_url,
                        info.image_type,
                        info.user,
                        info.workdir,
                        info.ports,
                    ]
                )
                if not has_detail:
                    continue
                msg(f"  {C['GREEN']}{quote_path(row.name)}{C['RST']}:")
                if info.source_url:
                    msg(f"    {C['CYAN']}Source:{C['RST']}  {escape_controls(info.source_url)}")
                if info.image_type:
                    msg(f"    {C['CYAN']}Type:{C['RST']}    {escape_controls(info.image_type)}")
                if info.user:
                    msg(f"    {C['CYAN']}User:{C['RST']}    {escape_controls(info.user)}")
                if info.workdir:
                    msg(f"    {C['CYAN']}WorkDir:{C['RST']} {quote_path(info.workdir)}")
                if info.ports:
                    msg(f"    {C['CYAN']}Ports:{C['RST']}   {', '.join(map(escape_controls, info.ports))}")
        msg()
        msg(f"{C['CYAN']}Log in with: {C['GREEN']}{PROGRAM_NAME} login <name>{C['RST']}")
    if incomplete:
        msg()
        names = ", ".join(map(quote_path, incomplete))
        msg(f"{C['YELLOW']}Incomplete container(s): {names}{C['RST']}")
        msg(
            f"{C['CYAN']}Retry the install or reset, or run {C['GREEN']}{PROGRAM_NAME} remove <name>{C['CYAN']} "
            f"to clear partial state.{C['RST']}"
        )
    msg()
