# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""RUN --mount support (BuildKit syntax) on the existing mount machinery.

Five types: bind, cache, tmpfs, secret, ssh. `run_mount_session` applies them
for one step and tears them down in a `finally`. Unsafe unmounts are refused;
otherwise teardown removes mounts and scratch copies, and releases cache locks.
Per-type readonly
defaults are BuildKit's, and a flag or an option this program does not implement
is a `BuildError` naming the line: warned-and-ignored would mean building
something other than what the Dockerfile says. Validation runs before the
build-cache lookup for the same reason, so a cache hit cannot smuggle an
unsupported flag past it.

`_host_target` resolves guest symlinks through the pinned stage root, including
absolute links such as `/var/run -> /run`. Target creation and `safe_mount`
walk the resolved components by descriptor.

Writes are kept off anything the build did not mean to change: a rw bind and a
`sharing=private` cache are bound from a throwaway copy under the scratch root,
a secret is copied to a 0400 file that teardown removes, and `sharing=locked`
caches use protected locks. A step takes all its cache locks in key order
to avoid deadlock with builds that list the same caches in a different order.
Teardown removes empty mount placeholders deepest-first so they stay out of
the layer diff, and keeps any content the step wrote into them.

`mount_cache_inputs` is the other half of a bind: what a step reads through one
is an input to the layer it produces, and no instruction text describes it, so
the step's recipe hash has to carry the identity of every bound tree. Its
docstring says why a cache mount, a secret and an ssh socket are left out.
"""

import contextlib
import errno
import hashlib
import os
import shutil
import stat
import typing
from dataclasses import dataclass

from chroot_distro import dirfd
from chroot_distro.constants import BASE_CACHE_DIR
from chroot_distro.helpers.build_cache import source_digest
from chroot_distro.helpers.build_engine.errors import BuildError
from chroot_distro.helpers.tar_extract import _safe_resolve, safe_resolve_parts

RUN_CACHE_DIR = os.path.join(BASE_CACHE_DIR, "build-run-cache")

_KNOWN_RUN_FLAGS = frozenset({"mount", "network", "security"})
_MOUNT_TYPES = frozenset({"bind", "cache", "tmpfs", "secret", "ssh"})
_SHARING_VALUES = frozenset({"shared", "private", "locked"})

# Per-type readonly default (BuildKit semantics).
_TARGET_OPTIONS = {"target", "dst", "destination"}
_ACCESS_OPTIONS = {"readonly", "ro", "readwrite", "rw"}
_MOUNT_OPTIONS = {
    "bind": {"source", "src", "from"} | _ACCESS_OPTIONS,
    "cache": {"id", "sharing", "uid", "gid", "mode"} | _ACCESS_OPTIONS,
    "tmpfs": {"mode"},
    "secret": {"id", "uid", "gid", "mode", "required"} | _ACCESS_OPTIONS,
    "ssh": {"id", "required"},
}

_RO_DEFAULT = {"bind": True, "cache": False, "tmpfs": False, "secret": True, "ssh": False}


@dataclass
class RunMount:
    """One parsed --mount=... entry on a RUN instruction."""

    type: str = "bind"
    target: str = ""
    source: str = ""
    from_: str = ""
    id: str = ""
    readonly: bool | None = None  # None = per-type default
    mode: int | None = None
    uid: int = 0
    gid: int = 0
    sharing: str = "locked"
    required: bool = False


def validate_and_parse_run_flags(instr: dict[str, typing.Any]) -> list[RunMount]:
    """Validate every RUN flag and return the parsed --mount entries.

    Must run before the build-cache lookup so unsupported flags are
    rejected even when the layer is cached.
    """
    flags = instr.get("flags") or {}
    lineno = instr.get("lineno", 0)

    for key in flags:
        if key not in _KNOWN_RUN_FLAGS:
            raise BuildError(f"RUN --{key} is not supported (line {lineno}); refusing to silently ignore it.")

    network = flags.get("network")
    if network is not None:
        if network == "none":
            raise BuildError(
                f"RUN --network=none requires network-namespace support that "
                f"chroot-distro does not provide yet (line {lineno})."
            )
        if network not in ("host", "default"):
            raise BuildError(f"RUN --network={network} is not supported (line {lineno}).")
        # host/default: host networking is what the step gets anyway.

    if "security" in flags:
        raise BuildError(
            f"RUN --security is not supported yet; it is sequenced after the isolation/sandbox work (line {lineno})."
        )

    raw = flags.get("mount")
    if raw is None:
        return []
    entries = raw if isinstance(raw, list) else [raw]
    return [_parse_one_mount(str(e), lineno) for e in entries]


def _parse_bool(key: str, value: str, lineno: int) -> bool:
    v = value.strip().lower()
    if v in ("", "true", "1"):
        return True
    if v in ("false", "0"):
        return False
    raise BuildError(f"RUN --mount: invalid boolean '{key}={value}' (line {lineno}).")


def _parse_one_mount(spec: str, lineno: int) -> RunMount:
    kv: dict[str, str] = {}
    for part in spec.split(","):
        if not part:
            continue
        k, _, v = part.partition("=")
        kv[k.strip()] = v

    mtype = kv.pop("type", "bind")
    if mtype not in _MOUNT_TYPES:
        raise BuildError(f"RUN --mount type '{mtype}' is not supported (line {lineno}).")

    m = RunMount(type=mtype)
    for k, v in kv.items():
        if k not in _TARGET_OPTIONS and k not in _MOUNT_OPTIONS[mtype]:
            raise BuildError(f"RUN --mount: unknown option '{k}' for type {mtype} (line {lineno}).")
        if k in _TARGET_OPTIONS:
            m.target = v
        elif k in ("source", "src"):
            m.source = v
        elif k == "from":
            m.from_ = v
        elif k in ("readonly", "ro"):
            m.readonly = _parse_bool(k, v, lineno)
        elif k in ("readwrite", "rw"):
            m.readonly = not _parse_bool(k, v, lineno)
        elif k == "id":
            m.id = v
        elif k == "mode":
            try:
                m.mode = int(v, 8)
                if not 0 <= m.mode <= 0o7777:
                    raise ValueError
            except ValueError as exc:
                raise BuildError(f"RUN --mount: invalid mode '{v}' (line {lineno}).") from exc
        elif k in ("uid", "gid"):
            try:
                number = int(v)
                if not 0 <= number < 2**32 - 1:
                    raise ValueError
                setattr(m, k, number)
            except ValueError as exc:
                raise BuildError(f"RUN --mount: invalid {k} '{v}' (line {lineno}).") from exc
        elif k == "sharing":
            if v not in _SHARING_VALUES:
                raise BuildError(f"RUN --mount: invalid sharing '{v}' (line {lineno}).")
            m.sharing = v
        elif k == "required":
            m.required = _parse_bool(k, v, lineno)
        else:
            raise BuildError(f"RUN --mount: unknown option '{k}' (line {lineno}).")

    if m.readonly is None:
        m.readonly = _RO_DEFAULT[mtype]

    if mtype == "secret":
        if not m.readonly:
            raise BuildError(f"RUN --mount: secrets must be read-only (line {lineno}).")
        if not m.id:
            m.id = os.path.basename(m.target) if m.target else ""
        if not m.id:
            raise BuildError(f"RUN --mount=type=secret requires an id or target (line {lineno}).")
        if not m.target:
            if m.id in (".", "..") or "/" in m.id:
                raise BuildError(f"RUN --mount: secret ID is not a filename (line {lineno}).")
            m.target = f"/run/secrets/{m.id}"
    elif mtype == "ssh":
        if not m.id:
            m.id = "default"
    elif not m.target:
        raise BuildError(f"RUN --mount=type={mtype} requires a target (line {lineno}).")

    return m


def _host_target(rootfs: str, target_abs: str, root_fd: int) -> str:
    """Resolve an absolute mount target through the pinned stage."""
    parts = [p for p in target_abs.split("/") if p not in ("", ".")]
    if not parts or ".." in parts or "\0" in target_abs:
        raise BuildError(f"invalid RUN --mount target '{target_abs}'.")
    resolved = safe_resolve_parts(rootfs, parts, root_fd=root_fd)
    if not resolved:
        raise BuildError(f"RUN --mount target '{target_abs}' cannot be resolved inside the rootfs.")
    return os.path.join(rootfs, *resolved)


def _prepare_target(
    root_fd: int, parts: list[str], *, directory: bool,
    created: list[tuple[tuple[str, ...], os.stat_result]],
    owner: tuple[int, int] | None = None,
) -> None:
    fd = dirfd.reopen(root_fd)
    try:
        for i, part in enumerate(parts):
            leaf_is_file = i == len(parts) - 1 and not directory
            try:
                info = dirfd.lstat_at(fd, part)
            except FileNotFoundError:
                if leaf_is_file:
                    new_fd, info = dirfd.open_regular_at(fd, part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                    os.close(new_fd)
                else:
                    if owner is None:
                        os.mkdir(part, 0o755, dir_fd=fd)
                    else:
                        from chroot_distro.syscalls.capabilities import mkdir_as

                        mkdir_as(fd, part, 0o755, *owner)
                    info = dirfd.lstat_at(fd, part)
                created.append((tuple(parts[: i + 1]), info))
            if not leaf_is_file:
                child = dirfd.opendir_at(fd, part)
                os.close(fd)
                fd = child
            elif stat.S_ISLNK(info.st_mode) or stat.S_ISDIR(info.st_mode):
                raise BuildError(f"Invalid file mount target /{'/'.join(parts)}.")
    finally:
        os.close(fd)


def _remove_mount_placeholders(root_fd: int, created: list[tuple[tuple[str, ...], os.stat_result]]) -> None:
    for parts, original in reversed(created):
        with contextlib.suppress(OSError):
            fd = dirfd.descend_at(root_fd, parts[:-1])
            try:
                if dirfd._same_entry_at(fd, parts[-1], original):
                    if stat.S_ISDIR(original.st_mode):
                        os.rmdir(parts[-1], dir_fd=fd)
                    else:
                        os.unlink(parts[-1], dir_fd=fd)
            finally:
                os.close(fd)


def _scratch_copy(src: str, scratch: str) -> str:
    """Copy *src* (file or tree) to *scratch* for writes-discarded rw binds."""
    if os.path.isdir(src):
        shutil.copytree(src, scratch, symlinks=True)
    else:
        shutil.copyfile(src, scratch)
        shutil.copymode(src, scratch)
    return scratch


def _remove_scratch(engine: typing.Any, parts: typing.Sequence[str]) -> None:
    """Remove the scratch copy *parts* names below the build's scratch root.

    What a mount leaves there is a RUN step's own doing (a rw bind of the build
    context or of a pulled image, a private cache the step wrote into), so the
    depth and the modes are the step's choice, not this program's.
    `shutil.rmtree(ignore_errors=True)` swallowed an OSError but not the
    RecursionError a tree deeper than the interpreter's limit raises, and this
    runs in the session's `finally`: a step that had otherwise succeeded ended
    the build in a traceback. The walk answers both, and it starts from the
    scratch root's own descriptor, so a `tmp_root` re-pointed while the step ran
    does not get to say where the removal lands.
    """
    root_fd = getattr(engine, "tmp_root_fd", None)
    try:
        if root_fd is None:
            parent_fd = dirfd.opendir(os.path.join(engine.tmp_root, *parts[:-1]))
        else:
            parent_fd = dirfd.descend_at(root_fd, parts[:-1])
    except OSError:
        return
    try:
        dirfd.rmtree_at(parent_fd, parts[-1], force=True, on_error=lambda _rel, _exc: None)
    finally:
        os.close(parent_fd)


def _bind_source(base: str, source: str) -> str | None:
    """Where *source* lands inside *base*, clamped to it. A path, or None."""
    base_abs = os.path.abspath(base)
    src_parts = [p for p in source.lstrip("/").split("/") if p not in ("", ".")]
    src = _safe_resolve(base_abs, src_parts)
    if src is None or not (src == base_abs or src.startswith(base_abs + os.sep)):
        return None
    return src


def mount_cache_inputs(engine: typing.Any, mounts: list[RunMount]) -> list[str]:
    """The identity of every tree *mounts* exposes, for the step's recipe hash.

    Only a bind is an input. What a `type=cache` mount holds is scratch a step
    keeps between builds and BuildKit leaves it out of a cache key too; a secret
    and an ssh socket must stay out of one, which is the whole point of passing
    them separately; a tmpfs starts empty.

    A bind from an earlier stage is identified by that stage's last layer, which
    is exactly what its tree holds, and one from an image by the reference, since
    resolving that means a pull and a cache hit must not need one. A bind of the
    build context is read: the digest covers the subtree as it is bound, which is
    the unfiltered tree, since `.dockerignore` shapes what a COPY packs rather
    than what a bind exposes.
    """
    inputs: list[str] = []
    for n, m in enumerate(mounts):
        if m.type != "bind":
            continue
        if m.from_:
            ref_stage = engine.stages.get(m.from_.lower())
            token = f"image={m.from_}" if ref_stage is None else f"stage={ref_stage.parent_layer_digest}"
        else:
            src = _bind_source(engine.build_dir, m.source)
            token = "context=" + (source_digest(src) if src is not None else "")
        inputs.append(f"mount {n} {m.source} {token}")
    return inputs


def _resolve_bind(engine: typing.Any, m: RunMount, n: int, scratch_names: list[tuple[str, ...]]) -> tuple[str, bool]:
    from chroot_distro.helpers.build_engine.copy_step import _pull_throwaway_image
    from chroot_distro.helpers.holder_state import refuse_shared_authority

    with contextlib.ExitStack() as stack:
        source_root = None
        if not m.from_:
            base = engine.build_dir
        elif (stage := engine.stages.get(m.from_.lower())) is not None:
            base = stage.rootfs_dir
            source_root = getattr(stage, "rootfs_fd", None)
        else:
            context = (getattr(engine, "build_contexts", None) or {}).get(m.from_.lower(), m.from_)
            if context != m.from_ and os.path.isdir(context):
                base = context
            else:
                base, source_root = _pull_throwaway_image(engine, context)
                stack.callback(os.close, source_root)

        if source_root is None:
            source_root = dirfd.opendir(os.path.realpath(base))
            stack.callback(os.close, source_root)
        raw = [part for part in m.source.split("/") if part not in ("", ".")]
        if ".." in raw or "\0" in m.source:
            raise BuildError(f"RUN --mount source '{m.source}' escapes the build context.")
        resolved = safe_resolve_parts(base, raw, root_fd=source_root)
        if resolved is None:
            raise BuildError(f"RUN --mount source '{m.source}' cannot be resolved in its context.")

        refuse_shared_authority(os.path.join(base, *resolved))
        scratch = f"runmount-bind-{n}-{os.urandom(8).hex()}"
        scratch_names.append((scratch,))
        leaf = resolved[-1] if resolved else "."
        try:
            parent = dirfd.descend_at(source_root, resolved[:-1])
            stack.callback(os.close, parent)
            info = dirfd.lstat_at(parent, leaf)
        except FileNotFoundError as exc:
            raise BuildError(f"RUN --mount source '{m.source}' not found.") from exc
        dest_root = getattr(engine, "tmp_root_fd", None)
        if dest_root is None:
            dest_root = dirfd.opendir(engine.tmp_root)
            stack.callback(os.close, dest_root)
        if stat.S_ISDIR(info.st_mode):
            src_fd = dirfd.opendir_at(parent, leaf)
            stack.callback(os.close, src_fd)
            os.mkdir(scratch, 0o700, dir_fd=dest_root)
            dst_fd = dirfd.opendir_at(dest_root, scratch)
            stack.callback(os.close, dst_fd)
            dirfd.copy_tree_at(src_fd, dst_fd)
            dirfd.copy_metadata(src_fd, dst_fd, info, strict=True)
        elif stat.S_ISREG(info.st_mode):
            src_fd, info = dirfd.open_regular_at(parent, leaf, os.O_RDONLY)
            stack.callback(os.close, src_fd)
            dst_fd, _ = dirfd.open_regular_at(dest_root, scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            stack.callback(os.close, dst_fd)
            dirfd.copy_data(src_fd, dst_fd, info)
            dirfd.copy_metadata(src_fd, dst_fd, info, strict=True)
        else:
            raise BuildError(f"RUN --mount source '{m.source}' must be a file or directory.")
        if dirfd.source_version(info) != dirfd.source_version(os.fstat(src_fd)):
            raise OSError(errno.ESTALE, "RUN bind source changed while reading", m.source)
    return os.path.join(engine.tmp_root, scratch), bool(m.readonly)


def _cache_key(mount: RunMount) -> str:
    return hashlib.sha256((mount.id or mount.target).encode()).hexdigest()[:16]


def _resolve_cache(
    engine: typing.Any, m: RunMount, n: int, scratch_names: list[tuple[str, ...]],
) -> tuple[str, bool]:
    from chroot_distro.atomic import _open_dest_dir

    key = _cache_key(m)
    cache_dir = os.path.join(RUN_CACHE_DIR, key)
    parent_fd = _open_dest_dir(cache_dir)
    if parent_fd is None:
        parent_fd = dirfd.opendir(RUN_CACHE_DIR)
    try:
        created = False
        try:
            os.mkdir(key, 0o700, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            pass
        cache_fd = dirfd.opendir_at(parent_fd, key)
        try:
            if created:
                try:
                    _mount_owner(cache_fd, m)
                    os.fchmod(cache_fd, m.mode if m.mode is not None else 0o755)
                except BaseException:
                    os.rmdir(key, dir_fd=parent_fd)
                    raise
        finally:
            os.close(cache_fd)
    finally:
        os.close(parent_fd)

    if m.sharing == "private":
        parts = (f"runmount-cache-{n}",)
        scratch_names.append(parts)
        cache_dir = _scratch_copy(cache_dir, os.path.join(engine.tmp_root, *parts))
    return cache_dir, bool(m.readonly)


def _mount_owner(fd: int, mount: RunMount) -> None:
    info = os.fstat(fd)
    if (info.st_uid, info.st_gid) != (mount.uid, mount.gid):
        os.fchown(fd, mount.uid, mount.gid)


def check_mount_credentials(engine: typing.Any, mounts: list[RunMount]) -> list[bool]:
    """Check required credentials and record presence for cache identity."""
    available = []
    for mount in mounts:
        if mount.type not in {"secret", "ssh"}:
            continue
        options = "secrets" if mount.type == "secret" else "ssh_sockets"
        present = mount.id in (getattr(engine, options, None) or {})
        if mount.required and not present:
            raise BuildError(f"RUN --mount=type={mount.type},id={mount.id} requires --{mount.type}.")
        available.append(present)
    return available


def _resolve_secret(engine: typing.Any, m: RunMount, scratch_names: list[tuple[str, ...]]) -> tuple[str, bool]:
    from chroot_distro.helpers.build_engine.copy_step import _open_scratch_dir

    src_path = engine.secrets[m.id]
    secrets_dir, dst_fd = _open_scratch_dir(engine, "secrets")
    name = f"secret-{os.urandom(12).hex()}"
    src_fd = None
    try:
        parent, leaf = os.path.split(os.path.realpath(src_path))
        parent_fd = dirfd.opendir(parent)
        try:
            src_fd, _ = dirfd.open_regular_at(parent_fd, leaf, os.O_RDONLY)
        finally:
            os.close(parent_fd)
        fd, _ = dirfd.open_regular_at(dst_fd, name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        scratch_names.append(("secrets", name))
        try:
            dirfd.copy_data(src_fd, fd)
            _mount_owner(fd, m)
            os.fchmod(fd, m.mode if m.mode is not None else 0o400)
        finally:
            os.close(fd)
    finally:
        if src_fd is not None:
            os.close(src_fd)
        os.close(dst_fd)
    return os.path.join(secrets_dir, name), True


def _check_mount_overlaps(target: str, mounted: list[str]) -> None:
    for previous in mounted:
        if os.path.commonpath((target, previous)) in (target, previous):
            raise BuildError(f"Overlapping RUN mount targets: {target!r} and {previous!r}.")


@contextlib.contextmanager
def run_mount_session(
    engine: typing.Any,
    stage: typing.Any,
    mounts: list[RunMount],
    holder: typing.Any = None,
) -> typing.Iterator[dict[str, str]]:
    """Apply *mounts* into the stage rootfs for one RUN step.

    Yields extra environment variables for the child (SSH_AUTH_SOCK).
    Teardown unmounts deepest-last-first, removes tmp secret/scratch
    copies, and releases cache locks, also on step failure.
    """
    if not mounts:
        yield {}
        return

    import chroot_distro.helpers.mount_manager as mount_manager
    from chroot_distro.commands.login.bindings import SpecialMount
    from chroot_distro.locking import RunCacheLock

    rootfs = stage.rootfs_dir
    extra_env: dict[str, str] = {}
    mounted: list[str] = []
    scratch_names: list[tuple[str, ...]] = []
    created: list[tuple[tuple[str, ...], os.stat_result]] = []
    check_mount_credentials(engine, mounts)

    with contextlib.ExitStack() as cleanup:
        for key in sorted({_cache_key(m) for m in mounts if m.type == "cache" and m.sharing == "locked"}):
            cleanup.enter_context(RunCacheLock(key))

        stage_fd = getattr(stage, "rootfs_fd", None)
        root_fd = dirfd.reopen(stage_fd) if stage_fd is not None else dirfd.opendir(rootfs)
        cleanup.callback(os.close, root_fd)

        try:
            for n, m in enumerate(mounts):
                if m.type == "secret" and m.id not in (getattr(engine, "secrets", None) or {}):
                    continue
                if m.type == "ssh" and m.id not in (getattr(engine, "ssh_sockets", None) or {}):
                    continue
                target_abs = m.target or ""
                if target_abs and not target_abs.startswith("/"):
                    target_abs = os.path.normpath(os.path.join(stage.workdir or "/", target_abs))

                if m.type == "tmpfs":
                    host_tgt = _host_target(rootfs, target_abs, root_fd)
                    _check_mount_overlaps(host_tgt, mounted)
                    parts = os.path.relpath(host_tgt, rootfs).split(os.sep)
                    shifted = getattr(holder, "shifted_ids", None)
                    _prepare_target(root_fd, parts, directory=True, created=created, owner=shifted)
                    options = [f"mode={m.mode:o}"] if m.mode is not None else []
                    if shifted is not None:
                        options.extend((f"uid={shifted[0]}", f"gid={shifted[1]}"))
                    sm = SpecialMount(
                        fstype="tmpfs",
                        source="tmpfs",
                        target="/" + os.path.relpath(host_tgt, rootfs),
                        options=",".join(options),
                        optional=False,
                    )
                    mount_manager.apply_special_mount(rootfs, sm, holder=holder)
                    mounted.append(host_tgt)
                    continue

                if m.type == "bind":
                    src, ro = _resolve_bind(engine, m, n, scratch_names)
                elif m.type == "cache":
                    src, ro = _resolve_cache(engine, m, n, scratch_names)
                elif m.type == "secret":
                    src, ro = _resolve_secret(engine, m, scratch_names)
                else:  # ssh
                    sock = (getattr(engine, "ssh_sockets", None) or {}).get(m.id)
                    if sock is None:
                        raise BuildError(f"RUN --mount=type=ssh (id={m.id}) requires --ssh on the build command line.")
                    if not target_abs:
                        target_abs = f"/run/buildkit/ssh_agent.{n}"
                    src, ro = sock, False
                    extra_env["SSH_AUTH_SOCK"] = target_abs

                host_tgt = _host_target(rootfs, target_abs, root_fd)
                _check_mount_overlaps(host_tgt, mounted)
                parts = os.path.relpath(host_tgt, rootfs).split(os.sep)
                _prepare_target(root_fd, parts, directory=os.path.isdir(src), created=created)
                from chroot_distro.helpers.holder_state import refuse_shared_authority

                refuse_shared_authority(src)
                mount_manager.safe_mount(src, host_tgt, rootfs=rootfs, holder=holder, options="ro" if ro else "")
                mounted.append(host_tgt)

            yield extra_env
        finally:
            for scratch_parts in scratch_names:
                cleanup.callback(_remove_scratch, engine, scratch_parts)
            cleanup.callback(_remove_mount_placeholders, root_fd, created)
            for target in mounted:
                cleanup.callback(mount_manager.safe_unmount, target, holder=holder, rootfs=rootfs, rootfs_fd=root_fd)
