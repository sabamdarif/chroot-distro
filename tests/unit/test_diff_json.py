# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Drive installed-image comparisons through the normal CLI and output paths."""

import contextlib
import errno
import hashlib
import io
import json
import os
import sys
from types import SimpleNamespace

import pytest

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro import cli, dirfd
from chroot_distro.commands import clear_cache
from chroot_distro.commands import diff as diff_mod
from chroot_distro.helpers import diff_snapshot
from chroot_distro.helpers.docker import cache as docker_cache
from chroot_distro.helpers.docker.layers import apply_cached_layer
from chroot_distro.syscalls.mount import MountInfo

pytestmark = pytest.mark.skipif(not os.path.exists("/proc/self/mountinfo"), reason="requires Linux mountinfo")


@pytest.fixture
def installed(tmp_path, monkeypatch):
    containers = tmp_path / "containers"
    rootfs = containers / "demo" / "rootfs"
    rootfs.mkdir(parents=True)
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(containers))
    monkeypatch.setattr(diff_mod, "ContainerLock", lambda *_a, **_k: contextlib.nullcontext())
    monkeypatch.setattr("chroot_distro.locking.cache_activity", lambda **_k: contextlib.nullcontext())
    monkeypatch.setattr(cli, "_ensure_root_user", lambda args: None)
    cache = tmp_path / "cache"
    layers = cache / "oci_layers"
    layers.mkdir(parents=True)
    monkeypatch.setattr(clear_cache, "BASE_CACHE_DIR", str(cache))
    monkeypatch.setattr(docker_cache, "BASE_CACHE_DIR", str(cache))
    monkeypatch.setattr(docker_cache, "LAYER_CACHE_DIR", str(layers))
    monkeypatch.setattr(docker_cache, "cache_anchor", os.path.dirname)
    layer = layers / "pending"
    with tarfile.open(layer, "w") as archive:
        for name in ("etc/content", "etc/deleted", "opt/share/file", "opt/bound", "proc/skip", "tmp/skip"):
            entry = tarfile.TarInfo(name)
            entry.uid, entry.gid = os.geteuid(), os.getegid()
            entry.size = 3
            archive.addfile(entry, io.BytesIO(b"old"))
        link = tarfile.TarInfo("etc/link")
        link.uid, link.gid = os.geteuid(), os.getegid()
        link.type, link.linkname = tarfile.SYMTYPE, "content"
        archive.addfile(link)
    digest = "sha256:" + hashlib.sha256(layer.read_bytes()).hexdigest()
    layer = layer.rename(docker_cache.layer_cache_path(digest))
    root_fd = dirfd.opendir(str(rootfs))
    try:
        apply_cached_layer(str(layer), digest, layer.stat().st_size, root_fd)
    finally:
        os.close(root_fd)
    manifest = rootfs.parent / "manifest.json"
    manifest.write_text(json.dumps({"manifest": {"layers": [{"digest": digest}]}}))
    return SimpleNamespace(rootfs=rootfs, manifest=manifest, layer=layer)


def _run(monkeypatch, capsys, *flags, name="demo", error=False):
    monkeypatch.setattr(sys, "argv", ["chroot-distro", "diff", *flags, name])
    capsys.readouterr()
    if error:
        with pytest.raises(SystemExit) as exit:
            cli.main()
        assert exit.value.code == 1
    else:
        cli.main()
    output = capsys.readouterr()
    if "--json" in flags:
        return json.loads(output.out), output.err
    assert output.out == ""
    return output.err


def _clear_cache(installed, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["chroot-distro", "clear-cache"])
    cli.main()
    assert not installed.layer.exists()


def test_comparison_reports_content_metadata_links_and_changes(installed, monkeypatch, capsys):
    first, _ = _run(monkeypatch, capsys, "--json")
    assert first == {
        "schema": 1, "command": "diff", "container": "demo", "added": [], "modified": [], "deleted": [],
    }

    rootfs = installed.rootfs
    file = rootfs / "etc/content"
    times = file.stat()
    file.write_bytes(b"new")
    os.utime(file, ns=(times.st_atime_ns, times.st_mtime_ns))
    (rootfs / "opt").chmod(0o750)
    (rootfs / "etc/link").unlink()
    (rootfs / "etc/link").symlink_to("new")
    (rootfs / "etc/deleted").unlink()
    (rootfs / "etc/new").write_text("")
    (rootfs / "etc/another").write_text("")
    (rootfs / "proc/skip").unlink()
    (rootfs / "tmp/skip").write_text("changed")
    _clear_cache(installed, monkeypatch)

    result, _ = _run(monkeypatch, capsys, "--json")
    assert result["added"] == ["/etc/another", "/etc/new"]
    assert result["modified"] == ["/etc/content", "/etc/link", "/opt"]
    assert result["deleted"] == ["/etc/deleted"]
    output = _run(monkeypatch, capsys)
    assert "A /etc/new" in output
    assert "C /etc/content" in output
    assert "D /etc/deleted" in output


def test_guest_paths_are_escaped_in_text_and_preserved_in_json(installed, monkeypatch, capsys):
    name = "a\n\x9b\u202e\udcff"
    (installed.rootfs / "etc" / name).touch()
    assert r"A /etc/a\n\x9b\u202e\udcff" in _run(monkeypatch, capsys)
    assert _run(monkeypatch, capsys, "--json")[0]["added"] == [f"/etc/{name}"]


def test_custom_file_and_directory_mounts_are_never_opened_or_compared(installed, monkeypatch, capsys):
    rootfs = installed.rootfs
    (rootfs / "opt/bound").write_text("visible bind contents")
    (rootfs / "opt/share/file").write_text("visible bind contents")
    (rootfs / "opt/shared").touch()
    real_mountinfo = diff_snapshot.read_mountinfo
    mounted = True

    def mounts():
        table = real_mountinfo()
        if mounted:
            for mount_id, relative in enumerate(("opt/share", "opt/bound", "proc", "tmp"), 100_000):
                table[mount_id] = MountInfo(mount_id, 0, "0:0", "/", str(rootfs / relative), "")
        return table

    open_entry = dirfd.open_entry_at
    live_names = set()
    snapshot_live = diff_mod.snapshot_live
    scanning = False

    def live_snapshot(*args):
        nonlocal scanning
        scanning = True
        try:
            return snapshot_live(*args)
        finally:
            scanning = False

    def tracked_open(fd, name, **kwargs):
        if scanning:
            live_names.add(name)
        return open_entry(fd, name, **kwargs)

    monkeypatch.setattr(diff_snapshot, "read_mountinfo", mounts)
    monkeypatch.setattr(dirfd, "open_entry_at", tracked_open)
    monkeypatch.setattr(diff_mod, "snapshot_live", live_snapshot)

    result, _ = _run(monkeypatch, capsys, "--json")
    assert not live_names.intersection({"share", "bound", "proc", "tmp"})
    assert result["modified"] == result["deleted"] == []
    assert result["added"] == ["/opt/shared"]
    mounted = False
    (rootfs / "opt/share/file").unlink()
    (rootfs / "opt/share").rmdir()
    installed.layer.unlink()
    result, _ = _run(monkeypatch, capsys, "--json")
    assert result["deleted"] == ["/opt/share", "/opt/share/file"]
    assert result["modified"] == ["/opt/bound"]


@pytest.mark.parametrize("mutations", [1, 2])
def test_guest_file_changes_during_scan_trigger_retry_then_error(installed, monkeypatch, capsys, mutations):
    _run(monkeypatch, capsys)
    hash_file = diff_snapshot._file_hash
    content = installed.rootfs / "etc/content"

    def mutating_hash(pin, size, rel):
        nonlocal mutations
        digest = hash_file(pin, size, rel)
        if rel == "etc/content" and mutations:
            mutations -= 1
            content.write_bytes(b"new")
        return digest

    monkeypatch.setattr(diff_snapshot, "_file_hash", mutating_hash)
    if mutations == 1:
        result, _ = _run(monkeypatch, capsys, "--json")
        assert result["modified"] == ["/etc/content"]
    else:
        result, stderr = _run(monkeypatch, capsys, "--json", error=True)
        assert "cannot scan container 'demo'" in result["error"]
        assert "changed during scan" in stderr


@pytest.mark.parametrize("payload, reason", [
    ("bad json", "failed to read manifest"),
    ("[]", "failed to read manifest"),
    ('{"manifest":[]}', "failed to read manifest"),
    ('{"manifest":{"layers":{}}}', "failed to read manifest"),
    ('{"manifest":{"layers":[null]}}', "failed to read manifest"),
    ('{"manifest":{"layers":[{"digest":"sha256:short"}]}}', "lowercase SHA-256"),
    ('{"manifest":{}}', "no image manifest"),
    (None, "no image manifest"),
])
def test_unavailable_or_invalid_manifest_has_expected_text_and_json(installed, monkeypatch, capsys, payload, reason):
    if payload is None:
        installed.manifest.unlink()
    else:
        installed.manifest.write_text(payload)
    assert reason in _run(monkeypatch, capsys, error=True)
    result, stderr = _run(monkeypatch, capsys, "--json", error=True)
    assert result["command"] == "diff" and result["schema"] == 1
    assert reason in result["error"]
    assert "unexpected error" not in stderr


def test_valid_zero_layer_image_is_an_empty_baseline(installed, monkeypatch, capsys):
    installed.manifest.write_text('{"manifest":{"layers":[]}}')
    installed.layer.unlink()
    result, _ = _run(monkeypatch, capsys, "--json")
    assert "/etc/content" in result["added"]
    assert result["modified"] == result["deleted"] == []


@pytest.mark.parametrize("baseline", [None, "bad json", '{"version":2}'])
def test_cache_clear_with_no_valid_baseline_reports_unavailable(installed, monkeypatch, capsys, baseline):
    _clear_cache(installed, monkeypatch)
    if baseline is not None:
        cache = installed.manifest.parent / "diff_baseline.json"
        cache.write_text(baseline)
        cache.chmod(0o600)
    result, stderr = _run(monkeypatch, capsys, "--json", error=True)
    assert "original image layers are needed" in result["error"]
    assert "original image layers are needed" in stderr


def test_missing_container_has_expected_json_error(installed, monkeypatch, capsys):
    result, _ = _run(monkeypatch, capsys, "--json", name="ghost", error=True)
    assert "is not installed" in result["error"]


def test_legacy_scan_checks_mountinfo_before_reading_each_pin(installed, monkeypatch, capsys):
    _run(monkeypatch, capsys)

    def unavailable(_fd):
        raise OSError(errno.ENOTSUP, "mount ID unavailable")

    real_mountinfo = diff_snapshot.read_mountinfo
    rootfs = installed.rootfs
    reads = 0

    def mounts():
        nonlocal reads
        reads += 1
        table = real_mountinfo()
        if reads > 1:
            mount = MountInfo(100_000, 0, "0:0", "/", str(rootfs / "etc/content"), "")
            table[mount.mount_id] = mount
        return table

    monkeypatch.setattr(dirfd, "_mount_id", unavailable)
    monkeypatch.setattr(diff_snapshot, "read_mountinfo", mounts)
    hashed = []
    hash_file = diff_snapshot._file_hash

    def record_hash(fd, size, rel):
        hashed.append(rel)
        return hash_file(fd, size, rel)

    monkeypatch.setattr(diff_snapshot, "_file_hash", record_hash)
    result, _ = _run(monkeypatch, capsys, "--json")
    assert "/etc/content" not in result["deleted"]
    assert "etc/content" not in hashed


@pytest.mark.parametrize("self_bind", [False, True])
def test_only_a_verified_rootfs_self_bind_can_be_scanned(installed, monkeypatch, capsys, self_bind):
    _run(monkeypatch, capsys)
    rootfs = str(installed.rootfs)
    directory = dirfd.opendir(str(installed.manifest.parent))
    try:
        try:
            parent_id = dirfd._mount_id(directory)
        except OSError as exc:
            if exc.errno != errno.ENOTSUP:
                raise
            pytest.skip("requires fdinfo mount IDs")
    finally:
        os.close(directory)
    read_mountinfo = diff_snapshot.read_mountinfo
    parent = read_mountinfo()[parent_id]
    source = os.path.join(parent.root, os.path.relpath(rootfs, parent.target)) if self_bind else "/unrelated"
    root_mount = MountInfo(100_000, parent_id, parent.device, source, rootfs, "")
    mount_id = dirfd._mount_id

    def mounts():
        return read_mountinfo() | {root_mount.mount_id: root_mount}

    def ids(fd):
        path = os.readlink(f"/proc/self/fd/{fd}")
        return root_mount.mount_id if path == rootfs or path.startswith(rootfs + "/") else mount_id(fd)

    monkeypatch.setattr(diff_snapshot, "read_mountinfo", mounts)
    monkeypatch.setattr(dirfd, "_mount_id", ids)
    if self_bind:
        assert _run(monkeypatch, capsys, "--json")[0]["modified"] == []
    else:
        result, _ = _run(monkeypatch, capsys, "--json", error=True)
        assert "Cannot identify the rootfs exec bind" in result["error"]
