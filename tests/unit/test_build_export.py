# What `build --export` accepts and how it dispatches. Only `type=local` and
# `type=tar` are taken, a destination that already exists is refused before the
# locks, and an export runs after the solve, once per destination, against the
# host's platform.

import hashlib
import io
import os
import tarfile
from types import SimpleNamespace

import pytest

from chroot_distro import paths
from chroot_distro.arch import Platform
from chroot_distro.commands import build as build_cmd
from chroot_distro.helpers import export_rootfs

AMD64 = Platform("linux", "amd64")
ARM64 = Platform("linux", "arm64")


def _result(platform):
    return SimpleNamespace(
        platform=platform,
        manifest={"config": {"digest": "sha256:" + "0" * 64}},
        image_config={"architecture": platform.architecture, "os": platform.os},
        layers=[{"size": 4096, "digest": "sha256:" + "1" * 64, "diff_id": "sha256:" + "2" * 64}],
        step_recipes=frozenset(),
    )


@pytest.fixture
def run(monkeypatch, tmp_path):
    """Run `command_build` with the locks, the scratch tree and the solve stubbed."""
    ctx = tmp_path / "ctx"
    ctx.mkdir()
    (ctx / "Dockerfile").write_text("FROM alpine\n")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    containers = tmp_path / "containers"
    containers.mkdir()
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(containers))

    seen = SimpleNamespace(exports=[], locks=[])

    class _Lock:
        def __init__(self, image_ref, arch, command="build"):
            self.lock_path = f"{image_ref}/{arch}"

        def __enter__(self):
            seen.locks.append(self.lock_path)
            return self

        def __exit__(self, *_exc):
            return False

    def _solve(_request, platforms):
        results = [_result(platform) for platform in platforms]
        if getattr(seen, "layer", None) is not None:
            data = seen.layer.read_bytes()
            for result in results:
                digest = "sha256:" + hashlib.sha256(data).hexdigest()
                result.layers = [{"size": len(data), "digest": digest, "diff_id": digest}]
        return results

    monkeypatch.setattr(build_cmd, "BuildLock", _Lock)
    monkeypatch.setattr(
        build_cmd,
        "_make_build_tmp",
        lambda: (
            str(scratch),
            os.open(str(tmp_path), os.O_RDONLY | os.O_DIRECTORY),
            os.open(str(scratch), os.O_RDONLY | os.O_DIRECTORY),
        ),
    )
    monkeypatch.setattr(build_cmd, "_remove_build_tmp", lambda _root, dir_fd: os.close(dir_fd))
    monkeypatch.setattr(build_cmd, "get_device_platform", lambda: AMD64)
    monkeypatch.setattr(build_cmd, "needs_emulation", lambda arch: arch != "x86_64")
    monkeypatch.setattr(build_cmd, "ensure_handler", lambda arch: (f"/usr/bin/qemu-{arch}", ""))
    monkeypatch.setattr(build_cmd, "solve_platforms", _solve)
    monkeypatch.setattr(build_cmd, "store_in_cache", lambda *_a: None)
    monkeypatch.setattr(build_cmd, "write_rootfs_tar", lambda dest, *a: seen.exports.append(("tar", dest)))
    monkeypatch.setattr(build_cmd, "export_local_dir", lambda dest, *a: seen.exports.append(("local", dest)))

    def _run(**kwargs):
        kwargs.setdefault("path", str(ctx))
        kwargs.setdefault("tags", ["img:1"])
        kwargs.setdefault("quiet", True)
        build_cmd.command_build(SimpleNamespace(**kwargs))
        return seen

    _run.seen = seen
    _run.tmp = tmp_path
    return _run


def test_no_export_runs_nothing(run):
    assert run().exports == []


def test_a_tar_and_a_local_export_each_run_once(run, tmp_path):
    seen = run(exports=[f"type=tar,dest={tmp_path / 'r.tar'}", f"type=local,dest={tmp_path / 'dir'}"])
    assert seen.exports == [("tar", str(tmp_path / "r.tar")), ("local", str(tmp_path / "dir"))]


@pytest.mark.parametrize(
    "spec",
    ["type=registry,ref=x", "/plain/path", "dest=/dir", "type=tar", "type=tar,dest=", "type=tar,dest=/f,mode=max"],
)
def test_an_unsupported_spec_is_refused_before_the_locks(run, capsys, spec):
    with pytest.raises(SystemExit):
        run(exports=[spec])
    assert "--export" in capsys.readouterr().err
    assert run.seen.locks == []


def test_an_existing_destination_is_refused_before_the_locks(run, capsys, tmp_path):
    occupied = tmp_path / "occupied"
    occupied.write_text("here")
    with pytest.raises(SystemExit):
        run(exports=[f"type=tar,dest={occupied}"])
    assert "already exists" in capsys.readouterr().err
    assert run.seen.locks == []


def test_incomplete_layer_prevents_rootfs_export(run, monkeypatch, capsys, tmp_path):
    layer = tmp_path / "layer.tar"
    directory = tarfile.TarInfo("etc")
    directory.type = tarfile.DIRTYPE
    layer.write_bytes(directory.tobuf())
    run.seen.layer = layer
    destination = tmp_path / "rootfs.tar"
    monkeypatch.setattr(build_cmd, "write_rootfs_tar", export_rootfs.write_rootfs_tar)
    monkeypatch.setattr(export_rootfs, "layer_cache_path", lambda _digest: str(layer))

    with pytest.raises(SystemExit) as exc:
        run(exports=[f"type=tar,dest={destination}"])

    assert exc.value.code == 1
    assert "Invalid image layer tar" in capsys.readouterr().err
    assert not destination.exists()


def test_tar_export_keeps_plain_rootfs_layout(run, monkeypatch, tmp_path):
    layer = tmp_path / "layer.tar"
    with tarfile.open(layer, "w") as tf:
        entry = tarfile.TarInfo("hello")
        entry.uid, entry.gid = os.getuid(), os.getgid()
        entry.size = 4
        tf.addfile(entry, io.BytesIO(b"data"))
    run.seen.layer = layer
    destination = tmp_path / "rootfs.tar"
    monkeypatch.setattr(build_cmd, "write_rootfs_tar", export_rootfs.write_rootfs_tar)
    monkeypatch.setattr(export_rootfs, "layer_cache_path", lambda _digest: str(layer))

    run(exports=[f"type=tar,dest={destination}"])

    with tarfile.open(destination) as tf:
        assert tf.getmembers()[0].isdir()
        assert tf.extractfile("hello").read() == b"data"


def test_tar_export_preserves_a_destination_created_while_writing(tmp_path, monkeypatch):
    destination = tmp_path / "raced.tar"
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    def write_tree(*_args, **_kwargs):
        destination.write_bytes(b"existing data")

    monkeypatch.setattr(export_rootfs, "write_tree", write_tree)
    scratch_fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileExistsError):
            export_rootfs.write_rootfs_tar(str(destination), [], str(scratch), scratch_fd, "linux/amd64")
    finally:
        os.close(scratch_fd)

    assert destination.read_bytes() == b"existing data"


def test_local_export_preserves_a_destination_created_while_copying(tmp_path, monkeypatch):
    destination = tmp_path / "raced"
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    def copy_tree(_source, _dest):
        destination.mkdir()
        (destination / "keep").write_text("existing data")

    monkeypatch.setattr(export_rootfs.dirfd, "copy_tree_at", copy_tree)
    scratch_fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(FileExistsError):
            export_rootfs.export_local_dir(str(destination), [], str(scratch), scratch_fd, "linux/amd64")
    finally:
        os.close(scratch_fd)

    assert (destination / "keep").read_text() == "existing data"
    assert not list(tmp_path.glob(".cd-transfer-*"))
