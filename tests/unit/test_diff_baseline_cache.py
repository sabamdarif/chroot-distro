"""Verified layer reconstruction and reuse of the persisted image baseline."""

import contextlib
import hashlib
import io
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

if sys.version_info >= (3, 14):
    import tarfile
else:
    from backports.zstd import tarfile

from chroot_distro import dirfd
from chroot_distro.helpers import layer_diff
from chroot_distro.helpers.diff_snapshot import snapshot_tree
from chroot_distro.helpers.docker.layers import apply_cached_layer

pytestmark = pytest.mark.skipif(not os.path.exists("/proc/self/mountinfo"), reason="requires Linux mountinfo")

CACHE = "diff_baseline.json"


@pytest.fixture
def directory(tmp_path):
    fd = dirfd.opendir(str(tmp_path))
    with contextlib.ExitStack() as stack:
        stack.callback(os.close, fd)
        yield fd


def _layer(tmp_path, filename, entries, *, malformed=False):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for name, value in entries:
            entry = tarfile.TarInfo(name)
            entry.uid, entry.gid = os.geteuid(), os.getegid()
            if isinstance(value, tuple):
                entry.type, entry.linkname = value
                archive.addfile(entry)
            else:
                entry.size = len(value)
                archive.addfile(entry, io.BytesIO(value))
    data = stream.getvalue()
    if malformed:
        data = data[:1024] + b"X" * 512 + data[1536:]
    path = tmp_path / filename
    path.write_bytes(data)
    return path, "sha256:" + hashlib.sha256(data).hexdigest()


def _baseline(directory, *layers):
    paths, digests = zip(*layers)
    return layer_diff.cached_baseline_from_layers(
        list(map(str, paths)), list(digests), CACHE, directory=directory,
    )


def _write_cache(path, record):
    path.write_text(json.dumps(record))
    path.chmod(0o600)


def test_layer_baseline_matches_fresh_install(tmp_path, directory):
    layers = [
        _layer(tmp_path, "base", [("obsolete", b"old"), ("bin/tool", b"before")]),
        _layer(tmp_path, "update", [
            (".hidden", b"keep"),
            ("etc/target", b"xyz"),
            ("etc/alias", (tarfile.LNKTYPE, "etc/target")),
            ("etc/link", (tarfile.SYMTYPE, "target")),
            ("etc/remove", b"old"),
            ("etc/replace/child", b"old"),
            (".wh..wh..opq", b""),
            (".wh..hidden", b""),
        ]),
        _layer(tmp_path, "last", [("etc/.wh.remove", b""), ("etc/replace", b"new")]),
    ]
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    fresh_fd = dirfd.opendir(str(fresh))
    try:
        for path, digest in layers:
            apply_cached_layer(str(path), digest, path.stat().st_size, fresh_fd)
        expected = snapshot_tree(fresh_fd)
    finally:
        os.close(fresh_fd)

    baseline = _baseline(directory, *layers)

    assert set(baseline) == {".hidden", "etc", "etc/target", "etc/alias", "etc/link", "etc/replace"}
    assert baseline["etc/alias"] == baseline["etc/target"]
    assert baseline["etc/link"][:2] == ("symlink", "target")
    assert baseline == expected


@pytest.mark.parametrize("old_version", [1, 2])
def test_old_baseline_is_rebuilt_and_reused_after_layer_cleanup(tmp_path, directory, old_version):
    layer = _layer(tmp_path, "blob", [("etc/fixture", b"new")])
    cache = tmp_path / CACHE
    _write_cache(cache, {"version": old_version, "digests": [layer[1]], "baseline": {}})

    baseline = _baseline(directory, layer)

    assert baseline["etc/fixture"][:3] == ("file", 3, hashlib.sha256(b"new").hexdigest())
    record = json.loads(cache.read_text())
    assert record["version"] == 3
    assert record["digests"] == [layer[1]]
    layer[0].unlink()
    assert _baseline(directory, layer) == baseline


@pytest.mark.parametrize("bad_baseline", [
    {"/etc/fixture": ["dir", 0o755, 0, 0]},
    {"etc/../fixture": ["dir", 0o755, 0, 0]},
    {"etc/fixture": ["dir", True, 0, 0]},
    {"etc/fixture": ["file", 3, "bad hash", 0o644, 0, 0]},
])
def test_invalid_matching_cache_is_rebuilt(tmp_path, directory, bad_baseline):
    layer = _layer(tmp_path, "blob", [("etc/fixture", b"new")])
    cache = tmp_path / CACHE
    _write_cache(cache, {"version": 3, "digests": [layer[1]], "baseline": bad_baseline})

    assert _baseline(directory, layer)["etc/fixture"][0] == "file"


def test_unverified_or_incomplete_layers_do_not_publish_a_baseline(tmp_path, directory):
    good = _layer(tmp_path, "good", [("first/fixture", b"valid")])
    bad = _layer(tmp_path, "bad", [("second/fixture", b"new")], malformed=True)
    with pytest.raises(OSError, match="invalid tar header"):
        _baseline(directory, good, bad)
    assert not (tmp_path / CACHE).exists()
    assert not list(tmp_path.glob(".cd-transfer-*"))

    bad[0].write_bytes(b"x" * bad[0].stat().st_size)
    with pytest.raises(RuntimeError, match="digest mismatch"):
        _baseline(directory, good, bad)
    assert not (tmp_path / CACHE).exists()
    assert not list(tmp_path.glob(".cd-transfer-*"))


@pytest.mark.parametrize("link", [os.symlink, os.link])
def test_planted_baseline_link_cannot_supply_or_receive_a_baseline(tmp_path, directory, link):
    layer = _layer(tmp_path, "blob", [("etc/fixture", b"new")])
    outside = tmp_path / "other.json"
    _write_cache(outside, {"version": 3, "digests": [layer[1]], "baseline": {"fake": ["dir", 0o755, 0, 0]}})
    cache = tmp_path / CACHE
    link(outside, cache)

    assert "etc/fixture" in _baseline(directory, layer)
    assert not cache.samefile(outside)
    assert "fake" in json.loads(outside.read_text())["baseline"]


def test_concurrent_misses_publish_a_complete_baseline(tmp_path, directory, monkeypatch):
    layer = _layer(tmp_path, "blob", [("etc/fixture", b"new")])
    build = layer_diff.baseline_from_layers
    barrier = threading.Barrier(2, timeout=10)

    def simultaneous_rebuild(*args, **kwargs):
        barrier.wait()
        return build(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(layer_diff, "baseline_from_layers", simultaneous_rebuild)
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(_baseline, directory, layer)
            second = pool.submit(_baseline, directory, layer)
            assert first.result() == second.result()

    layer[0].unlink()
    assert _baseline(directory, layer) == first.result()
    assert not list(tmp_path.glob(".cd-transfer-*"))


def test_oversized_baseline_is_not_published(tmp_path, directory, monkeypatch, capsys):
    layer = _layer(tmp_path, "blob", [("etc/fixture", b"new")])
    monkeypatch.setattr(layer_diff, "_BASELINE_CACHE_LIMIT", 16)

    assert "etc/fixture" in _baseline(directory, layer)
    assert not (tmp_path / CACHE).exists()
    assert "Could not save the image baseline" in capsys.readouterr().err
