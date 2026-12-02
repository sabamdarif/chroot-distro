"""Tests for the diff image-baseline cache."""

import json
from unittest.mock import patch

from chroot_distro.helpers import layer_diff


def test_cache_miss_builds_and_writes(tmp_path):
    cache = tmp_path / "diff_baseline.json"
    fake_baseline = {"usr/bin/foo": ("file", 10), "etc": ("dir",)}
    digests = ["sha256:a", "sha256:b"]

    with patch.object(layer_diff, "baseline_from_layers", return_value=fake_baseline) as m:
        result = layer_diff.cached_baseline_from_layers(["/l/a", "/l/b"], digests, str(cache))

    m.assert_called_once()
    assert result == fake_baseline
    on_disk = json.loads(cache.read_text())
    assert on_disk["digests"] == digests
    assert on_disk["version"] == layer_diff._BASELINE_CACHE_VERSION


def test_cache_hit_skips_rebuild(tmp_path):
    cache = tmp_path / "diff_baseline.json"
    digests = ["sha256:a"]
    cache.write_text(
        json.dumps(
            {
                "version": layer_diff._BASELINE_CACHE_VERSION,
                "digests": digests,
                "baseline": {"usr/bin/foo": ["file", 10], "etc": ["dir"]},
            }
        )
    )

    with patch.object(layer_diff, "baseline_from_layers") as m:
        result = layer_diff.cached_baseline_from_layers(["/l/a"], digests, str(cache))

    m.assert_not_called()
    # Tuples restored from JSON lists
    assert result == {"usr/bin/foo": ("file", 10), "etc": ("dir",)}


def test_cache_digest_mismatch_rebuilds(tmp_path):
    cache = tmp_path / "diff_baseline.json"
    cache.write_text(
        json.dumps(
            {
                "version": layer_diff._BASELINE_CACHE_VERSION,
                "digests": ["sha256:old"],
                "baseline": {"a": ["file", 1]},
            }
        )
    )
    rebuilt = {"b": ("file", 2)}

    with patch.object(layer_diff, "baseline_from_layers", return_value=rebuilt) as m:
        result = layer_diff.cached_baseline_from_layers(["/l/new"], ["sha256:new"], str(cache))

    m.assert_called_once()
    assert result == rebuilt
    assert json.loads(cache.read_text())["digests"] == ["sha256:new"]


def test_corrupt_cache_falls_back(tmp_path):
    cache = tmp_path / "diff_baseline.json"
    cache.write_text("{ not json")
    rebuilt = {"x": ("file", 3)}

    with patch.object(layer_diff, "baseline_from_layers", return_value=rebuilt) as m:
        result = layer_diff.cached_baseline_from_layers(["/l/x"], ["sha256:x"], str(cache))

    m.assert_called_once()
    assert result == rebuilt


def _image_layer(tmp_path, *, malformed=False):
    import hashlib
    import io
    import sys

    if sys.version_info >= (3, 14):
        import tarfile
    else:
        from backports.zstd import tarfile

    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        entry = tarfile.TarInfo("etc/fixture")
        entry.size = 3
        archive.addfile(entry, io.BytesIO(b"new"))
    data = stream.getvalue()
    if malformed:
        data = data[:1024] + b"X" * 512 + data[1536:]
    path = tmp_path / "blob"
    path.write_bytes(data)
    return path, "sha256:" + hashlib.sha256(data).hexdigest()


def test_old_baseline_is_rebuilt_and_remains_available_without_the_layer(tmp_path):
    layer, digest = _image_layer(tmp_path)
    cache = tmp_path / "baseline.json"
    cache.write_text(json.dumps({"version": 1, "digests": [digest], "baseline": {}}))

    baseline = layer_diff.cached_baseline_from_layers([str(layer)], [digest], str(cache))
    assert baseline == {"etc/fixture": ("file", 3)}
    assert json.loads(cache.read_text())["version"] == 2
    layer.unlink()
    assert layer_diff.cached_baseline_from_layers([str(layer)], [digest], str(cache)) == baseline


def test_unverified_and_incomplete_layers_do_not_produce_baselines(tmp_path):
    import pytest

    layer, digest = _image_layer(tmp_path, malformed=True)
    cache = tmp_path / "baseline.json"
    with pytest.raises(RuntimeError, match="invalid tar header"):
        layer_diff.cached_baseline_from_layers([str(layer)], [digest], str(cache))
    assert not cache.exists()

    layer.write_bytes(b"x" * layer.stat().st_size)
    with pytest.raises(RuntimeError, match="digest mismatch"):
        layer_diff.cached_baseline_from_layers([str(layer)], [digest], str(cache))
    assert not cache.exists()


def test_planted_baseline_symlink_cannot_supply_or_receive_a_baseline(tmp_path):
    layer, digest = _image_layer(tmp_path)
    outside = tmp_path / "other.json"
    outside.write_text(json.dumps({"version": 2, "digests": [digest], "baseline": {"fake": ["dir"]}}))
    cache = tmp_path / "baseline.json"
    cache.symlink_to(outside)

    result = layer_diff.cached_baseline_from_layers([str(layer)], [digest], str(cache))

    assert result == {"etc/fixture": ("file", 3)}
    assert not cache.is_symlink()
    assert "fake" in outside.read_text()
