"""Tests for the .install-incomplete marker: interrupted installs must be
detected and wiped on the next attempt instead of reported as 'already
exists', and a finished install must not carry the marker."""

from __future__ import annotations

import errno
import io
import json
import os
import tarfile
import urllib.error
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from chroot_distro.commands.install import _run_install
from chroot_distro.commands import install, reset
from chroot_distro.helpers import download, mount_manager
from chroot_distro.paths import container_incomplete_marker
from chroot_distro.syscalls.mount import MountInfo


@pytest.fixture
def containers(tmp_path):
    """Keep container and session state in temporary storage."""
    with (
        patch("chroot_distro.constants.CONTAINERS_DIR", str(tmp_path)),
        patch("chroot_distro.paths.CONTAINERS_DIR", str(tmp_path)),
        patch("chroot_distro.paths.RUNTIME_DIR", str(tmp_path / "runtime")),
    ):
        yield tmp_path


def _paths(tmp_path, name):
    cdir = tmp_path / name
    return cdir, cdir / "rootfs", cdir / ".install-incomplete"


@patch("chroot_distro.commands.install.pull_image", return_value=None)
@patch("chroot_distro.commands.install.log_info")
def test_successful_install_leaves_no_marker(mock_log, mock_pull, containers):
    cdir, rootfs, marker = _paths(containers, "alpine")
    _run_install("alpine", "alpine", None, None, "x86_64")
    assert rootfs.is_dir()
    assert not marker.exists()


def test_truncated_plain_archive_does_not_complete_install(containers, capsys):
    archive = containers / "archive.tar"
    directory = tarfile.TarInfo("etc")
    directory.type = tarfile.DIRTYPE
    archive.write_bytes(directory.tobuf())

    with pytest.raises(SystemExit) as exc:
        _run_install("box", str(archive), str(archive), None, "x86_64")

    _, rootfs, marker = _paths(containers, "box")
    assert exc.value.code == 1
    assert "invalid tar header or terminator" in capsys.readouterr().err
    assert marker.is_file()
    assert not list(rootfs.iterdir())


def test_install_reports_link_creation_failure_and_retains_marker(containers, monkeypatch, capsys):
    archive = containers / "archive.tar"
    link = tarfile.TarInfo("link")
    link.type = tarfile.SYMTYPE
    link.linkname = "target"
    with tarfile.open(archive, "w") as tf:
        tf.addfile(link)

    def refuse_symlink(*args, **kwargs):
        raise OSError(errno.EIO, "symlink write failed")

    monkeypatch.setattr(os, "symlink", refuse_symlink)
    with pytest.raises(SystemExit, match="1"):
        _run_install("box", str(archive), str(archive), None, "x86_64")

    assert _paths(containers, "box")[2].is_file()
    error = capsys.readouterr().err
    assert "symlink write failed" in error
    assert "Finished installation" not in error


def test_install_hints_allow_non_utf8_passwd_after_publication(containers, capsys):
    archive = containers / "archive.tar"
    passwd = b"root:x:0:0:\xff:/root:/bin/sh\n"
    with tarfile.open(archive, "w") as tf:
        entry = tarfile.TarInfo("etc/passwd")
        entry.size = len(passwd)
        tf.addfile(entry, io.BytesIO(passwd))
        shell = tarfile.TarInfo("bin/sh")
        shell.mode = 0o755
        tf.addfile(shell)

    _run_install("box", str(archive), str(archive), None, "x86_64")

    assert not _paths(containers, "box")[2].exists()
    output = capsys.readouterr().err
    assert "Finished installation" in output
    assert "login box" in output


def test_local_backup_does_not_publish_non_registry_source(containers):
    archive = containers / "backup.tar"
    metadata = b'{"image_ref":"https://example.com/archive.tar?token=private","image_config":null}'
    with tarfile.open(archive, "w") as tf:
        entry = tarfile.TarInfo("old/manifest.json")
        entry.size = len(metadata)
        tf.addfile(entry, io.BytesIO(metadata))
        rootfs = tarfile.TarInfo("old/rootfs")
        rootfs.type = tarfile.DIRTYPE
        tf.addfile(rootfs)

    _run_install("box", str(archive), str(archive), None, "x86_64")

    saved = json.loads((containers / "box/manifest.json").read_text())
    assert saved["image_ref"] == ""
    assert saved["image_config"] == {}


@pytest.mark.parametrize("field", ["Labels", "ExposedPorts"])
def test_install_refuses_metadata_with_invalid_runtime_maps(containers, monkeypatch, capsys, field):
    config = {"config": {field: "invalid"}}
    monkeypatch.setattr(install, "pull_image", lambda *_args, **_kwargs: {"image_config": config})

    with pytest.raises(SystemExit, match="1"):
        _run_install("box", "alpine", None, None, "x86_64")

    cdir, _, marker = _paths(containers, "box")
    assert marker.is_file()
    assert not (cdir / "manifest.json").exists()
    assert f"{field} must be an object" in capsys.readouterr().err


@patch("chroot_distro.commands.install.pull_image", return_value=None)
@patch("chroot_distro.commands.install.log_info")
def test_marker_exists_while_install_runs(mock_log, mock_pull, containers):
    """The marker must be on disk before any rootfs content is written."""
    cdir, rootfs, marker = _paths(containers, "alpine")
    seen = {}

    def _pull(image_ref, rootfs_dir, arch, **kwargs):
        seen["marker_during_pull"] = marker.exists()
        return

    mock_pull.side_effect = _pull
    _run_install("alpine", "alpine", None, None, "x86_64")
    assert seen["marker_during_pull"] is True
    assert not marker.exists()


@patch("chroot_distro.commands.install.pull_image", return_value=None)
@patch("chroot_distro.commands.install.log_info")
def test_interrupted_leftover_is_wiped_and_reinstalled(mock_log, mock_pull, containers):
    """rootfs + marker = aborted install: wipe it and proceed, no error."""
    cdir, rootfs, marker = _paths(containers, "ubuntu")
    rootfs.mkdir(parents=True)
    (rootfs / "partial-layer-data").write_bytes(b"\x00" * 10)
    marker.touch()
    (cdir / "manifest.json").write_text(json.dumps({"image_ref": "ubuntu", "arch": "x86_64"}))
    mock_pull.side_effect = lambda *a, before_apply=None, **kw: before_apply()

    _run_install("ubuntu", "ubuntu", None, None, "x86_64")

    assert not marker.exists()
    assert not (rootfs / "partial-layer-data").exists()  # old remnants gone
    assert rootfs.is_dir()  # fresh install created a new rootfs
    mock_pull.assert_called_once()
    mock_log.assert_any_call("Found remnants of an interrupted install of 'ubuntu'. Removing and reinstalling...")


def test_install_refuses_retry_if_rootfs_moves_during_mount_check(containers, monkeypatch, capsys):
    container, rootfs, marker = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    marker.touch()
    (container / "manifest.json").write_text(json.dumps({"image_ref": "alpine", "arch": "x86_64"}))
    (rootfs / "preserved").write_text("keep")
    moved = container.with_name("moved")

    def move_during_scan():
        container.rename(moved)
        return {}

    monkeypatch.setattr(mount_manager, "read_mountinfo", move_during_scan)
    with pytest.raises(SystemExit, match="1"):
        _run_install("box", "alpine", None, None, "x86_64")
    assert "Failed to install" in capsys.readouterr().err
    assert (moved / rootfs.name / "preserved").read_text() == "keep"
    assert (moved / marker.name).is_file()


@patch("chroot_distro.commands.install.pull_image", return_value=None)
@patch("chroot_distro.commands.install.log_info")
def test_completed_container_still_refuses_reinstall(mock_log, mock_pull, containers):
    """rootfs without marker = a real container: must still hard-refuse."""
    cdir, rootfs, marker = _paths(containers, "ubuntu")
    rootfs.mkdir(parents=True)

    with pytest.raises(SystemExit) as exc_info:
        _run_install("ubuntu", "ubuntu", None, None, "x86_64")
    assert exc_info.value.code == 1
    mock_pull.assert_not_called()
    assert rootfs.is_dir()  # untouched


@patch("chroot_distro.commands.install.pull_image", side_effect=RuntimeError("network died"))
@patch("chroot_distro.commands.install.log_info")
@patch("chroot_distro.commands.install.log_error")
def test_failed_install_retains_marked_payload(mock_err, mock_log, mock_pull, containers):
    """Handled failures retain the marker for automatic retry."""
    cdir, rootfs, marker = _paths(containers, "debian")
    with pytest.raises(SystemExit):
        _run_install("debian", "debian", None, None, "x86_64")
    assert rootfs.is_dir()
    assert marker.is_file()


def test_container_incomplete_marker_path():
    path = container_incomplete_marker("ubuntu")
    assert path.endswith(os.path.join("ubuntu", ".install-incomplete"))


def test_install_url_diagnostics_keep_request_credentials_private(containers, monkeypatch, capsys):
    url = "https://user:password@example.com/archive.tar?token=secret#fragment"
    monkeypatch.setattr(install, "BASE_CACHE_DIR", str(containers / "cache"))
    monkeypatch.setattr("chroot_distro.constants.layer_download_workers", lambda: 1)
    monkeypatch.setenv("CD_DOWNLOAD_MAX_RETRIES", "1")
    monkeypatch.setattr(download.time, "sleep", lambda _: None)

    def open_response(req, **_):
        assert req.full_url == url
        raise urllib.error.HTTPError(url, 503, f"Echoed {url}", {}, None)

    monkeypatch.setattr(download, "http_opener", lambda **_: SimpleNamespace(open=open_response))

    with pytest.raises(SystemExit):
        _run_install("box", url, None, url, "x86_64")

    error = capsys.readouterr().err
    assert "attempt 1/2 failed (HTTP 503)" in error
    assert "Failed to install: Cannot download from 'https://example.com': HTTP 503" in error
    assert all(value not in error for value in ("user:", "password", "archive.tar", "secret", "fragment"))


@pytest.mark.parametrize("metadata", [
    {"image_ref": "https://user:password@example.com/archive.tar?token=secret#fragment"},
    {"image_ref": ""},
    {"image_ref": "image@sha256:" + "a" * 63},
    {"image_ref": "example.com/image:stable", "arch": ["amd64"]},
    [],
])
def test_reset_refuses_invalid_source_before_teardown(containers, monkeypatch, capsys, metadata):
    container, rootfs, _ = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    (container / "manifest.json").write_text(json.dumps(metadata))
    monkeypatch.setattr(reset, "ContainerLock", lambda *args, **kwargs: nullcontext())

    def unexpected(*args):
        pytest.fail("reset must validate its source before teardown")

    monkeypatch.setattr(reset.session, "get_active_chroot_pids", unexpected)
    with pytest.raises(SystemExit, match="1"):
        reset.command_reset(SimpleNamespace(container_name="box"))

    error = capsys.readouterr().err
    assert "for reset" in error
    assert all(part not in error for part in ("password", "secret", "fragment"))
    assert rootfs.is_dir()


def test_reset_uses_registry_path_for_archive_suffixed_tag(containers, monkeypatch):
    container, rootfs, _ = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    ref = "example.com/image:release.tar"
    (container / "manifest.json").write_text(json.dumps({"image_ref": ref, "arch": "linux/amd64"}))
    monkeypatch.setattr(reset, "ContainerLock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(reset.session, "get_active_chroot_pids", lambda _: [])
    monkeypatch.setattr(reset.mount_manager, "ensure_no_mounts", lambda _: None)
    monkeypatch.setattr(install, "IS_TERMUX", False)
    monkeypatch.setattr(install, "resolve_image", lambda *a, **kw: (SimpleNamespace(manifest={}, config={}), "", None))
    with patch.object(install, "pull_image", side_effect=lambda *a, before_apply=None, **kw: before_apply()) as pull:
        reset.command_reset(SimpleNamespace(container_name="box"))

    pull.assert_called_once()
    assert pull.call_args.args[0] == ref
    assert pull.call_args.args[2].architecture == "amd64"
    assert rootfs.is_dir()


def test_reset_preserves_rootfs_when_root_mount_is_still_live(containers, monkeypatch):
    container, rootfs, _ = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    preserved = rootfs / "preserved"
    preserved.touch()
    (container / "manifest.json").write_text(json.dumps({"image_ref": "alpine:latest", "arch": "amd64"}))
    monkeypatch.setattr(reset, "ContainerLock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(reset.session, "get_active_chroot_pids", lambda _: [])
    mount = MountInfo(1, 2, "0:1", "/", str(rootfs), "rw")
    monkeypatch.setattr(reset.mount_manager, "read_mountinfo", lambda: {1: mount})
    with pytest.raises(SystemExit, match="1"):
        reset.command_reset(SimpleNamespace(container_name="box"))
    assert preserved.exists()


@pytest.mark.parametrize("failure", ["clear", "pull"])
def test_reset_keeps_saved_ref_and_marker_until_retry_succeeds(containers, monkeypatch, failure):
    from chroot_distro import paths

    container, rootfs, marker = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    (rootfs / "content").touch()
    manifest = container / "manifest.json"
    original = {"image_ref": "example.com/testing:v1", "arch": "x86_64"}
    manifest.write_text(json.dumps(original))
    monkeypatch.setattr(reset, "ContainerLock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(reset.session, "get_active_chroot_pids", lambda _: [])
    monkeypatch.setattr(reset.session, "has_active_session", lambda _: False)
    monkeypatch.setattr(reset.session_stop, "cleanup_idle", lambda *_: None)
    monkeypatch.setattr(install, "IS_TERMUX", False)
    monkeypatch.setattr(install, "resolve_image", lambda *a, **kw: (SimpleNamespace(manifest={}, config={}), "", None))

    def successful_pull(ref, rootfs_fd, *_args, before_apply=None, **_kwargs):
        assert ref == original["image_ref"]
        before_apply()
        assert marker.exists()
        assert not (rootfs / "content").exists()
        return original

    pull = Mock(side_effect=successful_pull)
    monkeypatch.setattr(install, "pull_image", pull)
    args = SimpleNamespace(container_name="box")
    with monkeypatch.context() as fault:
        if failure == "clear":
            fault.setattr(install, "clear_incomplete_rootfs", Mock(side_effect=OSError("injected")))
        else:
            def failed_pull(*a, before_apply=None, **kw):
                before_apply()
                raise RuntimeError("injected")
            fault.setattr(install, "pull_image", Mock(side_effect=failed_pull))
        with pytest.raises(SystemExit, match="1"):
            reset.command_reset(args)

    assert pull.call_count == (1 if failure == "clear" else 0)
    assert marker.exists()
    assert (rootfs / "content").exists() == (failure == "clear")
    assert json.loads(manifest.read_text()) == original
    assert paths.discover_containers() == ([], ["box"])
    pull.reset_mock()
    reset.command_reset(args)
    pull.assert_called_once()
    assert paths.discover_containers() == (["box"], [])


def test_active_reset_leaves_rootfs_and_manifest_unchanged(containers, monkeypatch):
    container, rootfs, marker = _paths(containers, "box")
    rootfs.mkdir(parents=True)
    kept = rootfs / "content"
    kept.touch()
    manifest = container / "manifest.json"
    manifest.write_text('{"image_ref":"alpine:latest"}')
    monkeypatch.setattr(reset, "ContainerLock", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(reset.session, "get_active_chroot_pids", lambda _: [123])
    with pytest.raises(SystemExit, match="1"):
        reset.command_reset(SimpleNamespace(container_name="box"))
    assert kept.is_file()
    assert not marker.exists()
    assert manifest.read_text() == '{"image_ref":"alpine:latest"}'
