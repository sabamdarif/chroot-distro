"""Registry preflight and manifest-authorized, idle rootfs replacement."""

import json
import os
import urllib.error
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from chroot_distro import dirfd, locking, paths
from chroot_distro.commands import install
from chroot_distro.exceptions import LockConflictError
from chroot_distro.helpers import mount_manager, session, session_stop
from chroot_distro.helpers.docker import pull


@pytest.fixture(params=["linux", "termux"])
def storage(request, tmp_path, monkeypatch):
    anchor = tmp_path / "anchor"
    runtime = anchor / ("var/lib/chroot-distro" if request.param == "termux" else "chroot-distro")
    monkeypatch.setattr(paths, "IS_TERMUX", request.param == "termux")
    monkeypatch.setattr(paths, "TERMUX_PREFIX", str(anchor))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(runtime / "containers"))
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(runtime))
    monkeypatch.setattr(install, "IS_TERMUX", False)
    monkeypatch.setattr(install, "get_device_cpu_arch", lambda: "x86_64")
    monkeypatch.setattr(install, "_print_start_hints", Mock())
    monkeypatch.setattr(session, "get_active_chroot_pids", lambda _: [])
    monkeypatch.setattr(session, "has_active_session", lambda _: False)
    monkeypatch.setattr(session_stop, "cleanup_idle", Mock())
    image = pull._Image({"layers": []}, {"config": {}}, [], {})
    resolved = (image, "", None)
    monkeypatch.setattr(install, "resolve_image", Mock(return_value=resolved))

    def apply(ref, rootfs_fd, platform, *, before_apply=None, resolved=None, **kwargs):
        assert locking.container_busy_status("box") == "in use"
        assert resolved is not None
        if before_apply is not None:
            before_apply()
        fd, _ = dirfd.open_new_at(rootfs_fd, "new")
        os.close(fd)
        return {"manifest": resolved[0].manifest, "image_config": resolved[0].config}

    monkeypatch.setattr(install, "pull_image", Mock(side_effect=apply))
    return runtime


def existing(storage, source="alpine:old", arch="x86_64", *, incomplete=False):
    rootfs = storage / "containers/box/rootfs"
    rootfs.mkdir(parents=True)
    (rootfs / "old").write_text("KEEP")
    (rootfs.parent / "manifest.json").write_text(json.dumps({"image_ref": source, "arch": arch}))
    if incomplete:
        (rootfs.parent / ".install-incomplete").touch()
    return rootfs


def run(ref="alpine:new"):
    install.command_install(SimpleNamespace(image_ref=[ref], custom_container_name="box"))


@pytest.mark.parametrize("source,ref", [
    ("alpine:old", "docker.io/library/alpine:new"),
    ("index.docker.io/alpine:old", "alpine"),
    ("DOCKER.IO/alpine:old", "alpine:new"),
    ("REGISTRY.EXAMPLE/team/image:old", "registry.example/team/image:new"),
    ("alpine:old", "alpine:new@sha256:" + "a" * 64),
])
def test_same_source_replaces_rootfs_and_publishes_requested_reference(storage, capsys, source, ref):
    rootfs = existing(storage, source, arch="linux/amd64")
    run(ref)
    assert not (rootfs / "old").exists()
    assert (rootfs / "new").is_file()
    assert json.loads((rootfs.parent / "manifest.json").read_text())["image_ref"] == ref
    assert not (rootfs.parent / ".install-incomplete").exists()
    output = capsys.readouterr().err
    assert "Local changes and installed packages will be lost" in output
    assert output.index("will be lost") < output.index("Installing")
    install.resolve_image.assert_called_once()
    assert install.pull_image.call_args.kwargs["resolved"] is install.resolve_image.return_value
    assert locking.container_busy_status("box") == "idle"
    assert not (storage / "locks").exists()


@pytest.mark.parametrize("source,arch", [
    ("debian", "x86_64"), ("elsewhere.example/library/alpine", "x86_64"),
    ("alpine", "aarch64"), ("alpine", "invalid"), ("alpine", None),
])
@pytest.mark.parametrize("incomplete", [False, True])
def test_different_or_unknown_source_never_clears_files(storage, source, arch, incomplete):
    rootfs = existing(storage, source, arch, incomplete=incomplete)
    before = (rootfs.parent / "manifest.json").read_bytes()
    with pytest.raises(SystemExit, match="1"):
        run()
    assert (rootfs / "old").read_text() == "KEEP"
    assert (rootfs.parent / "manifest.json").read_bytes() == before
    assert (rootfs.parent / ".install-incomplete").exists() == incomplete
    install.pull_image.assert_not_called()
    session_stop.cleanup_idle.assert_not_called()
    assert locking.container_busy_status("box") == "idle"


@pytest.mark.parametrize("metadata", [None, "broken JSON", "[]", '{"image_ref":false,"arch":"x86_64"}',
    '{"image_ref":"alpine","arch":"x86_64","manifest":[]}',
    '{"image_ref":"alpine","arch":"x86_64","image_config":{"config":[]}}'])
def test_invalid_metadata_does_not_authorize_replacement(storage, metadata):
    rootfs = existing(storage)
    manifest = rootfs.parent / "manifest.json"
    if metadata is None:
        manifest.unlink()
    else:
        manifest.write_text(metadata)
    with pytest.raises(SystemExit, match="1"):
        run()
    assert (rootfs / "old").read_text() == "KEEP"
    install.pull_image.assert_not_called()


@pytest.mark.parametrize("failure", ["process", "session", "mount", "download", "extract"])
def test_failure_preserves_rootfs_until_application_and_releases_lock(storage, monkeypatch, failure):
    rootfs = existing(storage)
    before = (rootfs.parent / "manifest.json").read_bytes()
    if failure == "process":
        monkeypatch.setattr(session, "get_active_chroot_pids", lambda _: [123])
    elif failure == "session":
        monkeypatch.setattr(session, "has_active_session", lambda _: True)
    elif failure == "mount":
        monkeypatch.setattr(mount_manager, "ensure_no_mounts", Mock(side_effect=OSError("active mounts")))
    else:
        def failed(*args, before_apply=None, **kwargs):
            if failure == "extract":
                before_apply()
            raise RuntimeError("injected")
        monkeypatch.setattr(install, "pull_image", Mock(side_effect=failed))
    with pytest.raises(SystemExit, match="1"):
        run()
    if failure == "extract":
        assert not (rootfs / "old").exists()
        assert (rootfs.parent / ".install-incomplete").is_file()
    else:
        assert (rootfs / "old").read_text() == "KEEP"
        assert (rootfs.parent / "manifest.json").read_bytes() == before
        assert not (rootfs.parent / ".install-incomplete").exists()
    with locking.ContainerLock("box", exclusive=True):
        pass


@pytest.mark.parametrize("previous", [False, True])
@pytest.mark.parametrize("failure", ["lookup", "network", "platform"])
def test_failed_preflight_creates_no_container_or_lock(storage, protected_runtime, monkeypatch, previous, failure):
    if previous:
        rootfs = existing(storage)
        with locking.ContainerLock("box", True):
            pass
    old_locks = list(protected_runtime.glob("*.lock"))
    old_identities = [p.stat().st_ino for p in old_locks]
    error = {
        "lookup": urllib.error.HTTPError("https://registry.example", 404, "not found", {}, None),
        "network": urllib.error.URLError("unreachable"),
        "platform": RuntimeError("No image found for requested platform"),
    }[failure]
    monkeypatch.setattr(install, "resolve_image", Mock(side_effect=error))
    lock = Mock()
    monkeypatch.setattr(install, "ContainerLock", lock)
    with pytest.raises(SystemExit, match="1"):
        run("debain")
    lock.assert_not_called()
    assert list(protected_runtime.glob("*.lock")) == old_locks
    assert [p.stat().st_ino for p in old_locks] == old_identities
    if previous:
        assert (rootfs / "old").read_text() == "KEEP"
    else:
        assert not storage.exists()


def test_install_rechecks_name_after_resolution(storage, monkeypatch):
    resolved = install.resolve_image.return_value
    def resolve(*args, **kwargs):
        existing(storage, source="debian")
        return resolved
    monkeypatch.setattr(install, "resolve_image", Mock(side_effect=resolve))
    with pytest.raises(SystemExit, match="1"):
        run()
    assert (storage / "containers/box/rootfs/old").read_text() == "KEEP"
    install.pull_image.assert_not_called()


def test_install_cannot_replace_a_live_lock_holder(storage):
    rootfs = existing(storage)
    with locking.ContainerLock("box", exclusive=False):
        with pytest.raises(LockConflictError):
            run()
    assert (rootfs / "old").read_text() == "KEEP"
    install.pull_image.assert_not_called()


def test_failed_install_retains_source_for_retry(storage, monkeypatch):
    successful = install.pull_image.side_effect
    with monkeypatch.context() as fault:
        fault.setattr(install, "pull_image", Mock(side_effect=RuntimeError("injected")))
        with pytest.raises(SystemExit, match="1"):
            run()
    rootfs = storage / "containers/box/rootfs"
    assert (rootfs.parent / ".install-incomplete").is_file()
    assert json.loads((rootfs.parent / "manifest.json").read_text())["image_ref"] == "alpine:new"
    install.pull_image.side_effect = successful
    run()
    assert (rootfs / "new").is_file()
    assert not (rootfs.parent / ".install-incomplete").exists()
