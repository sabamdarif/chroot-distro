import json
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from chroot_distro import paths

from chroot_distro.commands.list_cmd import (
    _ContainerRow,
    _format_table,
    _read_manifest_info,
    command_list,
)


def test_command_list_empty():
    with (
        patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=([], [])),
        patch("chroot_distro.commands.list_cmd.msg") as mock_msg,
        patch("chroot_distro.message.C", dict.fromkeys(["YELLOW", "CYAN", "GREEN", "RST"], "")),
    ):
        args = MagicMock()
        args.quiet = False
        args.json = False
        command_list(args)
        mock_msg.assert_any_call("No containers are installed.")


def test_command_list_with_items():
    rows = [
        _ContainerRow("alpine", "12.0 MiB", "alpine:3.21 (aarch64)", "idle"),
        _ContainerRow("debian", "250.5 MiB", "debian:bookworm (x86_64)", "in use (PID 99: login)"),
    ]
    with (
        patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=(["alpine", "debian"], [])),
        patch("chroot_distro.commands.list_cmd._container_row", side_effect=rows),
        patch("chroot_distro.commands.list_cmd.loading_line") as mock_loading,
        patch("chroot_distro.commands.list_cmd.msg") as mock_msg,
        patch(
            "chroot_distro.message.C",
            {
                "YELLOW": "",
                "CYAN": "",
                "GREEN": "",
                "RST": "",
                "BCYAN": "",
            },
        ),
    ):
        mock_loading.return_value.__enter__.return_value = lambda _text: None
        args = MagicMock()
        args.quiet = False
        args.json = False
        command_list(args)
        mock_loading.assert_called_once()
        printed = [str(c.args[0]) for c in mock_msg.call_args_list if c.args]
        assert any("NAME" in line and "SIZE" in line and "SOURCE" in line for line in printed)
        assert any("alpine" in line and "12.0 MiB" in line for line in printed)
        assert any("in use (PID 99: login)" in line for line in printed)


def test_command_list_quiet(capsys):
    with patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=(["alpine", "debian"], ["broken"])):
        args = MagicMock()
        args.quiet = True
        args.json = False
        command_list(args)
    assert capsys.readouterr().out == "alpine\ndebian\n"


def test_read_image_source_from_manifest(tmp_path, monkeypatch):
    containers = tmp_path / "containers"
    name = "demo"
    rootfs = containers / name / "rootfs"
    rootfs.mkdir(parents=True)
    manifest = containers / name / "manifest.json"
    manifest.write_text(
        '{"image_ref": "ubuntu:24.04", "arch": "aarch64"}',
        encoding="utf-8",
    )
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(containers))
    assert _read_manifest_info(name).source == "ubuntu:24.04 (aarch64)"


def test_read_image_source_permission_denied(monkeypatch):
    import errno

    def _deny_open(*_args, **_kwargs):
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr("chroot_distro.commands.list_cmd.read_container_manifest", _deny_open)
    assert _read_manifest_info("alpine").source == "alpine"


def test_read_image_source_without_manifest(tmp_path, monkeypatch):
    containers = tmp_path / "containers"
    name = "plain"
    (containers / name / "rootfs").mkdir(parents=True)
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(containers))
    assert _read_manifest_info(name).source == "local archive"


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX permissions")
def test_list_hides_legacy_archive_url_and_leaves_manifest_private(tmp_path, monkeypatch, capsys):
    _make_container(tmp_path, "box")
    manifest = tmp_path / "box" / "manifest.json"
    data = {"image_ref": "https://user:password@example.com/archive.tar?token=secret#fragment"}
    manifest.write_text(json.dumps(data), encoding="utf-8")
    manifest.chmod(0o600)
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(tmp_path))

    command_list(SimpleNamespace(verbose=True))
    text_output = capsys.readouterr().err
    assert "URL archive" in text_output
    command_list(SimpleNamespace(json=True))
    json_output = capsys.readouterr().out
    row = json.loads(json_output)["containers"][0]
    assert row["source"] == "URL archive"
    assert row["image_ref"] is None
    assert all(value not in text_output + json_output for value in ("password", "secret", "fragment"))
    assert _read_manifest_info("box").source_url == ""
    assert manifest.stat().st_mode & 0o777 == 0o600
    assert json.loads(manifest.read_text()) == data


def test_format_table_aligns_columns():
    rows = [
        _ContainerRow("a", "1.0 MiB", "alpine:3", "idle"),
        _ContainerRow("long-name", "10.0 GiB", "ghcr.io/org/image:tag (x86_64)", "in use (PID 1: login)"),
    ]
    with patch("chroot_distro.message.C", dict.fromkeys(["GREEN", "CYAN", "YELLOW", "BCYAN", "RST"], "")):
        lines = _format_table(rows)
    assert len(lines) == 3
    assert "NAME" in lines[0]
    assert "SOURCE" in lines[0]
    assert "STATUS" in lines[0]
    assert "long-name" in lines[2]
    assert "ghcr.io/org/image:tag" in lines[2]


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX filenames")
def test_list_escapes_human_output_and_preserves_json(tmp_path, monkeypatch, capsys):
    bad = "bad\x1b[2J\x9b\u202e\nnext"
    escaped = r"bad\e[2J\x9b\u202e\nnext"
    name = "box"
    shown_name = name
    incomplete = "partial"
    _make_container(tmp_path, name)
    _make_container(tmp_path, "safe")
    _make_container(tmp_path, incomplete, incomplete=True)
    manifest = {
        "image_ref": bad,
        "image_config": {
            "config": {
                "Labels": {"org.opencontainers.image.source": bad, "IMAGE_TYPE": 123},
                "User": bad,
                "WorkingDir": "/" + name,
                "ExposedPorts": {bad: {}},
            },
        },
    }
    (tmp_path / name / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(tmp_path))
    monkeypatch.setattr("chroot_distro.commands.list_cmd.container_busy_status", lambda _: f"in use ({bad})")

    command_list(SimpleNamespace(verbose=True))
    out, err = capsys.readouterr()
    assert not out
    assert all(control not in err for control in ("\x1b[2J", "\x9b", "\u202e", "\nnext"))
    assert f"Scanning {shown_name} (1/2)" in err
    assert f"Source:  {escaped}" in err
    assert "IMAGE_TYPE must be a string" in err
    assert f"User:    {escaped}" in err
    assert f"WorkDir: /{shown_name}" in err
    assert f"Ports:   {escaped}" in err
    assert "Incomplete container(s): partial" in err
    table = [line for line in err.splitlines() if "in use (" in line]
    assert len(table) == 2
    assert table[0].index("in use (") == table[1].index("in use (")

    command_list(SimpleNamespace(json=True))
    out, err = capsys.readouterr()
    assert "IMAGE_TYPE must be a string" in err
    document = json.loads(out)
    row = document["containers"][0]
    assert row["name"] == name
    assert row["source"] == row["source_url"] == row["user"] == bad
    assert row["status"] == f"in use ({bad})"
    assert row["workdir"] == "/" + name
    assert row["ports"] == [bad]
    assert row["image_type"] is None
    assert "IMAGE_TYPE" in row["metadata_error"]
    assert document["incomplete"] == [incomplete]


def test_iter_container_names_permission_denied(monkeypatch):
    import errno

    import chroot_distro.commands.list_cmd as list_cmd

    def _deny_listdir(*_args, **_kwargs):
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(paths, "open_containers_dir", _deny_listdir)

    mock_warn = MagicMock()
    monkeypatch.setattr(paths, "warn", mock_warn)

    CONTAINERS_DIR = paths.CONTAINERS_DIR
    _iter_container_names = list_cmd._iter_container_names
    assert _iter_container_names() == ([], [])
    mock_warn.assert_called_once_with(f"Permission denied: cannot read containers directory '{CONTAINERS_DIR}'")


def _make_container(containers, name, *, incomplete=False):
    (containers / name / "rootfs").mkdir(parents=True)
    if incomplete:
        (containers / name / ".install-incomplete").touch()


def test_iter_container_names_enoent_empty(monkeypatch):
    """A missing containers directory is the normal fresh state, not an error."""
    import errno

    import chroot_distro.commands.list_cmd as list_cmd

    def _enoent_listdir(*_args, **_kwargs):
        raise OSError(errno.ENOENT, "No such file or directory")

    monkeypatch.setattr(paths, "open_containers_dir", _enoent_listdir)

    mock_warn = MagicMock()
    monkeypatch.setattr(paths, "warn", mock_warn)

    _iter_container_names = list_cmd._iter_container_names
    assert _iter_container_names() == ([], [])
    mock_warn.assert_not_called()


def test_iter_container_names_separates_incomplete(tmp_path, monkeypatch):
    """Leftovers from interrupted installs must not be listed as installed."""
    containers = tmp_path / "containers"
    _make_container(containers, "alpine")
    _make_container(containers, "ubuntu", incomplete=True)
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(containers))

    from chroot_distro.commands.list_cmd import _iter_container_names

    installed, incomplete = _iter_container_names()
    assert installed == ["alpine"]
    assert incomplete == ["ubuntu"]


def test_command_list_mentions_interrupted_installs():
    with (
        patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=([], ["ubuntu"])),
        patch("chroot_distro.commands.list_cmd.msg") as mock_msg,
        patch("chroot_distro.message.C", dict.fromkeys(["YELLOW", "CYAN", "GREEN", "RST"], "")),
    ):
        args = MagicMock()
        args.quiet = False
        args.json = False
        command_list(args)
        printed = [str(c.args[0]) for c in mock_msg.call_args_list if c.args]
        assert any("No containers are installed." in line for line in printed)
        assert any("Incomplete container(s)" in line and "ubuntu" in line for line in printed)


def test_installed_containers_excludes_incomplete(tmp_path, monkeypatch):
    containers = tmp_path / "containers"
    _make_container(containers, "alpine")
    _make_container(containers, "debian", incomplete=True)
    monkeypatch.setattr("chroot_distro.paths.CONTAINERS_DIR", str(containers))

    from chroot_distro.paths import installed_containers

    assert installed_containers() == ["alpine"]


def test_command_list_json_carries_numbers_and_booleans(capsys):
    from chroot_distro.commands.list_cmd import _ManifestInfo

    row = _ContainerRow(
        name="ubuntu",
        size="87.0 MiB",
        source="ubuntu:24.04 (aarch64)",
        status="in use (PID 1: login)",
        size_bytes=91234567,
        manifest=_ManifestInfo(
            source="ubuntu:24.04 (aarch64)",
            image_ref="ubuntu:24.04",
            arch="aarch64",
            source_url="https://example.invalid/src",
            image_type="docker",
            user="root",
            workdir="/app",
            ports=("80/tcp", "443/tcp"),
        ),
    )
    with (
        patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=(["ubuntu"], ["broken"])),
        patch("chroot_distro.commands.list_cmd._container_row", return_value=row),
    ):
        args = MagicMock()
        args.quiet = False
        args.verbose = False
        args.json = True
        command_list(args)

    document = json.loads(capsys.readouterr().out)
    container = document["containers"][0]
    assert container["size_bytes"] == 91234567
    assert container["in_use"] is True
    assert container["image_ref"] == "ubuntu:24.04"
    assert container["arch"] == "aarch64"
    assert container["ports"] == ["80/tcp", "443/tcp"]
    assert document["incomplete"] == ["broken"]


def test_command_list_json_leaves_absent_fields_null(capsys):
    row = _ContainerRow("plain", "1 B", "local archive", "idle", size_bytes=1)
    with (
        patch("chroot_distro.commands.list_cmd._iter_container_names", return_value=(["plain"], [])),
        patch("chroot_distro.commands.list_cmd._container_row", return_value=row),
    ):
        args = MagicMock()
        args.quiet = False
        args.verbose = False
        args.json = True
        command_list(args)

    container = json.loads(capsys.readouterr().out)["containers"][0]
    # Absent is null, never the string "unknown", and a list stays a list.
    assert container["image_ref"] is None
    assert container["arch"] is None
    assert container["ports"] == []


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX filenames")
def test_list_modes_share_valid_installed_membership(tmp_path, monkeypatch, capsys):
    for name in ("valid-1", "valid_2", "new\nline", "control\x1b[31m", "-flag", os.fsdecode(b"bad\xff")):
        _make_container(tmp_path, name)
    (tmp_path / "partial").mkdir()
    (tmp_path / "partial/.install-incomplete").touch()
    (tmp_path / "empty").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "valid-1", target_is_directory=True)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "IS_TERMUX", False)

    command_list(SimpleNamespace(quiet=True))
    result = capsys.readouterr()
    assert result.out == "valid-1\nvalid_2\n"
    assert "\x1b[31m" not in result.err
    assert "new\nline" not in result.err

    command_list(SimpleNamespace(json=True))
    document = json.loads(capsys.readouterr().out)
    assert [row["name"] for row in document["containers"]] == paths.installed_containers() == ["valid-1", "valid_2"]
    assert document["incomplete"] == ["partial"]

    command_list(SimpleNamespace())
    output = capsys.readouterr().err
    assert "valid-1" in output and "valid_2" in output and "partial" in output
    assert "link" not in [columns[0] for line in output.splitlines() if (columns := line.split())]


@pytest.mark.parametrize(("raw", "issue"), [
    (b"[]", "manifest must be an object"),
    (b"null", "manifest must be an object"),
    (b"42", "manifest must be an object"),
    (b"{", "invalid manifest.json"),
    (b"{\"value\":\"\xff\"}", "invalid manifest.json"),
    (b"[" * 1500 + b"]" * 1500, "invalid manifest.json"),
    (b'{"image_config":true}', "image_config must be an object"),
    (b'{"image_config":{"config":[]}}', "image_config.config must be an object"),
    (b'{"image_config":{"config":{"Labels":42}}}', "Labels must be an object"),
    (b'{"image_config":{"config":{"ExposedPorts":[],"User":[]}}}', "ExposedPorts must be an object"),
])
def test_list_and_info_keep_healthy_rows_after_bad_manifest(tmp_path, monkeypatch, capsys, raw, issue):
    from chroot_distro.commands import info

    _make_container(tmp_path, "bad")
    _make_container(tmp_path, "old")
    (tmp_path / "bad/manifest.json").write_bytes(raw)
    (tmp_path / "old/manifest.json").write_text(json.dumps({
        "image_ref": "test:old", "arch": None,
        "image_config": {"architecture": "arm64", "config": {"Labels": None, "Cmd": ["test"], "User": None}},
    }))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "IS_TERMUX", False)

    command_list(SimpleNamespace(json=True))
    output = capsys.readouterr()
    rejected, old = json.loads(output.out)["containers"]
    assert issue in rejected["metadata_error"] and issue in output.err
    assert old["source"] == "test:old" and old["metadata_error"] is None

    rejected, old = info._gather_images("aarch64")
    assert any(issue in finding for finding in rejected.findings)
    assert old.arch == "aarch64" and old.has_command and not old.findings


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="Requires POSIX FIFOs")
def test_report_refuses_fifo_manifest_and_shell(tmp_path, monkeypatch):
    from chroot_distro.commands import info

    _make_container(tmp_path, "box")
    rootfs = tmp_path / "box/rootfs"
    (rootfs / "bin").mkdir()
    os.mkfifo(rootfs / "bin/sh")
    os.mkfifo(tmp_path / "box/manifest.json")
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "IS_TERMUX", False)

    (row,) = info._gather_images("x86_64")
    assert not row.has_shell
    assert row.arch == "unknown"
    assert any("not a regular file" in finding for finding in row.findings)


def test_manifest_read_refuses_redirects_and_oversized_files(tmp_path, monkeypatch):
    from chroot_distro.helpers import download

    _make_container(tmp_path, "box")
    manifest = tmp_path / "box/manifest.json"
    outside = tmp_path / "outside"
    outside.write_text('{"image_ref":"outside"}')
    manifest.symlink_to(outside)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "IS_TERMUX", False)
    assert _read_manifest_info("box").error.startswith("cannot read manifest.json")
    manifest.unlink()
    manifest.write_bytes(b" " * 32)
    monkeypatch.setattr(download, "MAX_METADATA_BYTES", 16)
    assert "manifest exceeds" in _read_manifest_info("box").error


def test_rootfs_size_handles_deep_trees_from_a_descriptor(tmp_path):
    from chroot_distro import dirfd
    from chroot_distro.commands.list_cmd import _rootfs_size_bytes

    parent = dirfd.opendir(str(tmp_path))
    os.mkdir("rootfs", dir_fd=parent)
    root = dirfd.opendir_at(parent, "rootfs")
    leaf = os.dup(root)
    try:
        for _ in range(1050):
            os.mkdir("d", dir_fd=leaf)
            sub = dirfd.opendir_at(leaf, "d")
            os.close(leaf)
            leaf = sub
        fd = os.open("payload", os.O_WRONLY | os.O_CREAT, dir_fd=leaf)
        try:
            os.ftruncate(fd, 100_000)
        finally:
            os.close(fd)
        assert _rootfs_size_bytes(root) >= 100_000
    finally:
        os.close(leaf)
        os.close(root)
        dirfd.rmtree_at(parent, "rootfs")
        os.close(parent)
