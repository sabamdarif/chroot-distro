import errno
import gzip
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

if sys.version_info >= (3, 14):
    import tarfile

    from compression import zstd
else:
    from backports import zstd
    from backports.zstd import tarfile
from unittest.mock import patch

import pytest

from chroot_distro import atomic, dirfd, locking, paths
from chroot_distro.commands import backup, restore
from chroot_distro.commands.backup import command_backup
from chroot_distro.commands.restore import command_restore
from chroot_distro.exceptions import LockConflictError
from chroot_distro.helpers import mount_manager, session, session_registry, tar_write
from chroot_distro.message import StdoutError
from chroot_distro.parser import build_parser
from chroot_distro.syscalls.mount import MountInfo


def _make_container(containers_dir, name):
    cont_dir = containers_dir / name
    rootfs_dir = cont_dir / "rootfs"
    rootfs_dir.mkdir(parents=True)
    (cont_dir / "manifest.json").write_text(json.dumps({"image": "alpine:latest"}))
    (rootfs_dir / "hello").write_text("hi")
    return cont_dir


@pytest.fixture(autouse=True)
def isolate_sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RUNTIME_DIR", str(tmp_path))


def test_restore_refuses_a_planted_lock_before_creating_the_container(tmp_path, monkeypatch, capsys):
    locks = tmp_path / "locks"
    locks.mkdir()
    monkeypatch.setattr(locking, "RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(locking, "LOCKS_DIR", str(locks))
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path / "containers"))
    victim = tmp_path / "victim"
    victim.write_text("KEEP")
    (locks / "box.lock").symlink_to(victim)

    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        entry = tarfile.TarInfo("box/rootfs")
        entry.type = tarfile.DIRTYPE
        tf.addfile(entry)

    with pytest.raises(SystemExit) as exc:
        command_restore(SimpleNamespace(archive=str(archive)))
    assert exc.value.code == 1
    assert "unexpected entry" in capsys.readouterr().err
    assert victim.read_text() == "KEEP"
    assert not (tmp_path / "containers" / "box").exists()


_BACKUP_CLI = """
import sys
from contextlib import nullcontext
from chroot_distro import cli, paths
from chroot_distro.commands import backup, restore

paths.CONTAINERS_DIR = sys.argv.pop(1)
cli._ensure_root_user = lambda args: None
backup.ContainerLock = lambda *args, **kwargs: nullcontext()
backup.session.get_active_chroot_pids = lambda name: []
backup.session.has_active_session = lambda name: False
cli.main()
"""


@pytest.fixture
def backup_cli(tmp_path):
    container = _make_container(tmp_path, "testcont")
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[2] / "src")}
    env.pop("PYTHONUNBUFFERED", None)

    def run(*args, unbuffered=False, json_output=False, **kwargs):
        flags = ["-u"] if unbuffered else []
        return subprocess.run(
            [sys.executable, *flags, "-c", _BACKUP_CLI, str(tmp_path), "backup", "testcont", *args],
            env={**env, "CD_JSON": "1"} if json_output else env,
            stderr=subprocess.PIPE,
            timeout=10,
            **kwargs,
        )

    return container, run


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX CLI signals and pipes")
@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize(("compression", "size"), [("gzip", 1), ("none", 32768)])
def test_backup_closed_stdout(backup_cli, compression, size, unbuffered):
    container, run = backup_cli
    (container / "rootfs" / "hello").write_bytes(b"x" * size)
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    with os.fdopen(write_fd, "wb") as output:
        result = run("-c", compression, unbuffered=unbuffered, stdout=output)

    assert result.returncode == 1, result.stderr
    assert b"Finished backing up" not in result.stderr
    assert b"Failed to backup file" not in result.stderr
    assert b"Failed to create backup archive" not in result.stderr
    assert b"Broken pipe" not in result.stderr
    assert b"Traceback" not in result.stderr


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX descriptors")
def test_backup_absent_stdout(backup_cli, tmp_path):
    _, run = backup_cli
    result = run(stdout=subprocess.PIPE, preexec_fn=lambda: os.close(1))
    assert result.returncode == 1, result.stderr
    assert result.stdout == result.stderr == b""

    archive = tmp_path / "backup.tar"
    result = run("-o", str(archive), stdout=subprocess.PIPE, preexec_fn=lambda: os.close(1))
    assert result.returncode == 0, result.stderr
    with tarfile.open(archive) as tf:
        assert tf.extractfile("testcont/rootfs/hello").read() == b"hi"


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX CLI signals")
@pytest.mark.parametrize("json_output", [False, True])
def test_backup_stdout_gzip(backup_cli, json_output):
    _, run = backup_cli
    result = run("-c", "gzip", stdout=subprocess.PIPE, json_output=json_output)
    assert result.returncode == 0, result.stderr
    assert b"Finished backing up" in result.stderr
    if json_output:
        diagnostics = [json.loads(line) for line in result.stderr.splitlines()]
        assert any(entry["level"] == "progress" for entry in diagnostics)
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(result.stdout))) as tf:
        assert tf.extractfile("testcont/rootfs/hello").read() == b"hi"


@pytest.mark.skipif(os.name != "posix", reason="Requires POSIX filenames")
def test_backup_escapes_displayed_paths_and_preserves_tar_names(backup_cli, tmp_path):
    container, run = backup_cli
    name = "bad\\file\x1b[2J\x9b\u202e\nnext"
    escaped = rb"bad\\file\e[2J\x9b\u202e\nnext"
    (container / "rootfs" / name).write_bytes(b"payload")
    archive = tmp_path / f"{name}.tar"

    result = run("-v", "-o", str(archive), stdout=subprocess.PIPE)
    assert result.returncode == 0, result.stderr
    assert not result.stdout
    assert escaped + b".tar'" in result.stderr
    assert b"Adding: 'testcont/rootfs/" + escaped + b"'" in result.stderr
    assert all(control not in result.stderr for control in (b"\x1b[2J", b"\xc2\x9b", b"\xe2\x80\xae", b"\nnext"))
    with tarfile.open(archive) as tf:
        assert tf.extractfile(f"testcont/rootfs/{name}").read() == b"payload"


def test_archive_stdout_retries_only_unwritten_bytes_and_stops_after_epipe():
    writes = []

    def write(data):
        writes.append(bytes(data))
        if len(writes) == 1:
            return 3
        raise BrokenPipeError

    stream = SimpleNamespace(buffer=SimpleNamespace(write=write))
    writer = backup._ArchiveStdout(stream)
    for _ in range(2):
        with pytest.raises(StdoutError) as exc:
            writer.write(b"abcdef")
        assert exc.value.stream is stream
    assert writes == [b"abcdef", b"def"]


def test_backup_source_broken_pipe_is_a_source_failure(tmp_path, monkeypatch, capsys):
    container = _make_container(tmp_path, "testcont")
    source = container / "rootfs" / "demo\nfile"
    (source.parent / "hello").rename(source)

    def open_source(*args, **kwargs):
        raise BrokenPipeError("source read failed\x1b[2J")

    monkeypatch.setattr(tar_write, "open", open_source, raising=False)
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(tmp_path))
    stdout = SimpleNamespace(buffer=io.BytesIO(), flush=lambda: None, isatty=lambda: False)
    with (
        patch("sys.stdout", stdout),
        patch.object(backup, "ContainerLock"),
        patch.object(backup.session, "get_active_chroot_pids", return_value=[]),
        pytest.raises(SystemExit) as exc,
    ):
        command_backup(SimpleNamespace(container_name="testcont"))
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "cannot open archive source" in err
    assert r"source read failed\e[2J" in err
    assert "\x1b[2J" not in err


@patch("chroot_distro.commands.backup.session.get_active_chroot_pids", return_value=[])
@patch("chroot_distro.commands.backup.ContainerLock")
@patch("chroot_distro.commands.restore.ContainerLock")
def test_backup_and_restore_end_to_end(
    mock_restore_lock,
    mock_backup_lock,
    mock_get_active_chroot_pids,
    tmp_path,
):
    # Setup paths inside tmp_path
    containers_dir = tmp_path / "containers"
    containers_dir.mkdir()

    # Define a container named "testcont"
    container_name = "testcont"
    cont_dir = containers_dir / container_name
    rootfs_dir = cont_dir / "rootfs"
    rootfs_dir.mkdir(parents=True)

    # 1. Create container files
    manifest_data = {"image": "alpine:latest", "architecture": "x86_64"}
    manifest_file = cont_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_data))

    # Add files/dirs in rootfs
    usr_bin = rootfs_dir / "usr" / "bin"
    usr_bin.mkdir(parents=True)

    test_file = usr_bin / "hello"
    test_file.write_text("echo hello")
    test_file.chmod(0o755)

    link_file = rootfs_dir / "bin_link"
    link_file.symlink_to("usr/bin/hello")

    # Backup destination
    backup_archive = tmp_path / "testcont_backup.tar.xz"

    # Build backup arguments
    parser = build_parser()
    backup_args = parser.parse_args(["backup", container_name, "--output", str(backup_archive)])

    # Patch paths to point to our temp containers directory
    with patch("chroot_distro.paths.CONTAINERS_DIR", str(containers_dir)):
        # 2. Run backup
        command_backup(backup_args)

        assert backup_archive.exists()

        # Verify the tar file has valid structure: <container_name>/manifest.json and <container_name>/rootfs/...
        with tarfile.open(backup_archive, "r:xz") as tf:
            names = tf.getnames()
            assert f"{container_name}/manifest.json" in names
            assert f"{container_name}/rootfs/usr/bin/hello" in names
            assert f"{container_name}/rootfs/bin_link" in names

            # Numeric ownership is preserved (a non-root image must survive a
            # round-trip); only the owner/group names are dropped.
            info = tf.getmember(f"{container_name}/rootfs/usr/bin/hello")
            assert info.uid == os.getuid()
            assert info.gid == os.getgid()
            assert info.uname == ""
            assert info.gname == ""

        # 3. Simulate restoration to a new container named "restoredcont"
        # We can rename the archive file or restore directly.
        # But wait, restore command determines target container name from the top-level folder name inside the archive.
        # So it will restore to "testcont" again.
        # Let's delete "testcont" first.
        import shutil

        shutil.rmtree(cont_dir)
        assert not cont_dir.exists()

        # Build restore arguments
        restore_args = parser.parse_args(["restore", str(backup_archive)])

        # Run restore
        command_restore(restore_args)

        # 4. Verify restoration
        assert cont_dir.exists()
        assert manifest_file.exists()
        assert json.loads(manifest_file.read_text()) == manifest_data

        assert test_file.exists()
        assert test_file.read_text() == "echo hello"

        # Check permissions were restored (mode is preserved, masked by 0o7777)
        assert (test_file.stat().st_mode & 0o777) == 0o755

        # Check symlink was restored
        assert link_file.is_symlink()
        assert os.readlink(link_file) == "usr/bin/hello"


@patch("chroot_distro.commands.backup.session.get_active_chroot_pids", return_value=[])
@patch("chroot_distro.commands.backup.ContainerLock")
@patch("chroot_distro.commands.restore.ContainerLock")
def test_backup_and_restore_zstd(
    mock_restore_lock,
    mock_backup_lock,
    mock_get_active_chroot_pids,
    tmp_path,
):
    containers_dir = tmp_path / "containers_zst"
    containers_dir.mkdir()

    container_name = "testcontzst"
    cont_dir = containers_dir / container_name
    rootfs_dir = cont_dir / "rootfs"
    rootfs_dir.mkdir(parents=True)

    manifest_data = {"image": "alpine:latest", "architecture": "x86_64"}
    manifest_file = cont_dir / "manifest.json"
    manifest_file.write_text(json.dumps(manifest_data))

    usr_bin = rootfs_dir / "usr" / "bin"
    usr_bin.mkdir(parents=True)

    test_file = usr_bin / "hello"
    test_file.write_text("echo hello")
    test_file.chmod(0o755)

    link_file = rootfs_dir / "bin_link"
    link_file.symlink_to("usr/bin/hello")

    backup_archive = tmp_path / "testcont_backup.tar.zst"

    parser = build_parser()
    backup_args = parser.parse_args(["backup", container_name, "--output", str(backup_archive)])

    with patch("chroot_distro.paths.CONTAINERS_DIR", str(containers_dir)):
        command_backup(backup_args)

        assert backup_archive.exists()

        with zstd.ZstdFile(backup_archive, "rb") as zs, tarfile.open(fileobj=zs, mode="r:") as tf:
            names = tf.getnames()
            assert f"{container_name}/manifest.json" in names
            assert f"{container_name}/rootfs/usr/bin/hello" in names
            assert f"{container_name}/rootfs/bin_link" in names

        import shutil

        shutil.rmtree(cont_dir)
        assert not cont_dir.exists()

        restore_args = parser.parse_args(["restore", str(backup_archive)])
        command_restore(restore_args)

        assert cont_dir.exists()
        assert manifest_file.exists()
        assert json.loads(manifest_file.read_text()) == manifest_data
        assert test_file.exists()
        assert test_file.read_text() == "echo hello"
        assert (test_file.stat().st_mode & 0o777) == 0o755
        assert link_file.is_symlink()
        assert os.readlink(link_file) == "usr/bin/hello"


@patch("chroot_distro.commands.backup.session.get_active_chroot_pids", return_value=[])
@patch("chroot_distro.commands.backup.ContainerLock")
def test_backup_failure_returns_exit_code_1(
    mock_backup_lock,
    mock_get_active_chroot_pids,
    tmp_path,
    capsys,
):
    containers_dir = tmp_path / "containers"
    containers_dir.mkdir()
    _make_container(containers_dir, "testcont")
    backup_archive = tmp_path / "testcont.tar.xz"
    parser = build_parser()
    backup_args = parser.parse_args(["backup", "testcont", "--output", str(backup_archive)])

    with (
        patch("chroot_distro.paths.CONTAINERS_DIR", str(containers_dir)),
        patch.object(tar_write, "write_tree", side_effect=OSError(errno.ENOSPC, "injected write failure")),
        pytest.raises(SystemExit) as exc,
    ):
        command_backup(backup_args)

    assert exc.value.code == 1
    assert "injected write failure" in capsys.readouterr().err
    assert not list(tmp_path.glob(f"{backup_archive.name}*"))


@patch("chroot_distro.commands.backup.session.get_active_chroot_pids", return_value=[])
@patch("chroot_distro.commands.backup.ContainerLock")
@patch("chroot_distro.commands.restore.ContainerLock")
def test_restore_failure_returns_exit_code_1(
    mock_restore_lock,
    mock_backup_lock,
    mock_get_active_chroot_pids,
    tmp_path,
    monkeypatch,
    capsys,
):
    containers_dir = tmp_path / "containers"
    containers_dir.mkdir()
    _make_container(containers_dir, "testcont")
    backup_archive = tmp_path / "testcont.tar.xz"
    parser = build_parser()
    backup_args = parser.parse_args(["backup", "testcont", "--output", str(backup_archive)])

    with patch("chroot_distro.paths.CONTAINERS_DIR", str(containers_dir)):
        command_backup(backup_args)

    assert backup_archive.exists()

    import shutil

    shutil.rmtree(containers_dir / "testcont")
    assert not (containers_dir / "testcont").exists()

    def deny_restore_write(*args, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(restore.dirfd, "open_new_at", deny_restore_write)

    restore_args = parser.parse_args(["restore", str(backup_archive)])
    with (
        patch("chroot_distro.paths.CONTAINERS_DIR", str(containers_dir)),
        pytest.raises(SystemExit) as exc,
    ):
        command_restore(restore_args)

    assert exc.value.code == 1
    assert "Failed to restore container: Permission denied" in capsys.readouterr().err
    assert (containers_dir / "testcont/.install-incomplete").is_file()


def test_restore_recovers_leading_dot_before_absolute_path(tmp_path, capsys):
    archive = tmp_path / "valid.tar"
    archive.write_text("data")
    with pytest.raises(SystemExit) as exc:
        command_restore(SimpleNamespace(archive=f"./{archive}", verbose=False))
    assert exc.value.code == 1
    assert "Failed to restore container" in capsys.readouterr().err


@pytest.fixture
def backup_source(restore_store, monkeypatch):
    monkeypatch.setattr(backup.session, "get_active_chroot_pids", lambda _: [])
    return _make_container(restore_store, "box")


def test_backup_requires_exclusive_container_lock(backup_source, tmp_path):
    output = tmp_path / "saved.tar"
    with locking.ContainerLock("box", exclusive=False, command="login"):
        with pytest.raises(LockConflictError, match="busy"):
            command_backup(SimpleNamespace(container_name="box", output=str(output)))
    assert not output.exists()


@pytest.mark.parametrize("guard", ["pid", "mount"])
def test_backup_refuses_live_or_mounted_container(backup_source, monkeypatch, tmp_path, capsys, guard):
    if guard == "pid":
        monkeypatch.setattr(backup.session, "get_active_chroot_pids", lambda _: [123])
    else:
        mount = MountInfo(1, 2, "0:1", "/", str(backup_source / "rootfs"), "rw")
        monkeypatch.setattr(mount_manager, "read_mountinfo", lambda: {1: mount})
    output = tmp_path / "saved.tar"
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(output)))
    assert not output.exists()
    assert ("Active mounts" if guard == "mount" else "active session") in capsys.readouterr().err


def test_backup_refuses_detached_reservation(backup_source, tmp_path, capsys):
    with session.lock("box") as fd:
        reservation = session_registry.register_session(
            container="box", state_fd=fd, generation="a" * 32, pid=os.getpid(),
            kind="run", command_argv=["sleep", "60"], user="root", detached=True,
        )
    try:
        output = tmp_path / "saved.tar"
        with pytest.raises(SystemExit, match="1"):
            command_backup(SimpleNamespace(container_name="box", output=str(output)))
        assert not output.exists()
        assert "has an active session" in capsys.readouterr().err
    finally:
        reservation.close()


def test_backup_rejects_output_inside_source_via_directory_alias(backup_source, tmp_path, capsys):
    alias = tmp_path / "rootfs-link"
    alias.symlink_to(backup_source / "rootfs")
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(alias / "saved.tar")))
    assert sorted(p.name for p in alias.iterdir()) == ["hello"]
    assert "output must be outside the source" in capsys.readouterr().err


def test_backup_refuses_stdout_redirected_into_source(backup_cli):
    container, run = backup_cli
    with (container / "rootfs" / "saved.tar").open("wb") as stream:
        result = run(stdout=stream)
    assert result.returncode == 1
    assert b"archive output is inside the source" in result.stderr
    assert b"Finished backing up" not in result.stderr


@pytest.mark.parametrize("existing", ["symlink", "competing file"])
def test_backup_keeps_existing_output(backup_source, monkeypatch, tmp_path, existing):
    output = tmp_path / "saved.tar"
    missing = tmp_path / "missing"
    if existing == "symlink":
        output.symlink_to(missing)
    else:
        write_tree = tar_write.write_tree

        def claim_destination(*args, **kwargs):
            write_tree(*args, **kwargs)
            output.write_text("other writer")

        monkeypatch.setattr(tar_write, "write_tree", claim_destination)
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(output)))
    if existing == "symlink":
        assert output.is_symlink()
        assert not missing.exists()
    else:
        assert output.read_text() == "other writer"
    assert sorted(p.name for p in tmp_path.glob("saved.tar*")) == [output.name]


def test_backup_publishes_without_hardlinks(backup_source, monkeypatch, tmp_path):
    def no_hardlinks(*args, **kwargs):
        raise OSError(errno.EOPNOTSUPP, "hardlinks are unsupported")

    monkeypatch.setattr(atomic, "link_at", no_hardlinks)
    output = tmp_path / "saved.tar"
    command_backup(SimpleNamespace(container_name="box", output=str(output)))
    with tarfile.open(output) as tf:
        assert tf.extractfile("box/rootfs/hello").read() == b"hi"
    assert sorted(p.name for p in tmp_path.glob("saved.tar*")) == [output.name]


def test_backup_cleanup_preserves_a_replacement_at_the_staged_name(backup_source, monkeypatch, tmp_path):
    output = tmp_path / "saved.tar"

    def fail_after_substitution(*args, **kwargs):
        (staged,) = tmp_path.glob("saved.tar.*.tmp")
        staged.unlink()
        staged.write_text("separate file")
        raise OSError(errno.EIO, "injected archive failure")

    monkeypatch.setattr(tar_write, "write_tree", fail_after_substitution)
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(output)))
    assert not output.exists()
    (replacement,) = tmp_path.glob("saved.tar.*.tmp")
    assert replacement.read_text() == "separate file"


def test_backup_detects_source_replacement_after_pinning(backup_source, monkeypatch, tmp_path, capsys):
    source = backup_source / "rootfs" / "hello"
    add_entry = tar_write.add_entry

    def replace_source(tf, fd, st, arcname, **kwargs):
        if arcname.endswith("/hello"):
            source.rename(source.with_name("previous"))
            source.write_text("replacement")
        return add_entry(tf, fd, st, arcname, **kwargs)

    monkeypatch.setattr(tar_write, "add_entry", replace_source)
    output = tmp_path / "saved.tar"
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(output)))
    assert "archive source changed" in capsys.readouterr().err
    assert source.read_text() == "replacement"
    assert not list(tmp_path.glob("saved.tar*"))


def test_backup_scan_failure_aborts_archive(backup_source, monkeypatch, tmp_path, capsys):
    directory = backup_source / "rootfs" / "unreadable"
    directory.mkdir()
    listing = dirfd.listdir_at

    def scan(fd):
        if os.path.samestat(os.fstat(fd), directory.stat()):
            raise PermissionError(errno.EACCES, "cannot list source directory")
        return listing(fd)

    monkeypatch.setattr(dirfd, "listdir_at", scan)
    output = tmp_path / "saved.tar"
    with pytest.raises(SystemExit, match="1"):
        command_backup(SimpleNamespace(container_name="box", output=str(output)))
    assert "cannot list source directory" in capsys.readouterr().err
    assert not list(tmp_path.glob("saved.tar*"))


def test_backup_preserves_deep_files_with_a_bounded_descriptor_walk(backup_source, monkeypatch, tmp_path):
    monkeypatch.setattr(dirfd, "MAX_OPEN_LEVELS", 4)
    component = "d" * 60
    fd = os.open(backup_source / "rootfs", os.O_DIRECTORY)
    try:
        for _ in range(75):
            os.mkdir(component, dir_fd=fd)
            next_fd = dirfd.opendir_at(fd, component)
            os.close(fd)
            fd = next_fd
        with os.fdopen(os.open("leaf", os.O_WRONLY | os.O_CREAT, 0o640, dir_fd=fd), "wb") as stream:
            stream.write(b"deep payload")
    finally:
        os.close(fd)

    output = tmp_path / "saved.tar"
    command_backup(SimpleNamespace(container_name="box", output=str(output)))
    with tarfile.open(output) as tf:
        leaf = tf.getmember("/".join(["box", "rootfs", *([component] * 75), "leaf"]))
        assert (leaf.uid, leaf.gid, leaf.mode) == (os.getuid(), os.getgid(), 0o640)
        assert tf.extractfile(leaf).read() == b"deep payload"


@pytest.fixture
def restore_store(tmp_path, monkeypatch):
    store = tmp_path / "containers"
    monkeypatch.setattr(paths, "CONTAINERS_DIR", str(store))
    monkeypatch.setattr(locking, "RUNTIME_DIR", str(tmp_path))
    monkeypatch.setattr(locking, "LOCKS_DIR", str(tmp_path / "locks"))
    return store


def _add_restore_entry(tf, name, data=b"", *, kind=tarfile.REGTYPE, link="", mode=0o644):
    member = tarfile.TarInfo(name)
    member.type = kind
    member.uid, member.gid = os.geteuid(), os.getegid()
    member.size = len(data)
    member.mode = mode
    member.linkname = link
    tf.addfile(member, io.BytesIO(data))


def _restore_from_fragmented_stdin(data, monkeypatch):
    class FragmentedInput(io.BytesIO):
        def read(self, size=-1):
            return super().read(1 if 0 < size <= 10 else size)

        def seek(self, *args):
            pytest.fail("restore sought on stdin")

    with FragmentedInput(data) as stream, monkeypatch.context() as scoped:
        scoped.setattr(sys, "stdin", SimpleNamespace(buffer=stream, isatty=lambda: False))
        command_restore(SimpleNamespace(archive=None))


@pytest.mark.parametrize("archive_format", [tarfile.PAX_FORMAT, tarfile.GNU_FORMAT])
@pytest.mark.parametrize("use_stdin", [False, True])
def test_restore_reads_raw_tar_with_bzip2_like_name(restore_store, tmp_path, monkeypatch, archive_format, use_stdin):
    name = "BZh9example"
    filename = "long-name-" * 16
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=archive_format) as tf:
        _add_restore_entry(tf, f"{name}/rootfs/{filename}", b"restored")

    if use_stdin:
        _restore_from_fragmented_stdin(buffer.getvalue(), monkeypatch)
    else:
        archive = tmp_path / "backup.tar"
        archive.write_bytes(buffer.getvalue())
        command_restore(SimpleNamespace(archive=str(archive)))

    assert paths.container_is_installed(name)
    assert (restore_store / name / "rootfs" / filename).read_bytes() == b"restored"


@pytest.mark.parametrize(
    "tail",
    [
        b"",
        bytes(512),
        bytes(768),
        b"invalid header".ljust(512, b"\0") + bytes(1024),
        tarfile.TarInfo.create_pax_global_header({"comment": "dangling"}) + bytes(1024),
        bytes(1024) + b"unexpected data",
    ],
    ids=["missing", "one-block", "short-second-block", "invalid-header", "extension", "trailing-data"],
)
def test_restore_rejects_invalid_tar_end(restore_store, tmp_path, capsys, tail):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        _add_restore_entry(tf, "box/manifest.json", b"{}")
        _add_restore_entry(tf, "box/rootfs/kept", b"saved")
        end = tf.offset
    archive = tmp_path / "backup.tar"
    archive.write_bytes(buffer.getvalue()[:end] + tail)

    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))

    assert paths.is_install_incomplete("box")
    assert not paths.container_is_installed("box")
    assert not (restore_store / "box/manifest.json").exists()
    errors = capsys.readouterr().err
    assert "Failed to restore container:" in errors
    assert "Finished restoring" not in errors

    archive.write_bytes(buffer.getvalue())
    command_restore(SimpleNamespace(archive=str(archive)))
    assert paths.container_is_installed("box")
    assert (restore_store / "box/manifest.json").read_bytes() == b"{}"
    assert (restore_store / "box/rootfs/kept").read_bytes() == b"saved"


@pytest.mark.parametrize(
    ("compression", "damage"),
    [("gz", "trailer"), ("gz", "checksum"), ("bz2", "trailer"), ("xz", "trailer"), ("zst", "trailer")],
)
def test_restore_requires_complete_compression_stream(restore_store, monkeypatch, capsys, compression, damage):
    buffer = io.BytesIO()
    payload = b"x" * (1 << 18)
    with tarfile.open(fileobj=buffer, mode=f"w|{compression}") as tf:
        _add_restore_entry(tf, "box/manifest.json", b"{}")
        _add_restore_entry(tf, "box/rootfs/kept", payload)
    complete = buffer.getvalue()
    if damage == "checksum":
        broken = complete[:-8] + bytes([complete[-8] ^ 1]) + complete[-7:]
    else:
        broken = complete[:-1]
    with pytest.raises(SystemExit, match="1"):
        _restore_from_fragmented_stdin(broken, monkeypatch)

    assert paths.is_install_incomplete("box")
    assert not paths.container_is_installed("box")
    assert not (restore_store / "box/manifest.json").exists()
    errors = capsys.readouterr().err
    assert "Failed to restore container:" in errors
    assert "Finished restoring" not in errors

    _restore_from_fragmented_stdin(complete, monkeypatch)
    assert paths.container_is_installed("box")
    assert (restore_store / "box/rootfs/kept").read_bytes() == payload


def test_restore_reads_tar_across_gzip_members(restore_store, monkeypatch):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tf:
        _add_restore_entry(tf, "box/rootfs/kept", b"saved")
    raw = buffer.getvalue()
    _restore_from_fragmented_stdin(gzip.compress(raw[:777]) + gzip.compress(raw[777:]), monkeypatch)

    assert paths.container_is_installed("box")
    assert (restore_store / "box/rootfs/kept").read_bytes() == b"saved"


@pytest.mark.parametrize("sidecar", ["file", "absent", "symlink"])
def test_backup_restore_round_trip_for_installed_rootfs(restore_store, tmp_path, monkeypatch, sidecar, make_hardlink):
    name = "installed-rootfs"
    source_store = tmp_path / "source"
    source = _make_container(source_store, name)
    source_manifest = source / "manifest.json"
    manifest_data = source_manifest.read_bytes()
    if sidecar == "absent":
        source_manifest.unlink()
    elif sidecar == "symlink":
        source_manifest.rename(source / "metadata")
        source_manifest.symlink_to("metadata")
    make_hardlink(source / "rootfs/hello", source / "rootfs/hello-copy")

    archive = tmp_path / "backup.tar.gz"
    parser = build_parser()
    with monkeypatch.context() as scoped:
        scoped.setattr(paths, "CONTAINERS_DIR", str(source_store))
        scoped.setattr(backup.session, "get_active_chroot_pids", lambda name: [])
        command_backup(parser.parse_args(["backup", name, "-o", str(archive)]))

    with tarfile.open(archive) as tf:
        assert tf.getmember(f"{name}/rootfs/hello-copy").islnk()

    if sidecar == "absent":
        with archive.open("rb") as stream, monkeypatch.context() as scoped:
            scoped.setattr(sys, "stdin", SimpleNamespace(buffer=stream, isatty=lambda: False))
            command_restore(parser.parse_args(["restore"]))
    else:
        command_restore(parser.parse_args(["restore", str(archive)]))

    restored = restore_store / name
    assert sorted(path.name for path in restore_store.iterdir()) == [name]
    assert paths.container_is_installed(name)
    assert (restored / "rootfs/hello").read_text() == "hi"
    assert (restored / "rootfs/hello-copy").read_text() == "hi"
    if sidecar == "file":
        assert (restored / "manifest.json").read_bytes() == manifest_data
    else:
        assert not os.path.lexists(restored / "manifest.json")


@pytest.mark.parametrize("member", ["installed-rootfs/box/hello", "box/hello"])
def test_restore_rejects_non_backup_layout_before_lock(restore_store, tmp_path, monkeypatch, capsys, member):
    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, member, b"old")

    monkeypatch.setattr(restore, "ContainerLock", lambda *a, **kw: pytest.fail("unexpected lock"))
    with pytest.raises(SystemExit, match="1"):
        command_restore(build_parser().parse_args(["restore", str(archive)]))

    assert "archive members must use <name>/rootfs/" in capsys.readouterr().err
    assert not restore_store.exists()


@pytest.mark.parametrize(
    ("name", "first", "second"),
    [
        ("installed-rootfs", "installed-rootfs/rootfs", "installed-rootfs/manifest.json"),
        ("box", "box/rootfs", "installed-rootfs/box"),
    ],
)
def test_restore_refuses_members_outside_backup_layout(restore_store, tmp_path, name, first, second):
    archive = tmp_path / "mixed.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, first, kind=tarfile.DIRTYPE, mode=0o755)
        _add_restore_entry(tf, second, kind=tarfile.DIRTYPE, mode=0o755)

    with pytest.raises(SystemExit, match="1"):
        command_restore(build_parser().parse_args(["restore", str(archive)]))

    assert sorted(path.name for path in restore_store.iterdir()) == [name]
    assert paths.is_install_incomplete(name)
    assert paths.installed_containers() == []


def test_restore_checks_container_name_on_skipped_members(restore_store, tmp_path, capsys):
    archive = tmp_path / "mixed.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/kept", b"data")
        _add_restore_entry(tf, "other/rootfs/fifo", kind=tarfile.FIFOTYPE)
    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert "more than one container" in capsys.readouterr().err
    assert paths.is_install_incomplete("box")
    assert not (restore_store / "other").exists()


@pytest.mark.parametrize("pax", [{"uid": "invalid"}, {"gid": "-1"}, {"size": "-1"}, {"size": "invalid"}])
def test_restore_refuses_malformed_pax_metadata(restore_store, tmp_path, capsys, pax):
    archive = tmp_path / "metadata.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo("box/rootfs")
        info.type = tarfile.DIRTYPE
        info.pax_headers = pax
        tf.addfile(info)
    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert "invalid PAX" in capsys.readouterr().err
    assert not restore_store.exists()


@pytest.mark.parametrize(
    "payload",
    [b"{", b"[]", b'{"image_config":[]}', b'{"image_config":{"config":"wrong"}}', b'{"arch":NaN}', b"\xff"],
)
def test_restore_recovers_files_with_invalid_optional_manifest(restore_store, tmp_path, capsys, payload):
    archive = tmp_path / "metadata.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/manifest.json", payload)
        _add_restore_entry(tf, "box/rootfs/hello", b"contents")
    command_restore(SimpleNamespace(archive=str(archive)))
    assert paths.container_is_installed("box")
    assert (restore_store / "box/rootfs/hello").read_bytes() == b"contents"
    assert not (restore_store / "box/manifest.json").exists()
    assert "Invalid backup manifest was skipped" in capsys.readouterr().err


def test_restore_skips_oversized_optional_manifest(restore_store, tmp_path, monkeypatch, capsys):
    archive = tmp_path / "metadata.tar"
    monkeypatch.setattr("chroot_distro.helpers.install_state.MAX_METADATA_BYTES", 10)
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/manifest.json", b'{"extra": true}')
        _add_restore_entry(tf, "box/rootfs/hello", b"contents")
    command_restore(SimpleNamespace(archive=str(archive)))
    assert paths.container_is_installed("box")
    assert not (restore_store / "box/manifest.json").exists()
    assert "manifest exceeds" in capsys.readouterr().err


def test_restore_keeps_manifest_bytes_and_applies_safe_mode(restore_store, tmp_path):
    archive = tmp_path / "metadata.tar"
    payload = b'{ "image_ref": "alpine:latest", "legacy_extra": true }\n'
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/hello", b"contents")
        _add_restore_entry(tf, "box/manifest.json", payload, mode=0o777)
    command_restore(SimpleNamespace(archive=str(archive)))
    manifest = restore_store / "box/manifest.json"
    assert manifest.read_bytes() == payload
    assert manifest.stat().st_mode & 0o7777 == 0o644


def test_restore_rejects_duplicate_regular_manifest(restore_store, tmp_path, capsys):
    archive = tmp_path / "metadata.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/hello", b"contents")
        _add_restore_entry(tf, "box/manifest.json", b"{}")
        _add_restore_entry(tf, "box/manifest.json", b"{}")
    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert "more than one regular manifest" in capsys.readouterr().err
    assert paths.is_install_incomplete("box")
    assert not (restore_store / "box/manifest.json").exists()


@pytest.mark.parametrize("failure", ["hardlink", "truncated", "interrupt", "manifest", "ownership", "directory mode"])
def test_failed_restore_is_incomplete_and_can_be_retried(restore_store, tmp_path, monkeypatch, capsys, failure):
    archive = tmp_path / "broken.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/kept", b"first")
        if failure == "hardlink":
            _add_restore_entry(tf, "box/rootfs/broken", kind=tarfile.LNKTYPE, link="box/rootfs/missing")
        elif failure == "truncated":
            _add_restore_entry(tf, "box/rootfs/broken", b"x" * 40000)
        elif failure == "manifest":
            _add_restore_entry(tf, "box/manifest.json", b'{"image_ref":"old"}')
        elif failure == "directory mode":
            _add_restore_entry(tf, "box/rootfs/restricted", kind=tarfile.DIRTYPE, mode=0o500)
        else:
            _add_restore_entry(tf, "box/rootfs/broken", b"second")

    if failure == "truncated":
        with archive.open("r+b") as stream:
            stream.truncate(4096)

    def fail(*args, **kwargs):
        raise OSError("injected restore failure")

    with monkeypatch.context() as scoped:
        if failure == "interrupt":
            def interrupt(*args, **kwargs):
                raise KeyboardInterrupt

            scoped.setattr(restore, "draw_bytes_bar", interrupt)
        elif failure == "manifest":
            scoped.setattr(restore, "atomic_write", fail)
        elif failure == "ownership":
            scoped.setattr(os, "fchown", fail)
        elif failure == "directory mode":
            chmod = os.fchmod

            def fail_final_mode(fd, mode):
                if mode == 0o500:
                    fail()
                chmod(fd, mode)

            scoped.setattr(os, "fchmod", fail_final_mode)
        with pytest.raises(SystemExit, match="1"):
            command_restore(SimpleNamespace(archive=str(archive)))

    box = restore_store / "box"
    assert (box / "rootfs").is_dir()
    assert paths.is_install_incomplete("box")
    assert not paths.container_is_installed("box")
    assert paths.installed_containers() == []
    assert "Finished restoring" not in capsys.readouterr().err

    (box / "manifest.json").write_text('{"image_ref":"stale"}')
    (box / "rootfs").chmod(0o500)
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/good", b"restored")
        _add_restore_entry(tf, "box/rootfs/copy", kind=tarfile.LNKTYPE, link="box/rootfs/good")
    command_restore(SimpleNamespace(archive=str(archive)))

    original, copied = box / "rootfs/good", box / "rootfs/copy"
    assert paths.container_is_installed("box")
    assert not paths.is_install_incomplete("box")
    assert not (box / "manifest.json").exists()
    assert sorted(p.name for p in original.parent.iterdir()) == ["copy", "good"]
    assert original.read_bytes() == copied.read_bytes() == b"restored"
    assert original.stat().st_ino != copied.stat().st_ino
    assert original.parent.stat().st_mode & 0o777 == 0o755


def test_restore_preserves_rootfs_that_appears_during_creation(restore_store, tmp_path, monkeypatch, capsys):
    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/new", b"new")

    mkdir = os.mkdir
    rootfs = restore_store / "box/rootfs"

    def competing_mkdir(path, *args, **kwargs):
        if path == "rootfs" and kwargs.get("dir_fd") is not None:
            mkdir(rootfs)
            (rootfs / "existing").write_text("keep")
        return mkdir(path, *args, **kwargs)

    monkeypatch.setattr(os, "mkdir", competing_mkdir)
    for _ in range(2):
        with pytest.raises(SystemExit, match="1"):
            command_restore(SimpleNamespace(archive=str(archive)))
        assert paths.container_is_installed("box")
        assert sorted(entry.name for entry in rootfs.iterdir()) == ["existing"]
    assert "already installed" in capsys.readouterr().err


@pytest.mark.parametrize("mount_location", ["rootfs", "rootfs/child", "rootfs/white\u2003space", None])
def test_restore_refuses_retry_if_mounts_cannot_be_ruled_out(
    restore_store, tmp_path, monkeypatch, capsys, mount_location
):
    box = _make_container(restore_store, "box")
    (box / ".install-incomplete").touch()

    def read_mounts():
        if mount_location is None:
            raise FileNotFoundError("mount table unavailable")
        return {1: MountInfo(1, 2, "0:1", "/", str(box / mount_location), "rw")}

    monkeypatch.setattr(mount_manager, "read_mountinfo", read_mounts)
    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/new", b"new")
    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert (box / "rootfs/hello").read_text() == "hi"
    assert paths.is_install_incomplete("box")
    assert not (box / "rootfs/new").exists()
    expected = "mount table unavailable" if mount_location is None else "Active mounts"
    assert expected in capsys.readouterr().err


def test_restore_refuses_retry_when_same_device_mount_appears_during_cleanup(
    restore_store, tmp_path, monkeypatch, capsys
):
    box = _make_container(restore_store, "box")
    (box / ".install-incomplete").touch()
    directory = box / "rootfs/child"
    directory.mkdir()
    (directory / "preserve").write_text("mounted data")
    rootfs = box / "rootfs"
    calls = 0

    def read_mounts():
        nonlocal calls
        calls += 1
        if calls == 1:
            return {}
        return {1: MountInfo(1, 2, "0:1", "/", str(directory), "rw")}

    def unavailable(fd):
        raise OSError(errno.ENOTSUP, "no fdinfo mount ID")

    monkeypatch.setattr(mount_manager, "read_mountinfo", read_mounts)
    monkeypatch.setattr(mount_manager, "_mount_id", unavailable)
    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/new", b"new")
    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert "Active mounts" in capsys.readouterr().err
    assert (directory / "preserve").read_text() == "mounted data"
    assert (rootfs / "hello").read_text() == "hi"
    assert paths.is_install_incomplete("box")


@pytest.mark.parametrize("component", ["container", "parent"])
def test_restore_confines_writes_after_storage_replacement(restore_store, tmp_path, monkeypatch, component):
    archive = tmp_path / "backup.tar"
    with tarfile.open(archive, "w") as tf:
        _add_restore_entry(tf, "box/rootfs/dir/first", b"first")
        _add_restore_entry(tf, "box/rootfs/dir/keep", b"changed")

    box = restore_store / "box"
    source = box if component == "container" else box / "rootfs/dir"
    saved = tmp_path / "saved"
    outside = tmp_path / "outside"
    destination = outside / "rootfs/dir" if component == "container" else outside
    destination.mkdir(parents=True)
    (destination / "keep").write_text("keep")

    def replace_after_first_entry(*args, **kwargs):
        if not saved.exists():
            source.rename(saved)
            source.symlink_to(outside, target_is_directory=True)

    if component == "container":
        monkeypatch.setattr(restore, "draw_bytes_bar", replace_after_first_entry)
    else:
        descend_at = restore.dirfd.descend_at

        def replace_before_walk(fd, parts, **kwargs):
            if list(parts) == ["dir"] and source.is_dir():
                replace_after_first_entry()
            return descend_at(fd, parts, **kwargs)

        monkeypatch.setattr(restore.dirfd, "descend_at", replace_before_walk)

    with pytest.raises(SystemExit, match="1"):
        command_restore(SimpleNamespace(archive=str(archive)))
    assert ((saved if component == "container" else box) / ".install-incomplete").is_file()
    assert (destination / "keep").read_text() == "keep"


def test_restore_marker_blocks_backup_diff_rename_and_reset(restore_store, tmp_path):
    from chroot_distro.commands import diff, rename, reset
    from chroot_distro.exceptions import ChrootDistroError, ContainerNotFoundError

    box = _make_container(restore_store, "box")
    (box / ".install-incomplete").touch()
    output = tmp_path / "partial.tar"
    args = SimpleNamespace(container_name="box", orig_name="box", new_name="other", output=str(output))

    for command in (command_backup, reset.command_reset):
        with pytest.raises(SystemExit, match="1"):
            command(args)
    with pytest.raises(ChrootDistroError, match="incomplete install"):
        rename.command_rename(args)
    with pytest.raises(ContainerNotFoundError, match="not installed"):
        diff.command_diff(args)
    assert not output.exists()
    assert not (restore_store / "other").exists()
    assert (box / "rootfs/hello").read_text() == "hi"
