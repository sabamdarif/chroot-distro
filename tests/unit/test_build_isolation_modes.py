import json
import os
import signal
import sys
from types import SimpleNamespace
from unittest.mock import ANY, MagicMock, patch

import pytest

from chroot_distro.arch import Platform
from chroot_distro.commands.build import _resolve_build_isolation_mode
from chroot_distro.commands.login.chroot_cmd import ChrootConfig
from chroot_distro.helpers import isolation
from chroot_distro.helpers.build_engine import run_step
from chroot_distro.helpers.namespace import NamespaceError
from chroot_distro.syscalls import CLONE_NEWNS, CLONE_NEWPID, nsenter


@pytest.fixture(autouse=True)
def runtime_state(tmp_path, monkeypatch):
    from chroot_distro import paths

    monkeypatch.setattr(paths, "RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setattr(paths, "IS_TERMUX", False)


# ── env resolution ────────────────────────────────────────────────────────────
@pytest.mark.parametrize("value", ["1", "true", "yes", "on", " TRUE "])
def test_cd_use_isolation_maps_to_max(monkeypatch, value):
    monkeypatch.setenv("CD_USE_ISOLATION", value)
    monkeypatch.delenv("CD_USE_NS", raising=False)
    assert _resolve_build_isolation_mode() == "max"


@pytest.mark.parametrize("value", ["1", "true", "yes", "on", " On "])
def test_cd_use_ns_maps_to_ns(monkeypatch, value):
    monkeypatch.delenv("CD_USE_ISOLATION", raising=False)
    monkeypatch.setenv("CD_USE_NS", value)
    assert _resolve_build_isolation_mode() == "ns"


def test_both_set_isolation_wins(monkeypatch):
    monkeypatch.setenv("CD_USE_ISOLATION", "1")
    monkeypatch.setenv("CD_USE_NS", "1")
    assert _resolve_build_isolation_mode() == "max"


def test_neither_set_is_none(monkeypatch):
    monkeypatch.delenv("CD_USE_ISOLATION", raising=False)
    monkeypatch.delenv("CD_USE_NS", raising=False)
    assert _resolve_build_isolation_mode() == "none"


@pytest.mark.parametrize("value", ["0", "false", "off", "nope", ""])
def test_falsy_values_are_none(monkeypatch, value):
    monkeypatch.setenv("CD_USE_ISOLATION", value)
    monkeypatch.setenv("CD_USE_NS", value)
    assert _resolve_build_isolation_mode() == "none"


# ── _exec_chroot dispatch ─────────────────────────────────────────────────────
def _engine(mode, tmp_path):
    return SimpleNamespace(
        isolation_mode=mode,
        tmp_root=str(tmp_path),
        quiet=True,
        verbose=False,
        secrets={},
        ssh_sockets={},
        stages={},
        build_dir=str(tmp_path),
        build_platform=Platform("linux", "amd64"),
    )


def _stage(tmp_path):
    rootfs = tmp_path / "rootfs"
    rootfs.mkdir(exist_ok=True)
    return SimpleNamespace(
        rootfs_dir=str(rootfs),
        rootfs_fd=None,
        user="",
        workdir="/",
        index=0,
        env={},
        declared_args=set(),
        args={},
        platform=Platform("linux", "amd64"),
    )


def _dispatch(engine, stage):
    """Run _exec_chroot with everything below the dispatch stubbed out."""
    with (
        patch.object(run_step, "resolve_run_identity", return_value=(0, 0, [])),
        patch.object(run_step, "_run_plain", return_value=0) as run_plain,
        patch.object(run_step, "_run_in_holder", return_value=0) as run_in_holder,
    ):
        rc = run_step._exec_chroot(engine, stage, ["true"], None, [])
    return rc, run_plain, run_in_holder


def test_mode_none_uses_run_plain(tmp_path):
    engine = _engine("none", tmp_path)
    with (
        patch.object(isolation, "max_isolation_session") as max_sess,
        patch.object(isolation, "namespace_session") as ns_sess,
    ):
        rc, run_plain, run_in_holder = _dispatch(engine, _stage(tmp_path))
    assert rc == 0
    run_plain.assert_called_once()
    run_in_holder.assert_not_called()
    max_sess.assert_not_called()
    ns_sess.assert_not_called()


@pytest.fixture
def run_holder_step(monkeypatch):
    if not hasattr(os, "fork"):
        pytest.skip("requires fork")

    def run(flags, script):
        env = dict(os.environ)

        def record_entry(namespaces, *, regain_ids):
            assert namespaces == flags and not regain_ids
            env["JOINER_PID"] = str(os.getpid())

        monkeypatch.setattr(run_step, "enter_chroot", lambda *args, **kwargs: None)
        holder = SimpleNamespace(pid=1, _live_ns_flags=lambda: flags, enter=record_entry)
        config = ChrootConfig(rootfs="/", command=[sys.executable, "-c", script])
        return run_step._run_in_holder(holder, config, env)

    return run


@pytest.mark.parametrize(("flags", "forked"), [(CLONE_NEWNS, False), (CLONE_NEWNS | CLONE_NEWPID, True)])
def test_holder_step_forks_after_joining_a_pid_namespace(run_holder_step, flags, forked):
    script = f"""
import os, sys
assert os.getsid(0) == os.getpgrp() == os.getpid()
assert (os.getpid() != int(os.environ["JOINER_PID"])) == {forked}
sys.exit(37)
"""
    assert run_holder_step(flags, script) == 37


def test_pid_namespace_step_relays_a_signal_and_waits_for_the_guest(run_holder_step):
    script = """
import os, signal
signal.signal(signal.SIGTERM, lambda *_: os._exit(42))
signal.alarm(5)
os.killpg(int(os.environ["JOINER_PID"]), signal.SIGTERM)
signal.pause()
"""
    assert run_holder_step(CLONE_NEWPID, script) == 42


def test_pid_namespace_step_reports_a_guest_killed_by_a_signal(run_holder_step):
    script = "import os, signal; os.kill(os.getpid(), signal.SIGKILL)"
    assert run_holder_step(CLONE_NEWPID, script) == 128 + signal.SIGKILL


@pytest.mark.parametrize(
    ("mode", "used", "unused"),
    [("max", "max_isolation_session", "namespace_session"), ("ns", "namespace_session", "max_isolation_session")],
)
def test_mode_dispatches_to_right_session(tmp_path, mode, used, unused):
    engine = _engine(mode, tmp_path)
    holder = MagicMock()

    class _Session:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return holder

        def __exit__(self, *a):
            return False

    with (
        patch.object(isolation, used, _Session),
        patch.object(isolation, unused) as other,
    ):
        rc, run_plain, run_in_holder = _dispatch(engine, _stage(tmp_path))
    assert rc == 0
    run_in_holder.assert_called_once()
    run_plain.assert_not_called()
    other.assert_not_called()


@pytest.mark.parametrize("mode", ["max", "ns"])
def test_holder_none_falls_back_to_run_plain(tmp_path, mode):
    engine = _engine(mode, tmp_path)

    class _NoneSession:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return None

        def __exit__(self, *a):
            return False

    name = "max_isolation_session" if mode == "max" else "namespace_session"
    with patch.object(isolation, name, _NoneSession):
        rc, run_plain, run_in_holder = _dispatch(engine, _stage(tmp_path))
    assert rc == 0
    run_plain.assert_called_once()
    run_in_holder.assert_not_called()


# ── namespace_session ─────────────────────────────────────────────────────────
def _probe(missing_mandatory=(), has_userns=False):
    return SimpleNamespace(
        missing_mandatory=list(missing_mandatory),
        missing_recommended=[],
        missing_enhancements=[],
        userns_mounts_ok=True,
        has_userns=has_userns,
    )


def test_namespace_session_yields_none_without_mount_ns(tmp_path):
    with (
        patch.object(isolation, "probe_isolation", return_value=_probe(missing_mandatory=["mnt"])),
        patch.object(isolation.namespace, "acquire_holder") as acquire,
        patch.object(isolation, "warn"),
    ):
        with isolation.namespace_session("key", str(tmp_path)) as holder:
            assert holder is None
        acquire.assert_not_called()


def test_namespace_session_holder_not_chrooted_and_default_binds(tmp_path):
    holder = MagicMock()
    binds = [("/data", str(tmp_path / "data"))]
    with (
        patch.object(isolation, "probe_isolation", return_value=_probe()),
        patch.object(isolation.namespace, "acquire_holder", return_value=holder) as acquire,
        patch.object(isolation, "finalize_holder"),
        patch.object(isolation, "write_resolv_conf"),
        patch.object(isolation, "apply_special_mounts") as special,
        patch.object(isolation.mount_manager, "unmount_all"),
        patch.object(isolation.mount_manager, "safe_mount") as safe_mount,
        patch.object(isolation, "_teardown") as teardown,
        patch("chroot_distro.commands.login.bindings.get_bindings", return_value=(binds, [])) as gb,
    ):
        with isolation.namespace_session("key", str(tmp_path)) as h:
            assert h is holder
        # Not chrooted: acquire_holder called without rootfs=.
        acquire.assert_called_once_with("key", state_fd=ANY, target_rootfs=str(tmp_path))
        # Default mount set: isolated/max_isolation off, namespaces on.
        gb_kwargs = gb.call_args.kwargs
        assert gb_kwargs["isolated"] is False
        assert gb_kwargs["max_isolation"] is False
        assert gb_kwargs["use_namespaces"] is True
        sp_kwargs = special.call_args.kwargs
        assert sp_kwargs["max_isolation"] is False
        safe_mount.assert_called_once()
        teardown.assert_called_once_with("key", str(tmp_path), holder, state_fd=ANY)


def test_namespace_session_teardown_on_namespace_error(tmp_path):
    holder = MagicMock()
    with (
        patch.object(isolation, "probe_isolation", return_value=_probe()),
        patch.object(isolation.namespace, "acquire_holder", return_value=holder),
        patch.object(isolation, "finalize_holder", side_effect=NamespaceError("boom")),
        patch.object(isolation, "_teardown") as teardown,
        patch.object(isolation, "warn"),
    ):
        with isolation.namespace_session("key", str(tmp_path)) as h:
            assert h is None
        teardown.assert_called_once_with("key", str(tmp_path), holder, state_fd=ANY)


def test_max_isolation_session_still_chroots_holder(tmp_path):
    # Contrast test: the max session passes rootfs= so the holder chroots.
    holder = MagicMock()
    with (
        patch.object(isolation, "probe_isolation", return_value=_probe()),
        patch.object(isolation.namespace, "acquire_holder", return_value=holder) as acquire,
        patch.object(isolation, "finalize_holder"),
        patch.object(isolation, "write_resolv_conf"),
        patch.object(isolation, "apply_special_mounts"),
        patch.object(isolation.mount_manager, "unmount_all"),
        patch.object(isolation, "_teardown"),
        patch("chroot_distro.commands.login.bindings.get_bindings", return_value=([], [])),
    ):
        with isolation.max_isolation_session("key", str(tmp_path)):
            pass
        assert acquire.call_args.kwargs["rootfs"] == str(tmp_path)


# ── engine validation ─────────────────────────────────────────────────────────
def test_engine_rejects_unknown_isolation_mode(tmp_path):
    from chroot_distro.helpers.build_engine.engine import BuildEngine

    with pytest.raises(ValueError, match="isolation_mode"):
        BuildEngine(
            build_dir=str(tmp_path),
            tmp_root=str(tmp_path),
            target_arch_pd="aarch64",
            user_build_args={},
            target_stage=None,
            verbose=False,
            quiet=True,
            no_cache=False,
            emulator=None,
            isolation_mode="bogus",
        )


def test_engine_default_mode_is_none(tmp_path):
    from chroot_distro.helpers.build_engine.engine import BuildEngine

    eng = BuildEngine(
        build_dir=str(tmp_path),
        tmp_root=str(tmp_path),
        target_arch_pd="aarch64",
        user_build_args={},
        target_stage=None,
        verbose=False,
        quiet=True,
        no_cache=False,
        emulator=None,
    )
    assert eng.isolation_mode == "none"


@pytest.mark.parametrize("wrapper", [isolation.namespace_session, isolation.max_isolation_session])
def test_guest_namespace_error_propagates_through_isolation_context(tmp_path, wrapper):
    holder = MagicMock(ns_flags=CLONE_NEWNS)
    failure = NamespaceError("guest namespace operation failed")
    with (
        patch.object(isolation, "probe_isolation", return_value=_probe()),
        patch.object(isolation.namespace, "acquire_holder", return_value=holder),
        patch.object(isolation, "finalize_holder"),
        patch.object(isolation, "write_resolv_conf"),
        patch.object(isolation, "apply_special_mounts"),
        patch.object(isolation.mount_manager, "unmount_all"),
        patch.object(isolation, "_teardown") as teardown,
        patch("chroot_distro.commands.login.bindings.get_bindings", return_value=([], [])),
        pytest.raises(NamespaceError) as raised,
    ):
        with wrapper("key", str(tmp_path)) as active:
            assert active is holder
            raise failure
    assert raised.value is failure
    teardown.assert_called_once()


def test_rawjson_keeps_real_child_writes_off_stdout(monkeypatch, capfd):
    from chroot_distro.helpers.build_engine.events import BuildEvent, JSONReporter

    monkeypatch.setattr(run_step, "enter_chroot", lambda *args, **kwargs: None)
    child = ChrootConfig(
        rootfs="/", command=[sys.executable, "-c", "import os; os.write(1, b'one\\xff'); os.write(2, b'two')"],
    )
    reporter = JSONReporter()
    reporter.emit(BuildEvent(kind="step_started"))
    assert run_step._execute_step(child, dict(os.environ), quiet=True, output="stderr") == 0
    reporter.emit(BuildEvent(kind="step_finished"))

    stdout, stderr = capfd.readouterr()
    assert [json.loads(line)["kind"] for line in stdout.splitlines()] == ["step_started", "step_finished"]
    assert "one" in stderr and "two" in stderr


def test_cd_json_preserves_guest_bytes_on_their_original_descriptors(monkeypatch, capfdbinary):
    from chroot_distro.helpers.build_engine.events import BuildEvent, make_reporter

    monkeypatch.setenv("CD_JSON", "1")
    monkeypatch.setattr(run_step, "enter_chroot", lambda *args, **kwargs: None)
    engine = SimpleNamespace(quiet=False, progress="auto")
    child = ChrootConfig(
        rootfs="/", command=[sys.executable, "-c", "import os; os.write(1, b'one\\xff'); os.write(2, b'two\\x00')"],
    )
    make_reporter(engine.progress, engine.quiet).emit(BuildEvent(kind="step_started"))
    assert run_step._execute_step(child, dict(os.environ), quiet=True, output=run_step._step_output(engine)) == 0

    stdout, stderr = capfdbinary.readouterr()
    record, guest = stderr.split(b"\n", 1)
    assert json.loads(record)["kind"] == "step_started"
    assert stdout == b"one\xff" and guest == b"two\x00"
