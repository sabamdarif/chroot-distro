# The instructions that only edit the image config, and the config a stage takes
# from its base. Nothing here runs a check or an entrypoint: what these write is
# what a runtime pulling the image reads, so a flag dropped on the way in is an
# image that does not say what its Dockerfile said.

import json
from types import SimpleNamespace

import pytest

from chroot_distro.helpers.build_engine import engine as engine_mod
from chroot_distro.helpers.build_engine.engine import BuildEngine
from chroot_distro.helpers.build_engine.errors import BuildError
from chroot_distro.helpers.build_engine.handlers import HANDLERS
from chroot_distro.helpers.dockerfile import parse_dockerfile


def _engine():
    stage = SimpleNamespace(
        image_config={"config": {}},
        env={},
        args={},
        declared_args=set(),
        declared_cmd=False,
        shell=["/bin/sh", "-c"],
        user="",
        workdir="/",
    )
    return SimpleNamespace(current=stage, firing_onbuild=False, expansion_scope=dict)


def _run(engine, text):
    """Dispatch every instruction in *text* through its handler; return the config."""
    _, instructions = parse_dockerfile(text)
    for instr in instructions:
        HANDLERS[instr["name"]](engine, instr)
    return engine.current.image_config["config"]


def _config(text):
    return _run(_engine(), text)


# ── HEALTHCHECK ───────────────────────────────────────────────────────────────
def test_a_shell_form_check_runs_through_a_shell():
    assert _config("HEALTHCHECK CMD curl -f http://localhost/\n")["Healthcheck"] == {
        "Test": ["CMD-SHELL", "curl -f http://localhost/"]
    }


def test_an_exec_form_check_is_the_command_itself():
    assert _config('HEALTHCHECK CMD ["curl", "-f", "http://x/"]\n')["Healthcheck"] == {
        "Test": ["CMD", "curl", "-f", "http://x/"]
    }


def test_a_json_array_that_is_not_all_strings_is_text_for_a_shell():
    assert _config("HEALTHCHECK CMD [1, 2]\n")["Healthcheck"]["Test"] == ["CMD-SHELL", "[1, 2]"]


def test_none_clears_the_inherited_check():
    assert _config("HEALTHCHECK NONE\n")["Healthcheck"] == {"Test": ["NONE"]}


def test_the_options_are_recorded_as_nanoseconds():
    # Not enforced here, but the image tells whoever runs it what to do with it.
    check = _config(
        "HEALTHCHECK --interval=30s --timeout=5s --start-period=1m "
        "--start-interval=2s --retries=3 CMD /healthy\n"
    )["Healthcheck"]
    assert check == {
        "Test": ["CMD-SHELL", "/healthy"],
        "Interval": 30_000_000_000,
        "Timeout": 5_000_000_000,
        "StartPeriod": 60_000_000_000,
        "StartInterval": 2_000_000_000,
        "Retries": 3,
    }


def test_a_zero_option_is_left_out_because_zero_means_inherit():
    assert _config("HEALTHCHECK --interval=0 --retries=0 CMD /healthy\n")["Healthcheck"] == {
        "Test": ["CMD-SHELL", "/healthy"]
    }


@pytest.mark.parametrize(
    ("line", "match"),
    [
        ("HEALTHCHECK CMD\n", "needs a command"),
        ("HEALTHCHECK PROBE /x\n", "'NONE' or 'CMD"),
        ("HEALTHCHECK NONE /x\n", "takes no arguments"),
        ("HEALTHCHECK --interval=5s NONE\n", "takes no arguments"),
        ("HEALTHCHECK --interval=nope CMD /x\n", "not a duration"),
        ("HEALTHCHECK --interval=100us CMD /x\n", "less than 1ms"),
        ("HEALTHCHECK --retries=many CMD /x\n", "not a count"),
        ("HEALTHCHECK --frobnicate=1 CMD /x\n", "not supported"),
    ],
)
def test_what_a_healthcheck_refuses(line, match):
    with pytest.raises(BuildError, match=match):
        _config(line)


# ── SHELL, CMD and ENTRYPOINT ─────────────────────────────────────────────────
def test_shell_must_be_json_and_changes_what_a_shell_form_cmd_wraps():
    engine = _engine()
    cfg = _run(engine, 'SHELL ["/bin/bash", "-lc"]\nCMD echo hi\n')
    assert cfg["Shell"] == ["/bin/bash", "-lc"]
    assert engine.current.shell == ["/bin/bash", "-lc"]
    assert cfg["Cmd"] == ["/bin/bash", "-lc", "echo hi"]


def test_a_shell_that_is_not_json_is_refused():
    with pytest.raises(BuildError, match="JSON exec form"):
        _config("SHELL /bin/bash -lc\n")


def test_an_entrypoint_clears_the_inherited_cmd():
    engine = _engine()
    engine.current.image_config["config"]["Cmd"] = ["inherited"]
    cfg = _run(engine, 'ENTRYPOINT ["/entry"]\n')
    assert cfg["Entrypoint"] == ["/entry"]
    assert cfg["Cmd"] is None


def test_same_stage_cmd_survives_entrypoint():
    cfg = _config('CMD ["a"]\nENTRYPOINT ["/entry"]\n')
    assert cfg["Cmd"] == ["a"]


# ── the rest of the metadata ──────────────────────────────────────────────────
def test_expose_defaults_to_tcp_and_keeps_a_named_protocol():
    assert _config("EXPOSE 80 53/udp\n")["ExposedPorts"] == {"80/tcp": {}, "53/udp": {}}


def test_volume_takes_both_forms():
    assert _config('VOLUME /data\nVOLUME ["/log", "/spool"]\n')["Volumes"] == {
        "/data": {},
        "/log": {},
        "/spool": {},
    }


def test_label_and_maintainer_share_the_map():
    cfg = _config("MAINTAINER someone\nLABEL a=1 b=2\n")
    assert cfg["Labels"] == {"maintainer": "someone", "a": "1", "b": "2"}


def test_stopsignal_and_user_are_recorded():
    engine = _engine()
    cfg = _run(engine, "STOPSIGNAL SIGTERM\nUSER app:app\n")
    assert cfg["StopSignal"] == "SIGTERM"
    assert cfg["User"] == "app:app"
    assert engine.current.user == "app:app"


# ── the config a stage takes from its base ────────────────────────────────────
_BASE_CONFIG = {
    "config": {
        "Env": ["PATH=/opt/bin", "LANG=C.UTF-8"],
        "WorkingDir": "/srv",
        "User": "app",
        "Shell": ["/bin/bash", "-c"],
        "Cmd": ["/bin/serve"],
        "Entrypoint": ["/entry"],
        "Labels": {"a": "1"},
    }
}


def _built(monkeypatch, tmp_path, text):
    """Build *text* against a base image carrying `_BASE_CONFIG`."""
    monkeypatch.setattr(engine_mod, "log_info", lambda *_a, **_k: None)
    monkeypatch.setattr(
        engine_mod,
        "pull_image",
        lambda *_a, **_k: {"image_config": json.loads(json.dumps(_BASE_CONFIG)), "manifest": {}},
    )
    engine = BuildEngine(
        build_dir=str(tmp_path),
        tmp_root=str(tmp_path / "tmp"),
        target_arch_pd="x86_64",
        user_build_args={},
        target_stage=None,
        verbose=False,
        quiet=True,
        no_cache=False,
        emulator=None,
    )
    _, instructions = parse_dockerfile(text)
    engine.run(instructions)
    return engine


def test_a_stage_seeds_itself_from_the_config_it_adopted(monkeypatch, tmp_path):
    # These four decide what a RUN step runs, who as, and where.
    stage = _built(monkeypatch, tmp_path, "FROM img:1\n").current
    assert stage.env == {"PATH": "/opt/bin", "LANG": "C.UTF-8"}
    assert stage.workdir == "/srv"
    assert stage.user == "app"
    assert stage.shell == ["/bin/bash", "-c"]


def test_a_stage_from_a_stage_copies_the_config_rather_than_sharing_it(monkeypatch, tmp_path):
    engine = _built(monkeypatch, tmp_path, "FROM img:1 AS one\nFROM one AS two\nLABEL b=2\n")
    one, two = engine.stages["one"], engine.stages["two"]

    assert two.image_config["config"]["Labels"] == {"a": "1", "b": "2"}
    assert one.image_config["config"]["Labels"] == {"a": "1"}
    assert two.image_config["config"]["Cmd"] == ["/bin/serve"]
    assert (two.workdir, two.user, two.shell) == ("/srv", "app", ["/bin/bash", "-c"])
