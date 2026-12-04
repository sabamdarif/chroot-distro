import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest


pytestmark = pytest.mark.skipif(os.name != "posix" or shutil.which("bash") is None, reason="POSIX Bash is unavailable")


def _bash_completions(env, *words):
    completion = Path(__file__).resolve().parents[2] / "src/chroot_distro/completions/chroot-distro.bash"
    result = subprocess.run(
        [
            "bash",
            "--noprofile",
            "--norc",
            "-c",
            r"""
source "$1"
shift
input=("$@")
_chroot_distro_is_termux() { return 1; }
_init_completion() {
    words=(chroot-distro "${input[@]}")
    cword=$((${#words[@]} - 1))
    cur=${words[cword]}
    prev=${words[cword - 1]}
}
_filedir() { COMPREPLY+=(taken); }
_chroot_distro
for candidate in "${COMPREPLY[@]}"; do
    printf '%s\n' "$candidate"
done
""",
            "bash",
            str(completion),
            *words,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )

    assert result.stderr == ""
    return result.stdout.splitlines()


def test_bash_container_completion_uses_literal_names(tmp_path):
    containers = tmp_path / "chroot-distro" / "containers"
    for name in ("valid-name_0.1", "$(printf injected)", "invalid space", "line\n", "évil"):
        (containers / name / "rootfs").mkdir(parents=True)
    (containers / "missing-rootfs").mkdir()

    assert _bash_completions({**os.environ, "XDG_DATA_HOME": str(tmp_path)}, "login", "") == ["valid-name_0.1"]


@pytest.mark.parametrize("xdg_data_home", [None, ""])
def test_bash_default_completion_uses_the_root_store(tmp_path, xdg_data_home):
    name = f"{tmp_path.name}-home-container"
    (tmp_path / ".local/share/chroot-distro/containers" / name / "rootfs").mkdir(parents=True)
    env = {**os.environ, "HOME": str(tmp_path)}
    if xdg_data_home is None:
        env.pop("XDG_DATA_HOME", None)
    else:
        env["XDG_DATA_HOME"] = xdg_data_home

    assert (name in _bash_completions(env, "login", "")) == (os.geteuid() == 0)


def test_bash_install_as_value_does_not_complete_container_or_host_names(tmp_path):
    (tmp_path / "chroot-distro/containers/taken/rootfs").mkdir(parents=True)
    env = {**os.environ, "XDG_DATA_HOME": str(tmp_path)}

    assert _bash_completions(env, "build", "--inst") == ["--install-as"]
    assert _bash_completions(env, "build", "--install-as", "ta") == []
    assert _bash_completions(env, "build", "--install-as", "=", "ta") == []
    assert _bash_completions(env, "build", "--install-as", "fresh", "ta") == ["taken"]


@pytest.mark.parametrize(
    ("shell", "filename", "script"),
    [
        ("bash", "chroot-distro.bash", 'source "$1"; _chroot_distro_complete_containers ""; printf "%s\\n" "${COMPREPLY[@]}"'),
        ("zsh", "_chroot-distro", '_arguments() { return 0; }; _describe() { print -rl -- "${containers[@]}"; }; '
         'source "$1"; _chroot_distro_containers'),
        ("fish", "chroot-distro.fish", 'source "$argv[1]"; __chroot_distro_containers'),
    ],
)
@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("linux", "linux-store"),
        ("empty-version", "linux-store"),
        ("android-marker", "override-store"),
        ("android-release", "override-store"),
        ("package-prefix", "package-store"),
        ("empty-prefix", "relative-store"),
    ],
)
def test_completion_store_matches_runtime(tmp_path, shell, filename, script, scenario, expected):
    executable = shutil.which(shell)
    if executable is None:
        pytest.skip(f"{shell} is unavailable")

    package = "org.termux.fixture"
    android_data = tmp_path / "data"
    linux = tmp_path / "linux"
    override = tmp_path / "prefix with spaces"
    marker = tmp_path / "build.prop"
    release = tmp_path / "osrelease"
    for base, name in (
        (linux, "linux-store"),
        (android_data / package / "files/usr/var/lib", "package-store"),
        (override / "var/lib", "override-store"),
        (tmp_path / "var/lib", "relative-store"),
    ):
        (base / "chroot-distro/containers" / name / "rootfs").mkdir(parents=True)

    env = {key: value for key, value in os.environ.items() if not key.startswith("TERMUX_")}
    env["XDG_DATA_HOME"] = str(linux)
    android_release = "fixture-Android" if scenario == "android-release" else "fixture-Linux"
    release.write_text(android_release + "\n")
    if scenario in ("android-marker", "empty-prefix"):
        marker.touch()
    if scenario in ("empty-version", "android-marker", "android-release"):
        env["TERMUX__PREFIX"] = str(override)
    if scenario == "empty-version":
        env.update(TERMUX_VERSION="", TERMUX_APP__APP_VERSION_NAME="")
    if scenario == "package-prefix":
        env.update(TERMUX_APP__PACKAGE_NAME=package, TERMUX_APP__APP_VERSION_NAME="fixture")
    if scenario == "empty-prefix":
        env.update(TERMUX__PREFIX="", TERMUX_VERSION="fixture")

    source = Path(__file__).resolve().parents[2] / "src/chroot_distro"
    replacements = {
        "/system/build.prop": str(marker),
        "/data/app": str(tmp_path / "app"),
        "/data/data/": f"{android_data}/",
        "/proc/sys/kernel/osrelease": str(release),
    }
    for original in (source / "constants.py", source / "completions" / filename):
        text = original.read_text()
        for target, replacement in replacements.items():
            text = text.replace(target, replacement)
        (tmp_path / original.name).write_text(text)

    python = (
        "import platform, runpy, sys; platform.platform = lambda: sys.argv[1]; "
        "print(runpy.run_path('constants.py')['CONTAINERS_DIR'])"
    )
    options = {"bash": ["--noprofile", "--norc"], "zsh": ["-f"], "fish": ["--no-config"]}
    run_options = dict(cwd=tmp_path, env=env, capture_output=True, text=True, check=True, timeout=10)
    runtime = subprocess.run([sys.executable, "-c", python, android_release], **run_options)
    command = [executable, *options[shell], "-c", script]
    if shell != "fish":
        command.append("completion")
    completed = subprocess.run([*command, str(tmp_path / filename)], **run_options)

    store = tmp_path / runtime.stdout.strip()
    assert sorted(path.name for path in store.iterdir()) == [expected]
    assert completed.stdout.splitlines() == [expected]
    assert completed.stderr == ""
