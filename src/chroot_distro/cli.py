# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The entry point: validate, decide whether root is needed, then dispatch.

`main()` does the argument work argparse cannot, because users are shown the
hand-written pages in `commands/help/` and never argparse's own text. Exact
`-h` and `--help` flags before the command's `--` take precedence over parsing.
An unknown first word gets the front page, and `REQUIRED_ARGS` positionals are
checked here (including empty lists from `nargs="*"`).
For `login` and `run`, the sub-parser hands the guest arguments straight to the
handler and checks only the host arguments.

`help`, `search` and command replay output never elevate.
On Termux `list -q` reads only names and stays unprivileged. Full list reports
need the protected locks and session records.
Everything else elevates, `info` included: its kernel answers come from probes that
need root, and a rootless report would be the one a bug cannot be filed with. There is
no rootless fallback, so a command that needs root and cannot get it fails here.

Startup latency is a feature, so imports are lazy: handlers are `"module:function"`
strings resolved on dispatch, help pages and `elevate` are imported inside the branch
that needs them, and `constants.PROGRAM_VERSION` resolves through a module `__getattr__`.
Adding a top-level import here costs every invocation, including tab completion.

Termux drops `LD_PRELOAD` and `LD_LIBRARY_PATH` from the environment first: the Termux
shell sets a loader shim that must not follow this process into a chroot.

After parsing, argument validation and dispatch report failures on stderr and
also emit an error document when the command accepted `--json`. Dispatch keeps
the messages of expected failures and unsupported operations. Other dispatch
exceptions get an "unexpected error" prefix. The entry point flushes buffered
stdout and handles missing stdout or pipe closure after command cleanup.
`CD_JSON=1` selects JSON reports when the command offers them and encodes CLI
diagnostics on stderr, including package logging.
"""

import importlib
import os
import signal
import sys
from argparse import Namespace
from collections.abc import Callable
from contextlib import suppress
from typing import Any

from chroot_distro.constants import IS_TERMUX
from chroot_distro.exceptions import ChrootDistroError
from chroot_distro.message import (
    StdoutError,
    crit_error,
    emit_json,
    emit_json_diagnostic,
    json_logging,
    json_output_enabled,
    msg,
    print_version,
    report_cli_error,
    set_quiet,
    stdout_output,
)
from chroot_distro.parser import ALIAS_TO_CANONICAL, REQUIRED_ARGS, build_parser, strip_global_separator

# "module:function" refs; imported on dispatch (tests patch in callables).
_COMMAND_HANDLERS: dict[str, str | Callable] = {
    "install": "chroot_distro.commands.install:command_install",
    "remove": "chroot_distro.commands.remove:command_remove",
    "rename": "chroot_distro.commands.rename:command_rename",
    "reset": "chroot_distro.commands.reset:command_reset",
    "login": "chroot_distro.commands.login:command_login",
    "list": "chroot_distro.commands.list_cmd:command_list",
    "backup": "chroot_distro.commands.backup:command_backup",
    "restore": "chroot_distro.commands.restore:command_restore",
    "clear-cache": "chroot_distro.commands.clear_cache:command_clear_cache",
    "copy": "chroot_distro.commands.copy:command_copy",
    "sync": "chroot_distro.commands.sync:command_sync",
    "run": "chroot_distro.commands.run:command_run",
    "unmount": "chroot_distro.commands.unmount:command_unmount",
    "build": "chroot_distro.commands.build:command_build",
    "push": "chroot_distro.commands.push:command_push",
    "kill": "chroot_distro.commands.kill:command_kill",
    "ps": "chroot_distro.commands.ps:command_ps",
    "diff": "chroot_distro.commands.diff:command_diff",
    "search": "chroot_distro.commands.search:command_search",
    "info": "chroot_distro.commands.info:command_info",
    "help": "chroot_distro.commands.help:command_help",
}


def _resolve_handler(canonical: str) -> Callable | None:
    handler = _COMMAND_HANDLERS.get(canonical)
    if handler is None or callable(handler):
        return handler
    module_name, _, func_name = handler.partition(":")
    resolved: Callable = getattr(importlib.import_module(module_name), func_name)
    return resolved


def _sigquit_to_keyboard_interrupt(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt()


def _ensure_root_user(args: Namespace) -> None:
    """Elevate or finish the credential handoff before dispatch."""
    from chroot_distro.elevate import elevate_or_die, is_root

    if not is_root():
        elevate_or_die(args)
    elif os.environ.pop("_CHROOT_DISTRO_ELEVATING", "") == "1":
        from chroot_distro.elevation_handoff import receive_handoff

        args._build_env = receive_handoff()


def _dispatch_help(raw_args: list[str]) -> bool:
    """Render command help before parsing host arguments."""
    for index, arg in enumerate(raw_args[1:]):
        if arg == "--":
            return False
        if arg in ("-h", "--help") or (index == 0 and arg == "--usage"):
            break
    else:
        return False

    from chroot_distro.commands.help import HELP_COMMANDS

    cmd = ALIAS_TO_CANONICAL.get(raw_args[0], raw_args[0])
    if cmd in HELP_COMMANDS:
        HELP_COMMANDS[cmd]()
        return True
    return False


def _reject_unknown_command(raw_args: list[str]) -> None:
    """Exit with help text when the first arg names no known command."""
    if not raw_args:
        return
    first = raw_args[0]
    if not first.startswith("-") and first not in _COMMAND_HANDLERS and first not in ALIAS_TO_CANONICAL:
        from chroot_distro.commands.help import command_help

        msg()
        crit_error(f"unknown command {first!a}.")
        command_help()
        msg()
        sys.exit(1)


def _flush_stdout() -> None:
    if sys.stdout is not None:
        with stdout_output() as stream:
            stream.flush()


def _print_session_replay(command: str, args: Namespace) -> None:
    from shlex import join

    from chroot_distro.elevate import get_reexec_argv

    launcher = get_reexec_argv()
    argv = [*launcher[:len(launcher) - len(sys.argv) + 1], command]
    for option in ("isolated", "minimal", "shared_home", "shared_tmp", "shared_display", "no_new_privs", "detach"):
        if getattr(args, option, False):
            argv.append("--" + option.replace("_", "-"))
    for option in ("user", "work_dir", "entrypoint"):
        value = getattr(args, option, None)
        if value is not None:
            argv.append(f"--{option.replace('_', '-')}={value}")
    for option in ("bind", "env"):
        argv.extend(f"--{option}={value}" for value in getattr(args, option, None) or ())
    argv.append(args.container_name)
    guest = getattr(args, "login_cmd" if command == "login" else "run_args", None)
    if guest:
        argv.extend(("--", *guest))
    if json_output_enabled():
        emit_json(command, {"argv": argv, "shell_command": join(argv)})
    else:
        with stdout_output() as stream:
            print(join(argv), file=stream)


def main() -> None:
    """Run the CLI and handle stdout failures before Python's shutdown flush."""
    try:
        try:
            with json_logging():
                _run()
        except SystemExit:
            _flush_stdout()
            raise
        _flush_stdout()
    except StdoutError as exc:
        with suppress(OSError):
            emit_json_diagnostic("error", str(exc))
        if exc.stream is not None:
            try:
                with open(os.devnull, "wb") as sink:
                    os.dup2(sink.fileno(), exc.stream.fileno())
            except OSError:
                os._exit(1)
        raise SystemExit(1) from None
    except KeyboardInterrupt:
        if not json_output_enabled():
            raise
        crit_error("Aborted by user.")
        raise SystemExit(1) from None


def _run() -> None:
    """Validate arguments, elevate when needed, and dispatch the command."""
    if IS_TERMUX:
        os.environ.pop("LD_PRELOAD", None)
        os.environ.pop("LD_LIBRARY_PATH", None)

    signal.signal(signal.SIGQUIT, _sigquit_to_keyboard_interrupt)

    if len(sys.argv) >= 2 and sys.argv[1] in ("--version", "-V"):
        print_version()
        sys.exit(0)

    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        from chroot_distro.commands.help import command_help

        command_help()
        sys.exit(0)

    raw_args = strip_global_separator(sys.argv[1:])
    if _dispatch_help(raw_args):
        sys.exit(0)

    _reject_unknown_command(raw_args)

    parser = build_parser()
    args, unknown = parser.parse_known_args(raw_args)

    command = args.command
    if command is None:
        from chroot_distro.commands.help import command_help

        msg()
        crit_error(f"unknown command {raw_args[0]!a}.")
        command_help()
        msg()
        sys.exit(1)

    canonical: str = ALIAS_TO_CANONICAL.get(command) or command

    if getattr(args, "help", False):
        from chroot_distro.commands.help import HELP_COMMANDS, command_help

        if canonical in HELP_COMMANDS:
            HELP_COMMANDS[canonical]()
        else:
            command_help()
        sys.exit(0)

    if hasattr(args, "json") and json_output_enabled():
        args.json = True
    json_command = canonical if getattr(args, "json", False) else None

    def report_error(text: str) -> None:
        report_cli_error(text, json_command)

    if unknown:
        from chroot_distro.commands.help import HELP_COMMANDS

        bad = unknown[0]
        kind = "unrecognized option" if bad.startswith("-") else "unexpected argument"
        report_error(f"{kind}: {bad!a}.")
        if canonical in HELP_COMMANDS:
            HELP_COMMANDS[canonical]()
        msg()
        sys.exit(1)

    for arg_name, error_msg in REQUIRED_ARGS.get(canonical, []):
        # `not` (rather than `is None`) also catches the empty list that
        # nargs="*" positionals produce when no value is given.
        if not getattr(args, arg_name, None):
            from chroot_distro.commands.help import HELP_COMMANDS

            report_error(error_msg)
            if canonical in HELP_COMMANDS:
                HELP_COMMANDS[canonical]()
            sys.exit(1)

    if canonical in ("login", "run") and args.get_chroot_cmd:
        from chroot_distro.names import require_valid_name

        try:
            require_valid_name(args.container_name)
        except ChrootDistroError as exc:
            report_error(str(exc))
            sys.exit(1)
        _print_session_replay(canonical, args)
        return

    if canonical != "list" and getattr(args, "quiet", False):
        set_quiet(True)

    requires_root = False
    if canonical in ("help", "search"):
        requires_root = False
    elif IS_TERMUX:
        requires_root = canonical != "list" or not getattr(args, "quiet", False)
    else:
        requires_root = True

    try:
        if requires_root:
            _ensure_root_user(args)
        handler = _resolve_handler(canonical)
        if handler is None:
            raise ChrootDistroError(f"unknown command {command!a}.")
        if canonical in {"build", "clear-cache", "diff", "install", "push", "rename", "reset", "restore"}:
            from chroot_distro.locking import cache_activity

            with cache_activity(exclusive=canonical == "clear-cache"):
                handler(args)
        else:
            handler(args)
    except StdoutError:
        raise
    except (ChrootDistroError, NotImplementedError) as exc:
        report_error(str(exc))
    except KeyboardInterrupt:
        with suppress(StdoutError):
            report_error("Aborted by user.")
            msg()
            _flush_stdout()
        if sys.stderr is not None:
            sys.stderr.flush()
        os._exit(1)
    except Exception as exc:
        report_error(f"unexpected error: {exc}")
    else:
        return

    msg()
    sys.exit(1)


if __name__ == "__main__":
    main()
