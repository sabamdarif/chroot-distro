# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""Build output events and reporters.

The engine emits :class:`BuildEvent` records; a reporter renders them.
Three renderers: plain one-line-per-event (today's format), a minimal
TTY renderer that collapses finished steps, and JSON-lines for tooling.
Selected via ``--progress {auto,plain,tty,rawjson}``; ``--quiet`` maps
to the no-op reporter. The human reporters escape controls in event text and
respect the terminal's interactive input. JSON lines carry the original fields.
`CD_JSON=1` selects JSON events on stderr when raw JSON progress was not
explicitly requested on stdout.

A build solving several platforms sends every solve's events to one of those
renderers, so `PlatformReporter` wraps it and names the platform each event came
from. Only such a build gets the name: a step number is unambiguous when there is
one solve, which is also where buildx draws the line.
"""

import dataclasses
import json
import sys
import typing
from contextlib import nullcontext

from chroot_distro.message import C, escape_controls, json_output_enabled, log_info, stdout_output, tty_safe_for_writes

# Event kinds: step_started | step_finished | cache_hit | log_line | error.


@dataclasses.dataclass
class BuildEvent:
    """One event in a build's output stream, emitted by the engine, rendered by a reporter."""

    kind: str
    step_no: int = 0
    step_total: int = 0
    platform: str = ""
    stage_name: str = ""
    instruction: str = ""
    text: str = ""
    duration: float | None = None
    lineno: int = 0


class Reporter(typing.Protocol):
    """The surface a build reporter presents to the engine."""

    def emit(self, ev: BuildEvent) -> None:
        """Render or forward one build event."""
        ...


def _label(ev: BuildEvent) -> str:
    """The bracketed `[platform stage]` part, empty when the event has neither."""
    inner = " ".join(escape_controls(part) for part in (ev.platform, ev.stage_name) if part)
    return f" [{inner}]" if inner else ""


def _head(ev: BuildEvent) -> str:
    """`#N [platform stage] INSTR` prefix for the TTY reporter."""
    return f"#{ev.step_no}{_label(ev)} {escape_controls(ev.instruction)}"


def _step_preview(text: str, limit: int, *, normalize_separator: bool = False) -> str:
    """Escape a bounded prefix before applying the display limit."""
    prefix = text[: limit + 1]
    if normalize_separator:
        prefix = " ".join(prefix.split(None, 1))
    preview = escape_controls(prefix)
    if len(text) > limit or len(preview) > limit:
        return preview[: limit - 3] + "..."
    return preview


class NullReporter:
    """--quiet: swallow everything."""

    def emit(self, ev: BuildEvent) -> None:
        """Swallow the event: --quiet renders nothing."""


class PlainReporter:
    """One log_info line per event; keeps today's `Step N/M: INSTR …` format."""

    def emit(self, ev: BuildEvent) -> None:
        """Print one log_info line for *ev* in the `Step N/M: …` format."""
        if ev.kind == "step_started":
            preview = _step_preview(ev.text, 120, normalize_separator=True)
            parts = preview.split(" ", 1) if preview else []
            if len(parts) == 2:
                rendered = f"{C['YELLOW']}{parts[0]}{C['RST']} {parts[1]}"
            elif parts:
                rendered = f"{C['YELLOW']}{parts[0]}{C['RST']}"
            else:
                rendered = ""
            log_info(f"Step {ev.step_no}/{ev.step_total}{_label(ev)}: {C['RST']}{rendered}")
        elif ev.kind == "cache_hit":
            log_info(f"{C['GREEN']}CACHED{C['RST']}")
        elif ev.kind == "step_finished":
            # Sub-0.1s steps (ENV, LABEL, …) skip the done line to
            # avoid doubling the output; drop the threshold if it misleads.
            if ev.duration is not None and ev.duration >= 0.1:
                log_info(f"--> done ({ev.duration:.1f}s)")
        elif ev.kind in ("log_line", "error"):
            log_info(escape_controls(ev.text))


class TTYReporter:
    """Minimal redraw: in-flight step stays on the last line, finished steps collapse."""

    def __init__(self, stream: typing.TextIO | None = None) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._inflight = ""
        self._cached = False

    def _clear(self) -> None:
        self._stream.write("\r\033[K")

    def _final(self, suffix: str, writable: bool) -> None:
        if writable:
            self._clear()
            self._stream.write(self._inflight + suffix + "\n")
            self._stream.flush()
        self._inflight = ""

    def emit(self, ev: BuildEvent) -> None:
        """Redraw the in-flight step for *ev* on the last terminal line."""
        writable = tty_safe_for_writes(self._stream)
        if ev.kind == "step_started":
            self._cached = False
            self._inflight = f"{C['CYAN']}{_head(ev)}{C['RST']} {_step_preview(ev.text, 80)}"
            if writable:
                self._clear()
                self._stream.write(self._inflight)
                self._stream.flush()
        elif ev.kind == "cache_hit":
            self._cached = True
            self._final(f" {C['GREEN']}CACHED{C['RST']}", writable)
        elif ev.kind == "step_finished":
            if self._cached:
                self._cached = False
                return
            dur = f" {C['GREEN']}done {ev.duration:.1f}s{C['RST']}" if ev.duration is not None else ""
            self._final(dur, writable)
        elif writable and ev.kind in ("log_line", "error"):
            self._clear()
            self._stream.write(escape_controls(ev.text) + "\n")
            if self._inflight:
                self._stream.write(self._inflight)
            self._stream.flush()


class JSONReporter:
    """Write one build event per line to the selected stream."""

    def __init__(self, stream: typing.TextIO | None = None) -> None:
        self._stream = stream

    def emit(self, ev: BuildEvent) -> None:
        """Write *ev* as one JSON object line."""
        line = json.dumps(dataclasses.asdict(ev), sort_keys=True) + "\n"
        with stdout_output() if self._stream is None else nullcontext(self._stream) as stream:
            stream.write(line)
            stream.flush()


class PlatformReporter:
    """Stamp the platform of one solve onto every event on its way to *inner*.

    The event is replaced rather than edited, since it belongs to the engine that
    emitted it.
    """

    def __init__(self, inner: Reporter, platform: str) -> None:
        self._inner = inner
        self._platform = platform

    def emit(self, ev: BuildEvent) -> None:
        """Forward *ev* to *inner*, stamped with this solve's platform."""
        self._inner.emit(dataclasses.replace(ev, platform=self._platform))


def make_reporter(progress: str, quiet: bool, platform: str = "") -> Reporter:
    """Pick the reporter for --progress/--quiet, naming *platform* when given.

    A platform is passed by a build that solves more than one, and every event it
    renders then says which solve produced it.
    """
    if quiet:
        return NullReporter()
    renderer = _renderer(progress)
    return PlatformReporter(renderer, platform) if platform else renderer


def _renderer(progress: str) -> Reporter:
    """The renderer --progress asks for (auto = TTY-detect on stderr)."""
    if progress == "rawjson":
        return JSONReporter()
    if json_output_enabled():
        return JSONReporter(sys.stderr) if sys.stderr is not None else NullReporter()
    if progress == "plain":
        return PlainReporter()
    if progress == "tty":
        return TTYReporter()
    # auto: same TTY detection message.py uses for colors.
    if sys.stderr.isatty():
        return TTYReporter()
    return PlainReporter()
