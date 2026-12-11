"""The Typer apps, and what the commands share: settings from options, report lines."""

from __future__ import annotations

from typing import Any

import typer

from .. import __version__
from ..config import Config, load_config

app = typer.Typer(
    add_completion=False,
    help="Local, reversible PII anonymizer built on Microsoft Presidio.",
    no_args_is_help=True,
)
hook_app = typer.Typer(help="Claude Code hook entry points (read JSON from stdin).")
app.add_typer(hook_app, name="hook")
daemon_app = typer.Typer(
    help="Hook daemon: keeps the models loaded so hooks answer in milliseconds."
)
app.add_typer(daemon_app, name="daemon")


def _version_cb(value: bool) -> None:
    if value:
        typer.echo(f"pii-airlock {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False, "--version", callback=_version_cb, is_eager=True, help="Show version."
    ),
) -> None:
    pass


def _build_config(lang: str | None, threshold: float | None) -> Config:
    """The settings, or a one-line error and exit 1 when a settings file is wrong."""
    overrides: dict = {}
    if lang:
        overrides["languages"] = [s.strip() for s in lang.split(",") if s.strip()]
    if threshold is not None:
        overrides["score_threshold"] = threshold
    try:
        return load_config(overrides)
    except ValueError as exc:  # PolicyError: invalid YAML, unknown key, wrong value
        typer.echo(f"pii-airlock: {exc}", err=True)
        raise typer.Exit(code=1) from None


# Human-facing report lines (init, status, doctor, update, uninstall, download-models).
# Colour is dropped automatically when the output is not a terminal.
# state -> (mark, colour of the mark)
_MARKS = {
    "ok": ("✓", "green"),
    "fail": ("✗", "red"),
    "warn": ("!", "yellow"),
    "info": ("·", "yellow"),
    "absent": ("·", "yellow"),
    "ready": ("✨", "green"),
}
_NAME_STYLES: dict[str, dict[str, Any]] = {
    "ok": {"bold": True},
    "fail": {"bold": True},
    "warn": {"fg": "bright_yellow"},
    "info": {"fg": "yellow"},
    "absent": {"fg": "yellow", "dim": True},
}


def _line(state: str, name: str, detail: str = "", indent: int = 2) -> str:
    """One report line: coloured mark, then the name and its detail.

    ok: bold name, yellow detail · fail: red detail · warn: all bright yellow ·
    info: all yellow · absent (not found, not used): all dimmed. A detail in
    parentheses (a path, a note) is dimmed; an "ok" detail is dropped.
    """
    mark, colour = _MARKS[state]
    # Only the one wanted: click turns dim=False into "normal intensity", which drops bold.
    weight = {"dim": True} if state == "absent" else {"bold": True}
    line = " " * indent + typer.style(mark, fg=colour, **weight) + " "
    text_style = _NAME_STYLES[state]
    line += typer.style(name, **text_style)
    if not detail or detail == "ok":
        return line
    if detail.startswith("("):
        return line + typer.style(f"  {detail}", fg="yellow", dim=True)
    detail_style = {"ok": {"fg": "yellow"}, "fail": {"fg": "red"}}.get(state, text_style)
    return line + typer.style(f": {detail}", **detail_style)


def _headline(state: str, text: str) -> str:
    """Top line of a report: the mark, then the verdict in bold colour."""
    mark, colour = _MARKS[state]
    return typer.style(f"{mark} {text}", fg=colour, bold=True)


def _heading(text: str, detail: str = "") -> str:
    return typer.style(f"{text}:", bold=True) + (typer.style(f"  {detail}", fg="yellow", dim=True)
                                                 if detail else "")


def _version_line() -> str:
    """`✓ pii-airlock 0.9.2  (Homebrew, /opt/homebrew/Cellar/...)`."""
    from ..install_info import detect

    install = detect()
    return _line("ok", f"pii-airlock {__version__}", f"({install.label}, {install.location})")
