"""status and doctor: what is set up, and what is wrong."""

from __future__ import annotations

import importlib.util
import os
import sys

import typer

from ..config import Config, load_config
from ..mapping import Mapping
from .common import _heading, _headline, _line, _version_line, app
from .install import _configured_models, _model_installed


def _config_or_error() -> tuple[Config, str | None]:
    """The settings and None, or the defaults and what is wrong: `doctor` and `status`
    report a bad settings file and go on, since the hooks send the user to them."""
    try:
        return load_config(), None
    except ValueError as exc:
        return Config(), str(exc)


def _model_problem(model: str) -> str | None:
    """None if `model` loads and runs, else why not (see models.check)."""
    from .. import models

    return models.check(model)


def _missing_proxy_deps() -> list[str]:
    """Gateway modules this environment lacks (core dependencies: none, unless broken)."""
    required = ("httpx", "starlette", "uvicorn")
    return [name for name in required if importlib.util.find_spec(name) is None]


def _hook_lines() -> list[tuple[str, str, str]]:
    """Which agents have pii-airlock hooks, as (state, name, detail) report lines."""
    from .. import hookinstall as hi

    claude = (["plugin"] if hi.claude_plugin_enabled() else []) + [
        f"hooks ({scope})" for scope in ("user", "project") if hi.claude_hook_installed(scope)]
    copilot = [f"hook ({scope})" for scope in ("user", "project")
               if hi.copilot_hook_installed(scope)]
    lines = [("ok", agent, ", ".join(found))
             for agent, found in (("Claude Code", claude), ("GitHub Copilot", copilot)) if found]
    missing = [agent for agent, found in (("Claude Code", claude), ("GitHub Copilot", copilot))
               if not found]
    if missing:
        lines.append(("absent", "Not hooked", ", ".join(missing)))
    return lines


@app.command()
def status() -> None:
    """Is this directory guarded, by which hooks, with which policy."""
    from ..project import config_path, find_project, is_paused, maps_dir

    config, error = _config_or_error()
    if error:
        typer.echo(_line("fail", "Settings", f"{error} (defaults shown below)", indent=0))
    root = find_project()
    if root is not None and is_paused(root):
        typer.echo(_headline("warn", f"Paused in {root}  (`pii-airlock on` resumes)"))
    elif root is not None:
        typer.echo(_headline("ok", f"Guarding {root}"))
    elif config.activation == "always":
        typer.echo(_headline("ok", "Guarding every directory (activation: always)"))
    else:
        typer.echo(_headline("info", "Off: not a guarded project "
                             "(`pii-airlock init` guards it)"))

    typer.echo("\n" + _heading("Hooks"))
    hooks = _hook_lines()
    if all(state == "absent" for state, _, _ in hooks):
        hooks = [("warn", "None", "`pii-airlock init` installs them")]
    for state, name, detail in hooks:
        typer.echo(_line(state, name, detail))
    typer.echo(_daemon_line(config))

    typer.echo("\n" + _heading("Policy", str(config_path(root)) if root is not None else ""))
    if root is not None:
        maps = list(maps_dir(root).glob("*.pii-map.json")) if maps_dir(root).is_dir() else []
        typer.echo(_line("info", "Maps", f"{len(maps)} in {maps_dir(root)}"))
    typer.echo(_line("info", "Allow", ", ".join(config.allow_list) or "-"))
    for entity, terms in config.deny_list.items() or {"": []}.items():
        typer.echo(_line("info", "Deny",
                         f"{entity + ': ' if entity else ''}{', '.join(terms) or '-'}"))
    for pattern in config.custom_patterns:
        typer.echo(_line("info", "Pattern", f"{pattern.get('entity')}  {pattern.get('regex')}"))
    for pattern in config.untrusted_patterns:
        typer.echo(_line("info", "Pattern", f"{pattern.get('entity')}  {pattern.get('regex')}  "
                         "(project, not trusted: skipped on a text it cannot finish)"))
    for entity, what in config.entity_actions.items():
        typer.echo(_line("info", "Action", f"{entity}: {what}"))
    typer.echo(_line("info", "Decide", f"tools: {config.hook_decision} · prompts: "
                     f"{config.prompt_decision} · on error: {config.hook_on_error}"))
    if config.ignored_project_keys:
        typer.echo("\n" + _line("warn", "NOT TRUSTED",
                                "this project's config came with the repo, so only settings that "
                                "tighten protection apply (ignored: "
                                f"{', '.join(config.ignored_project_keys)}). "
                                "Review it, then run `pii-airlock trust`.", indent=0))


@app.command()
def doctor() -> None:
    """Health checks for a local pii-airlock installation."""
    from ..config import USER_FILE

    config, error = _config_or_error()
    missing_deps = _missing_proxy_deps()
    m = Mapping()
    mapping_ok = m.restore(m.token_for("PERSON", "A")) == "A"

    # (state, name, detail): "fail" breaks the install and sets the exit code; "info" is
    # worth knowing but works.
    setup: list[tuple[str, str, str]] = [
        ("ok", f"Python {sys.version.split()[0]}", f"({sys.executable})"),
        ("fail", "Settings", error) if error
        else ("ok", "Settings", str(USER_FILE)) if USER_FILE.is_file()
        else ("info", "Settings", f"defaults (no {USER_FILE})"),
        _key_line(),
        *_project_lines(),
        ("warn", "Fallback", "regex: names and places are not detected when the daemon is "
                             "down (hook_fallback: inprocess finds them)")
        if config.hook_fallback == "regex" else ("ok", "Fallback", config.hook_fallback),
        ("fail", "Gateway", f"missing {', '.join(missing_deps)} (reinstall pii-airlock)")
        if missing_deps else ("ok", "Gateway", "ready"),
        ("ok", "Mapping self-test", "") if mapping_ok
        else ("fail", "Mapping self-test", "failed (reinstall; report a bug if it persists)"),
    ]
    models_title, models = _model_lines(config)
    hooks = _hook_lines()

    failures = sum(state == "fail" for state, _, _ in setup + models)
    if failures:
        plural = "s" if failures > 1 else ""
        typer.echo(_headline("fail", f"{failures} problem{plural} to fix."), err=True)
    else:
        typer.echo(_headline("ready", "Everything is ready."), err=True)
    typer.echo("\n" + _version_line(), err=True)
    for state, name, detail in setup:
        typer.echo(_line(state, name, detail), err=True)
    typer.echo("\n" + _heading("Models", models_title), err=True)
    for state, name, detail in models:
        typer.echo(_line(state, name, detail), err=True)
    typer.echo("\n" + _heading("Hooks"), err=True)
    for state, name, detail in hooks:
        typer.echo(_line(state, name, detail), err=True)
    typer.echo(_daemon_line(config), err=True)

    if failures:
        raise typer.Exit(code=1)


def _key_line() -> tuple[str, str, str]:
    """`doctor`'s line on the key behind placeholders and encrypted maps. Read here, not
    through token_key, which would make one: a check changes nothing."""
    from ..token_key import key_path

    path = key_path()
    try:
        size = len(path.read_bytes())
    except FileNotFoundError:
        return "info", "Key", f"none yet, made on first use ({path})"
    except OSError as exc:
        return "fail", "Key", f"cannot read {path}: {exc.strerror}"
    if size != 32:
        return "fail", "Key", (f"corrupt ({size} bytes, not 32): {path}. Deleting it makes a new "
                               "one, and the maps made with this one can no longer be opened")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        return "warn", "Key", f"other users can read it (chmod 600 {path})"
    return "ok", "Key", str(path)


def _project_lines() -> list[tuple[str, str, str]]:
    """`doctor`'s line on the current project's settings, if it has some."""
    from ..project import config_path, find_project
    from ..trust import has_project_config, is_trusted

    root = find_project()
    if root is None or not has_project_config(root):
        return []
    if is_trusted(root):
        return [("ok", "Project", f"{root} (trusted)")]
    return [("warn", "Project", f"settings not trusted, only stricter ones apply "
                                f"({config_path(root)}). Review them, then `pii-airlock trust`")]


def _model_lines(config) -> tuple[str, list[tuple[str, str, str]]]:
    """(section detail, one (state, name, detail) line per configured model) for `doctor`."""
    from .. import models as store

    if config.ner_backend == "gliner":
        if importlib.util.find_spec("gliner"):
            return "GLiNER", [("ok", config.gliner_model, "")]
        return "GLiNER", [("fail", config.gliner_model,
                           "needs the gliner package: pip install 'pii-airlock[gliner]'")]

    names = _configured_models(config)
    if not names:
        return "spaCy", [("fail", "No model configured", "set `models` in the settings")]
    lines = []
    for model in names:
        if not _model_installed(model):
            lines.append(("fail", model, "missing (run `pii-airlock download-models`)"))
            continue
        # Importable is not enough: spaCy can fail on load (e.g. on a too-new Python).
        problem = _model_problem(model)
        if problem:
            lines.append(("fail", model, problem))
            continue
        notes = []
        loaded = store.substitute(model)
        if loaded:
            notes.append(f"stand-in {loaded} is used (the size installed); "
                         "`pii-airlock download-models` gets the configured one")
        # Loads now, but lives inside the app's environment: a reinstall drops it.
        if store.in_environment_only(model):
            notes.append(f"{loaded or model} is only inside the app's environment, which a "
                         "reinstall replaces; `pii-airlock download-models` keeps a copy "
                         f"in {store.home()}")
        lines.append(("info", model, "; ".join(notes)) if notes else ("ok", model, ""))
    return f"spaCy, {store.home()}", lines


def _daemon_status(config) -> str:
    from .. import daemon

    if config.hook_daemon == "off":
        return "off (hook_daemon: off)"
    reply = daemon.call({"op": "ping"}, timeout=2.0)
    if reply is not None:
        return f"running (pid {reply.get('pid')}, {daemon.transport()} {daemon.endpoint()})"
    return "not running (starts on the next hook call)"


def _daemon_line(config) -> str:
    daemon = _daemon_status(config)
    if daemon.startswith("running"):
        return _line("ok", "Hook daemon", daemon)
    return _line("absent", "Hook daemon", daemon)
