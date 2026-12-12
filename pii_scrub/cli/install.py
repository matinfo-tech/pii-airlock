"""Set up and take down: download-models, init, update, uninstall, install-hook."""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from functools import partial
from pathlib import Path

import typer

from .. import __version__
from ..config import Config
from .common import _build_config, _heading, _headline, _line, _version_line, app


def _model_installed(model: str) -> bool:
    """Whether `model` loads: a stored copy, an installed package, or a path."""
    from .. import models

    return models.locate(model) is not None


def _model_problem(model: str) -> str | None:
    """None if `model` loads and runs, else why not (see models.check)."""
    from .. import models

    return models.check(model)


def _download_gliner(model: str) -> None:
    from ..gliner_backend import load_model

    typer.echo(f"Downloading GLiNER model {model} ...", err=True)
    try:
        load_model(model)  # fetched into the Hugging Face cache
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    typer.echo("Done.", err=True)


def _configured_models(config: Config) -> list[str]:
    return [config.models[lc] for lc in config.languages if lc in config.models]


def _env_export_examples(host: str, port: int) -> list[str]:
    url = f"http://{host}:{port}/openai"
    if os.name == "nt":
        return [
            f'$env:OPENAI_BASE_URL = "{url}"   # PowerShell',
            f"set OPENAI_BASE_URL={url}        # cmd.exe",
        ]
    return [
        f"export OPENAI_BASE_URL={url}        # bash/zsh",
        f"set -x OPENAI_BASE_URL {url}        # fish",
    ]


@app.command("download-models")
def download_models(
    lang: str | None = typer.Option(None, "--lang", help="Languages, e.g. 'fr,en'."),
) -> None:
    """Download the models configured for the selected languages."""
    config = _build_config(lang, None)
    if config.ner_backend == "gliner":
        _download_gliner(config.gliner_model)
        return
    models = _configured_models(config)
    if not models:
        typer.echo("No models configured.", err=True)
        raise typer.Exit(code=1)

    # Into pii-airlock's own data directory, not the Python environment: a pipx or
    # uv reinstall rebuilds that environment and would take the models with it.
    from .. import models as store

    failed: list[str] = []
    for model in models:
        if store.stored(model) is not None:
            typer.echo(_line("ok", model, f"already in {store.home()}", indent=0), err=True)
            continue
        try:
            path = store.install(model, progress=lambda line: typer.echo(line, err=True))
        except RuntimeError as exc:
            typer.echo(_line("fail", model, str(exc), indent=0), err=True)
            failed.append(model)
            continue
        typer.echo(_line("ok", model, f"installed in {path}", indent=0), err=True)

    if failed:
        typer.echo(_line("fail", "Failed to install", ", ".join(failed), indent=0), err=True)
        raise typer.Exit(code=1)
    typer.echo("Done.", err=True)


@app.command()
def init(
    hooks: bool = typer.Option(True, "--hooks/--no-hooks",
                               help="Install the user-level hooks for Claude Code / Copilot."),
    skip_models: bool = typer.Option(
        False, "--skip-models", help="Skip model install/check during setup."
    ),
    host: str = typer.Option("127.0.0.1", "--host", help="Gateway address shown in the hints."),
    port: int = typer.Option(8745, "--port", help="Gateway port shown in the hints."),
) -> None:
    """Guard this project: create .pii-airlock/, install the hooks, check the models."""
    from ..project import config_path, init_project
    from ..trust import is_trusted, trust

    root = Path.cwd()
    shipped = config_path(root).is_file() and not is_trusted(root)
    created = init_project(root)
    if not shipped:
        trust(root)  # the config is yours (new, or already trusted)
    typer.echo(_line("ok", "Guarding" if created else "Already guarding",
                     f"{root}  (policy: .pii-airlock/config.yaml)"), err=True)
    if shipped:
        typer.echo(_line("warn", "Needs review",
                         ".pii-airlock/config.yaml came with the repo: only settings that tighten "
                         "protection apply until you run `pii-airlock trust`."), err=True)

    ok = True
    if hooks:
        for state, name, detail in _ensure_hooks():
            typer.echo(_line(state, name, detail), err=True)

    config = _build_config(None, None)
    models = _configured_models(config)
    missing = [m for m in models if not _model_installed(m)]
    if missing and skip_models:
        ok = False
        typer.echo(_line("fail", "Missing models", f"{', '.join(missing)} "
                         "(run `pii-airlock download-models`)"), err=True)
    elif missing:
        try:
            download_models(None)
        except typer.Exit as exc:
            if exc.exit_code not in (0, None):
                ok = False
                typer.echo(_line("fail", "Models",
                                 "setup needs manual completion (`pii-airlock download-models`)"),
                           err=True)
    if ok:
        # Installed is not enough: spaCy can fail to load them (Python 3.15), and then every
        # prompt is blocked. GLiNER loads on first use.
        problems: list[tuple[str, str]] = []
        if not skip_models and config.ner_backend != "gliner":
            problems = [(m, p) for m in models if (p := _model_problem(m))]
        for model, problem in problems:
            typer.echo(_line("fail", model, problem), err=True)
        ok = not problems
        if ok:
            typer.echo(_line("ok", "Detection models installed"), err=True)

    typer.echo("\n" + _heading("Optional, for chat clients (Cursor, Codex, SDKs)",
                               "the gateway"), err=True)
    typer.echo("  pii-airlock proxy", err=True)
    for line in _env_export_examples(host, port)[:1]:
        typer.echo(f"  {line}", err=True)

    typer.echo("", err=True)
    if not ok:
        typer.echo(_headline("fail", "Almost there. Fix the ✗ lines, then run "
                             "`pii-airlock status`."), err=True)
        raise typer.Exit(code=1)
    typer.echo(_headline("ready", "Done. `pii-airlock status` shows the setup; "
                         "`pii-airlock off` pauses it here."), err=True)


def _ensure_hooks() -> list[tuple[str, str, str]]:
    """Install the user-level hooks for the agents found on this machine (idempotent).

    User level, because they stay silent outside guarded projects: one install, then
    `pii-airlock init` per project. Nothing is written into the repo. Returns
    (state, name, detail) report lines.
    """
    from .. import hookinstall as hi

    lines = []
    if hi.claude_plugin_enabled():
        lines.append(("ok", "Claude Code", "pii-airlock plugin"))
    elif hi.claude_present():
        _, added = hi.install("both", "user")
        lines.append(("ok", "Claude Code", f"hooks {'installed' if added else 'present'} "
                      f"in {hi.settings_path('user')}"))
    if hi.copilot_present():
        path, changed = hi.install_copilot("user")
        lines.append(("ok", "GitHub Copilot",
                      f"hook {'installed' if changed else 'present'} in {path}"))
    if not lines:
        lines.append(("absent", "No Claude Code or Copilot found",
                      "hooks not installed. Use the gateway, or rerun `pii-airlock init` "
                      "after installing one."))
    return lines


def _can_ask() -> bool:
    return sys.stdin.isatty()


@app.command()
def update(
    check: bool = typer.Option(False, "--check", help="Only report whether a new version exists."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Upgrade without asking."),
) -> None:
    """Check for a new version and upgrade with the tool that installed pii-airlock."""
    from .. import daemon
    from ..install_info import command_text, detect, is_newer, latest_version

    install = detect()
    latest = latest_version()
    newer = latest is not None and is_newer(latest, __version__)
    if latest is None:
        typer.echo(_headline("warn", "Could not reach PyPI to check for a new version."))
    elif newer:
        typer.echo(_headline("warn", f"Update available: {__version__} → {latest}"))
    else:
        typer.echo(_headline("ready", "pii-airlock is up to date."))
    typer.echo("\n" + _version_line())
    if latest is not None:
        typer.echo(_line("info" if newer else "ok", "Latest release", latest))

    if latest is not None and not newer:
        return
    if install.upgrade is None:
        typer.echo(_line("info", "Development checkout",
                         "update with `git pull`, then `pip install -e .`"))
        return
    command = command_text(install.upgrade)
    # Windows cannot replace the running pii-airlock.exe: the user runs it after we exit.
    if check or os.name == "nt" or not (yes or _can_ask()):
        typer.echo(_line("info", "Update with", f"`{command}`"))
        if latest is None:
            raise typer.Exit(code=1)
        return
    if not yes and not typer.confirm(f"\nRun `{command}` now?", default=True):
        return

    typer.echo(typer.style(f"\n$ {command}", dim=True))
    try:
        code = subprocess.call(install.upgrade)
    except OSError as exc:
        typer.echo(_line("fail", "Update", f"cannot run `{install.upgrade[0]}`: {exc}", indent=0))
        raise typer.Exit(code=1) from None
    if code != 0:
        typer.echo("\n" + _headline("fail", f"`{command}` failed (exit {code})."))
        raise typer.Exit(code=code)
    daemon.call({"op": "stop"}, timeout=2.0)  # the next hook call starts the new version
    typer.echo("\n" + _headline("ready", "Updated. `pii-airlock doctor` checks the new version."))


def _owned_path(path: Path) -> Path:
    """The folder pii-airlock owns around `path` (named pii-airlock), else `path` itself."""
    return path.parent if path.parent.name == "pii-airlock" else path


def _remove_path(path: Path) -> None:
    import shutil

    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


@app.command()
def uninstall(
    purge: bool = typer.Option(
        False, "--purge",
        help="Also delete the downloaded models, the key, saved mappings and your settings."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation."),
) -> None:
    """Remove pii-airlock's hooks (and with --purge its data), then say how to remove the program.

    Project folders (.pii-airlock/ in each repo) are left alone.
    """
    from .. import daemon
    from .. import hookinstall as hi
    from .. import models as store
    from ..config import USER_FILE
    from ..install_info import command_text, detect
    from ..mapping_store import default_state_dir

    # (name, path or detail, remove action), in order: hooks, daemon, then its files.
    steps: list[tuple[str, str, Callable[[], object]]] = []
    unreadable = ""
    try:
        claude_path, claude_events = hi.uninstall("user", dry_run=True)
    except (OSError, ValueError) as exc:  # never rewrite a file we cannot parse
        claude_path, claude_events = hi.settings_path("user"), []
        unreadable = f"cannot read {claude_path} ({exc}): fix it, then run this again"
    if claude_events:
        steps.append(("Claude Code hooks", str(claude_path), lambda: hi.uninstall("user")))
    if hi.copilot_hook_installed("user"):
        steps.append(("GitHub Copilot hook", str(hi.copilot_hook_path("user")),
                      lambda: hi.uninstall_copilot("user")))
    if daemon.call({"op": "ping"}, timeout=2.0) is not None:
        steps.append(("Hook daemon", "stop it", lambda: daemon.call({"op": "stop"}, timeout=2.0)))

    data: list[tuple[str, Path]] = []
    for name, path in (("Models", store.home().parent),
                       ("Key, mappings and trust", default_state_dir()),
                       ("Daemon files", daemon.runtime_dir()),  # often the same folder
                       ("Settings", _owned_path(USER_FILE))):
        if path.exists() and path not in [known for _, known in data]:
            data.append((name, path))
    if purge:
        steps += [(name, str(path), partial(_remove_path, path)) for name, path in data]

    plugin = hi.claude_plugin_enabled()
    install = detect()
    if steps:
        typer.echo(_heading("To remove"))
        for name, where, _ in steps:
            typer.echo(_line("info", name, where))
        if purge and data:
            typer.echo(_line("warn", "Without the key, mappings saved in your projects can no "
                             "longer be restored"))
    typer.echo(("\n" if steps else "") + _heading("Kept"))
    if data and not purge:
        typer.echo(_line("absent", "Models, key, mappings and settings", "`--purge` deletes them"))
    typer.echo(_line("absent", "Project folders",
                     "(each repo's .pii-airlock/ and project hooks: delete them there)"))
    if unreadable:
        typer.echo(_line("warn", "Claude Code hooks", unreadable))

    if steps and not yes:
        if not _can_ask():
            typer.echo("\nNothing removed: run `pii-airlock uninstall --yes` to confirm.")
            raise typer.Exit(code=1)
        if not typer.confirm("\nRemove these?", default=False):
            typer.echo("Nothing removed.")
            return

    failed = False
    if steps:
        typer.echo("")
    for name, where, remove in steps:
        try:
            remove()
        except (OSError, ValueError) as exc:
            failed = True
            typer.echo(_line("fail", name, f"{where}: {exc}"))
            continue
        typer.echo(_line("ok", name, "stopped" if name == "Hook daemon" else f"removed ({where})"))

    typer.echo("\n" + _heading("Last step, remove the program"))
    if plugin:  # its hooks call pii-airlock: remove it before the program
        typer.echo("  /plugin uninstall pii-airlock@pii-airlock  "
                   + typer.style("(in Claude Code)", fg="yellow", dim=True))
    typer.echo(f"  {command_text(install.remove)}")
    if failed or unreadable:
        raise typer.Exit(code=1)


@app.command("install-hook")
def install_hook(
    event: str = typer.Option("both", "--event", help="both | tool | prompt"),
    scope: str = typer.Option("project", "--scope", help="project | user"),
    target: str = typer.Option("claude", "--target", help="claude | copilot"),
) -> None:
    """Register the Claude Code hook(s) in settings.json (or GitHub Copilot's hook file)."""
    from ..hookinstall import install, install_copilot

    if target == "copilot":
        if scope not in ("project", "user"):
            typer.echo("--scope must be 'project' or 'user'", err=True)
            raise typer.Exit(code=1)
        path, changed = install_copilot(scope)
        if scope == "project":
            from ..project import init_project

            init_project(Path.cwd())
        typer.echo(f"{'Installed' if changed else 'Already present:'} Copilot preToolUse hook "
                   f"in {path}. Prompts are not hookable in Copilot: route chat through the "
                   "gateway (https://pii-airlock.matinfo.tech/use/copilot).")
        if scope == "project":
            typer.echo("Copilot CLI skips .github/hooks/ until this folder is trusted: add "
                       f"{Path.cwd()} to \"trustedFolders\" in ~/.copilot/config.json, "
                       "or use --scope user.", err=True)
        return
    if target != "claude":
        typer.echo("--target must be 'claude' or 'copilot'", err=True)
        raise typer.Exit(code=1)
    try:
        path, added = install(event, scope)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    if scope == "project":
        from ..project import init_project

        init_project(Path.cwd())  # a project hook is inert without the project home
    if added:
        typer.echo(f"Installed hooks {', '.join(added)} in {path}")
    else:
        typer.echo(f"Hooks already present in {path} — nothing to do.")
