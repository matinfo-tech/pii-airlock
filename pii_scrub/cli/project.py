"""The project's protection and policy: off, on, trust, allow, deny, action."""

from __future__ import annotations

from pathlib import Path

import typer

from .common import app


def _require_project() -> Path:
    from ..project import find_project

    root = find_project()
    if root is None:
        typer.echo("This directory is not guarded (no .pii-airlock/ here or above). "
                   "Run `pii-airlock init`.", err=True)
        raise typer.Exit(code=1)
    return root


@app.command()
def off() -> None:
    """Pause pii-airlock in this project, on this machine (policy and maps are kept)."""
    from ..project import pause

    root = _require_project()
    typer.echo(f"Paused in {root}. `pii-airlock on` resumes." if pause(root)
               else f"Already paused in {root}.")


@app.command()
def on() -> None:
    """Resume pii-airlock in this project."""
    from ..project import resume

    root = _require_project()
    typer.echo(f"Guarding {root} again." if resume(root) else f"Already guarding {root}.")


def _scope_path(scope: str) -> Path:
    from ..config import USER_FILE
    from ..project import config_path

    if scope == "user":
        return USER_FILE
    if scope != "project":
        typer.echo("--scope must be 'project' or 'user'", err=True)
        raise typer.Exit(code=1)
    return config_path(_require_project())


def _policy_change(fn, path: Path, *args) -> bool:
    """Run a policy edit; keep a trusted project trusted, never trust an unreviewed one."""
    from ..policy import PolicyError
    from ..project import HOME
    from ..trust import is_trusted, trust

    project = path.parent.parent if path.parent.name == HOME else None
    was_trusted = project is not None and is_trusted(project)
    try:
        changed = fn(path, *args)
    except PolicyError as exc:
        typer.echo(f"{exc}\nFix the file by hand, then retry.", err=True)
        raise typer.Exit(code=1) from None
    if project is not None and was_trusted:
        trust(project)  # you just ran this: the file is yours
    elif project is not None:
        typer.echo("Note: this project's pii-airlock config came with the repo and is not "
                   "trusted, so settings that let more through are ignored. Review it, then "
                   "run `pii-airlock trust`.", err=True)
    return changed


@app.command()
def trust() -> None:
    """Trust this project's .pii-airlock/config.yaml as it is now.

    Project config can loosen protection (allow lists, `hook_on_error: open`...),
    so a project that came with a repo only gets its tightening settings applied
    until you have reviewed it and run this. Re-run it after config changes you
    pulled in.
    """
    from .. import trust as trust_mod

    root = _require_project()
    trust_mod.trust(root)
    typer.echo(f"Trusted {root}/.pii-airlock/config.yaml")


@app.command()
def allow(
    term: str = typer.Argument(..., help="Term that is never PII here, e.g. your company."),
    scope: str = typer.Option("project", "--scope", help="project | user"),
) -> None:
    """Never treat TERM as PII (adds it to the policy allow list)."""
    from ..policy import add_allow

    path = _scope_path(scope)
    if _policy_change(add_allow, path, term):
        typer.echo(f"Allowed {term!r} in {path}")
    else:
        typer.echo(f"{term!r} is already allowed in {path}")


@app.command()
def deny(
    term: str = typer.Argument(..., help="Term that is always sensitive, e.g. a client name."),
    entity: str = typer.Option("CONFIDENTIAL", "--as", help="Label used in tokens."),
    scope: str = typer.Option("project", "--scope", help="project | user"),
) -> None:
    """Always treat TERM as PII (adds it to the policy deny list)."""
    from ..policy import add_deny

    path = _scope_path(scope)
    if _policy_change(add_deny, path, term, entity):
        typer.echo(f"Denied {term!r} (as {entity.upper()}) in {path}")
    else:
        typer.echo(f"{term!r} is already in the deny list of {path}")


@app.command()
def action(
    entity: str = typer.Argument(..., help="Entity type, e.g. IBAN_CODE, PERSON, SECRET."),
    what: str = typer.Argument(..., help="tokenize | redact | allow | block"),
    scope: str = typer.Option("project", "--scope", help="project | user"),
) -> None:
    """Choose what happens to an entity type: tokenize, redact, allow or block."""
    from ..policy import set_action

    path = _scope_path(scope)
    if _policy_change(set_action, path, entity, what):
        typer.echo(f"{entity.upper()} -> {what.lower()} in {path}")
    else:
        typer.echo(f"{entity.upper()} is already {what.lower()} in {path}")
