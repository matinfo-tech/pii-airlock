"""What runs in the background or for another program: proxy, hook, daemon."""

from __future__ import annotations

from pathlib import Path

import typer

from .common import _build_config, app, daemon_app, hook_app
from .health import _daemon_status


@app.command()
def proxy(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address."),
    port: int = typer.Option(8745, "--port", help="Bind port."),
    lang: str | None = typer.Option(None, "--lang", help="Languages, e.g. 'fr,en'."),
    openai_url: str | None = typer.Option(None, "--openai-url", help="Override OpenAI upstream."),
    anthropic_url: str | None = typer.Option(
        None, "--anthropic-url", help="Override Anthropic upstream."
    ),
    gemini_url: str | None = typer.Option(None, "--gemini-url", help="Override Gemini upstream."),
    show_messages: bool = typer.Option(
        False, "--show-messages",
        help="Show scrubbed outgoing and restored incoming message text on stderr. "
        "Restored incoming text may expose personal data.",
    ),
) -> None:
    """Run the local privacy gateway (reverse proxy: scrub out, restore in).

    Point a client at it via its base URL, e.g.:
      OPENAI_BASE_URL=http://127.0.0.1:8745/openai
      ANTHROPIC_BASE_URL=http://127.0.0.1:8745/anthropic
    """
    from ..engine import ScrubEngine
    from ..errors import AirlockError
    from ..proxy import run

    config = _build_config(lang, None)
    upstreams = {}
    if openai_url:
        upstreams["openai"] = openai_url
    if anthropic_url:
        upstreams["anthropic"] = anthropic_url
    if gemini_url:
        upstreams["gemini"] = gemini_url

    typer.echo(f"pii-airlock gateway on http://{host}:{port}  (languages: {config.languages})",
               err=True)
    typer.echo("  OpenAI    -> $OPENAI_BASE_URL    = "
               f"http://{host}:{port}/openai", err=True)
    typer.echo("  Anthropic -> $ANTHROPIC_BASE_URL = "
               f"http://{host}:{port}/anthropic", err=True)
    typer.echo("  Gemini    -> base path           = "
               f"http://{host}:{port}/gemini", err=True)
    typer.echo("Loading the models; the port opens when they are ready.", err=True)
    try:
        run(
            host=host,
            port=port,
            upstreams=upstreams or None,
            engine=ScrubEngine(config),
            show_messages=show_messages,
        )
    except AirlockError as exc:  # a model that cannot load, a missing package
        typer.echo(f"pii-airlock: {exc}", err=True)
        raise typer.Exit(code=1) from None


@hook_app.command("pre-tool-use")
def hook_pre_tool_use() -> None:
    """PreToolUse hook entry point (reads event JSON from stdin)."""
    from ..hooks._common import run_pre_tool_use

    run_pre_tool_use()


@hook_app.command("user-prompt-submit")
def hook_user_prompt_submit() -> None:
    """UserPromptSubmit hook entry point (reads event JSON from stdin)."""
    from ..hooks._common import run_user_prompt_submit

    run_user_prompt_submit()


@hook_app.command("session-start")
def hook_session_start() -> None:
    """SessionStart hook: tells Claude the project's PII rules when it is guarded."""
    from ..hooks._common import run_session_start

    run_session_start()


@daemon_app.command("start")
def daemon_start() -> None:
    """Start the daemon in the background and wait until it answers."""
    from .. import daemon

    if daemon.call({"op": "ping"}, timeout=2.0) is None:
        daemon.spawn(str(Path.cwd()))
    reply = daemon.wait_until_up(10)
    if reply is None:
        typer.echo(f"Daemon did not start; see {daemon.log_path()}", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"Daemon running (pid {reply.get('pid')}); models load in the background.")


@daemon_app.command("stop")
def daemon_stop() -> None:
    """Stop the running daemon."""
    from .. import daemon

    reply = daemon.call({"op": "stop"}, timeout=2.0)
    typer.echo("Daemon stopped." if reply is not None else "No daemon running.")


@daemon_app.command("status")
def daemon_status() -> None:
    """Show whether the daemon is running, and where its log is."""
    from .. import daemon

    typer.echo(_daemon_status(_build_config(None, None)))
    typer.echo(f"Log: {daemon.log_path()}")


@daemon_app.command("run")
def daemon_run() -> None:
    """Run the daemon in the foreground (for launchd/systemd or debugging)."""
    from .. import daemon

    raise typer.Exit(code=daemon.main(["--cwd", str(Path.cwd())]))
