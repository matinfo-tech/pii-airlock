"""`pii-airlock update` and `pii-airlock uninstall` (offline: PyPI, daemon and pip are stubbed)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from click import unstyle
from typer.testing import CliRunner

import pii_scrub.cli as cli
from pii_scrub import __version__, config, daemon, hookinstall, install_info, mapping_crypto
from pii_scrub.cli import install

runner = CliRunner()

BREW = install_info.Install(
    "homebrew", "Homebrew", Path("/opt/homebrew/Cellar/pii-airlock"),
    ("brew", "upgrade", "pii-airlock"), ("brew", "uninstall", "pii-airlock"))


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(daemon, "call", lambda *a, **k: None)
    monkeypatch.setattr(install_info, "detect", lambda: BREW)
    monkeypatch.setattr(install, "_can_ask", lambda: False)
    calls: list[tuple] = []
    monkeypatch.setattr(subprocess, "call", lambda cmd: calls.append(tuple(cmd)) or 0)
    return calls


def _run(*args: str):
    result = runner.invoke(cli.app, list(args))
    return result, unstyle(result.output)


def test_update_says_when_up_to_date(monkeypatch, offline):
    monkeypatch.setattr(install_info, "latest_version", lambda: __version__)
    result, out = _run("update")
    assert result.exit_code == 0 and "up to date" in out
    assert f"✓ pii-airlock {__version__}  (Homebrew" in out
    assert offline == []


def test_update_check_only_shows_the_command(monkeypatch, offline):
    monkeypatch.setattr(install_info, "latest_version", lambda: "99.0")
    result, out = _run("update", "--check")
    assert result.exit_code == 0
    assert f"Update available: {__version__} → 99.0" in out
    assert "`brew upgrade pii-airlock`" in out
    assert offline == []


def test_update_without_a_terminal_does_not_run_anything(monkeypatch, offline):
    monkeypatch.setattr(install_info, "latest_version", lambda: "99.0")
    _, out = _run("update")
    assert "`brew upgrade pii-airlock`" in out and offline == []


def test_update_reports_an_unreachable_index(monkeypatch, offline):
    monkeypatch.setattr(install_info, "latest_version", lambda: None)
    result, out = _run("update")
    assert result.exit_code == 1 and "Could not reach PyPI" in out
    assert "`brew upgrade pii-airlock`" in out


@pytest.mark.skipif(os.name == "nt", reason="Windows only shows the command")
def test_update_yes_runs_the_package_manager(monkeypatch, offline):
    monkeypatch.setattr(install_info, "latest_version", lambda: "99.0")
    result, out = _run("update", "--yes")
    assert result.exit_code == 0, out
    assert offline == [BREW.upgrade] and "Updated." in out


@pytest.mark.skipif(os.name == "nt", reason="Windows only shows the command")
def test_update_passes_on_a_failed_upgrade(monkeypatch):
    monkeypatch.setattr(install_info, "latest_version", lambda: "99.0")
    monkeypatch.setattr(subprocess, "call", lambda cmd: 3)
    result, out = _run("update", "--yes")
    assert result.exit_code == 3 and "failed (exit 3)" in out


def _install_everything(tmp_path, monkeypatch) -> Path:
    hookinstall.install("both", "user")
    hookinstall.install_copilot("user")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    models = tmp_path / "data" / "pii-airlock" / "models" / "en_core_web_md-3.8.0"
    models.mkdir(parents=True)
    mapping_crypto.default_key()  # creates the key in the state dir
    config.USER_FILE.write_text("languages: [en]\n")
    return models


def test_uninstall_needs_confirmation(tmp_path, monkeypatch):
    _install_everything(tmp_path, monkeypatch)
    result, out = _run("uninstall")
    assert result.exit_code == 1 and "Nothing removed" in out
    assert hookinstall.claude_hook_installed("user")
    assert hookinstall.copilot_hook_installed("user")


def test_uninstall_removes_hooks_and_keeps_data(tmp_path, monkeypatch):
    models = _install_everything(tmp_path, monkeypatch)
    result, out = _run("uninstall", "--yes")
    assert result.exit_code == 0, out
    assert not hookinstall.claude_hook_installed("user")
    assert not hookinstall.copilot_hook_installed("user")
    assert models.is_dir()
    assert "`--purge` deletes them" in out
    assert out.rstrip().endswith("brew uninstall pii-airlock")


def test_uninstall_purge_deletes_only_pii_airlock_folders(tmp_path, monkeypatch):
    from pii_scrub.mapping_store import default_state_dir

    models = _install_everything(tmp_path, monkeypatch)
    result, out = _run("uninstall", "--purge", "--yes")
    assert result.exit_code == 0, out
    assert not models.parent.parent.exists()  # .../data/pii-airlock
    assert not default_state_dir().exists()
    # The test's settings file is not inside a pii-airlock folder: only the file goes.
    assert not config.USER_FILE.exists() and config.USER_FILE.parent.is_dir()
    assert "can no longer be restored" in out


def test_uninstall_names_the_claude_code_plugin_first(tmp_path, monkeypatch):
    monkeypatch.setattr(hookinstall, "claude_plugin_enabled", lambda: True)
    _, out = _run("uninstall", "--yes")
    plugin = out.index("/plugin uninstall pii-airlock@pii-airlock")
    assert plugin < out.index("brew uninstall pii-airlock")


def test_uninstall_reports_unreadable_claude_settings_and_leaves_them(tmp_path, monkeypatch):
    settings = hookinstall.USER_SETTINGS
    settings.parent.mkdir(parents=True, exist_ok=True)
    broken = '{"hooks": {"PreToolUse": [{"hooks": [{"command": "pii-airlock hook x"}]}],}}'
    settings.write_text(broken)
    result, out = _run("uninstall", "--yes")
    assert result.exit_code == 1
    assert "! Claude Code hooks: cannot read" in out
    assert settings.read_text() == broken
