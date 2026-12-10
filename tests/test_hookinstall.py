"""install-hook settings.json manipulation (no Presidio needed)."""

import json

import pii_scrub.hookinstall as hi


def _patch_paths(monkeypatch, tmp_path):
    proj = tmp_path / ".claude" / "settings.json"
    monkeypatch.setattr(hi, "PROJECT_SETTINGS", proj)
    monkeypatch.setattr(hi, "USER_SETTINGS", tmp_path / "user.json")
    return proj


def test_install_both_creates_all_events(monkeypatch, tmp_path):
    proj = _patch_paths(monkeypatch, tmp_path)
    path, added = hi.install("both", "project")
    assert path == proj
    assert set(added) == {"PreToolUse", "UserPromptSubmit", "SessionStart"}

    data = json.loads(proj.read_text())
    assert "PreToolUse" in data["hooks"]
    assert "UserPromptSubmit" in data["hooks"]
    cmd = data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert cmd == "pii-airlock hook pre-tool-use"
    assert data["hooks"]["PreToolUse"][0]["matcher"]  # tool matcher present


def test_install_is_idempotent(monkeypatch, tmp_path):
    _patch_paths(monkeypatch, tmp_path)
    hi.install("both", "project")
    _, added_again = hi.install("both", "project")
    assert added_again == []


def test_install_preserves_existing_settings(monkeypatch, tmp_path):
    proj = _patch_paths(monkeypatch, tmp_path)
    proj.parent.mkdir(parents=True)
    proj.write_text(json.dumps({"model": "opus", "hooks": {}}))
    hi.install("prompt", "project")
    data = json.loads(proj.read_text())
    assert data["model"] == "opus"
    assert "UserPromptSubmit" in data["hooks"]
    assert "PreToolUse" not in data["hooks"]


def test_invalid_event(monkeypatch, tmp_path):
    _patch_paths(monkeypatch, tmp_path)
    try:
        hi.install("nope", "project")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_install_upgrades_outdated_matcher(monkeypatch, tmp_path):
    proj = _patch_paths(monkeypatch, tmp_path)
    proj.parent.mkdir(parents=True)
    proj.write_text(json.dumps({"hooks": {"PreToolUse": [{
        "matcher": "Bash|Read",
        "hooks": [{"type": "command", "command": "pii-airlock hook pre-tool-use"}],
    }]}}))
    _, added = hi.install("tool", "project")
    assert added == ["PreToolUse"]
    group = json.loads(proj.read_text())["hooks"]["PreToolUse"]
    assert len(group) == 1
    assert "mcp__" in group[0]["matcher"]


def test_uninstall_removes_only_pii_airlock_hooks(monkeypatch, tmp_path):
    proj = _patch_paths(monkeypatch, tmp_path)
    other = {"type": "command", "command": "my-linter"}
    proj.parent.mkdir(parents=True)
    proj.write_text(json.dumps({"model": "opus", "hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [other]}]}}))
    hi.install("both", "project")

    _, planned = hi.uninstall("project", dry_run=True)
    assert set(planned) == {"PreToolUse", "UserPromptSubmit", "SessionStart"}
    assert hi.claude_hook_installed("project")  # dry run wrote nothing

    _, removed = hi.uninstall("project")
    assert set(removed) == set(planned)
    data = json.loads(proj.read_text())
    assert data == {"model": "opus", "hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [other]}]}}
    assert hi.uninstall("project") == (proj, [])  # nothing left: idempotent


def test_uninstall_drops_the_hooks_key_when_it_held_only_ours(monkeypatch, tmp_path):
    proj = _patch_paths(monkeypatch, tmp_path)
    hi.install("prompt", "project")
    hi.uninstall("project")
    assert json.loads(proj.read_text()) == {}


def test_uninstall_copilot_deletes_the_hook_file(monkeypatch, tmp_path):
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "copilot"))
    path, _ = hi.install_copilot("user")
    assert hi.uninstall_copilot("user") == (path, True)
    assert not path.exists()
    assert hi.uninstall_copilot("user") == (path, False)
