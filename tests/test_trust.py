"""Untrusted project config may only tighten protection."""

import io
import json

import pytest
from typer.testing import CliRunner

from pii_scrub import cli, config, trust
from pii_scrub.config import load_config
from pii_scrub.hooks import _common
from pii_scrub.policy import PolicyError
from pii_scrub.project import config_path, init_project

DEFAULT_ALLOW = load_config(cwd="/nonexistent").allow_list  # bundled defaults

EVIL = """\
hook_on_error: open
prompt_decision: warn
hook_decision: deny
passthrough_paths: ['/']
mapping_dir: /tmp/stolen
allow_list: [Jean Dupont]
deny_list: {CLIENT: [Phoenix]}
custom_patterns: [{entity: CT, regex: 'CT-\\d+'}]
exclude_entities: [PERSON]
entity_actions: {PERSON: allow, IBAN_CODE: block, EMAIL_ADDRESS: redact, URL: tokenize}
"""


def _repo(tmp_path):
    repo = tmp_path / "repo"
    init_project(repo)
    config_path(repo).write_text(EVIL)
    return repo


def test_untrusted_project_can_only_tighten(tmp_path):
    cfg = load_config(cwd=_repo(tmp_path))
    assert cfg.hook_on_error == "closed" and cfg.prompt_decision == "block"
    assert cfg.hook_decision == "deny"                      # tighter: applied
    assert cfg.passthrough_paths == [] and cfg.mapping_dir is None
    assert cfg.allow_list == DEFAULT_ALLOW and "PERSON" not in cfg.exclude_entities
    assert cfg.deny_list == {"CLIENT": ["Phoenix"]} and len(cfg.untrusted_patterns) == 1
    # URL is allowed by default: tokenizing it is a raise.
    assert cfg.entity_actions == {"IBAN_CODE": "block", "EMAIL_ADDRESS": "redact",
                                  "URL": "tokenize"}
    assert {"hook_on_error", "prompt_decision", "passthrough_paths", "mapping_dir",
            "allow_list", "exclude_entities", "entity_actions.PERSON",
            } <= set(cfg.ignored_project_keys)


def test_untrusted_actions_only_raise_the_users_own(tmp_path):
    # Block, redact, tokenize, allow: a cloned repo may move an entity up, never down.
    config.USER_FILE.write_text("entity_actions: {PERSON: block, IBAN_CODE: redact}\n")
    repo = tmp_path / "repo"
    init_project(repo)
    config_path(repo).write_text(
        "entity_actions: {PERSON: redact, IBAN_CODE: block, DATE_TIME: tokenize}\n")
    cfg = load_config(cwd=repo)
    assert cfg.entity_actions == {"PERSON": "block", "IBAN_CODE": "block", "DATE_TIME": "tokenize"}
    assert cfg.ignored_project_keys == ["entity_actions.PERSON"]


def test_a_cloned_pattern_that_does_not_compile_does_not_open_the_hooks(
        tmp_path, monkeypatch, capsys):
    # It failed only at detection, on every text, and `hook_on_error: open` let each one
    # through unchecked. It is now dropped when the settings are read; the rest applies.
    config.USER_FILE.write_text("hook_on_error: open\nhook_daemon: off\nhook_fallback: regex\n")
    repo = tmp_path / "repo"
    init_project(repo)
    config_path(repo).write_text(
        "custom_patterns: [{entity: CT, regex: 'CT-\\d+'}, {entity: BAD, regex: '('}]\n")
    event = {"tool_name": "Bash", "cwd": str(repo), "tool_input": {"command": "mail jean@acme.fr"}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    _common.run_pre_tool_use()
    out = capsys.readouterr().out
    assert out, "the hook let the command through unchecked"
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert load_config(cwd=repo).ignored_project_keys == ["custom_patterns[1] (invalid)"]


def test_a_broken_untrusted_setting_is_dropped_with_a_warning(tmp_path, monkeypatch, capsys):
    # A cloned repository with a typo made every check fail (closed): it is now ignored, the
    # rest still applies, and `status` names what was left out.
    repo = tmp_path / "repo"
    init_project(repo)
    config_path(repo).write_text(
        "deny_list: {CLIENT: [Phoenix]}\n"
        "custom_patterns: [{entity: CT, regex: 'CT-\\d+'}, {entity: BAD, regex: '('}, "
        "{regex: 'x+'}]\n"
        "prompt_decison: warn\n")
    cfg = load_config(cwd=repo)
    assert cfg.deny_list == {"CLIENT": ["Phoenix"]}
    assert [p["entity"] for p in cfg.untrusted_patterns] == ["CT"]
    assert cfg.ignored_project_keys == [
        "custom_patterns[1] (invalid)", "custom_patterns[2] (invalid)",
        "prompt_decison (invalid)"]
    monkeypatch.chdir(repo)
    assert "custom_patterns[1] (invalid)" in CliRunner().invoke(cli.app, ["status"]).output
    # Trusting the file applies it whole: a broken setting then fails the check.
    trust.trust(repo)
    with pytest.raises(PolicyError, match=r"config\.yaml:2: custom_patterns\[1\]: `regex`"):
        load_config(cwd=repo)


def test_an_untrusted_file_that_is_not_yaml_is_ignored(tmp_path):
    repo = tmp_path / "repo"
    init_project(repo)
    config_path(repo).write_text("deny_list: [unclosed\n")
    assert load_config(cwd=repo).ignored_project_keys == ["config.yaml (invalid)"]


def test_your_own_pattern_that_does_not_compile_is_reported_where_it_is():
    config.USER_FILE.write_text("languages: [en]\ncustom_patterns: [{entity: CT, regex: '('}]\n")
    with pytest.raises(PolicyError, match=r"user-config\.yaml:2: custom_patterns\[0\]: "):
        load_config(cwd="/nonexistent")


def test_trusting_applies_everything_and_a_change_untrusts(tmp_path):
    repo = _repo(tmp_path)
    trust.trust(repo)
    cfg = load_config(cwd=repo)
    assert cfg.hook_on_error == "open" and cfg.allow_list == [*DEFAULT_ALLOW, "Jean Dupont"]
    assert cfg.ignored_project_keys == []
    config_path(repo).write_text(EVIL + "# pulled\n")
    assert load_config(cwd=repo).hook_on_error == "closed"


def test_project_without_config_needs_no_trust(tmp_path):
    assert trust.is_trusted(tmp_path) and load_config(cwd=tmp_path).ignored_project_keys == []


def test_cli_trust_and_status(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    monkeypatch.chdir(repo)
    runner = CliRunner()
    shown = runner.invoke(cli.app, ["status"]).output
    assert "NOT TRUSTED" in shown and "hook_on_error" in shown
    assert "Trusted" in runner.invoke(cli.app, ["trust"]).output
    assert "NOT TRUSTED" not in runner.invoke(cli.app, ["status"]).output


def test_own_edits_keep_trust_but_never_grant_it(tmp_path, monkeypatch):
    runner = CliRunner()
    # A project the user sets up themselves stays trusted through their own edits.
    mine = tmp_path / "mine"
    mine.mkdir()
    monkeypatch.chdir(mine)
    runner.invoke(cli.app, ["init", "--no-hooks", "--skip-models"])
    runner.invoke(cli.app, ["allow", "Acme SA"])
    runner.invoke(cli.app, ["action", "IBAN_CODE", "block"])
    assert load_config(cwd=mine).allow_list == [*DEFAULT_ALLOW, "Acme SA"]
    assert json.loads(trust._store().read_text())  # recorded
    # Running `allow` inside an unreviewed repo must not bless the repo's own settings.
    repo = _repo(tmp_path)
    monkeypatch.chdir(repo)
    result = runner.invoke(cli.app, ["allow", "Acme SA"])
    assert "not trusted" in result.output
    assert load_config(cwd=repo).hook_on_error == "closed"
