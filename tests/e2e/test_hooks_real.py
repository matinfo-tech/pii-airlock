"""The Claude Code hooks with the real models, no daemon (pytest -m eval).

Developer content gets no decision at all: a false alarm stops the agent and asks the
user. A real person's name or e-mail address is blocked, and the scrubbed prompt the
hook suggests is stable: scrubbing it again changes nothing.
"""

from __future__ import annotations

import io
import json

import pytest

import pii_scrub.hooks._common as common
from pii_scrub.config import Config
from pii_scrub.mapping import Mapping
from tests.e2e.conftest import CLEAN_PROMPT, COMMAND, OUTPUT, PII, PROMPT
from tests.pdfs import pdf, text, utf16

pytestmark = pytest.mark.eval

README = """# acme-api

Billing service for the web store. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Setup

```bash
uv venv && uv pip install -e ".[dev]"
cp .env.example .env
pytest -q tests/test_billing.py --maxfail=1
```

| Area | Owner | Status |
|------|-------|--------|
| billing | payments-team | stable |
| exports | data-team | beta |

## Fixed

- `invoice.total()` no longer fails on empty lines (#142)
"""

PACKAGE_JSON = json.dumps({
    "name": "@acme/web", "version": "2.4.1", "private": True,
    "scripts": {"dev": "vite", "build": "tsc -b && vite build", "test": "vitest run"},
    "dependencies": {"react": "^18.3.1", "react-dom": "^18.3.1", "zod": "^3.23.8"},
    "devDependencies": {"typescript": "~5.6.2", "vite": "^5.4.10"},
}, indent=2)

SERVER_LOG = """2026-12-10T09:24:48.221Z INFO  server listening on 0.0.0.0:8080
2026-12-10T09:24:51.003Z WARN  pool exhausted, retrying in 250ms (attempt 2/5)
2026-12-10T09:24:51.410Z ERROR request_id=7f3a9c1e2b method=POST path=/api/v1/invoices status=500
Traceback (most recent call last):
  File "/srv/acme-api/src/billing/invoice.py", line 42, in total
AttributeError: 'NoneType' object has no attribute 'amount'
2026-12-10T09:24:52.118Z INFO  GET /healthz 200 1.2ms
"""


@pytest.fixture
def hook(engine, monkeypatch, capsys, tmp_path):
    """Run a hook on an event with the real engine; return its JSON answer or None."""
    monkeypatch.setattr(common, "ScrubEngine", lambda *_a, **_k: engine)
    monkeypatch.setattr(common, "load_config",
                        lambda **_k: Config(languages=engine.config.languages,
                                            models=engine.config.models, hook_daemon="off"))
    monkeypatch.setattr(common.daemon, "detect", lambda cwd, texts: None)
    monkeypatch.setattr(common.daemon, "spawn", lambda cwd=None: None)

    def run(fn, event: dict) -> dict | None:
        monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps({
            "cwd": str(tmp_path), **event})))
        fn()
        out = capsys.readouterr().out.strip()
        return json.loads(out) if out else None

    return run


@pytest.mark.parametrize("command", [
    COMMAND,
    "ls -la /Users/dev/projects/acme-api/bin && cat ~/.config/acme/settings.toml",
    "git log --oneline -5 -- src/billing/invoice.py",
    'grep -rn "useState" web/src --include=*.tsx | head -20',
    "docker compose -f infra/docker-compose.yml up -d postgres redis",
])
def test_developer_commands_get_no_decision(hook, command):
    assert hook(common.run_pre_tool_use,
                {"tool_name": "Bash", "tool_input": {"command": command}}) is None


@pytest.mark.parametrize("name,content", [
    ("README.md", README), ("package.json", PACKAGE_JSON), ("server.log", SERVER_LOG),
    ("pytest-output.txt", OUTPUT),
])
@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["unix", "windows"])
def test_reading_developer_files_gets_no_decision(hook, tmp_path, name, content, newline):
    (tmp_path / name).write_text(content, encoding="utf-8", newline=newline)
    assert hook(common.run_pre_tool_use,
                {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / name)}}) is None


def test_a_prompt_full_of_paths_is_sent(hook):
    assert hook(common.run_user_prompt_submit, {"prompt": CLEAN_PROMPT}) is None


def test_a_command_with_a_persons_name_asks_first(hook):
    command = 'git commit --author="Sarah Johnson <sarah.johnson@example.com>" -m "fix totals"'
    answer = hook(common.run_pre_tool_use,
                  {"tool_name": "Bash", "tool_input": {"command": command}})
    assert answer["hookSpecificOutput"]["permissionDecision"] in ("ask", "deny")


def test_a_file_with_a_persons_name_asks_first(hook, tmp_path):
    (tmp_path / "CODEOWNERS.md").write_text(
        README + "\nMaintainer: Sarah Johnson (sarah.johnson@example.com)\n", encoding="utf-8")
    answer = hook(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(tmp_path / "CODEOWNERS.md")}})
    assert answer["hookSpecificOutput"]["permissionDecision"] in ("ask", "deny")


@pytest.mark.parametrize("make", [
    lambda: pdf(text("Lease signed by Sarah Johnson on 3 May."), compress=True),
    lambda: pdf(text("Quarterly report"), objects=(b"<</Author%s>>" % utf16("Sarah Johnson"),),
                info=4),
], ids=["page", "author"])
def test_a_pdf_with_a_persons_name_asks_first(hook, tmp_path, make):
    (tmp_path / "lease.pdf").write_bytes(make())
    answer = hook(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(tmp_path / "lease.pdf")}})
    assert answer["hookSpecificOutput"]["permissionDecision"] in ("ask", "deny")


def test_reading_a_clean_pdf_gets_no_decision(hook, tmp_path):
    (tmp_path / "report.pdf").write_bytes(
        pdf(text("Revenue grew 4% over the year; costs fell."), compress=True))
    assert hook(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(tmp_path / "report.pdf")}}) is None


def test_a_prompt_with_a_persons_name_is_blocked_with_a_stable_suggestion(hook, engine):
    answer = hook(common.run_user_prompt_submit, {"prompt": PROMPT})
    assert answer["decision"] == "block"
    suggestion = answer["reason"].split("Scrubbed version you can send instead:\n\n")[1]
    suggestion = suggestion.split("\n\n")[0]
    assert not [v for v in PII if v in suggestion], suggestion
    assert "src/billing/invoice.py" in suggestion and "useState" in suggestion
    assert engine.scrub(suggestion, Mapping()) == suggestion  # nothing left to replace
