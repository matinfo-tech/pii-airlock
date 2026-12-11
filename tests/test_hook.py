"""Hook tests with a fake engine (no Presidio)."""

import io
import json
import re

import pytest

import pii_scrub.hooks._common as common
from pii_scrub.config import Config
from pii_scrub.engine import Detection
from tests.pdfs import PICTURE, pdf, text, utf16


class FakeEngine:
    """Flags the literal substring 'jean@acme.fr' as an EMAIL_ADDRESS."""

    def __init__(self, *_a, **_k):
        pass

    def prime(self, texts, language=None):
        pass

    def detect(self, text, language=None):
        out = []
        idx = text.find("jean@acme.fr")
        if idx != -1:
            out.append(Detection("EMAIL_ADDRESS", idx, idx + 12, 0.99))
        return out


class BrokenEngine:
    def __init__(self, *_a, **_k):
        pass

    def prime(self, texts, language=None):
        pass

    def detect(self, text, language=None):
        raise OSError("Can't find model 'en_core_web_lg'")


@pytest.fixture(autouse=True)
def no_daemon(monkeypatch):
    """Never reach (or start) a real daemon; record spawn attempts."""
    spawned = []
    monkeypatch.setattr(common.daemon, "detect", lambda cwd, texts: None)
    monkeypatch.setattr(common.daemon, "spawn", lambda cwd=None: spawned.append(cwd))
    return spawned


def _run(fn, event, monkeypatch, capsys, engine=FakeEngine, **config):
    monkeypatch.setattr(common, "ScrubEngine", engine)
    monkeypatch.setattr(common, "load_config", lambda **_k: Config(**config))
    monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps(event)))
    fn()
    return capsys.readouterr().out


def test_pre_tool_use_flags_bash_pii(monkeypatch, capsys):
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "Bash", "tool_input": {"command": "echo jean@acme.fr"}},
        monkeypatch,
        capsys,
    )
    payload = json.loads(out)
    hso = payload["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "EMAIL_ADDRESS" in hso["permissionDecisionReason"]


@pytest.mark.parametrize("tool,command", [
    ("Bash", "pii-airlock restore answer.txt"),
    ("Bash", "pii-airlock detect notes.txt"),
    ("Bash", "cd docs && pii-airlock restore < answer.txt -o out.txt"),
    ("Bash", "~/.local/bin/pii-airlock detect notes.txt | head"),
    ("Bash", "uvx pii-airlock restore answer.txt"),
    ("Bash", "python -m pii_scrub.cli detect notes.txt"),
    ("bash", "pii-airlock 'restore' answer.txt"),
    ("powershell", "pii-airlock.exe detect notes.txt"),
])
def test_pre_tool_use_denies_commands_that_show_original_values(tool, command, monkeypatch,
                                                                 capsys):
    """`restore` and `detect` print the real values: the model must not run them."""
    out = _run(common.run_pre_tool_use, {"tool_name": tool, "tool_input": {"command": command}},
               monkeypatch, capsys)
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "own terminal" in hso["permissionDecisionReason"]


@pytest.mark.parametrize("command", [
    "pii-airlock scrub notes.txt -o notes.scrubbed",
    "pii-airlock status",
    "git restore notes.txt",
    "./detect.sh",
])
def test_pre_tool_use_lets_other_commands_through(command, monkeypatch, capsys):
    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {"command": command}},
               monkeypatch, capsys)
    assert out.strip() == ""


def test_pre_tool_use_clean_is_silent(monkeypatch, capsys):
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "Bash", "tool_input": {"command": "echo hello"}},
        monkeypatch,
        capsys,
    )
    assert out.strip() == ""


def test_pre_tool_use_irrelevant_tool_silent(monkeypatch, capsys):
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "TodoWrite", "tool_input": {"todos": ["jean@acme.fr"]}},
        monkeypatch,
        capsys,
    )
    assert out.strip() == ""


def test_pre_tool_use_web_and_mcp_tools_scanned(monkeypatch, capsys):
    for tool, tool_input in [
        ("WebFetch", {"url": "https://x.test/?u=jean@acme.fr"}),
        ("mcp__crm__lookup", {"query": {"email": "jean@acme.fr"}}),
    ]:
        out = _run(common.run_pre_tool_use, {"tool_name": tool, "tool_input": tool_input},
                   monkeypatch, capsys)
        assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask", tool


def test_pre_tool_use_read_scans_file_content(tmp_path, monkeypatch, capsys):
    (tmp_path / "contacts.txt").write_text("line1\nmail: jean@acme.fr\n", encoding="utf-8")
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "Read", "cwd": str(tmp_path), "tool_input": {"file_path": "contacts.txt"}},
        monkeypatch,
        capsys,
    )
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "EMAIL_ADDRESS" in hso["permissionDecisionReason"]


def test_pre_tool_use_read_honours_offset_limit(tmp_path, monkeypatch, capsys):
    (tmp_path / "f.txt").write_text("clean\njean@acme.fr\n", encoding="utf-8")
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / "f.txt"),
                                             "offset": 1, "limit": 1}},
        monkeypatch,
        capsys,
    )
    assert out.strip() == ""


def test_pre_tool_use_read_oversized_file_fails_closed(tmp_path, monkeypatch, capsys):
    big = tmp_path / "big.txt"
    big.write_text("x" * 100, encoding="utf-8")
    out = _run(
        common.run_pre_tool_use,
        {"tool_name": "Read", "tool_input": {"file_path": str(big)}},
        monkeypatch,
        capsys,
        hook_max_file_bytes=10,
    )
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "hook_max_file_bytes" in hso["permissionDecisionReason"]


def _read(tmp_path, monkeypatch, capsys, name: str, data: bytes) -> dict | None:
    """The hook's decision on a Read of a file holding `data`, None when it lets it pass."""
    (tmp_path / name).write_bytes(data)
    out = _run(common.run_pre_tool_use,
               {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / name)}},
               monkeypatch, capsys)
    return json.loads(out)["hookSpecificOutput"] if out.strip() else None


def _word(paragraph: str) -> bytes:
    docx = pytest.importorskip("docx")
    doc = docx.Document()
    doc.add_paragraph(paragraph)
    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


@pytest.mark.parametrize("name,make", [
    ("report.pdf", lambda: pdf(text("Mail jean@acme.fr"), compress=True)),
    ("report.pdf", lambda: pdf(text("Report"), objects=(b"<</Author%s>>" % utf16("jean@acme.fr"),),
                               info=4)),
    ("letter.docx", lambda: _word("Mail jean@acme.fr")),
    ("notes.txt", lambda: "Mail jean@acme.fr\n".encode("utf-16")),
], ids=["pdf-page", "pdf-property", "word", "utf-16-text"])
def test_pre_tool_use_read_checks_documents_and_utf16_text(name, make, tmp_path, monkeypatch,
                                                            capsys):
    hso = _read(tmp_path, monkeypatch, capsys, name, make())
    assert hso and hso["permissionDecision"] == "ask"
    assert "EMAIL_ADDRESS" in hso["permissionDecisionReason"]


@pytest.mark.parametrize("name,data,reason", [
    ("scan.pdf", pdf(text("Cover page"), PICTURE), "page 2"),
    ("data.bin", b"\x00\x01\x02 binary jean@acme.fr", "binary file"),
], ids=["scanned-pdf-page", "binary-file"])
def test_pre_tool_use_read_fails_closed_on_what_it_cannot_read(name, data, reason, tmp_path,
                                                               monkeypatch, capsys):
    hso = _read(tmp_path, monkeypatch, capsys, name, data)
    assert hso and hso["permissionDecision"] == "ask"
    assert reason in hso["permissionDecisionReason"]


def test_pre_tool_use_read_of_a_picture_is_not_checked_and_says_so(tmp_path, monkeypatch,
                                                                    capsys):
    png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(64)
    (tmp_path / "shot.png").write_bytes(png)
    out = json.loads(_run(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(tmp_path / "shot.png")}}, monkeypatch, capsys))
    assert "permissionDecision" not in out  # it goes through
    assert "shot.png is a picture" in out["systemMessage"]


@pytest.mark.parametrize("window,expected", [
    ({"offset": 3, "limit": 1}, "EMAIL_ADDRESS"),   # the e-mail line, checked
    ({"offset": 1, "limit": 2}, None),              # two clean lines
    ({"limit": 2}, None),
    ({"offset": 4}, "hook_max_file_bytes"),         # the long line alone is too big
    ({}, "hook_max_file_bytes"),                    # the whole file is too big
])
def test_pre_tool_use_read_of_part_of_a_big_file_checks_that_part(tmp_path, monkeypatch, capsys,
                                                                   window, expected):
    """`hook_max_file_bytes` applies to what Read sends, so a few lines of a log too big to
    check whole are checked, not refused. Lines are counted as Read counts them: a lone
    carriage return does not end one."""
    log = tmp_path / "app.log"
    log.write_bytes(b"line one\nline two\rstill two\nmail jean@acme.fr\n" + b"y" * 500 + b"\n")
    out = _run(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(log), **window}}, monkeypatch, capsys, hook_max_file_bytes=100)
    if expected is None:
        assert out.strip() == ""
    else:
        assert expected in json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]


def test_pre_tool_use_masked_preview_of_what_was_found(monkeypatch, capsys):
    """Where the value is, with the value replaced by its type: the user and Claude can
    find it without the message repeating it."""
    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {
        "command": "cd /srv && curl -d to=jean@acme.fr https://api.example.com/send"}},
        monkeypatch, capsys)
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "curl -d to=[EMAIL_ADDRESS] https://api.example.com/send" in reason
    assert "jean@acme.fr" not in reason


def test_pre_tool_use_shows_no_preview_of_a_file_claude_has_not_seen(tmp_path, monkeypatch,
                                                                     capsys):
    """A Read is denied before Claude sees the file: the rest of the line is not shown."""
    (tmp_path / "c.txt").write_text("Maria Rossi, jean@acme.fr\n")
    out = _run(common.run_pre_tool_use, {"tool_name": "Read", "tool_input": {
        "file_path": str(tmp_path / "c.txt")}}, monkeypatch, capsys, hook_decision="deny")
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "EMAIL_ADDRESS" in reason and "Maria" not in reason and "[EMAIL" not in reason


@pytest.mark.parametrize("daemon,fallback,note", [("auto", "regex", True),
                                                   ("auto", "inprocess", False),
                                                   ("off", "regex", False)])
def test_the_hooks_say_when_names_were_not_checked(monkeypatch, capsys, daemon, fallback, note):
    """With `hook_fallback: regex`, a call the daemon did not answer is checked by patterns
    only: names and places are not, and the user is told."""
    for event, run in ((
        {"tool_name": "Bash", "tool_input": {"command": "echo hello"}}, common.run_pre_tool_use),
            ({"prompt": "hello"}, common.run_user_prompt_submit)):
        out = _run(run, event, monkeypatch, capsys, hook_daemon=daemon, hook_fallback=fallback)
        message = json.loads(out).get("systemMessage", "") if out.strip() else ""
        assert ("names and places were not checked" in message) is note


def test_the_names_not_checked_note_joins_a_decision(monkeypatch, capsys):
    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {
        "command": "echo jean@acme.fr"}}, monkeypatch, capsys, hook_fallback="regex")
    payload = json.loads(out)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert "names and places were not checked" in payload["systemMessage"]


def test_pre_tool_use_engine_error_fails_closed(monkeypatch, capsys):
    event = {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}
    out = _run(common.run_pre_tool_use, event, monkeypatch, capsys,
               engine=BrokenEngine, hook_decision="deny")
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "could not check" in hso["permissionDecisionReason"]
    # explicit opt-out
    out = _run(common.run_pre_tool_use, event, monkeypatch, capsys,
               engine=BrokenEngine, hook_on_error="open")
    assert out.strip() == ""


def test_user_prompt_submit_blocks_with_scrubbed_version(monkeypatch, capsys):
    out = _run(
        common.run_user_prompt_submit,
        {"prompt": "mail jean@acme.fr please"},
        monkeypatch,
        capsys,
    )
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert "EMAIL_ADDRESS" in payload["reason"]
    assert re.search(r"mail <EMAIL_ADDRESS_\d{6}> please", payload["reason"])


def test_user_prompt_submit_warn_mode_sends(monkeypatch, capsys):
    out = _run(
        common.run_user_prompt_submit,
        {"prompt": "mail jean@acme.fr please"},
        monkeypatch,
        capsys,
        prompt_decision="warn",
    )
    payload = json.loads(out)
    assert "decision" not in payload
    assert "EMAIL_ADDRESS" in payload["systemMessage"]


def test_user_prompt_submit_engine_error_blocks(monkeypatch, capsys):
    out = _run(common.run_user_prompt_submit, {"prompt": "hello"}, monkeypatch, capsys,
               engine=BrokenEngine)
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert "could not check" in payload["reason"]


def test_pre_tool_use_system_exit_still_decides(monkeypatch, capsys):
    """spaCy's downloader calls sys.exit(); the hook must still print a decision."""

    class ExitingEngine(BrokenEngine):
        def detect(self, text, language=None):
            print("✘ No compatible package found")  # stdout chatter
            raise SystemExit(1)

    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {"command": "ls"}},
               monkeypatch, capsys, engine=ExitingEngine)
    payload = json.loads(out)  # stdout is pure JSON
    assert payload["hookSpecificOutput"]["permissionDecision"] == "ask"


def _guard(root, text):
    from pii_scrub.project import config_path, init_project

    init_project(root)
    config_path(root).write_text(text, encoding="utf-8")


def test_hooks_apply_policy_of_reported_project(tmp_path, monkeypatch, capsys):
    """The policy of the project Claude Code reports in `cwd` applies."""
    _guard(tmp_path, "hook_decision: deny\n")
    monkeypatch.setattr(common, "ScrubEngine", FakeEngine)
    monkeypatch.chdir(tmp_path.parent)  # hook process runs elsewhere
    event = {"tool_name": "Bash", "cwd": str(tmp_path),
             "tool_input": {"command": "echo jean@acme.fr"}}
    monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps(event)))
    common.run_pre_tool_use()
    hso = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"


def test_hooks_invalid_policy_fails_closed(tmp_path, monkeypatch, capsys):
    from pii_scrub.trust import trust

    _guard(tmp_path, "allow_list: [unclosed\n")
    trust(tmp_path)  # your own policy: a project you have not trusted has it ignored
    monkeypatch.setattr(common, "ScrubEngine", FakeEngine)

    event = {"tool_name": "Bash", "cwd": str(tmp_path), "tool_input": {"command": "ls"}}
    monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps(event)))
    common.run_pre_tool_use()
    hso = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "invalid YAML" in hso["permissionDecisionReason"]

    monkeypatch.setattr(common.sys, "stdin",
                        io.StringIO(json.dumps({"prompt": "hi", "cwd": str(tmp_path)})))
    common.run_user_prompt_submit()
    payload = json.loads(capsys.readouterr().out)
    assert payload["decision"] == "block"
    assert "invalid YAML" in payload["reason"]


def test_daemon_answer_is_used_without_loading_an_engine(monkeypatch, capsys, no_daemon):
    def daemon_detect(cwd, texts):
        assert cwd == "/proj"
        return [[("EMAIL_ADDRESS", 5, 17, 1.0)] if "jean@acme.fr" in t else [] for t in texts]

    monkeypatch.setattr(common.daemon, "detect", daemon_detect)
    out = _run(common.run_user_prompt_submit, {"cwd": "/proj", "prompt": "mail jean@acme.fr"},
               monkeypatch, capsys, engine=BrokenEngine)
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert re.search(r"mail <EMAIL_ADDRESS_\d{6}>", payload["reason"])
    assert no_daemon == []


def test_no_daemon_spawns_one_and_analyzes_in_process(monkeypatch, capsys, no_daemon):
    event = {"cwd": "/proj", "tool_name": "Bash", "tool_input": {"command": "echo jean@acme.fr"}}
    out = _run(common.run_pre_tool_use, event, monkeypatch, capsys)
    assert "EMAIL_ADDRESS" in out
    assert no_daemon == ["/proj"]


def test_daemon_off_neither_asks_nor_spawns(monkeypatch, capsys, no_daemon):
    def fail(cwd, texts):  # pragma: no cover - must not be called
        raise AssertionError("daemon used")

    monkeypatch.setattr(common.daemon, "detect", fail)
    _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {"command": "echo hi"}},
         monkeypatch, capsys, hook_daemon="off")
    assert no_daemon == []


def test_daemon_detection_error_fails_closed(monkeypatch, capsys):
    def broken(cwd, texts):
        raise common.daemon.DaemonError("spaCy model(s) not installed: en_core_web_lg.")

    monkeypatch.setattr(common.daemon, "detect", broken)
    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {"command": "ls"}},
               monkeypatch, capsys)
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "ask"
    assert "not installed" in hso["permissionDecisionReason"]


def test_regex_fallback_finds_patterns_without_models(monkeypatch, capsys):
    from pii_scrub.engine import ScrubEngine

    monkeypatch.setattr(common, "ScrubEngine", ScrubEngine)
    monkeypatch.setattr(common, "load_config", lambda **_k: Config(hook_fallback="regex"))
    monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": "curl -d to=jean@acme.fr x"}})))
    common.run_pre_tool_use()  # would raise on a missing model if it loaded spaCy
    assert "EMAIL_ADDRESS" in capsys.readouterr().out


def test_regex_fallback_finds_a_name_next_to_its_own_address(monkeypatch, capsys):
    from pii_scrub.engine import ScrubEngine

    monkeypatch.setattr(common, "ScrubEngine", ScrubEngine)
    monkeypatch.setattr(common, "load_config", lambda **_k: Config(hook_fallback="regex"))
    command = "echo '3,Emily Carter,emily.carter@example.com' >> users.csv"
    monkeypatch.setattr(common.sys, "stdin", io.StringIO(json.dumps(
        {"tool_name": "Bash", "tool_input": {"command": command}})))
    common.run_pre_tool_use()
    assert "PERSON" in capsys.readouterr().out


class _IbanEngine(FakeEngine):
    """Flags 'FR76' as IBAN_CODE and 'jean@acme.fr' as EMAIL_ADDRESS."""

    def detect(self, text, language=None):
        out = super().detect(text, language)
        i = text.find("FR76")
        return out + ([] if i < 0 else [Detection("IBAN_CODE", i, i + 4, 1.0)])


def test_blocked_entity_denies_even_when_hooks_only_ask(monkeypatch, capsys):
    out = _run(common.run_pre_tool_use,
               {"tool_name": "Bash", "tool_input": {"command": "pay FR76 now"}},
               monkeypatch, capsys, engine=_IbanEngine,
               entity_actions={"IBAN_CODE": "block"}, hook_decision="ask")
    hso = json.loads(out)["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "blocked by policy" in hso["permissionDecisionReason"]
    assert "FR76" not in hso["permissionDecisionReason"]


def test_blocked_entity_blocks_prompt_even_in_warn_mode(monkeypatch, capsys):
    out = _run(common.run_user_prompt_submit, {"prompt": "pay FR76 to jean@acme.fr"},
               monkeypatch, capsys, engine=_IbanEngine, prompt_decision="warn",
               entity_actions={"IBAN_CODE": "block", "EMAIL_ADDRESS": "redact"})
    payload = json.loads(out)
    assert payload["decision"] == "block"
    assert "pay [IBAN_CODE] to [EMAIL_ADDRESS]" in payload["reason"]
    assert "prompt_decision: warn" not in payload["reason"]


def test_unblocked_hits_keep_the_normal_flow(monkeypatch, capsys):
    out = _run(common.run_pre_tool_use,
               {"tool_name": "Bash", "tool_input": {"command": "pay FR76 now"}},
               monkeypatch, capsys, engine=_IbanEngine, entity_actions={"EMAIL_ADDRESS": "block"})
    assert json.loads(out)["hookSpecificOutput"]["permissionDecision"] == "ask"


class OverlappingEngine(FakeEngine):
    """Finds one name twice, as two languages' models do: "Jean Dupont" and "Dupont"."""

    def detect(self, text, language=None):
        i = text.find("Jean Dupont")
        if i < 0:
            return []
        return [Detection("PERSON", i, i + 11, 0.85), Detection("PERSON", i + 5, i + 11, 0.85),
                Detection("LOCATION", i, i + 4, 0.85)]


def test_overlapping_detections_of_one_value_are_counted_once(monkeypatch, capsys):
    out = _run(common.run_pre_tool_use, {"tool_name": "Bash", "tool_input": {
        "command": 'echo "Jean Dupont"'}}, monkeypatch, capsys, engine=OverlappingEngine)
    reason = json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"]
    assert "PERSON×1" in reason and "LOCATION" not in reason
