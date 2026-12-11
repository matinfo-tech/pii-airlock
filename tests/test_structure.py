"""Technical tokens and model findings around them (pii_scrub/structure.py), offline.

No model runs here: an analyzer double reports exactly the findings a test needs, so these
tests show what the engine does with a finding whatever the model says.
"""

from __future__ import annotations

import json
import re
from types import SimpleNamespace

import pytest

from pii_scrub import engine as engine_mod
from pii_scrub import obfuscation
from pii_scrub.config import Config
from pii_scrub.engine import ScrubEngine
from pii_scrub.structure import is_identifier, refine, technical_spans, widen_name
from pii_scrub.trust import tighten_only
from tests.eval.run_eval import DEV_CORPUS


def _covered(text: str, token: str) -> bool:
    start = text.index(token)
    return any(s <= start and start + len(token) <= e for s, e, _ in technical_spans(text))


@pytest.mark.parametrize("text,token", [
    ("Run /user/x/bin/tool --help", "/user/x/bin/tool"),
    ("see ~/dev/bin/tool", "~/dev/bin/tool"),
    ("open ./scripts/deploy.sh", "./scripts/deploy.sh"),
    (r"C:\Users\dev\AppData\Local\python.exe is missing", r"C:\Users\dev\AppData\Local\python.exe"),
    ("edit src/components/Header.vue", "src/components/Header.vue"),
    ("mat/.local/bin is on PATH", "mat/.local/bin"),
    ("Read(//Users/dev/project/**)", "//Users/dev/project/**"),
    ("fetch https://api.example.com/v1/users", "https://api.example.com/v1/users"),
    ("id 550e8400-e29b-41d4-a716-446655440000", "550e8400-e29b-41d4-a716-446655440000"),
    ("commit 3f2a9c1b7d4e on main", "3f2a9c1b7d4e"),
    ("from v2.4.1 to 3.0.0-rc.2", "3.0.0-rc.2"),
    ("open Header.vue now", "Header.vue"),
    ("use Math.max here", "Math.max"),
    ("at com.example.billing.InvoiceParser.parse", "com.example.billing.InvoiceParser.parse"),
    ("called Option::unwrap on None", "Option::unwrap"),
    ("call yaml.safe_load(handle)", "safe_load"),
    ("Cart->total() failed", "Cart->total"),
    ("pass --dry-run first", "--dry-run"),
    ("set LOG_LEVEL=info", "LOG_LEVEL"),
    ("user=jean@example.com", "user"),
    ("at node:internal/process", "node"),
    ("app.service started", "app.service"),
    ("css max-width is wrong", "max-width"),
    ("pin pyyaml>=6 and react@^19.0.0", "pyyaml>=6"),
    ("copy .env.example to .env", ".env"),
    ("ignore *.log files", "*.log"),
    ("assert render(user) == 1", "render(user)"),
    ("[logging]\nlevel = 1", "[logging]"),
    ("Fast-forward merge", "Fast-forward"),
    ("useState and CrashLoopBackOff", "useState"),
    ("target ESNext", "ESNext"),
    ("hello <PERSON_123456> again", "<PERSON_123456>"),
])
def test_technical_tokens_are_found(text, token):
    assert _covered(text, token)


@pytest.mark.parametrize("text,token", [
    ("trains Paris/Lyon daily", "Paris/Lyon"),
    ("summarise Documents/Jean Dupont - contract.pdf", "Documents/Jean"),
    ("Jean-Pierre Dubois called", "Jean-Pierre"),
    ("Sarah Johnson called", "Sarah"),
    ("Ronald McDonald called", "McDonald"),
])
def test_names_are_not_technical_tokens(text, token):
    assert not _covered(text, token)


def test_identifier_shapes():
    assert is_identifier("UserService") and is_identifier("setCount")
    assert is_identifier("ESNext") and is_identifier("XMLHttpRequest")
    assert not is_identifier("McDonald") and not is_identifier("Sarah")
    for name in ("JoAnn", "JaMarcus", "LeeAnn", "AnnaBelle", "MaryKate", "TyShawn"):
        assert not is_identifier(name), name
    # A name prefix does not excuse code: the rest of the word is checked again.
    for code in ("JavaScript", "JaCoCo", "KaTeX", "TaskFlow", "KeyError", "TypeScript",
                 "AnnotationProcessor", "RabbitMQ"):
        assert is_identifier(code), code
    assert not is_identifier("DUPONT")


def _refine(text: str, finding: str, entity: str = "PERSON", tag: str = "") -> list[str]:
    start = text.index(finding)
    spans = technical_spans(text)
    return [text[s:e] for s, e in refine(text, entity, start, start + len(finding), spans, tag)]


@pytest.mark.parametrize("text,finding,entity,tag", [
    ("Run /user/x/bin/tool --help", "/user", "ORGANIZATION", "PROPN"),
    ("the uv at /Users/dev/.local/bin/uv", "dev/.local/bin", "ORGANIZATION", "PROPN"),
    (".../pii-airlock/bin/python and it works.", "bin", "PERSON", "PROPN"),
    ("Traceback (most recent call last):", "Traceback", "LOCATION", "PROPN"),
    ("ls ~/dev/bin/tool; echo ok", "ls", "LOCATION", "NOUN"),
    ("Run the tests", "Run", "ORGANIZATION", "PROPN"),
    ("Compiling serde", "Compiling", "LOCATION", "OTHER"),
    ("Lance /usr/local/bin/terraform plan", "Lance", "PERSON", "OTHER"),  # verb at line start
    ("CONTAINER ID   IMAGE   NAMES", "IMAGE   NAMES", "ORGANIZATION", "PROPN"),
    ("the CI is red", "CI", "PERSON", "PROPN"),
    ("drop src now", "src", "ORGANIZATION", "PROPN"),
    ("✖ 2 problems", "✖ 2", "ORGANIZATION", ""),
    ("the GitHub page", "GitHub", "ORGANIZATION", "PROPN"),
    ("vitest run", "vitest run", "PERSON", "PROPN"),
    ("run pii-airlock:setup", "run pii-airlock", "PERSON", ""),
    ("see GitHub Actions", "GitHub Actions", "ORGANIZATION", "PROPN"),  # a brand's phrase
    # Claude Code's environment block: a line's first capital proves nothing.
    ("Platform: darwin\nIs a git repository: true", "Is", "LOCATION", "PROPN"),
    ("Will you check the logs?", "Will", "PERSON", "PROPN"),
    ("Platform: darwin\nToday's date: 2026-12-10", "Today's date", "ORGANIZATION", "PROPN"),
    ("it fails. Mail <EMAIL_ADDRESS_660841> when", "Mail <EMAIL_ADDRESS_660841> when",
     "PERSON", "PROPN"),  # scrubbing a scrubbed text mints nothing
    ("| billing | payments-team |", "billing | payments-team", "PERSON", "PROPN"),
    ("Billing service for the store", "Billing", "LOCATION", "OTHER"),
    ("at System.InvalidOperationException", "System.", "PERSON", "PROPN"),
    ("# Changelog\n\n## Fixed\n- retry", "Fixed", "LOCATION", "PROPN"),  # a heading
    ("## Billing API", "Billing API", "PERSON", "PROPN"),
    ("| Area | Owner |\n|------|-------|\n| api | Sarah Johnson |", "Owner", "ORGANIZATION",
     "PROPN"),  # a table's column title
    ("| Area | Owner |\n| :--- | ---: |", "Area", "LOCATION", "PROPN"),
    ("| Area | Owner | Status |\n|---|---|---|", "Owner", "PERSON", "PROPN"),  # a usual title
    # A label in front of a placeholder: scrubbing a scrubbed text mints nothing new.
    ("fails in App.tsx. Mail <EMAIL_ADDRESS_596700> when fixed", "Mail", "LOCATION", "PROPN"),
    ("Call <PHONE_NUMBER_120034> today", "Call", "PERSON", "PROPN"),
    # A function word opening a line, before a person's placeholder (the German model).
    ("Since <PERSON_436396> changed src/billing/invoice.py", "Since", "PERSON", "PROPN"),
])
def test_findings_on_technical_text_are_dropped(text, finding, entity, tag):
    assert _refine(text, finding, entity, tag) == []


@pytest.mark.parametrize("text,finding,entity,tag,expected", [
    ("Jean Dupont wrote /home/x/bin/deploy.sh", "Jean Dupont", "PERSON", "PROPN",
     ["Jean Dupont"]),
    ("ask Sarah Johnson about src/app.py", "Sarah Johnson about src/app.py", "PERSON", "PROPN",
     ["Sarah Johnson about"]),
    ("Sarah\nJohnson", "Sarah\nJohnson", "PERSON", "PROPN", ["Sarah", "Johnson"]),
    ("ask sarah to review the PR", "sarah", "PERSON", "PROPN", ["sarah"]),
    ('{"owner": "sarah johnson"}', "sarah johnson", "PERSON", "PROPN", ["sarah johnson"]),
    ("M. DUPONT a appelé", "DUPONT", "PERSON", "PROPN", ["DUPONT"]),
    ("Claire\nmerci", "Claire", "PERSON", "PROPN", ["Claire"]),  # a name opening a line
    ("The Lyon office runs /opt/jobs/nightly.sh", "Lyon", "LOCATION", "PROPN", ["Lyon"]),
    ("Jean-Pierre Dubois approved it", "Jean-Pierre Dubois", "PERSON", "PROPN",
     ["Jean-Pierre Dubois"]),
    ("trains Paris/Lyon daily", "Paris/Lyon", "LOCATION", "PROPN", ["Paris/Lyon"]),
    ("Documents/Jean Dupont - contract.pdf", "Jean Dupont", "PERSON", "PROPN",
     ["Jean Dupont"]),
    ("Thanks Ronald McDonald", "Ronald McDonald", "PERSON", "PROPN", ["Ronald McDonald"]),
    ("password for EMAIL", "EMAIL", "EMAIL_ADDRESS", "", ["EMAIL"]),  # patterns: untouched
    ("# Jean Dupont\nSoftware engineer", "Jean Dupont", "PERSON", "PROPN", ["Jean Dupont"]),
    ("## Call with Sarah", "Sarah", "PERSON", "PROPN", ["Sarah"]),  # not the only word
    ("| Area | Owner |\n|---|---|\n| api | Sarah |", "Sarah", "PERSON", "PROPN", ["Sarah"]),
    ("| Area | Sarah |\n| api | ok |", "Sarah", "PERSON", "PROPN", ["Sarah"]),  # no rule line
    ("#hashtag Sarah", "Sarah", "PERSON", "PROPN", ["Sarah"]),  # not a heading
    # A roster names its columns after people: a person there is kept (a privacy-first
    # trade-off; the small English model also reads "| Owner |" as a person).
    ("| Week | Jean | Marie |\n|---|---|---|\n| 1 | api | docs |", "Marie", "PERSON", "PROPN",
     ["Marie"]),
    ("Meeting with JoAnn Smith", "JoAnn Smith", "PERSON", "PROPN", ["JoAnn Smith"]),
    ("Thanks LeeAnn", "LeeAnn", "PERSON", "PROPN", ["LeeAnn"]),
    ("cc Jean <PERSON_1> on it", "Jean", "PERSON", "PROPN", ["Jean"]),  # a first name
    ("Jean <PERSON_1> changed it", "Jean", "PERSON", "PROPN", ["Jean"]),  # opening the line
    ("Will said <PERSON_1> is out", "Will", "PERSON", "PROPN", ["Will"]),  # no placeholder next
    # A code identifier cuts the finding instead of dropping it (found by test_properties).
    ("Jean Dupont updated useState", "Jean Dupont updated useState", "PERSON", "PROPN",
     ["Jean Dupont updated"]),
    ("Will said the build is green", "Will", "PERSON", "PROPN", ["Will"]),
    ("write to Jean Dupont <EMAIL_ADDRESS_660841>", "Jean Dupont <EMAIL_ADDRESS_660841>",
     "PERSON", "PROPN", ["Jean Dupont"]),
    ("| Emily Clark | Billing |", "Emily Clark | Billing", "PERSON", "PROPN",
     ["Emily Clark", "Billing"]),  # one placeholder per cell: the table stays a table
    ("Lyon office opens", "Lyon", "LOCATION", "PROPN", ["Lyon"]),  # a proper noun opening
    ("Will: can you check?", "Will", "PERSON", "PROPN", ["Will"]),
    ("May I ask Will about it", "Will", "PERSON", "PROPN", ["Will"]),  # not opening the line
    ("Lyon Airport is closed", "Lyon Airport", "LOCATION", "PROPN", ["Lyon Airport"]),
    ("the Today show", "Today", "ORGANIZATION", "PROPN", ["Today"]),  # mid-line capital
])
def test_names_next_to_technical_text_are_kept(text, finding, entity, tag, expected):
    assert _refine(text, finding, entity, tag) == expected


# --- in the engine ------------------------------------------------------------


def _engine_flagging(pattern: str, entity: str = "PERSON", **config) -> ScrubEngine:
    """An engine whose 'model' reports every match of `pattern` as `entity`."""
    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False, **config))

    def analyze(text, language, entities):
        return [SimpleNamespace(entity_type=entity, start=m.start(), end=m.end(), score=0.85)
                for m in re.finditer(pattern, text)]

    eng.__dict__["_analyzer"] = SimpleNamespace(analyze=analyze)
    return eng


def _structural(token: str) -> bool:
    """One token with something besides letters in it: a path, a call, a version...
    (A phrase such as "ruff check" may still be read as a lowercase full name.)"""
    return (bool(re.search(r"[^\w\s]|\d|_", token)) and len(token) > 2
            and not re.search(r"\s", token))


def _dev_cases_with_structural_tokens():
    cases = [json.loads(line) for line in DEV_CORPUS.read_text("utf-8").splitlines()]
    return [(c["id"], c["text"], t) for c in cases for t in c["keep"] if _structural(t)]


@pytest.mark.parametrize("case_id,text,token", _dev_cases_with_structural_tokens())
@pytest.mark.parametrize("entity", ["PERSON", "ORGANIZATION", "LOCATION"])
def test_whatever_the_model_says_a_technical_token_stays_readable(case_id, text, token, entity):
    """The worst model: it reports the token itself as a name, place or organisation."""
    eng = _engine_flagging(re.escape(token), entity)
    start = text.index(token)
    touched = [d for d in eng.detect(text) if d.start < start + len(token) and start < d.end]
    assert not touched, f"{case_id}: {[d.text(text) for d in touched]}"


def test_a_name_running_into_a_path_keeps_the_name():
    text = "Jean Dupont wrote /home/x/bin/deploy.sh"
    eng = _engine_flagging(r"Jean Dupont wrote /home/x")
    assert [d.text(text) for d in eng.detect(text)] == ["Jean Dupont wrote"]


def test_code_aware_off_reports_every_model_finding():
    text = "Run /user/x/bin/tool --help"
    on, off = _engine_flagging(r"/user"), _engine_flagging(r"/user", code_aware=False)
    assert on.detect(text) == []
    assert [d.text(text) for d in off.detect(text)] == ["/user"]


def test_deny_terms_custom_patterns_and_patterns_inside_tokens_are_kept():
    text = "deploy to /srv/acme-prod/app with key sk_live_abc and mail ops@acme.io"
    eng = _engine_flagging(r"ops@acme\.io", "EMAIL_ADDRESS",
                           deny_list={"ORGANIZATION": ["acme-prod"]},
                           custom_patterns=[{"entity": "SECRET", "regex": r"sk_live_\w+"}])
    assert sorted(d.text(text) for d in eng.detect(text)) == ["acme-prod", "ops@acme.io",
                                                              "sk_live_abc"]


def test_the_models_part_of_speech_is_cached_with_each_finding():
    token = SimpleNamespace

    class Doc:
        def char_span(self, start, end, alignment_mode):
            return [token(pos_="VERB" if start == 0 else "PROPN")]

    results = [SimpleNamespace(entity_type="PERSON", start=0, end=3, score=0.85),
               SimpleNamespace(entity_type="PERSON", start=9, end=13, score=0.85)]
    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False))
    eng.__dict__["_analyzer"] = SimpleNamespace(
        nlp_engine=SimpleNamespace(process_text=lambda text, lang: SimpleNamespace(tokens=Doc())),
        analyze=lambda text, language, entities, nlp_artifacts: results)
    text = "Run then Jean"
    assert [f[4] for f in eng._model_findings(text, "en")] == ["OTHER", "PROPN"]
    assert [d.text(text) for d in eng.detect(text)] == ["Jean"]  # "Run" opens the line


def test_part_of_speech_is_empty_without_a_tagger():
    assert engine_mod._tag(None, 0, 3) == ""
    no_pos = SimpleNamespace(char_span=lambda s, e, alignment_mode: [SimpleNamespace(pos_="")])
    assert engine_mod._tag(no_pos, 0, 3) == ""


def test_an_untrusted_project_may_turn_code_awareness_off_but_not_on():
    assert tighten_only({"code_aware": False}) == ({"code_aware": False}, [])
    assert tighten_only({"code_aware": True}) == ({}, ["code_aware"])


# --- pattern findings on technical text ------------------------------------------


def test_a_git_remote_over_ssh_is_not_an_email_address():
    eng = _engine_flagging(r"\w+@[\w.]+\w", "EMAIL_ADDRESS")
    remote = "origin\tgit@github.com:acme/app.git (fetch)"
    assert eng.detect(remote) == []
    mail = "write to git@example.com today"
    assert [d.text(mail) for d in eng.detect(mail)] == ["git@example.com"]


def test_a_product_version_is_not_an_ip_address():
    eng = _engine_flagging(r"\d+\.\d+\.\d+\.\d+", "IP_ADDRESS")
    agent = "Chrome/131.0.0.0 Safari/537.36"
    assert eng.detect(agent) == []
    host = "ssh to 203.0.113.42 now"
    assert [d.text(host) for d in eng.detect(host)] == ["203.0.113.42"]


@pytest.mark.parametrize("text,value,cleaned", [
    ("account FR76.3000.6000.0112.3456.7890.189", "FR76.3000.6000.0112.3456.7890.189",
     "FR76 3000 6000 0112 3456 7890 189"),
    ("card 4111.1111.1111.1111 exp 12/29", "4111.1111.1111.1111", "4111 1111 1111 1111"),
])
def test_dotted_account_and_card_numbers_are_read_with_spaces(text, value, cleaned):
    seen: list[str] = []

    def analyze(piece):
        seen.append(piece)
        i = piece.find(cleaned)
        return [] if i < 0 else [("NUMBER", i, i + len(cleaned), 1.0)]

    start = text.index(value)
    assert obfuscation.find(text, analyze) == [("NUMBER", start, start + len(value), 1.0)]


@pytest.mark.parametrize("text", ["host 203.0.113.42", "spacy 2.2.358.1", "build 20261210.3"])
def test_ip_addresses_and_versions_are_not_rewritten(text):
    assert obfuscation.find(text, lambda piece: [("X", 0, len(piece), 1.0)]) == []


@pytest.mark.parametrize("unit", ["a", "a.", "a-", "-a", "1.", "a/", "a_", "a:", "a::", "a->",
                                  "a=", "*.", ".a", "a@", "a>", "a(", "A-a", "a.b-", "//", "a1"])
def test_scanning_a_long_run_takes_linear_time(unit):
    """A pattern that rescans from every position takes minutes on 100,000 characters."""
    import time

    text = unit * (100_000 // len(unit))
    start = time.perf_counter()
    technical_spans(text)
    assert time.perf_counter() - start < 2.0


def test_underscored_view_spaces_out_file_names_that_may_hold_a_name():
    from pii_scrub.structure import underscored_view

    text = "see Jean_Dupont_CV.pdf, MAX_RETRY_COUNT and test_user_login"
    view, tokens = underscored_view(text)
    assert len(view) == len(text)
    assert view == "see Jean Dupont CV.pdf, MAX_RETRY_COUNT and test_user_login"
    assert [text[s:e] for s, e in tokens] == ["Jean_Dupont_CV.pdf"]
    assert underscored_view("cp a_b.txt /tmp && echo DONE_OK") == ("", [])


def test_names_in_view_keep_only_full_names_inside_the_file_name():
    from pii_scrub.structure import names_in_view, underscored_view

    text = "Jean Dupont sent Jean_Dupont_CV.pdf and Docker_Compose_Notes.md"
    view, tokens = underscored_view(text)
    found = names_in_view(view, 0, len(view), tokens)
    # Not the prose name (no token there), not "CV", not a run with a tool name in it.
    assert [text[s:e] for s, e in found] == ["Jean_Dupont"]


def test_token_lines_group_the_file_names_of_each_line():
    from pii_scrub.structure import token_lines, underscored_view

    text = "Jean_Dupont_CV.pdf\nnothing here\nsee Anna_Schmidt.docx and Tom_Becker.txt"
    view, tokens = underscored_view(text)
    lines = token_lines(view, tokens)
    assert [(text[a:b], [text[s:e] for s, e in inside]) for a, b, inside in lines] == [
        ("Jean_Dupont_CV.pdf", ["Jean_Dupont_CV.pdf"]),
        ("see Anna_Schmidt.docx and Tom_Becker.txt", ["Anna_Schmidt.docx", "Tom_Becker.txt"]),
    ]
    assert token_lines("", []) == []


# --- a name the model cut short ----------------------------------------------------


def _widened(text: str, span: str) -> str:
    start = text.index(span)
    s, e = widen_name(text, start, start + len(span))
    return text[s:e]


@pytest.mark.parametrize("text, span, name", [
    # The model stops at a letter it rarely saw, or starts one word late: the rest of the
    # name would stay in clear next to the placeholder.
    ("Please call Ms Ayşe Yılmaz back.", "Ms Ayşe", "Ms Ayşe Yılmaz"),
    ("Ms Ayşe Yılmaz's file is ready.", "Ms Ayşe", "Ms Ayşe Yılmaz"),
    ("Rufen Sie bitte Frau Ayse Yilmaz zurück.", "Yilmaz", "Frau Ayse Yilmaz"),
    ("Rufen Sie bitte Frau Nguyễn Văn Minh zurück.", "Văn Minh", "Frau Nguyễn Văn Minh"),
    ("Le dossier de Søren Kierkegård est prêt.", "Søren", "Søren Kierkegård"),
    ("Merci à Anaïs Nin-Garcia pour son aide.", "Anaïs", "Anaïs Nin-Garcia"),
    ("Ask Ludwig van Beethoven about it.", "Ludwig", "Ludwig van Beethoven"),
    ("THE FILE OF AYŞE YILMAZ IS READY", "AYŞE", "AYŞE YILMAZ"),
    ('invoice = make_invoice(client="David Miller")', "Miller", "David Miller"),
])
def test_a_name_cut_short_is_widened_to_its_neighbours(text, span, name):
    assert _widened(text, span) == name


@pytest.mark.parametrize("text, span", [
    ("Yesterday Jean called about the contract.", "Jean"),        # capital of a sentence start
    ("- Yesterday Jean called.", "Jean"),                          # of a list item
    ("Ask Jean The question tomorrow.", "Jean"),                   # a function word
    ("Ask Jean Python questions.", "Jean"),                        # a technical word
    ("Ask Jean\nMartin knows it.", "Jean"),                        # another line
    ("Ask Martin \nJean knows it.", "Jean"),
    ("Ask Jean, Martin knows it.", "Jean"),                        # punctuation in between
    ("Ask Jean about JSON parsing.", "Jean"),                      # lowercase, all caps
    ("Ask Jean HttpClient details.", "Jean"),                      # an identifier
    ("Ask Jean Config.yaml details.", "Jean"),                     # a file name
    ("Ask Jean van the details.", "Jean"),                         # a particle, then no name
    ("Rufen Sie bitte Jean an.", "Jean"),
])
def test_a_name_is_not_widened_to_ordinary_words(text, span):
    assert _widened(text, span) == span


def test_the_engine_hides_the_whole_name_the_model_cut_short(monkeypatch):
    text = "Please call Ms Ayşe Yılmaz back."
    cut = (text.index("Ms"), text.index(" Yılmaz"))
    eng = ScrubEngine(Config(languages=["en"], models={"en": "en_x"}, builtin_recognizers=False))
    monkeypatch.setattr(eng, "_model_findings", lambda t, lang: (("PERSON",) + cut + (0.85,),))

    found = [(d.entity_type, text[d.start:d.end]) for d in eng.detect(text)]

    assert found == [("PERSON", "Ms Ayşe Yılmaz")]


# --- Windows line endings ----------------------------------------------------------


def _eval_texts() -> list[str]:
    texts = []
    for path in sorted(DEV_CORPUS.parent.glob("*.jsonl")):
        texts += [json.loads(line)["text"] for line in path.read_text("utf-8").splitlines()
                  if line.strip()]
    return [t for t in texts if "\n" in t]


def test_a_text_with_windows_line_endings_reads_like_the_same_text_with_unix_ones():
    """A file saved on Windows ends its lines with "\\r\\n". The rules about lines (table
    titles, headings, sentence starts) must read it as they read "\\n": a model that
    calls every capitalized word a name finds the same things in both."""
    eng = _engine_flagging(r"\b[A-Z][a-z]+\b")
    for text in _eval_texts():
        windows = text.replace("\n", "\r\n")
        unix_found = [(d.entity_type, d.text(text)) for d in eng.detect(text)]
        windows_found = [(d.entity_type, d.text(windows).replace("\r\n", "\n"))
                         for d in eng.detect(windows)]
        assert windows_found == unix_found, text[:80]


def test_a_markdown_table_title_saved_on_windows_is_no_name():
    text = "| Area | Owner | Status |\r\n|---|---|---|\r\n| billing | payments | stable |\r\n"
    eng = _engine_flagging(r"\b[A-Z][a-z]+\b")
    assert [d.text(text) for d in eng.detect(text)] == []


def test_the_code_filter_reads_windows_lines_like_unix_ones():
    """`grep "Dupont"` alone on its line is a name; on a Windows line too."""
    from pii_scrub import codenoise
    from pii_scrub.engine import Detection

    def kept(text: str) -> list[str]:
        found = [Detection("PERSON", m.start(), m.end(), 0.85)
                 for m in re.finditer(r"\b[A-Z][a-z]+\b", text)]
        return [d.text(text) for d in codenoise.filter_detections(text, found)]

    for text in _eval_texts() + ['grep -rn "Dupont"\nDupont\n']:
        assert kept(text.replace("\n", "\r\n")) == kept(text), text[:80]
