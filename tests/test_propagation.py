"""Other mentions of a value already found, around paths and identifiers, offline."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from pii_scrub.config import Config
from pii_scrub.engine import ScrubEngine
from pii_scrub.mapping import Mapping
from pii_scrub.trust import tighten_only


def _engine_finding(value: str, entity: str = "PERSON", **config) -> ScrubEngine:
    """Analyzer that detects only the first occurrence of `value` (like flaky NER)."""
    def analyze(text, language, entities):
        i = text.find(value)
        return [] if i < 0 else [SimpleNamespace(entity_type=entity, start=i,
                                                 end=i + len(value), score=0.85)]

    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False, **config))
    eng.__dict__["_analyzer"] = SimpleNamespace(analyze=analyze)
    return eng


def _found(eng: ScrubEngine, text: str) -> list[str]:
    return sorted(d.text(text) for d in eng.detect(text))


def test_a_word_found_alone_is_not_looked_for_inside_paths():
    # The bug that started this work: "bin" read as a name once, then every /bin/ replaced.
    # ("bin" itself is no longer read as a name: a word the filter keeps stands in for it.)
    text = "Orion is odd. Run /srv/Orion/tool, then ~/Orion/uv, Orion.log and Orion_v2."
    assert _found(_engine_finding("Orion"), text) == ["Orion"]


def test_a_word_found_alone_still_matches_where_it_stands_alone():
    text = "Will said hi. Later Will left, then will_power.py and Will.log."
    assert _found(_engine_finding("Will"), text) == ["Will", "Will"]


@pytest.mark.parametrize("text,expected", [
    ("Jean Dupont owns /home/dupont/app", ["Jean Dupont", "dupont"]),
    (r"Jean Dupont owns C:\Users\dupont\Documents", ["Jean Dupont", "dupont"]),
    ("Jean Dupont sent Jean_Dupont_CV.pdf", ["Dupont", "Jean", "Jean Dupont"]),
    ("Jean Dupont sent dupont-notes.md", ["Jean Dupont"]),  # spelled otherwise: left alone
    ("Jean Dupont edits src/dupontify.py", ["Jean Dupont"]),  # not a whole segment
])
def test_a_persons_name_is_replaced_as_a_path_segment(text, expected):
    assert _found(_engine_finding("Jean Dupont"), text) == expected


def test_a_name_with_a_dotless_i_is_found_again_in_capitals():
    # The case-insensitive match pairs I with ı, which casefold() keeps apart: the match
    # was then not found among the terms (KeyError, so the whole text failed).
    text = "Işık Yılmaz signed. IŞIK YILMAZ approved; YILMAZ filed it."
    assert _found(_engine_finding("Işık Yılmaz"), text) == [
        "IŞIK YILMAZ", "Işık Yılmaz", "YILMAZ"]


def test_a_name_the_model_found_only_in_part_is_completed():
    # The model reads the name whole once, then only "Dupont": the whole name matched
    # there overlapped that part and was skipped, so "Jean" went out in clear.
    text = "Jean Dupont signed. Contact: Jean Dupont, room 4."
    found = [("Jean Dupont", 0), ("Dupont", text.rindex("Dupont"))]

    def analyze(text, language, entities):
        return [SimpleNamespace(entity_type="PERSON", start=i, end=i + len(v), score=0.85)
                for v, i in found]

    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False))
    eng.__dict__["_analyzer"] = SimpleNamespace(analyze=analyze)
    assert eng.scrub(text, Mapping()) == "<PERSON_1> signed. Contact: <PERSON_1>, room 4."


def test_the_first_word_of_a_name_matches_only_as_written():
    eng = _engine_finding("Max Keller")
    text = "Max Keller wrote it; set max-width, call Math.max, then max out. Max agreed."
    assert _found(eng, text) == ["Max", "Max Keller"]


def test_a_model_span_taking_the_word_before_a_name_does_not_blank_that_word():
    eng = _engine_finding("Ask Dupont")
    text = "Ask Dupont first. Then ask the user, and ask dupont again."
    assert _found(eng, text) == ["Ask Dupont", "ask dupont"]  # the full name, any case


def test_path_usernames_keep_leaves_paths_alone():
    eng = _engine_finding("Jean Dupont", path_usernames="keep")
    text = "Jean Dupont owns /home/dupont/app; Dupont agrees."
    assert _found(eng, text) == ["Dupont", "Jean Dupont"]


def test_an_untrusted_project_may_not_keep_usernames_in_paths():
    assert tighten_only({"path_usernames": "keep"}) == ({}, ["path_usernames"])
    assert tighten_only({"path_usernames": "tokenize"}) == ({"path_usernames": "tokenize"}, [])


def test_a_name_found_in_prose_is_replaced_in_commands_too():
    """Before, the code filter ran after propagation and kept `/home/dupont/app` in clear
    in the command while the same path was replaced in the tool result."""
    eng = _engine_finding("Jean Dupont")

    def run(f):
        return [f("Jean Dupont asked for the logs"), f.code("tail /home/dupont/app/log"),
                f("tail /home/dupont/app/log")]

    prose, command, result = eng.scrub_all(run, Mapping())
    assert "dupont" not in command.lower() and "dupont" not in result.lower()
    assert command == result
    assert command.startswith("tail /home/<PERSON_")


def test_in_commands_a_word_that_reads_as_no_name_is_not_spread():
    eng = _engine_finding("npm", "ORGANIZATION")

    def run(f):
        return [f.code("npm install && npm test")]

    assert eng.scrub_all(run, Mapping()) == ["npm install && npm test"]
