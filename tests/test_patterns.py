"""Custom patterns: checked when settings are read, run with a time limit (offline)."""

from __future__ import annotations

import time

import pytest

from pii_scrub import patterns
from pii_scrub.config import Config
from pii_scrub.engine import ScrubEngine

SLOW = {"entity": "TRAP", "regex": "(a|aa)+$"}  # exponential even for the regex engine
TEXT = "a" * 40 + "!"


def _engine(**config) -> ScrubEngine:
    return ScrubEngine(Config(builtin_recognizers=False, **config), regex_only=True)


@pytest.mark.parametrize("spec,problem", [
    ({"entity": "CT", "regex": "("}, "regex"),
    ({"regex": "CT-\\d+"}, "entity"),
    ({"entity": "CT"}, "regex"),
    ({"entity": "CT", "regex": "CT", "score": 2}, "score"),
    ({"entity": "CT", "regex": "CT", "score": "high"}, "score"),
])
def test_a_wrong_pattern_is_named(spec, problem):
    with pytest.raises(ValueError, match=problem):
        patterns.compile_pattern(spec)


def test_nested_repeats_are_no_trap():
    # `(a+)+$` took 2.4 s on 27 characters with Python's `re`, and doubles with each one.
    start = time.perf_counter()
    assert _engine(custom_patterns=[{"entity": "X", "regex": "(a+)+$"}]).detect(TEXT) == []
    assert time.perf_counter() - start < 0.5


def test_an_untrusted_pattern_out_of_time_is_skipped(monkeypatch):
    monkeypatch.setattr(patterns, "TIME_LIMIT", 0.05)
    eng = _engine(untrusted_patterns=[SLOW, {"entity": "CT", "regex": "a!"}])
    start = time.perf_counter()
    assert [d.entity_type for d in eng.detect(TEXT)] == ["CT"]
    assert time.perf_counter() - start < 1


def test_your_own_pattern_out_of_time_fails_closed(monkeypatch):
    monkeypatch.setattr(patterns, "TIME_LIMIT", 0.05)
    with pytest.raises(ValueError, match=r"TRAP.*could not finish"):
        _engine(custom_patterns=[SLOW]).detect(TEXT)
