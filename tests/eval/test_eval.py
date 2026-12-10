"""Recall/precision gate on the labeled corpus. Needs the small spaCy models.

Run with `pytest -m eval` (deselected by default: loading models is slow).
"""

import json

import pytest

from pii_scrub.engine import Detection
from tests.eval.run_eval import (
    CODE_CORPORA,
    DEV_CORPUS,
    HOLDOUT_CORPUS,
    OBFUSCATED_CORPUS,
    SMALL_MODELS,
    THRESHOLDS,
    available_models,
    check_code_gate,
    check_dev_gate,
    check_gate,
    check_obfuscated_gate,
    evaluate,
    evaluate_code,
    evaluate_obfuscated,
    format_code_report,
    format_dev_report,
    format_obfuscated_report,
    format_report,
    gold_spans,
    load_code_corpora,
    load_corpus,
    score_dev,
)


@pytest.mark.parametrize("path", [None, *CODE_CORPORA, OBFUSCATED_CORPUS, DEV_CORPUS,
                                  HOLDOUT_CORPUS],
                         ids=["corpus", "shell", "code", "obfuscated", "developer", "held-out"])
def test_corpus_labels_are_present_in_text(path):
    for case in load_corpus(*([path] if path else [])):
        found = {(e, case["text"][s:t]) for e, s, t in gold_spans(case)}
        for entity, value in case["pii"]:
            assert (entity, value) in found, f"{case['id']}: {value!r} not in text"


@pytest.mark.parametrize("path", [DEV_CORPUS, HOLDOUT_CORPUS], ids=["developer", "held-out"])
def test_developer_corpus_is_well_formed(path):
    cases = load_corpus(path)
    assert len({case["id"] for case in cases}) == len(cases)
    for case in cases:
        text, values = case["text"], [value for _, value in case["pii"]]
        for token in case["keep"]:
            assert token in text, f"{case['id']}: keep token {token!r} not in text"
            assert not any(token in value or value in token for value in values), (
                f"{case['id']}: keep token {token!r} is part of a labeled value")


def _fake_detect(*found: tuple[str, str]):
    """A detector that reports every occurrence of the given (entity, value) pairs."""
    def detect(text: str) -> list[Detection]:
        out = []
        for entity, value in found:
            start = text.find(value)
            while start >= 0:
                out.append(Detection(entity, start, start + len(value), 0.85))
                start = text.find(value, start + 1)
        return out
    return detect


def test_score_dev_counts_clean_texts_extras_leaks_and_touched_tokens():
    cases = [
        {"id": "clean", "kind": "prompt", "text": "Run /usr/bin/tool now",
         "pii": [], "keep": ["/usr/bin/tool"]},
        {"id": "noisy", "kind": "prompt", "text": "Open bin/setup and bin/tool",
         "pii": [], "keep": ["bin/setup", "bin/tool"]},
        {"id": "mixed", "kind": "mixed", "text": "Ask Sarah Johnson or Tom Becker about src/app.py",
         "pii": [["PERSON", "Sarah Johnson"], ["PERSON", "Tom Becker"]], "keep": ["src/app.py"]},
    ]
    report = score_dev(cases, _fake_detect(("PERSON", "bin/setup"), ("PERSON", "Sarah Johnson")))
    assert (report.clean, report.texts) == (1, 2)
    assert dict(report.by_kind) == {"prompt": [1, 2]}
    assert (report.extra, dict(report.extra_by_entity)) == (1, {"PERSON": 1})
    assert (report.covered, report.gold) == (1, 2)
    assert report.leaks == ["[mixed] LEAK PERSON: 'Tom Becker'"]
    assert (report.intact, report.keep) == (3, 4)
    assert report.broken == ["[noisy] 'bin/setup'"]
    assert report.words == 5 + 6 + 10  # runs of letters and digits: "usr", "bin", "tool"
    assert "1/2 clean" in format_dev_report(report)


def test_score_dev_resolves_overlaps_before_counting():
    case = {"id": "x", "kind": "prompt", "text": "see bin/setup", "pii": [], "keep": []}
    report = score_dev([case], _fake_detect(("PERSON", "bin/setup"), ("LOCATION", "bin")))
    assert report.extra == 1  # one replaced span, not two overlapping detections


def test_dev_gate_has_floors_and_a_ceiling_for_extra_detections():
    case = {"id": "x", "kind": "prompt", "text": "one two three four", "pii": [], "keep": ["two"]}
    report = score_dev([case], _fake_detect(("PERSON", "two")))
    assert check_dev_gate(report, {}) == []
    assert check_dev_gate(report, {"DEV_HOLDOUT": {"clean": 0.5}}, "DEV_HOLDOUT") == [
        "DEV_HOLDOUT clean 0.00 < 0.50"]
    failures = check_dev_gate(report, {"DEV": {"clean": 0.5, "intact": 1.0, "leak_free": 1.0,
                                               "max_extra_per_1k": 100}})
    assert failures == ["DEV clean 0.00 < 0.50", "DEV intact 0.00 < 1.00",
                        "DEV extra per 1,000 words 250.0 > 100.0"]


def test_default_model_floors_are_never_looser_than_the_small_model_floors():
    """thresholds-md.json gates what a default install runs: every floor it shares with
    thresholds.json is at least as high, every ceiling at least as low."""
    small = json.loads(THRESHOLDS.read_text("utf-8"))
    shipped = json.loads((THRESHOLDS.parent / "thresholds-md.json").read_text("utf-8"))
    looser = []
    for key, limits in shipped.items():
        for metric, value in limits.items():
            other = small.get(key, {}).get(metric)
            if other is None:
                continue
            if value > other if metric.startswith("max_") else value < other:
                looser.append(f"{key} {metric} {value} (small models: {other})")
    assert not looser
    # Only the Italian fiscal code is left out: the default install has no Italian model.
    assert set(small) - set(shipped) == {"IT_FISCAL_CODE"}


@pytest.mark.eval
def test_detection_quality_gate():
    if set(available_models(SMALL_MODELS)) != set(SMALL_MODELS):
        pytest.skip("run `python -m spacy download en_core_web_sm fr_core_news_sm`")
    report = evaluate(load_corpus(), SMALL_MODELS)
    failures = check_gate(report, json.loads(THRESHOLDS.read_text("utf-8")))
    assert not failures, format_report(report, verbose=True)


@pytest.mark.eval
def test_code_input_gate():
    if set(available_models(SMALL_MODELS)) != set(SMALL_MODELS):
        pytest.skip("run `python -m spacy download en_core_web_sm fr_core_news_sm`")
    report = evaluate_code(load_code_corpora(), SMALL_MODELS)
    failures = check_code_gate(report, json.loads(THRESHOLDS.read_text("utf-8")))
    assert not failures, format_code_report(report, verbose=True)


@pytest.mark.eval
def test_disguised_pii_gate():
    if set(available_models(SMALL_MODELS)) != set(SMALL_MODELS):
        pytest.skip("run `python -m spacy download en_core_web_sm fr_core_news_sm`")
    report = evaluate_obfuscated(load_corpus(OBFUSCATED_CORPUS), SMALL_MODELS)
    failures = check_obfuscated_gate(report, json.loads(THRESHOLDS.read_text("utf-8")))
    assert not failures, format_obfuscated_report(report, verbose=True)


@pytest.mark.eval
def test_batched_analysis_matches_one_by_one():
    from pii_scrub.config import Config
    from pii_scrub.engine import ScrubEngine

    models = available_models(SMALL_MODELS)
    if not models:
        pytest.skip("no small spaCy model installed")
    texts = [case["text"] for case in load_corpus()]

    def run(prime: bool):
        engine = ScrubEngine(Config(languages=list(models), models=models))
        if prime:
            engine.prime(texts)
        return [sorted((d.entity_type, d.start, d.end, d.score) for d in engine.detect(t))
                for t in texts]

    assert run(prime=True) == run(prime=False)
