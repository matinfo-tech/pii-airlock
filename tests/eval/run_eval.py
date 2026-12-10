"""Detection quality harness: per-entity recall/precision on a labeled EN+FR corpus.

    python -m tests.eval.run_eval                 # report
    python -m tests.eval.run_eval --gate          # exit 1 if below thresholds.json
    python -m tests.eval.run_eval -v              # also list misses and false positives
    python -m tests.eval.run_eval --models en=en_core_web_lg,fr=fr_core_news_lg
    python -m tests.eval.run_eval --gate --models en=en_core_web_md,fr=fr_core_news_md \
        --thresholds tests/eval/thresholds-md.json   # the default install, tighter floors
    python -m tests.eval.run_eval --backend gliner   # needs pii-airlock[gliner]
    python -m tests.eval.run_eval --threshold 0.4 --timing

The corpus (corpus.jsonl) holds only fake data. Each case lists the PII values
that appear in its text; every occurrence of a value is a gold span.

Metrics, per entity type:
  recall     gold spans overlapped by a detection of the same type
  precision  detections overlapping a gold span of the same type
  leak-free  gold spans fully covered by detections of *any* type (what matters
             for privacy: a PERSON tokenized as LOCATION is still hidden)

Disguised PII (obfuscated.jsonl: zero-width characters, look-alike letters, "[at]" and
"dot", URL/HTML/JSON escapes, fullwidth digits, base64) is scored on leak-free coverage,
and its clean texts on pattern false alarms (names are left to the main corpus).

Code-like inputs (shell_commands.jsonl, code_snippets.jsonl: commands, search patterns,
paths, source code) are scored the way the tool hook sees them, after its code filter:
  clean      inputs without PII that raise no detection (a false alarm stops the agent)
  recall     gold spans in inputs with PII that are still detected

Developer content (dev_content.jsonl: prompts with paths, command output, stack traces,
logs, identifiers, manifests, configuration, Markdown, diffs) is scored on what the engine
would replace, with no hook filter: most of it reaches the engine as plain text (a prompt,
a tool result, a system prompt). Each case may list `keep`, technical tokens that must
stay readable. dev_content_holdout.jsonl is scored the same way and gated on its own:
it was written without sight of the rules, so it says how they do on content nobody
tuned them for. Fix what it shows in general terms, never by listing its words.
  clean      texts without PII that raise no detection
  extra      detections that hit no labeled value, per 1,000 words
  hidden     labeled values fully covered by detections of any type
  intact     `keep` tokens that no detection touches
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from pii_scrub import models as model_store
from pii_scrub.config import _DEFAULT_FILE, Config, _read_yaml
from pii_scrub.engine import Detection, ScrubEngine, _dedupe_overlaps

HERE = Path(__file__).parent
CORPUS = HERE / "corpus.jsonl"
CODE_CORPORA = (HERE / "shell_commands.jsonl", HERE / "code_snippets.jsonl")
OBFUSCATED_CORPUS = HERE / "obfuscated.jsonl"
DEV_CORPUS = HERE / "dev_content.jsonl"
#: Developer content written without sight of the detection rules: never tune on it.
HOLDOUT_CORPUS = HERE / "dev_content_holdout.jsonl"
THRESHOLDS = HERE / "thresholds.json"
THRESHOLDS_BY_BACKEND = {"gliner": HERE / "thresholds-gliner.json"}
SMALL_MODELS = {
    "en": "en_core_web_sm", "fr": "fr_core_news_sm",
    "de": "de_core_news_sm", "it": "it_core_news_sm",
}


@dataclass
class Stats:
    gold: int = 0
    found: int = 0       # gold spans hit by a same-type detection
    covered: int = 0     # gold spans fully covered by any detection
    detected: int = 0
    correct: int = 0     # detections hitting a same-type gold span

    @property
    def recall(self) -> float:
        return self.found / self.gold if self.gold else 1.0

    @property
    def leak_free(self) -> float:
        return self.covered / self.gold if self.gold else 1.0

    @property
    def precision(self) -> float:
        return self.correct / self.detected if self.detected else 1.0


@dataclass
class Report:
    per_entity: dict[str, Stats] = field(default_factory=lambda: defaultdict(Stats))
    total: Stats = field(default_factory=Stats)
    misses: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    words: int = 0       # words that are not PII
    hidden: int = 0      # of those, covered by a detection (tokenized for nothing)

    @property
    def words_kept(self) -> float:
        """Share of the words that are not PII left readable: what over-detection costs."""
        return 1 - self.hidden / self.words if self.words else 1.0


_WORDS = re.compile(r"\w+")


def load_corpus(path: Path = CORPUS) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def load_code_corpora() -> list[dict]:
    return [case for path in CODE_CORPORA for case in load_corpus(path)]


def gold_spans(case: dict) -> list[tuple[str, int, int]]:
    """Every occurrence of every labeled value, as (entity, start, end)."""
    text, spans = case["text"], set()
    for entity, value in case["pii"]:
        for m in re.finditer(r"(?<!\w)" + re.escape(value) + r"(?!\w)", text):
            spans.add((entity, m.start(), m.end()))
    return sorted(spans, key=lambda s: s[1])


def _overlap(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] < b[1] and b[0] < a[1]


def available_models(models: dict[str, str]) -> dict[str, str]:
    """Models that load: installed packages, or copies in the model store."""
    return {lang: m for lang, m in models.items() if model_store.locate(m) is not None}


_ENGINES: dict[tuple, ScrubEngine] = {}
#: The allow list every install ships with (bundled config.default.yaml).
DEFAULT_ALLOW: list[str] = Config().merged_with(_read_yaml(_DEFAULT_FILE)).allow_list
#: Config overrides for every engine the harness builds (--threshold).
SETTINGS: dict = {}


def _engine(models: dict[str, str], backend: str) -> ScrubEngine:
    """One engine per model set, so the models load once for all three corpora."""
    key = (tuple(sorted(models.items())), backend, tuple(sorted(SETTINGS.items())))
    if key not in _ENGINES:
        _ENGINES[key] = ScrubEngine(Config(languages=list(models), models=models,
                                           ner_backend=backend, allow_list=DEFAULT_ALLOW,
                                           **SETTINGS))
    return _ENGINES[key]


def evaluate(cases: list[dict], models: dict[str, str], backend: str = "spacy") -> Report:
    if backend == "spacy":
        models = available_models(models)
    engine = _engine(models, backend)
    report = Report()
    for case in cases:
        text = case["text"]
        gold = gold_spans(case)
        found = engine.detect(text)
        dets = [(d.entity_type, d.start, d.end) for d in found]
        # Typed recall and precision rate the detectors; hidden is what the scrub replaces.
        replaced = [(d.start, d.end) for d in _dedupe_overlaps(found)]
        for entity, start, end in gold:
            stats = (report.per_entity[entity], report.total)
            hit = any(t == entity and _overlap((s, e), (start, end)) for t, s, e in dets)
            covered = _covered(start, end, replaced)
            for st in stats:
                st.gold += 1
                st.found += hit
                st.covered += covered
            if not hit:
                kind = "LEAK" if not covered else "mistyped"
                report.misses.append(f"[{case['id']}] {kind} {entity}: {text[start:end]!r}")
        gold_chars = {i for _, s, e in gold for i in range(s, e)}
        det_chars = {i for _, s, e in dets for i in range(s, e)}
        for m in _WORDS.finditer(text):
            chars = set(range(m.start(), m.end()))
            if not chars & gold_chars:
                report.words += 1
                report.hidden += bool(chars & det_chars)
        for entity, start, end in dets:
            ok = any(t == entity and _overlap((start, end), (s, e)) for t, s, e in gold)
            for st in (report.per_entity[entity], report.total):
                st.detected += 1
                st.correct += ok
            if not ok:
                report.false_positives.append(
                    f"[{case['id']}] extra {entity}: {text[start:end]!r}"
                )
    return report


@dataclass
class CodeReport:
    inputs: int = 0      # inputs without PII
    clean: int = 0       # of those, no detection after the hook's filter
    unfiltered: int = 0  # of those, no detection before it
    gold: int = 0
    found: int = 0
    false_alarms: list[str] = field(default_factory=list)
    misses: list[str] = field(default_factory=list)

    @property
    def clean_rate(self) -> float:
        return self.clean / self.inputs if self.inputs else 1.0

    @property
    def recall(self) -> float:
        return self.found / self.gold if self.gold else 1.0


def evaluate_code(cases: list[dict], models: dict[str, str],
                   backend: str = "spacy") -> CodeReport:
    """Score code-like inputs as the pre-tool-use hook does (see _drop_code_noise)."""
    from pii_scrub.hooks._common import _drop_code_noise

    if backend == "spacy":
        models = available_models(models)
    engine = _engine(models, backend)
    report = CodeReport()
    for case in cases:
        text = case["text"]
        raw = engine.detect(text)
        ((_, kept),) = _drop_code_noise([(text, raw)])
        gold = gold_spans(case)
        if not gold:
            report.inputs += 1
            report.unfiltered += not raw
            report.clean += not kept
            if kept:
                found = ", ".join(f"{d.entity_type} {text[d.start:d.end]!r}" for d in kept)
                report.false_alarms.append(f"[{case['id']}] {text!r}: {found}")
        for entity, start, end in gold:
            hit = any(_overlap((d.start, d.end), (start, end)) for d in kept)
            report.gold += 1
            report.found += hit
            if not hit:
                report.misses.append(f"[{case['id']}] LEAK {entity}: {text[start:end]!r}")
    return report


_NER_ONLY = frozenset({"PERSON", "LOCATION", "ORGANIZATION", "NRP"})


@dataclass
class ObfuscatedReport:
    gold: int = 0
    covered: int = 0
    texts: int = 0       # clean texts
    clean: int = 0       # of those, no pattern detection
    leaks: list[str] = field(default_factory=list)
    false_alarms: list[str] = field(default_factory=list)

    @property
    def leak_free(self) -> float:
        return self.covered / self.gold if self.gold else 1.0

    @property
    def clean_rate(self) -> float:
        return self.clean / self.texts if self.texts else 1.0


def evaluate_obfuscated(cases: list[dict], models: dict[str, str],
                        backend: str = "spacy") -> ObfuscatedReport:
    if backend == "spacy":
        models = available_models(models)
    engine = _engine(models, backend)
    report = ObfuscatedReport()
    for case in cases:
        text, dets = case["text"], engine.detect(case["text"])
        gold = gold_spans(case)
        if not gold:
            report.texts += 1
            extra = [d for d in dets if d.entity_type not in _NER_ONLY]
            report.clean += not extra
            if extra:
                report.false_alarms.append(f"[{case['id']}] " + ", ".join(
                    f"{d.entity_type} {text[d.start:d.end]!r}" for d in extra))
        for entity, start, end in gold:
            covered = _covered(start, end, [(d.start, d.end) for d in dets])
            report.gold += 1
            report.covered += covered
            if not covered:
                report.leaks.append(f"[{case['id']}] LEAK {entity}: {text[start:end]!r}")
    return report


def format_obfuscated_report(report: ObfuscatedReport, verbose: bool = False) -> str:
    rows = [f"disguised PII: {report.covered}/{report.gold} caught, "
            f"{report.clean}/{report.texts} clean texts without a false alarm"]
    if verbose:
        rows += ["", "Disguised leaks:", *report.leaks,
                 "", "Disguised false alarms:", *report.false_alarms]
    return "\n".join(rows)


def check_obfuscated_gate(report: ObfuscatedReport, thresholds: dict) -> list[str]:
    values = {"leak_free": report.leak_free, "clean": report.clean_rate}
    return [f"OBFUSCATED {metric} {values[metric]:.2f} < {floor:.2f}"
            for metric, floor in thresholds.get("OBFUSCATED", {}).items()
            if values[metric] + 1e-9 < floor]


@dataclass
class DevReport:
    texts: int = 0       # texts without PII
    clean: int = 0       # of those, no detection
    words: int = 0
    extra: int = 0       # replaced spans that hit no labeled value
    gold: int = 0
    covered: int = 0     # labeled values fully hidden
    keep: int = 0        # technical tokens that must stay readable
    intact: int = 0      # of those, touched by no detection
    extra_by_entity: Counter = field(default_factory=Counter)
    by_kind: dict[str, list[int]] = field(default_factory=lambda: defaultdict(lambda: [0, 0]))
    false_alarms: list[str] = field(default_factory=list)
    leaks: list[str] = field(default_factory=list)
    broken: list[str] = field(default_factory=list)

    @property
    def clean_rate(self) -> float:
        return self.clean / self.texts if self.texts else 1.0

    @property
    def extra_per_1k(self) -> float:
        return 1000 * self.extra / self.words if self.words else 0.0

    @property
    def leak_free(self) -> float:
        return self.covered / self.gold if self.gold else 1.0

    @property
    def intact_rate(self) -> float:
        return self.intact / self.keep if self.keep else 1.0


def score_dev(cases: list[dict], detect: Callable[[str], list[Detection]]) -> DevReport:
    """Score developer content on what `detect` would replace (overlaps resolved)."""
    report = DevReport()
    for case in cases:
        text, kind = case["text"], case.get("kind", "other")
        spans = _dedupe_overlaps(detect(text))
        gold = [(s, e) for _, s, e in gold_spans(case)]
        report.words += len(_WORDS.findall(text))
        extra = [d for d in spans if not any(_overlap((d.start, d.end), g) for g in gold)]
        report.extra += len(extra)
        report.extra_by_entity.update(d.entity_type for d in extra)
        if extra:
            found = ", ".join(f"{d.entity_type} {text[d.start:d.end]!r}" for d in extra)
            report.false_alarms.append(f"[{case['id']}] {found}")
        if not gold:
            report.texts += 1
            report.clean += not spans
            report.by_kind[kind][0] += not spans
            report.by_kind[kind][1] += 1
        taken = [(d.start, d.end) for d in spans]
        for entity, start, end in gold_spans(case):
            covered = _covered(start, end, taken)
            report.gold += 1
            report.covered += covered
            if not covered:
                report.leaks.append(f"[{case['id']}] LEAK {entity}: {text[start:end]!r}")
        for token in case.get("keep", ()):
            for m in re.finditer(re.escape(token), text):
                if any(_overlap(m.span(), g) for g in gold):
                    continue  # part of a labeled value: meant to be replaced
                touched = any(_overlap(m.span(), t) for t in taken)
                report.keep += 1
                report.intact += not touched
                if touched:
                    report.broken.append(f"[{case['id']}] {token!r}")
    return report


def evaluate_dev(cases: list[dict], models: dict[str, str],
                 backend: str = "spacy") -> DevReport:
    if backend == "spacy":
        models = available_models(models)
    return score_dev(cases, _engine(models, backend).detect)


def format_dev_report(report: DevReport, verbose: bool = False) -> str:
    rows = [f"developer content: {report.clean}/{report.texts} clean, "
            f"{report.extra_per_1k:.1f} extra detections per 1,000 words "
            f"({report.extra} in {report.words}), PII hidden {report.covered}/{report.gold}, "
            f"technical tokens intact {report.intact}/{report.keep}",
            "  clean by kind: " + ", ".join(
                f"{kind} {clean}/{total}" for kind, (clean, total) in report.by_kind.items()),
            "  extra by type: " + (", ".join(
                f"{entity} {n}" for entity, n in report.extra_by_entity.most_common()) or "none")]
    if verbose:
        rows += ["", "Developer content false alarms:", *report.false_alarms,
                 "", "Developer content leaks:", *report.leaks,
                 "", "Technical tokens touched:", *report.broken]
    return "\n".join(rows)


def check_dev_gate(report: DevReport, thresholds: dict, key: str = "DEV") -> list[str]:
    """Floors for clean, leak_free and intact; a ceiling for `max_extra_per_1k`."""
    floors = dict(thresholds.get(key, {}))
    ceiling = floors.pop("max_extra_per_1k", None)
    values = {"clean": report.clean_rate, "leak_free": report.leak_free,
              "intact": report.intact_rate}
    failures = [f"{key} {metric} {values[metric]:.2f} < {floor:.2f}"
                for metric, floor in floors.items() if values[metric] + 1e-9 < floor]
    if ceiling is not None and report.extra_per_1k > ceiling + 1e-9:
        failures.append(f"{key} extra per 1,000 words {report.extra_per_1k:.1f} > {ceiling:.1f}")
    return failures


def format_code_report(report: CodeReport, verbose: bool = False) -> str:
    rows = [f"code-like inputs: {report.clean}/{report.inputs} clean "
            f"({report.unfiltered} before the hook's filter), "
            f"recall {report.found}/{report.gold}"]
    if verbose:
        rows += ["", "Code false alarms:", *report.false_alarms,
                 "", "Code misses:", *report.misses]
    return "\n".join(rows)


def check_code_gate(report: CodeReport, thresholds: dict) -> list[str]:
    floors = thresholds.get("CODE", {})
    values = {"clean": report.clean_rate, "recall": report.recall}
    return [f"CODE {metric} {values[metric]:.2f} < {floor:.2f}"
            for metric, floor in floors.items() if values[metric] + 1e-9 < floor]


def _covered(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    """Whether [start, end) is fully inside the union of `spans`."""
    pos = start
    for s, e in sorted(spans):
        if s <= pos < e:
            pos = e
    return pos >= end


def format_report(report: Report, verbose: bool = False) -> str:
    rows = [f"{'entity':<16}{'gold':>5}{'recall':>9}{'leak-free':>11}{'precision':>11}"]
    for entity, st in sorted(report.per_entity.items()):
        rows.append(
            f"{entity:<16}{st.gold:>5}{st.recall:>9.2f}{st.leak_free:>11.2f}{st.precision:>11.2f}"
        )
    t = report.total
    rows.append(f"{'ALL':<16}{t.gold:>5}{t.recall:>9.2f}{t.leak_free:>11.2f}{t.precision:>11.2f}")
    rows.append(f"words kept: {report.words_kept:.2f} ({report.hidden} of {report.words} "
                "words that are not PII were hidden)")
    if verbose:
        rows += ["", "Misses:", *report.misses, "", "Extra detections:", *report.false_positives]
    return "\n".join(rows)


def check_gate(report: Report, thresholds: dict) -> list[str]:
    """Return failure messages for every metric below its threshold."""
    failures = []
    for entity, floors in thresholds.items():
        if entity in ("CODE", "OBFUSCATED", "DEV", "DEV_HOLDOUT"):
            continue  # see check_code_gate, check_obfuscated_gate, check_dev_gate
        st = report.total if entity == "ALL" else report.per_entity.get(entity, Stats())
        for metric, floor in floors.items():
            value = report.words_kept if metric == "words_kept" else getattr(st, metric)
            if value + 1e-9 < floor:
                failures.append(f"{entity} {metric} {value:.2f} < {floor:.2f}")
    return failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gate", action="store_true",
                    help="exit 1 if below thresholds.json (thresholds-gliner.json for gliner)")
    ap.add_argument("-v", "--verbose", action="store_true", help="list misses and extras")
    ap.add_argument("--models", help="lang=model pairs, e.g. en=en_core_web_lg,fr=fr_core_news_lg")
    ap.add_argument("--backend", choices=["spacy", "gliner"], default="spacy")
    ap.add_argument("--threshold", type=float, help="score_threshold (default: the config's)")
    ap.add_argument("--timing", action="store_true", help="print model load and scan times")
    ap.add_argument("--thresholds", type=Path,
                    help="floors for --gate (default: thresholds.json, or the backend's); "
                         "the default models use thresholds-md.json")
    args = ap.parse_args(argv)
    if args.threshold is not None:
        SETTINGS["score_threshold"] = args.threshold

    models = dict(SMALL_MODELS)
    if args.models:
        models = dict(pair.split("=", 1) for pair in args.models.split(","))
    missing = sorted(set(models) - set(available_models(models)))
    if missing and args.backend == "spacy":
        print(f"warning: models not installed for {missing}; those cases are scored anyway",
              file=sys.stderr)
    clock = time.perf_counter()
    if args.backend == "spacy":
        _engine(available_models(models), args.backend).load()
    else:
        _engine(models, args.backend).load()
    timings = [("model load", time.perf_counter() - clock)]

    def timed(label, run, *a):
        start = time.perf_counter()
        result = run(*a)
        timings.append((label, time.perf_counter() - start))
        return result

    report = timed("corpus", evaluate, load_corpus(), models, args.backend)
    print(format_report(report, args.verbose))
    code = timed("code", evaluate_code, load_code_corpora(), models, args.backend)
    print("\n" + format_code_report(code, args.verbose))
    disguised = timed("disguised", evaluate_obfuscated, load_corpus(OBFUSCATED_CORPUS),
                      models, args.backend)
    print(format_obfuscated_report(disguised, args.verbose))
    dev = timed("developer", evaluate_dev, load_corpus(DEV_CORPUS), models, args.backend)
    print(format_dev_report(dev, args.verbose))
    holdout = timed("held-out", evaluate_dev, load_corpus(HOLDOUT_CORPUS), models,
                    args.backend)
    print("held-out " + format_dev_report(holdout, args.verbose))
    if args.timing:
        print("\ntiming: " + ", ".join(f"{label} {sec:.1f}s" for label, sec in timings))
    if args.gate:
        path = args.thresholds or THRESHOLDS_BY_BACKEND.get(args.backend, THRESHOLDS)
        thresholds = json.loads(path.read_text("utf-8"))
        failures = (check_gate(report, thresholds) + check_code_gate(code, thresholds)
                    + check_obfuscated_gate(disguised, thresholds)
                    + check_dev_gate(dev, thresholds)
                    + check_dev_gate(holdout, thresholds, "DEV_HOLDOUT"))
        if failures:
            print("\nGATE FAILED:\n  " + "\n  ".join(failures), file=sys.stderr)
            return 1
        print("\ngate ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
