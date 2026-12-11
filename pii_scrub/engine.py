"""ScrubEngine: Presidio detection + reversible, deterministic scrubbing.

We build a multilingual Presidio AnalyzerEngine and do the span replacement
*manually* (rather than via presidio-anonymizer) so we keep full control over
token format and reversibility through a Mapping.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import threading
import unicodedata
from collections import Counter, OrderedDict
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from functools import cached_property, lru_cache
from typing import TYPE_CHECKING, TypeVar

from . import langguess, nfc, patterns, structure, tables
from . import models as model_store
from .config import Config, load_config
from .mapping import Mapping

if TYPE_CHECKING:
    from .recognizers import Finding

T = TypeVar("T")


class PolicyBlocked(Exception):
    """Text holds an entity whose `entity_actions` policy is `block`.

    Not a RuntimeError: callers report it as a refusal, not a detection failure.
    """

    def __init__(self, found: Counter) -> None:
        self.found = found
        summary = ", ".join(f"{t}×{n}" for t, n in found.most_common())
        super().__init__(f"blocked by policy (entity_actions): {summary}")


@dataclass
class Detection:
    entity_type: str
    start: int
    end: int
    score: float

    def text(self, source: str) -> str:
        return source[self.start : self.end]


# Identifiers whose digit groups must not be re-reported as phone numbers.
_LONG_IDS = frozenset({
    "IBAN_CODE", "CREDIT_CARD", "FR_NIR", "FR_SIRET", "FR_SIREN", "CH_AHV",
    "DE_TAX_ID", "DE_TAX_NUMBER", "IT_VAT_CODE", "IT_FISCAL_CODE", "FR_VAT_CODE",
    "ES_NIF", "ES_NIE", "UK_NHS",
})


# Characters per spaCy batch in prime(). spaCy pads a batch to its longest text, so 32
# chunks of a large file at once took 7 GB for 1 MB of text; one at a time, 1.7 GB.
_BATCH_CHARS = 100_000
# What spaCy's NER yields; a model reading another language's text invents these.
_NER_TYPES = frozenset({"PERSON", "LOCATION", "ORGANIZATION", "NRP", "DATE_TIME"})
# The most characters the model reads at once. spaCy refuses a text of more than
# 1,000,000, and its context step grows with the square of the length: 50,000 is 15-20%
# faster than 100,000 with the same findings; 20,000 starts to lose names (scripts/bench.py).
MODEL_CHARS = 50_000


def _pieces(text: str, most: int | None = None) -> list[tuple[int, str]]:
    """`text` as (offset, piece) of at most `most` characters (MODEL_CHARS), each cut after
    its last line end, else after its last space, else where it is full: a name or a
    number is not cut in two unless a single word is that long."""
    most = most or MODEL_CHARS
    out: list[tuple[int, str]] = []
    start = 0
    while len(text) - start > most:
        end = start + most
        cut = text.rfind("\n", start, end) + 1
        if cut <= start:
            cut = text.rfind(" ", start, end) + 1
        if cut <= start:
            cut = end
        out.append((start, text[start:cut]))
        start = cut
    out.append((start, text[start:]))
    return out


class ScrubEngine:
    """Detect and scrub PII across the configured languages."""

    def __init__(self, config: Config | None = None, *, regex_only: bool = False) -> None:
        self.config = config or load_config()
        # No spaCy: pattern recognizers only (fast start, but names are missed).
        self.regex_only = regex_only
        # spaCy pipelines are not thread-safe; serialize analysis so the engine
        # can be shared across threads (e.g. the proxy's request handlers).
        self._lock = threading.Lock()
        # Model findings per (language, entities, text digest), most recent last.
        # Chat clients resend the whole conversation every turn: without this,
        # each request re-runs spaCy over the entire history.
        # Each finding may carry a 5th item, the model's part of speech (see _tag).
        self._cache: OrderedDict[tuple, tuple[tuple, ...]] = OrderedDict()

    # --- lazy, expensive Presidio objects --------------------------------

    @cached_property
    def _analyzer(self):
        backend = self.config.ner_backend
        if backend == "gliner":
            from .gliner_backend import build_analyzer

            return build_analyzer(self.config)
        if backend != "spacy":
            raise ValueError(f"ner_backend must be spacy or gliner, not {backend!r}")
        # Imported lazily so that `--help` and config-only paths stay fast.
        from presidio_analyzer import AnalyzerEngine
        from presidio_analyzer.nlp_engine import NlpEngineProvider

        models = [
            {"lang_code": lang, "model_name": self.config.models[lang]}
            for lang in self.config.languages
            if lang in self.config.models
        ]
        if not models:
            raise RuntimeError(
                "No spaCy models configured for languages "
                f"{self.config.languages}. Check `models:` in your config."
            )
        # A stored copy (outside the app's environment) or an installed package.
        found = {m["model_name"]: model_store.locate(m["model_name"]) for m in models}
        located = {name: where for name, where in found.items() if where is not None}
        missing = [name for name in found if name not in located]
        if missing:
            # Fail here: Presidio would otherwise try to download the model, and
            # spaCy's downloader prints to stdout and calls sys.exit().
            raise RuntimeError(
                f"spaCy model(s) not installed: {', '.join(missing)}. "
                "Run `pii-airlock download-models`."
            )
        models = [{**m, "model_name": located[m["model_name"]]} for m in models]
        languages = [m["lang_code"] for m in models]
        provider = NlpEngineProvider(
            nlp_configuration={"nlp_engine_name": "spacy", "models": models}
        )
        try:
            nlp_engine = provider.create_engine()
        except Exception as exc:  # e.g. a spaCy build that breaks on this Python
            raise RuntimeError(model_store.load_failure(exc)) from exc
        return AnalyzerEngine(
            nlp_engine=nlp_engine,
            registry=_build_registry(languages, nlp_engine),
            supported_languages=languages,
        )

    def load(self) -> None:
        """Load the models now rather than on the first detection."""
        if not self.regex_only:
            with self._lock:
                self._analyzer  # noqa: B018 - builds the cached analyzer

    def with_config(self, config: Config) -> ScrubEngine:
        """An engine applying `config`'s policy with this engine's loaded models.

        `config` must use the same languages and models; the model findings
        cache is shared too (it holds unfiltered findings, policy applies later).
        """
        other = ScrubEngine(config, regex_only=self.regex_only)
        other._lock, other._cache = self._lock, self._cache
        if "_analyzer" in self.__dict__:
            other.__dict__["_analyzer"] = self._analyzer
        return other

    @property
    def languages(self) -> list[str]:
        """Configured languages that have a spaCy model."""
        return [lang for lang in self.config.languages if lang in self.config.models]

    # --- public API -------------------------------------------------------

    @cached_property
    def _rules(self) -> _Rules:
        return _Rules.from_config(self.config)

    def detect(
        self,
        text: str,
        language: str | None = None,
        known: Iterable[tuple[str, str]] = (),
    ) -> list[Detection]:
        """Return PII detections: model findings filtered by the policy, plus rules.

        Every value found is also matched wherever else it appears, with the
        parts of person names ("Dupont" after "Jean Dupont"): NER often finds a
        name once and misses its other mentions. `known` adds (entity, value)
        pairs found earlier, e.g. in previous messages of the same request.

        Model detections inside an ``allow_list`` term are dropped; ``deny_list``
        terms and ``custom_patterns`` are always reported (score 1.0 by default).
        """
        if not text.strip():
            return []
        if "\r" in text:
            # Windows ("\r\n") and old Mac ("\r") line ends: every rule reads "\n" lines
            # (table titles, headings, sentence starts). A view of the same length keeps
            # every offset, so its detections point at the same characters in `text`.
            return self.detect(structure.unix_lines(text), language, known)
        view = nfc.composed(text)
        if view is not None:
            # Accents written as separate marks ("He\u0301le\u0300ne", from macOS file
            # names): detect on the composed text, report spans of this one.
            composed, origin = view
            return [Detection(d.entity_type, *nfc.span(origin, d.start, d.end), d.score)
                    for d in self.detect(composed, language, known)]
        found = self._analyze(text, language)
        found += self._propagate(text, found, nfc.values(known))
        return self._policy(text, found) + self._rules.match(text)

    def _propagate(self, text: str, found: list[Detection],
                   known: Iterable[tuple[str, str]]) -> list[Detection]:
        return _propagate(text, found, known,
                          into_tokens=self.config.path_usernames != "keep")

    def _policy(self, text: str, found: list[Detection]) -> list[Detection]:
        """`found` without allow-listed terms and allowed entity types."""
        cfg = self.config
        return [d for d in self._rules.filter(text, found)
                if cfg.action_for(d.entity_type) != "allow"]

    def _names_in_file_names(self, text: str, langs: tuple[str, ...]) -> list[Finding]:
        """PERSON in a file name such as "Jean_Dupont_CV.pdf", read with spaces."""
        view, tokens = structure.underscored_view(text)
        lines = structure.token_lines(view, tokens)
        self.prime([view[a:b] for a, b, _ in lines], langs[0] if len(langs) == 1 else None)
        return [("PERSON", s, e, score)
                for a, b, inside in lines
                for lang in langs
                for entity, start, end, score, *_tag in self._model_findings(view[a:b], lang)
                if entity == "PERSON"
                for s, e in structure.names_in_view(view, a + start, a + end, inside)]

    def _analyze(self, text: str, language: str | None = None,
                 deobfuscate: bool = True) -> list[Detection]:
        """Model (Presidio) detections above the configured score threshold.

        With no `language`, every configured language is analyzed and the
        results are unioned: mixed EN/FR text is common and a single-language
        pass silently misses names in the other language.
        """
        # Here, not at the top: a hook whose daemon detects for it never needs them.
        from .recognizers import detect_builtin, detect_fallback

        findings: list[Finding] = []
        if self.regex_only:
            findings.extend(detect_fallback(text))
        else:
            langs = tuple(self._langs(language))
            spans: structure.TechnicalSpans | None = None
            for lang in langs:
                for entity, start, end, score, *tag in self._model_findings(text, lang):
                    if entity not in _NER_TYPES:
                        findings.append((entity, start, end, score))
                        continue
                    # A model reading another language's text: keep only what reads as a
                    # name. Technical tokens are checked on the model's whole finding
                    # ("Today's date" is no place) and again on what the language keeps.
                    if self.config.code_aware and entity in structure.NER_TYPES:
                        if spans is None:
                            spans = structure.technical_spans(text)
                        pos = tag[0] if tag else ""
                        kept = [part for s, e in structure.refine(text, entity, start, end,
                                                                  spans, pos)
                                for k in langguess.keep(text, s, e, lang, langs)
                                for part in structure.refine(text, entity, *k, spans, pos)]
                    else:
                        kept = langguess.keep(text, start, end, lang, langs)
                    if entity == "PERSON" and kept:  # the rest of a name the model cut short
                        if spans is None:
                            spans = structure.technical_spans(text)
                        kept = [structure.widen_name(text, s, e, spans) for s, e in kept]
                    findings.extend((entity, s, e, score) for s, e in kept)
            if self.config.code_aware:
                findings.extend(self._names_in_file_names(text, langs))
        # A column title types the cells below it, and is itself no name.
        columns = tables.find(text)
        if columns.values or columns.titles:
            findings = [f for f in findings if f[0] not in _NER_TYPES
                        or not columns.settle(text, f[1], f[2])]
        findings.extend((entity, s, e, 1.0) for s, e, entity in columns.values)
        if self.config.builtin_recognizers:
            findings.extend(detect_builtin(text))
        if deobfuscate:  # PII disguised with look-alikes, escapes, "[at]", base64...
            from . import obfuscation

            findings.extend(obfuscation.find(text, lambda t: [
                (d.entity_type, d.start, d.end, d.score)
                for d in self._analyze(t, language, deobfuscate=False)]))
        # Pattern recognizers run once per language: collapse identical spans.
        best: dict[tuple[str, int, int], float] = {}
        for entity_type, start, end, score in findings:
            if self._keep(entity_type, score):
                key = (entity_type, start, end)
                best[key] = max(score, best.get(key, 0.0))
        # Digit groups inside an IBAN, card or national ID read as a national phone number.
        ids = [(s, e) for (t, s, e) in best if t in _LONG_IDS]
        return [Detection(t, s, e, score) for (t, s, e), score in best.items()
                if not (t == "PHONE_NUMBER" and any(a <= s and e <= b for a, b in ids))
                and not (t == "IP_ADDRESS" and _not_a_host(text, s, e))
                and not (t == "EMAIL_ADDRESS" and _SSH_REMOTE.match(text, s))]

    def _langs(self, language: str | None) -> list[str]:
        if self.config.ner_backend == "gliner":
            return self.config.languages[:1]  # one multilingual model: one pass
        return [language] if language else (self.languages or self.config.languages[:1])

    def _cache_key(self, text: str, lang: str) -> tuple:
        # A digest, not the text: the cache keeps no copy of the PII it saw.
        digest = hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16)
        return (lang, tuple(self.config.entities), digest.digest())

    def _cache_put(self, key: tuple, results, doc=None) -> tuple[tuple, ...]:
        findings = tuple((r.entity_type, r.start, r.end, r.score, _tag(doc, r.start, r.end))
                         for r in results)
        if self.config.analysis_cache_size > 0:
            self._cache[key] = findings
            while len(self._cache) > self.config.analysis_cache_size:
                self._cache.popitem(last=False)
        return findings

    def _model_findings(self, text: str, lang: str) -> tuple[tuple, ...]:
        """Presidio findings for one language, unfiltered (the policy applies later):
        (entity, start, end, score, part of speech). A long text is read in pieces."""
        pieces = _pieces(text)
        if len(pieces) > 1:
            return tuple((entity, start + at, end + at, *rest)
                         for at, piece in pieces
                         for entity, start, end, *rest in self._model_findings(piece, lang))
        key = self._cache_key(text, lang)
        # The lock also guards the first lazy build of _analyzer.
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
            analyzer = self._analyzer
            entities = self.config.entities or None
            process = getattr(getattr(analyzer, "nlp_engine", None), "process_text", None)
            if process is None:
                return self._cache_put(key, analyzer.analyze(
                    text=text, language=lang, entities=entities))
            artifacts = process(text, lang)
            return self._cache_put(key, analyzer.analyze(
                text=text, language=lang, entities=entities, nlp_artifacts=artifacts),
                getattr(artifacts, "tokens", None))

    def prime(self, texts: Iterable[str], language: str | None = None) -> None:
        """Analyze `texts` as one spaCy batch per language and cache the findings.

        Call it before scrubbing many strings (a chat payload, CSV cells): spaCy's
        batched pipeline is about twice as fast as one call per string. At most
        what the cache holds is primed, so no primed entry is evicted before use.
        """
        if self.regex_only:
            return
        langs = self._langs(language)
        limit = self.config.analysis_cache_size // max(len(langs), 1)
        # The pieces _model_findings reads a long text in.
        unique = list(dict.fromkeys(piece for t in texts if t.strip()
                                    for _, piece in _pieces(t)))[:limit]
        if len(unique) < 2:
            return
        entities = self.config.entities or None
        with self._lock:
            analyzer = self._analyzer
            nlp_engine = getattr(analyzer, "nlp_engine", None)
            if nlp_engine is None:
                return
            for lang in langs:
                todo = []
                for text in unique:
                    key = self._cache_key(text, lang)
                    if key in self._cache:
                        self._cache.move_to_end(key)  # keep it past this batch's inserts
                    else:
                        todo.append((text, key))
                if not todo:
                    continue
                longest = max(len(t) for t, _ in todo)
                batch = nlp_engine.process_batch(
                    texts=[t for t, _ in todo], language=lang,
                    batch_size=max(1, min(32, _BATCH_CHARS // longest)),
                )
                for (text, key), (_, artifacts) in zip(todo, batch, strict=True):
                    self._cache_put(key, analyzer.analyze(
                        text=text, language=lang, entities=entities, nlp_artifacts=artifacts
                    ), getattr(artifacts, "tokens", None))

    def _keep(self, entity_type: str, score: float) -> bool:
        """Drop allowed entities (see Config.action_for), apply thresholds."""
        cfg = self.config
        if cfg.action_for(entity_type) == "allow":
            return False
        return score >= cfg.score_thresholds.get(entity_type, cfg.score_threshold)

    def scrub(
        self,
        text: str,
        mapping: Mapping,
        language: str | None = None,
    ) -> str:
        """Replace detected PII spans with deterministic tokens from `mapping`.

        Overlapping detections are de-duplicated (highest score wins); spans are
        replaced right-to-left so earlier offsets stay valid.
        """
        detections = self.detect(text, language, mapping.items())
        self._check_blocked(detections)
        return apply_detections(text, detections, mapping, self._redacted())

    def _redacted(self) -> frozenset[str]:
        return frozenset(e for e, a in self.config.entity_actions.items() if a == "redact")

    def _check_blocked(self, detections: Iterable[Detection]) -> None:
        """Raise PolicyBlocked if any detection's entity has the `block` action."""
        blocked = Counter(d.entity_type for d in detections
                          if self.config.action_for(d.entity_type) == "block")
        if blocked:
            raise PolicyBlocked(blocked)

    def scrub_all(
        self,
        run: Callable[[Callable[[str], str]], T],
        mapping: Mapping,
        texts: Iterable[str] | None = None,
    ) -> T:
        """Scrub every string `run` passes to its transform; return what `run` returns.

        All strings are analyzed first (one batch), and every value found in any
        of them is scrubbed in all of them: NER that finds "Jean Dupont" only in
        the last message would otherwise leave "Dupont" in clear in the first.
        `texts` are the strings `run` will pass, if already known; by default
        `run` is dry-run once to list them, so it must have no side effects
        (see collect_texts).

        The transform also has a ``code`` method for code-like strings (URLs, tool
        definitions, commands): there, a model detection must read as a name to count
        (see codenoise), so `npm` or a URL is not tokenized as a person.
        """
        from . import codenoise

        code: set[str] = set()
        if texts is None:
            texts, code = _collect(run)
        texts = list(dict.fromkeys(texts))
        self.prime(texts)

        def detect(t: str, is_code: bool, known=()) -> list[Detection]:
            found = self.detect(t, known=known)
            if not is_code:
                return found
            # In code, what does not read as a name is dropped first, then the names
            # left are looked for again: `/home/dupont/app` in a command is replaced
            # like in a tool result once "Jean Dupont" is found anywhere.
            kept = codenoise.filter_detections(t, found)
            return kept + self._policy(t, self._propagate(t, kept, known))

        found = [(t, d) for t in texts for d in detect(t, t in code)]
        self._check_blocked(d for _, d in found)  # before anything is minted
        known = list(dict.fromkeys((d.entity_type, d.text(t)) for t, d in found))
        redacted = self._redacted()
        mapping.learn([k for k in known if k[0] not in redacted], texts)

        def scrubber(is_code: bool) -> Callable[[str], str]:
            return lambda t: apply_detections(
                t, detect(t, is_code, known=[*known, *mapping.items()]), mapping, redacted)

        return run(_Transform(scrubber(False), scrubber(True)))


@dataclass
class _Rules:
    """Compiled policy: allow-list terms, deny-list terms, custom patterns."""

    allow: list[re.Pattern]
    deny: list[tuple[str, re.Pattern]]
    custom: list[patterns.Pattern]

    @classmethod
    def from_config(cls, config: Config) -> _Rules:
        allow = [_term_re(t) for t in config.allow_list if str(t).strip()]
        deny = [(entity, _term_re(term))
                for entity, terms in config.deny_list.items()
                for term in terms if str(term).strip()]
        custom = []
        for specs, trusted in ((config.custom_patterns, True),
                               (config.untrusted_patterns, False)):
            for spec in specs:
                try:
                    custom.append(patterns.compile_pattern(spec, trusted))
                except ValueError as exc:
                    raise ValueError(f"Invalid custom_patterns entry {spec!r}: {exc}") from None
        return cls(allow, deny, custom)

    def filter(self, text: str, detections: list[Detection]) -> list[Detection]:
        """Drop detections inside an allowed term.

        NER spans often run past an allowed term ("run pii-airlock", "/pii-airlock"):
        the allowed part is cut out and what is left is kept only if it still looks
        like a name (a capitalized word). Pattern detections (emails, IDs...) that
        overlap an allowed term are kept whole.
        """
        if not self.allow:
            return detections
        spans = [m.span() for rx in self.allow for m in rx.finditer(text)]
        out = []
        for d in detections:
            if any(s <= d.start and d.end <= e for s, e in spans):
                continue
            hits = sorted((s, e) for s, e in spans if s < d.end and d.start < e)
            if not hits or d.entity_type not in _NER_TYPES:
                out.append(d)
                continue
            out.extend(_outside(text, d, hits))
        return out

    def match(self, text: str) -> list[Detection]:
        found = [Detection(entity, m.start(), m.end(), 1.0)
                 for entity, rx in self.deny
                 for m in rx.finditer(text) if m.end() > m.start()]
        found += [Detection(p.entity, s, e, p.score)
                  for p in self.custom for s, e in patterns.find(p, text)]
        return found


# Name particles and titles: never propagated on their own.
_WORD = re.compile(r"[^\W\d_][\w'’.-]*")


def _outside(text: str, d: Detection, hits: list[tuple[int, int]]) -> list[Detection]:
    """The parts of `d` outside the allowed `hits` that still contain a capitalized word."""
    pieces, pos = [], d.start
    for s, e in hits:
        pieces.append((pos, max(pos, s)))
        pos = max(pos, e)
    pieces.append((pos, d.end))
    out = []
    for a, b in pieces:
        words = list(_WORD.finditer(text, a, b))
        if any(w.group()[0].isupper() for w in words):
            out.append(Detection(d.entity_type, words[0].start(), words[-1].end(), d.score))
    return out


_NAME_STOPWORDS = {
    "de", "du", "des", "la", "le", "les", "van", "von", "der", "den", "di", "da", "del",
    "dos", "mr", "mrs", "ms", "dr", "mme", "mlle", "m", "herr", "frau", "prof",
}
_MIN_TERM = 3


def _name_parts(value: str) -> list[tuple[str, bool]]:
    """(part, any_case) for the parts of a multi-word name worth matching on their own.

    The first word matches only as written: a model span that takes in the word before
    a name ("Ask Dupont", "Run Smith") would otherwise blank out every "ask" and "run",
    and "Max Keller" every "max". The other words match in any case."""
    parts = re.split(r"\s+", value.strip())
    if len(parts) < 2:
        return []
    return [
        (p, i > 0) for i, p in enumerate(parts)
        if len(p) >= _MIN_TERM and p[0].isupper()
        and p.rstrip(".").casefold() not in _NAME_STOPWORDS
    ]


@lru_cache(maxsize=16)
def _propagation_regex(terms: tuple[tuple[str, bool], ...]) -> re.Pattern:
    """One whole-word regex for (term, case_insensitive) pairs, longest first. `_` is a
    boundary too (`Jean_Dupont_CV.pdf`): it only occurs inside technical tokens, where
    _propagate decides."""
    def alt(items):
        return "|".join(re.escape(t) for t in sorted(items, key=len, reverse=True))

    folded = [t for t, ci in terms if ci]
    exact = [t for t, ci in terms if not ci]
    parts = ([f"(?i:{alt(folded)})"] if folded else []) + ([alt(exact)] if exact else [])
    return re.compile(r"(?<![^\W_])(?:" + "|".join(parts) + r")(?![^\W_])")


def _matched_term(
    terms: dict[tuple[str, bool], tuple[str, float, str, bool]], word: str,
) -> tuple[str, float, str, bool]:
    """The term the propagation regex matched as `word`. Its case-insensitive part pairs
    letters that casefold() keeps apart (I and the dotless ı: IŞIK for Işık), so a miss
    on the casefold() key is settled with the regex's own rule."""
    found = terms.get((word.casefold(), True)) or terms.get((word, False))
    if found is None:
        found = next(v for (t, any_case), v in terms.items()
                     if any_case and re.fullmatch(re.escape(t), word, re.IGNORECASE))
    return found


_VERSION_BEFORE = re.compile(
    r"(?:\bv|\bver\.?|\bversion|\brelease|\bbuild)\s*$|[A-Za-z]/$", re.I)  # Chrome/1.2.3.4


# git@github.com:acme/app.git: a Git remote over SSH, not anyone's address.
_SSH_REMOTE = re.compile(r"git@[\w.-]+:[\w~]")


def _not_a_host(text: str, start: int, end: int) -> bool:
    """An "IP address" that identifies no one: this machine (127.0.0.1, ::1), "any"
    (0.0.0.0), link-local, multicast, or a version number ("Version 1.2.3.4")."""
    try:
        addr = ipaddress.ip_address(text[start:end].strip("[]"))
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return True
    return bool(_VERSION_BEFORE.search(text[max(start - 12, 0):start]))


# What may stand next to a name inside a path or a file name.
_SEGMENT_EDGES = "/\\"
_SPELLED_EDGES = "_-."


def _segment(text: str, start: int, end: int, token: tuple[int, int], spelled: bool) -> bool:
    """Whether text[start:end] is a whole segment of the technical `token`: between
    slashes (any case: `/home/dupont/`), or between `_`, `-`, `.` when `spelled` as the
    name was found (`Jean_Dupont_CV.pdf`), but not inside `max-width` or `Math.max`."""
    edges = _SEGMENT_EDGES + (_SPELLED_EDGES if spelled else "")
    before = start == token[0] or text[start - 1] in edges
    after = end == token[1] or text[end] in edges
    return before and after


def _propagate(
    text: str, detections: list[Detection], known: Iterable[tuple[str, str]],
    *, into_tokens: bool = True,
) -> list[Detection]:
    """Find other mentions of values already detected (and of person-name parts).

    Case: parts of a multi-word person name and the full name match in any case
    ("Dupont", "dupont", "DUPONT" after "Jean Dupont"), except the first word, which
    matches as written. A value found alone ("Will", "Server") matches its exact
    spelling only: NER false positives on common words would otherwise blank out every
    "will" and "server" in the request, code included.

    Inside a path, an identifier or another technical token (see structure.py) only a
    person's multi-word name or its parts match, as a whole segment: a username in
    `/home/dupont/` or `Jean_Dupont_CV.pdf`, never `bin` in every `/bin/` because a
    model once read "bin" as a name. `into_tokens=False` leaves technical tokens alone.
    """
    # (term, any_case) -> (entity, score, spelling, from a person's multi-word name)
    terms: dict[tuple[str, bool], tuple[str, float, str, bool]] = {}

    def add(entity: str, value: str, score: float) -> None:
        value = value.strip()
        if len(value) < _MIN_TERM:
            return
        multiword = entity == "PERSON" and len(value.split()) > 1
        key = (value.casefold() if multiword else value, multiword)
        terms.setdefault(key, (entity, score, value, multiword))
        if multiword:
            for part, any_case in _name_parts(value):
                terms.setdefault((part.casefold() if any_case else part, any_case),
                                 (entity, score, part, True))

    for d in detections:
        add(d.entity_type, text[d.start : d.end], d.score)
    for entity, value in known:
        add(entity, value, 0.85)
    if not terms:
        return []
    rx = _propagation_regex(tuple(sorted(terms)))
    taken = [(d.start, d.end) for d in detections]
    tokens: list[tuple[int, int]] | None = None
    out = []
    for m in rx.finditer(text):
        # Inside a detection: nothing new. One the model cut short ("YILMAZ" of "IŞIK
        # YILMAZ") is completed: the overlapping spans are merged when replaced.
        if any(s <= m.start() and m.end() <= e for s, e in taken):
            continue
        word = m.group(0)
        entity, score, spelling, named = _matched_term(terms, word)
        if tokens is None:
            tokens = [(s, e) for s, e, _ in structure.technical_spans(text)]
        inside = [t for t in tokens if t[0] < m.end() and m.start() < t[1]]
        if inside and not (into_tokens and named and all(
                _segment(text, m.start(), m.end(), t, word == spelling) for t in inside)):
            continue
        out.append(Detection(entity, m.start(), m.end(), score))
    return out


# Words of a list term: spaces, "_" and "-" between them are one separator.
_TERM_SEPARATOR = re.compile(r"[\s_-]+")


def _term_re(term: str) -> re.Pattern:
    """Whole-word, case-insensitive match of a list term, whatever its accents and
    separators: "Hélène Lefèvre" matches "Helene Lefevre", and "Jean Dupont" matches
    "Jean_Dupont_CV.pdf". Text is already composed (NFC) when it gets here."""
    words = _TERM_SEPARATOR.split(_strip_accents(str(term).strip()))
    body = r"[\s_-]+".join("".join(_letter(c) for c in word) for word in words if word)
    return re.compile(r"(?<![^\W_])" + body + r"(?![^\W_])", re.IGNORECASE)


def _strip_accents(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFD", text)
                   if not unicodedata.combining(c))


def _letter(c: str) -> str:
    variants = _accented().get(c.lower())
    return f"[{re.escape(c)}{variants}]" if variants else re.escape(c)


@lru_cache(maxsize=1)
def _accented() -> dict[str, str]:
    """Base letter -> its accented forms in the Latin blocks: "e" -> "éèêëēĕėęě..."."""
    out: dict[str, str] = {}
    for code in [*range(0xC0, 0x250), *range(0x1E00, 0x1F00)]:
        c = chr(code)
        base = _strip_accents(c).lower()
        if len(base) == 1 and base.isascii() and base.isalpha() and base != c.lower():
            out[base] = out.get(base, "") + c
    return out


def apply_detections(
    text: str,
    detections: list[Detection],
    mapping: Mapping,
    redact: Collection[str] = (),
) -> str:
    """Replace `detections` in `text` with tokens from `mapping`.

    Entities in `redact` become ``[ENTITY]`` instead: irreversible, and the
    value is never stored in the mapping (nor in a saved mapping file).
    """
    mapping.reserve(text)
    # Mint in reading order (<PERSON_1> is the first person mentioned), then
    # build the output in one pass.
    parts, pos = [], 0
    for d in _dedupe_overlaps(detections):
        if d.entity_type in redact:
            replacement = f"[{d.entity_type}]"
        else:
            replacement = mapping.token_for(d.entity_type, text[d.start : d.end])
        parts += [text[pos : d.start], replacement]
        pos = d.end
    parts.append(text[pos:])
    return "".join(parts)


class _Transform:
    """A ``str -> str`` transform, plus ``code`` for code-like strings (see scrub_all)."""

    def __init__(self, prose: Callable[[str], str], code: Callable[[str], str]) -> None:
        self._prose, self.code = prose, code

    def __call__(self, text: str) -> str:
        return self._prose(text)


def _collect(run: Callable[[Callable[[str], str]], object]) -> tuple[list[str], set[str]]:
    """Like collect_texts, plus the set of strings passed to the ``code`` method."""
    texts: list[str] = []
    code: set[str] = set()

    def grab(text: str) -> str:
        texts.append(text)
        return text

    def grab_code(text: str) -> str:
        code.add(text)
        return grab(text)

    run(_Transform(grab, grab_code))
    return texts, code


def collect_texts(run: Callable[[Callable[[str], str]], object]) -> list[str]:
    """The strings `run` passes to its transform, run once with an identity transform.

    `run` must have no side effects, e.g. a payload adapter building a new body:
    ``collect_texts(lambda f: scrub_payload(body, adapter, f))`` lists what a real
    scrub of `body` will analyze, so it can be primed as one batch.
    """
    texts: list[str] = []

    def grab(text: str) -> str:
        texts.append(text)
        return text

    run(grab)
    return texts


def _tag(doc, start: int, end: int) -> str:
    """The model's part of speech for text[start:end]: "PROPN" when a word of it is a
    proper noun, "OTHER" when none is, "" when the pipeline has no tagger (GLiNER's
    tokenizer, test doubles)."""
    char_span = getattr(doc, "char_span", None)
    if char_span is None:
        return ""
    try:
        span = char_span(start, end, alignment_mode="expand")
    except (TypeError, ValueError, IndexError):
        return ""
    tags = [t.pos_ for t in span or () if t.pos_]
    if not tags:
        return ""
    return "PROPN" if "PROPN" in tags else "OTHER"


def _build_registry(languages: list[str], nlp_engine):
    """Presidio registry with pattern recognizers for *every* configured language.

    Presidio's bundled recognizer list defaults to English only, so a non-English
    language would otherwise lose email/phone/IBAN/credit-card detection.
    """
    from presidio_analyzer import RecognizerRegistry
    from presidio_analyzer.predefined_recognizers import CreditCardRecognizer

    registry = RecognizerRegistry(supported_languages=languages)
    registry.load_predefined_recognizers(languages=languages, nlp_engine=nlp_engine)
    # Replaced by our own rules, which require a keyword (recognizers.py): the bare
    # 11-digit IT_VAT_CODE fires on German and Italian phone numbers, and a bare
    # 10-digit number passes the UK_NHS checksum 1 time in 11 (timestamps, ids).
    registry.recognizers = [r for r in registry.recognizers
                            if not {"IT_VAT_CODE", "UK_NHS"} & set(r.supported_entities)]
    have_cc = {
        r.supported_language for r in registry.recognizers
        if isinstance(r, CreditCardRecognizer)
    }
    for lang in languages:
        if lang not in have_cc:
            registry.add_recognizer(CreditCardRecognizer(supported_language=lang))
    return registry


def _dedupe_overlaps(detections: list[Detection]) -> list[Detection]:
    """One detection per group of overlapping spans, covering the whole group, in
    reading order.

    Keeping only one of two overlapping spans left the rest of the other in clear: a
    deny term inside a name gave "Jean <CLIENT_1>". The type and score are those of the
    best-scored span, the longer one on a tie. One sort and one pass.
    """
    merged: list[Detection] = []
    group: list[Detection] = []
    group_end = 0
    for d in sorted(detections, key=lambda x: x.start):
        if group and d.start >= group_end:
            merged.append(_union(group))
            group = []
        if not group:
            group_end = d.end
        group.append(d)
        group_end = max(group_end, d.end)
    if group:
        merged.append(_union(group))
    return merged


def _union(group: list[Detection]) -> Detection:
    """The span of a group sorted by start, named by its best-scored member."""
    best = max(group, key=lambda d: (d.score, d.end - d.start))
    return Detection(best.entity_type, group[0].start, max(d.end for d in group), best.score)
