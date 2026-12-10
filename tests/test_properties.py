"""Properties that hold for any generated text, offline (pii_scrub/structure.py, engine).

No model runs here: an analyzer double flags whatever a test needs, up to the worst model,
which reports the technical token itself as a person, a place or an organisation. Runs are
derandomised, so a failure shows up the same way on every machine.
"""

from __future__ import annotations

import os
import re
from itertools import pairwise
from types import SimpleNamespace

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pii_scrub.config import Config
from pii_scrub.engine import Detection, ScrubEngine, _dedupe_overlaps
from pii_scrub.mapping import Mapping
from pii_scrub.structure import TechnicalSpans

settings.register_profile("pii-airlock", derandomize=True, deadline=None, max_examples=150,
                          suppress_health_check=[HealthCheck.too_slow])
# A longer random search after changing the rules, and weekly in CI (long-tests.yml):
#   HYPOTHESIS_PROFILE=deep pytest tests/test_properties.py
# A failure prints a @reproduce_failure line that replays it exactly.
settings.register_profile("deep", deadline=None, max_examples=3000, print_blob=True,
                          suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "pii-airlock"))

NAMES = ["Jean Dupont", "Sarah Johnson", "Maria Rossi", "Tom Becker", "Claire Martin",
         "Luca Bianchi", "Anna Schmidt", "Michael Brown"]
NER = ["PERSON", "ORGANIZATION", "LOCATION"]


def _engine(pattern: str, entity: str = "PERSON", **config) -> ScrubEngine:
    """An engine whose 'model' reports every match of `pattern` as `entity`."""
    eng = ScrubEngine(Config(languages=["en"], builtin_recognizers=False, **config))

    def analyze(text, language, entities):
        return [SimpleNamespace(entity_type=entity, start=m.start(), end=m.end(), score=0.85)
                for m in re.finditer(pattern, text)]

    eng.__dict__["_analyzer"] = SimpleNamespace(analyze=analyze)
    return eng


# --- technical tokens ----------------------------------------------------------

_seg = st.from_regex(r"[a-z0-9][a-z0-9_-]{0,9}", fullmatch=True)
_word = st.from_regex(r"[a-z]{2,8}", fullmatch=True)
_ext = st.sampled_from(["py", "ts", "rs", "go", "json", "yaml", "md", "log", "lock", "sh"])
_hex = st.from_regex(r"[0-9a-f]{6,39}", fullmatch=True)

paths = st.builds(lambda prefix, segs, ext: prefix + "/".join(segs) + (f".{ext}" if ext else ""),
                  st.sampled_from(["/", "~/", "./", "../", "/usr/", "/home/x/"]),
                  st.lists(_seg, min_size=1, max_size=4), st.none() | _ext)
windows_paths = st.builds(lambda segs: "C:\\" + "\\".join(segs), st.lists(_seg, min_size=1,
                                                                          max_size=4))
file_names = st.builds(lambda name, ext: f"{name}.{ext}", _seg, _ext)
flags = st.builds(lambda words: "--" + "-".join(words), st.lists(_word, min_size=1, max_size=3))
snake = st.builds("_".join, st.lists(_word, min_size=2, max_size=4))
dotted = st.builds(".".join, st.lists(_word, min_size=3, max_size=5))
camel = st.builds(lambda head, tail: head + "".join(w.capitalize() for w in tail),
                  _word, st.lists(_word, min_size=1, max_size=3))
versions = st.builds(lambda v, a, b, c: f"{v}{a}.{b}.{c}", st.sampled_from(["", "v"]),
                     st.integers(0, 40), st.integers(0, 99), st.integers(0, 999))
hashes = st.builds(lambda h, d: h + str(d), _hex, st.integers(0, 9))  # always a digit
uuids = st.uuids().map(str)
urls = st.builds(lambda host, segs: f"https://{host}.example.com/" + "/".join(segs),
                 _word, st.lists(_seg, max_size=3))
packages = st.builds(lambda name, v: f"{name}@{v}", _word, versions)

technical_tokens = st.one_of(paths, windows_paths, file_names, flags, snake, dotted, camel,
                             versions, hashes, uuids, urls, packages)
prose = st.sampled_from(["see", "the error is in", "Run", "open", "it failed at", "Compiling"])


@given(token=technical_tokens, before=prose, entity=st.sampled_from(NER))
def test_a_technical_token_is_never_a_name(token, before, entity):
    """The worst model reports the token itself: nothing of it is replaced."""
    text = f"{before} {token} and retry"
    start = text.index(token)
    found = _engine(re.escape(token), entity).detect(text)
    assert not [d for d in found if d.start < start + len(token) and start < d.end]


@given(token=technical_tokens, name=st.sampled_from(NAMES),
       verb=st.sampled_from(["ran", "wrote", "opened", "sent"]), wide=st.booleans())
def test_a_name_beside_a_technical_token_is_still_found(token, name, verb, wide):
    """Whether the model finds the name alone or runs on into the token."""
    text = f"{name} {verb} {token}"
    flagged = re.escape(text if wide else name)
    found = _engine(flagged).detect(text)
    assert any(d.start <= 0 and len(name) <= d.end for d in found), found


@given(token=technical_tokens, entity=st.sampled_from(["EMAIL_ADDRESS", "SECRET", "IBAN_CODE"]))
def test_a_pattern_finding_is_never_refined(token, entity):
    text = f"value {token} here"
    found = _engine(re.escape(token), entity).detect(text)
    assert [d.text(text) for d in found] == [token]


@given(segs=st.lists(_seg, max_size=3), prefix=st.sampled_from(["/srv/", "~/", "./"]))
def test_a_deny_list_term_inside_a_path_is_always_found(segs, prefix):
    path = prefix + "/".join([*segs, "acme-prod", "app"])
    eng = _engine(r"(?!)", deny_list={"ORGANIZATION": ["acme-prod"]})
    text = f"deploy {path} now"
    assert "acme-prod" in [d.text(text) for d in eng.detect(text)]


# --- scrub and restore -----------------------------------------------------------

_pieces = st.one_of(technical_tokens, st.sampled_from(NAMES), _word,
                    st.sampled_from(["Run", "Hello", "Fixed", ".", ",", ":", "\n", "## Notes"]))
texts = st.lists(_pieces, min_size=1, max_size=12).map(" ".join)
# Every capitalised run, as a careless model would: names, verbs, labels.
CAPITALISED = r"[A-Z][\w]+(?: [A-Z][\w]+)*"


@given(text=texts)
def test_restore_gives_back_the_original_text(text):
    mapping = Mapping()
    scrubbed = _engine(CAPITALISED).scrub(text, mapping)
    assert mapping.restore(scrubbed) == text


@given(text=texts)
def test_scrubbing_a_scrubbed_text_changes_nothing(text):
    """Placeholders are not read as names: a second pass mints no new value."""
    mapping, eng = Mapping(), _engine(CAPITALISED)
    once = eng.scrub(text, mapping)
    values = list(mapping.items())
    assert eng.scrub(once, mapping) == once
    assert list(mapping.items()) == values


@given(text=texts)
def test_no_name_is_left_in_clear(text):
    scrubbed = _engine("|".join(map(re.escape, NAMES))).scrub(text, Mapping())
    for name in NAMES:
        assert name not in scrubbed
        assert name.split()[1] not in scrubbed  # the last name alone either


spans = st.lists(st.tuples(st.integers(0, 60), st.integers(0, 20), st.booleans())
                 .map(lambda t: (t[0], t[0] + t[1], t[2])), max_size=12)


@given(found=spans, start=st.integers(0, 70), length=st.integers(0, 20))
def test_span_lookups_answer_like_a_full_scan(found, start, length):
    """The sorted index finds what checking every span finds, nested and empty spans too."""
    end = start + length
    index = TechnicalSpans(found)
    assert index.covers(start, end) == any(s <= start and end <= e for s, e, _ in found)
    assert sorted(index.overlapping(start, end)) == sorted(
        span for span in found if span[0] < end and start < span[1])


detections = st.lists(st.builds(
    lambda start, length, entity, score: Detection(entity, start, start + length, score),
    st.integers(0, 60), st.integers(1, 20), st.sampled_from(["PERSON", "CLIENT", "UK_NHS"]),
    st.sampled_from([0.4, 0.85, 1.0])), max_size=12)


@given(found=detections)
def test_resolved_overlaps_hide_every_detected_character(found):
    """Each detection lies inside one kept span; kept spans are sorted and apart."""
    kept = _dedupe_overlaps(found)
    assert all(any(k.start <= d.start and d.end <= k.end for k in kept) for d in found)
    assert all(a.end <= b.start for a, b in pairwise(kept))
    assert all(k.score == max(d.score for d in found if k.start <= d.start and d.end <= k.end)
               for k in kept)
