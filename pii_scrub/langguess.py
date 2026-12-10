"""Which configured language a stretch of text is written in, from its function words.

With several languages configured, every spaCy model reads every text (mixed EN/FR is
common, and one pass per guessed language would miss names in the other). But a model
reading a language it doesn't know tags ordinary phrases: the English model calls
"Merci d'envoyer le contrat à" an organization. This module lets the engine keep a
model's name, place or organization only where the words around it are in that model's
language, or where there is too little text to tell.

Function words that only one configured language uses ("the", "le", "der", "il") are
counted around each finding; no model, no download, microseconds per call. Common
languages with no model configured vote too: German text read by the English and French
models ("Das Wetter ist schön") is foreign to both, so only its names are kept.
"""

from __future__ import annotations

import importlib
import re
from functools import cache

_WORD = re.compile(r"[^\W\d_]+")
#: Characters read on each side of a finding (the finding itself is read too).
WINDOW = 120
#: Fewer marker words than this around a finding: too little to tell, keep it.
MIN_EVIDENCE = 2
#: Languages whose text is common enough to recognize even with no model for them.
VOTERS = ("en", "fr", "de", "es", "it", "pt", "nl")


@cache
def _stop_words(lang: str) -> frozenset[str]:
    try:
        module = importlib.import_module(f"spacy.lang.{lang}.stop_words")
    except ImportError:
        return frozenset()
    return frozenset(w.lower() for w in getattr(module, "STOP_WORDS", ()))


def stop_words(lang: str) -> frozenset[str]:
    """spaCy's function words for `lang`, lowercase; empty without spaCy."""
    return _stop_words(lang)


def _others(langs: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(lang for lang in VOTERS if lang not in langs)


@cache
def _markers(langs: tuple[str, ...]) -> dict[str, frozenset[str]]:
    """Per language, the function words that tell it apart.

    A configured language: those no other configured language shares. A language with no
    model: those no other language at all shares, so a word such as "la" still counts for
    configured French, never for Italian or Spanish. Ties go to the configured languages,
    whose findings are then kept.
    """
    voters = langs + _others(langs)
    sets = {lang: _stop_words(lang) for lang in voters}
    markers = {}
    for lang in voters:
        rivals = langs if lang in langs else voters
        markers[lang] = sets[lang].difference(*(sets[o] for o in rivals if o != lang))
    return markers


def votes(text: str, langs: tuple[str, ...]) -> dict[str, int]:
    """Marker-word count in `text` per language: the configured ones, then the others."""
    markers = _markers(langs)
    counts = dict.fromkeys(markers, 0)
    for word in _WORD.findall(text.lower()):
        for lang, words in markers.items():
            if word in words:
                counts[lang] += 1
    return counts


# Lowercase words that belong inside names: "Jean de La Fontaine", "Ludwig van Beethoven".
_PARTICLES = frozenset({"de", "du", "des", "la", "le", "van", "von", "der", "den", "di", "da",
                        "del", "della", "dos", "y", "e", "bin", "al", "ter", "zu"})
# German writes its formal pronouns capitalized mid-sentence ("Rufen Sie bitte an").
_FORMAL = frozenset({"sie", "ihr", "ihnen", "ihre", "ihren", "ihrem", "ihrer", "ihres"})
_JOINER = re.compile(r"[ \t\-'’.]*")  # what may sit between two words of one name
_SENTENCE_END = ".!?:;\n\"«»()[]{}•*#>|-"


def _sentence_start(text: str, pos: int) -> bool:
    before = text[:pos].rstrip(" \t")
    return not before or before[-1] in _SENTENCE_END


def _name_runs(text: str, start: int, end: int,
               function_words: frozenset[str]) -> list[tuple[int, int]]:
    """The parts of text[start:end] that read as proper names.

    Runs of capitalized words, with name particles inside them. Sentence-initial
    capitals prove nothing, so a function word there ("Die Zahlung", "Il") ends the run,
    as does German's formal "Sie"; elsewhere a capitalized "Will" is a name.
    """
    runs: list[tuple[int, int]] = []
    current: list[tuple[int, int, bool]] = []  # (start, end, is_particle)

    def close():
        while current and current[-1][2]:
            current.pop()  # a run ends on a name word, not on "de"
        if current:
            runs.append((current[0][0], current[-1][1]))
        current.clear()

    last = start
    for m in _WORD.finditer(text, start, end):
        if current and not _JOINER.fullmatch(text, last, m.start()):
            close()
        word, lower = m.group(0), m.group(0).lower()
        at_start = _sentence_start(text, m.start())
        if word[0].isupper() and not (
                lower in function_words and (at_start or lower in _FORMAL)):
            current.append((m.start(), m.end(), False))
        elif current and lower in _PARTICLES:
            current.append((m.start(), m.end(), True))
        else:
            close()
        last = m.end()
    close()
    return runs


# German capitalizes every noun, so a run of one capitalized word is often just a noun.
# After an article or a possessive it is one ("das Budget", "Ihre Bestellung"); right
# before the formal "Sie" it is a verb ("Rufen Sie", "Senden Sie uns"). Names take neither.
_GERMAN_DETERMINERS = frozenset("""
    der die das den dem des ein eine einen einem einer eines kein keine keinen keinem keiner
    mein meine meinen meinem meiner dein deine deinen deinem deiner ihr ihre ihren ihrem
    ihrer sein seine seinen seinem seiner unser unsere unseren unserem unserer euer eure
    dieser diese diesen diesem dieses jeder jede jeden jedem jedes im am zum zur vom beim ins
""".split())
_PREVIOUS_WORD = re.compile(r"([^\W\d_]+)[ \t]+$")
_FORMAL_NEXT = re.compile(r"[ \t]+Sie\b")


def _german_common_word(text: str, start: int, end: int) -> bool:
    """A single capitalized German word that is a noun or a verb, not a name."""
    if " " in text[start:end]:
        return False
    before = _PREVIOUS_WORD.search(text, max(start - 20, 0), start)
    if before and before.group(1).lower() in _GERMAN_DETERMINERS:
        return True
    return _FORMAL_NEXT.match(text, end) is not None


def keep(text: str, start: int, end: int, lang: str,
         langs: tuple[str, ...]) -> list[tuple[int, int]]:
    """The parts of a `lang` model's finding at text[start:end] worth keeping.

    All of it when the words around it may be in `lang`, or there is too little text to
    tell. Otherwise only the parts that read as proper names: the model of the text's
    own language misses names that another model finds, and recall comes first.
    """
    if not _markers(langs).get(lang):
        return [(start, end)]  # a language without a word list: no basis
    around = text[max(start - WINDOW, 0):end + WINDOW]  # its own "le", "à" count too
    counts = votes(around, langs)
    best = max(counts.values())
    if best < MIN_EVIDENCE or counts[lang] * 2 >= best:
        return [(start, end)]
    spoken = [other for other, n in counts.items() if n * 2 >= best]
    runs = _name_runs(text, start, end, frozenset().union(*map(_stop_words, spoken)))
    if "de" in spoken:
        runs = [(s, e) for s, e in runs if not _german_common_word(text, s, e)]
    return runs
