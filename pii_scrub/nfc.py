"""Text with accents written as separate marks: "Hélène" for "Hélène".

macOS file names and some copy-paste give text in decomposed Unicode (NFD). Models and
rules read the composed form (NFC), so detection runs on that form, and its spans are
mapped back onto the original text: the original characters are what gets replaced, and
every other byte stays as it was.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable


def composed(text: str) -> tuple[str, list[int]] | None:
    """The NFC form of `text` and, for each of its characters, the start in `text` of the
    characters it was composed from (plus one last entry, ``len(text)``).

    None when `text` is already NFC: the common case costs one quick check.
    """
    if unicodedata.is_normalized("NFC", text):
        return None
    parts: list[str] = []
    origin: list[int] = []
    start = 0
    for i in range(1, len(text) + 1):
        if i < len(text):
            c = text[i]
            # A mark, or a character that composes with what comes before it (Hangul
            # jamo, some Indic vowel signs), belongs to the same group.
            if c >= "̀" and (unicodedata.combining(c) or _joins(text[start:i], c)):
                continue
        part = unicodedata.normalize("NFC", text[start:i])
        parts.append(part)
        origin.extend([start] * len(part))
        start = i
    origin.append(len(text))
    return "".join(parts), origin


def _joins(group: str, c: str) -> bool:
    tail = unicodedata.normalize("NFC", group)[-1:]
    return len(unicodedata.normalize("NFC", tail + c)) == 1


def span(origin: list[int], start: int, end: int) -> tuple[int, int]:
    """The span of the original text that `start:end` of the composed text came from."""
    last = origin[end - 1]
    while origin[end] == last:  # a group that composed to more than one character
        end += 1
    return origin[start], origin[end]


def values(pairs: Iterable[tuple[str, str]]) -> Iterable[tuple[str, str]]:
    """(entity, value) pairs with each value in NFC, so they match composed text."""
    for entity, value in pairs:
        if not unicodedata.is_normalized("NFC", value):
            value = unicodedata.normalize("NFC", value)
        yield entity, value
