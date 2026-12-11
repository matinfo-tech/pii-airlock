"""Decomposed Unicode (NFD) is read in its composed form, spans map back."""

import unicodedata

import pytest

from pii_scrub import nfc


def test_composed_text_costs_nothing():
    assert nfc.composed("Hélène Lefèvre, déjà vu") is None


@pytest.mark.parametrize("word", [
    "Hélène Lefèvre",   # Latin accents
    "Ångström",
    "がぎぐ",            # Japanese voiced kana, as in macOS file names
    "한국어",            # Hangul, from its jamo
    "Ṩ",                # two marks on one letter
])
def test_the_composed_form_and_its_spans(word):
    text = f"x {unicodedata.normalize('NFD', word)} y"
    composed, origin = nfc.composed(text)
    assert composed == unicodedata.normalize("NFC", text)
    start = composed.index(word)
    s, e = nfc.span(origin, start, start + len(word))
    assert text[s:e] == unicodedata.normalize("NFD", word)
    # Each composed character maps onto whole characters of the original.
    first = nfc.span(origin, start, start + 1)
    assert unicodedata.normalize("NFC", text[first[0]:first[1]]) == word[0]


def test_values_are_composed():
    nfd = unicodedata.normalize("NFD", "Hélène")
    assert list(nfc.values([("PERSON", nfd)])) == [("PERSON", "Hélène")]
