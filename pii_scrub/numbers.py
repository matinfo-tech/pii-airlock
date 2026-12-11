"""Numbers in JSON data: phone, card and ID numbers are often stored as numbers.

A number alone says little: 33612345678 is a phone number only next to a word such as
"phone". So it is scanned with its key as context ("phone: 33612345678"), the way a
person reads the record. A number found to be personal becomes its placeholder (a
string); any other number keeps its value and its type.

Only whole numbers of 7 digits or more are candidates: every number detector (phones,
cards, social security and company numbers) needs that many. Amounts, counts and small
ids are skipped at no cost. The candidates of one document are scanned as one text, a
line each, so a table of numbers costs one engine call, not one per value.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

_MIN_PERSONAL = 10 ** 6  # 7 digits


def candidate(value: Any) -> bool:
    """Whether a JSON value is a number long enough to be personal."""
    return (isinstance(value, int) and not isinstance(value, bool)
            and abs(value) >= _MIN_PERSONAL)


def scrub_numbers(data: Any, scrub: Callable[[str], str]) -> Any:
    """`data` (parsed JSON) with each personal number replaced by its placeholder."""
    found: list[tuple[str | None, int]] = []
    _collect(data, None, found)
    if not found:
        return data
    return _replace(data, iter(personal_numbers(found, scrub)))


def personal_numbers(found: list[tuple[str | None, int]],
                     scrub: Callable[[str], str]) -> list[int | str]:
    """For each (key, number) candidate: the number, or the placeholder that replaces it."""
    lines = [str(n) if key is None else f"{' '.join(key.split())}: {n}" for key, n in found]
    out = scrub("\n".join(lines)).split("\n")
    if len(out) != len(lines):  # a replacement took a line break: one line at a time
        out = [scrub(line) for line in lines]
    return [_value(n, line) for (_, n), line in zip(found, out, strict=True)]


def _collect(data: Any, key: str | None, found: list[tuple[str | None, int]]) -> None:
    if candidate(data):
        found.append((key, data))
    elif isinstance(data, list):
        for item in data:
            _collect(item, key, found)
    elif isinstance(data, dict):
        for k, v in data.items():
            _collect(v, str(k), found)


def _value(number: int, line: str) -> int | str:
    """The number, or what replaced it in its scrubbed line ("phone: <PHONE_NUMBER_1>")."""
    tail = line.rpartition(": ")[2]  # the line itself when it had no key
    return number if tail == str(number) else tail


def _replace(data: Any, results: Iterator[int | str]) -> Any:
    """`data` with its candidates taken from `results`, in the order _collect found them."""
    if candidate(data):
        return next(results)
    if isinstance(data, list):
        return [_replace(item, results) for item in data]
    if isinstance(data, dict):
        return {k: _replace(v, results) for k, v in data.items()}
    return data
