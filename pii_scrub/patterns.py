"""Custom patterns (`custom_patterns`): checked when settings are read, run with a time limit.

They run on the `regex` module, which Presidio already requires. Unlike Python's `re`, it
does not get stuck on nested repeats such as `(a+)+$`, and it can stop a match that takes
too long. A pattern that cannot finish on a text within `TIME_LIMIT` fails closed when it
is yours (a text it could not check is not called clean), and is skipped there when it
came with a project you have not trusted (it only added protection; a cloned repository
must not be able to break your checks).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, NamedTuple

if TYPE_CHECKING:
    import regex

#: Seconds a pattern may take on one text.
TIME_LIMIT = 1.0


class Pattern(NamedTuple):
    entity: str
    rx: regex.Pattern
    score: float
    trusted: bool = True


def compile_pattern(spec: Any, trusted: bool = True) -> Pattern:
    """A `custom_patterns` entry, checked: ValueError says what is wrong with it."""
    import regex  # here: settings without a custom pattern, as in most hook calls, skip it

    if not isinstance(spec, dict):
        raise ValueError("must be {entity: ..., regex: ...}")
    entity = str(spec.get("entity") or "").strip().upper()
    if not entity:
        raise ValueError("needs an `entity`, such as CONTRACT_ID")
    source = spec.get("regex")
    if not isinstance(source, str) or not source:
        raise ValueError("needs a `regex`, such as 'CT-\\d{6}'")
    try:
        rx = regex.compile(source)
    except regex.error as exc:
        raise ValueError(f"`regex` {source!r} does not compile: {exc}") from None
    try:
        score = float(spec.get("score", 1.0))
    except (TypeError, ValueError):
        score = float("nan")
    if not 0 <= score <= 1:  # NaN too
        raise ValueError(f"`score` must be a number from 0 to 1, not {spec.get('score')!r}")
    return Pattern(entity, rx, score, trusted)


def find(pattern: Pattern, text: str) -> list[tuple[int, int]]:
    """The spans `pattern` matches in `text`: all of them, or none when an untrusted one
    runs out of time."""
    try:
        matches = list(pattern.rx.finditer(text, timeout=TIME_LIMIT))
    except TimeoutError:
        if not pattern.trusted:
            return []
        raise ValueError(
            f"custom pattern {pattern.entity} ({pattern.rx.pattern!r}) could not finish on a "
            f"text of {len(text)} characters within {TIME_LIMIT:g} s: simplify it"
        ) from None
    return [m.span() for m in matches if m.end() > m.start()]
