"""CSV and JSON: scrub each cell or string value, and change nothing else in the file.

Each file is edited in place: a value that holds personal data is rewritten where it
stands, and every other character is copied as it was. The layout, the escapes, the
spelling of numbers, the delimiter, the quotes and the line endings stay those of the
original, so a scrubbed file differs from it only where something was replaced.

Uses the standard library only (no pandas needed) so these formats work in the
core install.
"""

from __future__ import annotations

import json
import re
from functools import cache
from json.scanner import NUMBER_RE
from typing import NamedTuple

from ..numbers import candidate, personal_numbers
from ..tables import column_entity
from .base import Handler, Scrubber, Tokenizer, Unreadable

#: (start, end, replacement) in the original text; sorted and disjoint
Edits = list[tuple[int, int, str]]


def _splice(text: str, edits: Edits) -> str:
    """`text` with each [start, end) span replaced."""
    out: list[str] = []
    pos = 0
    for start, end, new in sorted(edits):
        out += (text[pos:start], new)
        pos = end
    out.append(text[pos:])
    return "".join(out)


# --- CSV ------------------------------------------------------------------------------

_DELIMITERS = ",;\t|"
_SAMPLE_ROWS = 20  # rows read to pick the delimiter


class Cell(NamedTuple):
    start: int  # the cell's span in the file, quotes included
    end: int
    value: str  # what it holds: quotes removed, doubled quotes undone
    quoted: bool


def _records(text: str, delim: str, most: int | None = None) -> list[list[Cell]]:
    """The rows of a CSV text, read as the `csv` module reads them: a quote opens a
    quoted cell only at its start, where a doubled quote is one quote and a line break is
    text; after the closing quote, the rest of the cell is kept as it is. A blank line is
    an empty row. Every character of `text` is in a cell, a delimiter or a line break."""
    rows: list[list[Cell]] = []
    row: list[Cell] = []
    i, n = 0, len(text)
    while i < n and (most is None or len(rows) < most):
        if not row and text[i] in "\r\n":  # a blank line
            rows.append([])
            i += 2 if text.startswith("\r\n", i) else 1
            continue
        start, quoted = i, text[i] == '"'
        parts = []
        if quoted:
            i += 1
            while True:
                close = text.find('"', i)
                if close < 0:  # never closed: the cell runs to the end
                    parts.append(text[i:])
                    i = n
                    break
                parts.append(text[i:close])
                if text.startswith('"', close + 1):
                    parts.append('"')
                    i = close + 2
                else:
                    i = close + 1
                    break
        end = _cell_end(text, i, delim)
        parts.append(text[i:end])
        row.append(Cell(start, end, "".join(parts), quoted))
        i = end
        if i < n and text[i] == delim:
            i += 1
            if i == n:  # "a,b," ends with an empty cell
                row.append(Cell(n, n, "", False))
            else:
                continue
        rows.append(row)
        row = []
        if i < n:  # a line break
            i += 2 if text.startswith("\r\n", i) else 1
    return rows


@cache
def _cell_stop(delim: str) -> re.Pattern[str]:
    return re.compile(f"[{re.escape(delim)}\r\n]")


def _cell_end(text: str, i: int, delim: str) -> int:
    """Where the unquoted text from `i` ends: at the delimiter or the line break."""
    stop = _cell_stop(delim).search(text, i)
    return stop.start() if stop else len(text)


def _delimiter(text: str) -> str:
    """The delimiter that cuts the first rows into the same number of cells, two or more;
    the one giving the most cells when several do. A comma when none does."""
    best, width = ",", 1
    for delim in _DELIMITERS:
        rows = [row for row in _records(text, delim, _SAMPLE_ROWS) if row]
        if rows and len(rows[0]) > width and all(len(r) == len(rows[0]) for r in rows):
            best, width = delim, len(rows[0])
    return best


def _cell_text(value: str, delim: str, quoted: bool) -> str:
    """A cell holding `value`, quoted when the original was or when it must be."""
    if quoted or any(c in value for c in (delim, '"', "\r", "\n")):
        return '"' + value.replace('"', '""') + '"'
    return value


class CsvHandler(Handler):
    reads_binary = False
    many_texts = True
    binary_output = False
    out_suffix = ".csv"

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> str:
        assert isinstance(self.raw, str)
        text = self.raw
        delim = _delimiter(text)
        rows = _records(text, delim)
        columns: dict[int, str] = {}
        if rows and tokenize is not None:
            columns = {i: e for i, cell in enumerate(rows[0]) if (e := column_entity(cell.value))}
        if columns:  # first row is a header: keep it as is
            rows = rows[1:]
        # PII columns first, so their values are known when other cells are
        # scrubbed (a name in a "notes" column is caught too).
        tokens = [
            {i: tokenize(columns[i], cell.value.strip()) for i, cell in enumerate(row)
             if i in columns and cell.value.strip()}
            for row in rows
        ] if columns and tokenize is not None else [{} for _ in rows]
        edits: Edits = []
        for row, row_tokens in zip(rows, tokens, strict=True):
            for i, cell in enumerate(row):
                new = row_tokens.get(i) or scrub(cell.value)
                if new != cell.value:
                    edits.append((cell.start, cell.end, _cell_text(new, delim, cell.quoted)))
        return _splice(text, edits)


# --- JSON -----------------------------------------------------------------------------

# Where the next string, container or number starts; any other character (spaces,
# commas, colons, true, false, null) is copied as it is.
_NEXT = re.compile(r'["{}\[\]\-0-9]')
_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"')  # the file is valid JSON: no raw line break
_COLON = re.compile(r"[ \t\n\r]*:")  # after a string: it was a key


class JsonHandler(Handler):
    reads_binary = False
    many_texts = True
    binary_output = False
    out_suffix = ".json"

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> str:
        assert isinstance(self.raw, str)
        text = self.raw
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:  # its position only: the message never quotes
            raise Unreadable(f"it is not valid JSON (line {exc.lineno}, column {exc.colno})"
                             ) from None
        ascii_only = text.isascii()  # a file with accents escaped stays escaped

        def literal(value: str) -> str:
            return json.dumps(value, ensure_ascii=ascii_only)

        edits: Edits = []
        # Strings first (keys too: e-mails and names used as keys are common in exports),
        # then numbers (phone, card) with their key as context.
        numbers: list[tuple[int, int, str | None, int]] = []
        keys: list[str | None] = []  # per open container: the key its values are under
        i = 0
        while match := _NEXT.search(text, i):
            i, char = match.start(), match.group()
            if char == '"':
                string = _STRING.match(text, i)
                if string is None:  # not in valid JSON; refuse rather than skip a value
                    raise Unreadable("a string in it could not be read")
                value, end = json.loads(string.group()), string.end()
                new = scrub(value)
                if new != value:
                    edits.append((i, end, literal(new)))
                if _COLON.match(text, end):
                    keys[-1] = new
                i = end
            elif char == "{":
                keys.append(None)
                i += 1
            elif char == "[":  # a list's numbers are under the key of the list
                keys.append(keys[-1] if keys else None)
                i += 1
            elif char in "}]":
                keys.pop()
                i += 1
            elif number := NUMBER_RE.match(text, i):
                integer, fraction, exponent = number.groups()
                if not fraction and not exponent and candidate(whole := int(integer)):
                    numbers.append((i, number.end(), keys[-1] if keys else None, whole))
                i = number.end()
            else:  # the "-" of -Infinity
                i += 1
        if numbers:
            found = [(key, n) for _, _, key, n in numbers]
            for (start, end, _, n), result in zip(numbers, personal_numbers(found, scrub),
                                                  strict=True):
                if result != n:
                    edits.append((start, end, literal(str(result))))
        return _splice(text, edits)
