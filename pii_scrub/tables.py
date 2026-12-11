"""Tables and forms in text: a column title is the context its cells lack.

Alone in a CSV row, "Petit" reads as an adjective and "Garcia" as a place; under a "Nom"
or "name" column both are surnames. A pasted CSV or TSV, a Markdown table, a tool's
output, or a form with its label on a line of its own ("Nom :", then "Martin") names its
values on a line the model never connects to them. Here the column titles the CSV file
handler uses type the cells of the tables found in any text, and a title such as
"Prénom" is no name, whatever the model reads.

Pure functions, no engine import: used by the engine on every text, and by the CSV
handler for its column titles.
"""

from __future__ import annotations

import math
import re
import unicodedata
from bisect import bisect_right
from typing import NamedTuple

from .langguess import PARTICLES
from .mapping import ANY_TOKEN_RE
from .structure import COLUMN_TITLES, NAME_WORD, TECH_WORDS, is_identifier

# Column titles that mark every cell of the column as PII (normalized: lowercase, no
# accents, separators -> space). A lone "Martin" in a cell has no context for NER; the
# title is the context.
_EXACT_HEADERS: dict[str, str] = {
    **dict.fromkeys(
        ["name", "full name", "fullname", "first name", "firstname", "last name", "lastname",
         "surname", "given name", "family name", "nom", "prenom", "nom complet",
         "nom de famille", "vorname", "nachname", "person"], "PERSON"),
    **dict.fromkeys(["dob", "birthdate", "birthday", "naissance", "geburtsdatum"],
                    "DATE_OF_BIRTH"),
    **dict.fromkeys(["ssn", "nir", "avs", "ahv", "passport", "passeport"], "NATIONAL_ID"),
}
# Title words that mark the column wherever they appear ("work email").
_HEADER_WORDS: dict[str, str] = {
    **dict.fromkeys(["email", "mail", "courriel"], "EMAIL_ADDRESS"),
    **dict.fromkeys(["phone", "telephone", "tel", "mobile", "portable", "natel", "telefon",
                     "handy", "fax"], "PHONE_NUMBER"),
    **dict.fromkeys(["address", "adresse", "street", "rue", "strasse"], "ADDRESS"),
    "iban": "IBAN_CODE",
}
_HEADER_PHRASES: dict[str, str | None] = {
    "date of birth": "DATE_OF_BIRTH",
    "birth date": "DATE_OF_BIRTH",
    "date de naissance": "DATE_OF_BIRTH",
    "social security": "NATIONAL_ID",
    "securite sociale": "NATIONAL_ID",
    "e mail": "EMAIL_ADDRESS",
    # A machine's address, not a person's: its own recognizer finds it in the cell.
    "ip address": None,
    "mac address": None,
}


def _normalize_header(cell: str) -> str:
    text = unicodedata.normalize("NFKD", cell).encode("ascii", "ignore").decode().casefold()
    return " ".join(re.split(r"[\s_\-.]+", text)).strip()


def column_entity(header: str) -> str | None:
    """Entity type for a column whose header says it holds PII, else None."""
    h = _normalize_header(header)
    if h in _EXACT_HEADERS:
        return _EXACT_HEADERS[h]
    for phrase, entity in _HEADER_PHRASES.items():
        if f" {phrase} " in f" {h} ":
            return entity
    for word in h.split():
        if word in _HEADER_WORDS:
            return _HEADER_WORDS[word]
    return None


def _a_title(cell: str) -> bool:
    """Whether a cell is a column title and nothing else ("Prénom", "E-mail", "City")."""
    h = _normalize_header(cell)
    return any(h in titles for titles in (
        _EXACT_HEADERS, _HEADER_WORDS, _HEADER_PHRASES, COLUMN_TITLES))


class Columns(NamedTuple):
    """What the tables and forms of a text say about their cells. Both lists are in
    text order, their spans disjoint."""

    values: list[tuple[int, int, str]]  # (start, end, entity) under a title naming PII
    titles: list[tuple[int, int]]  # spans of the titles themselves

    def settle(self, text: str, start: int, end: int) -> bool:
        """Whether the columns already say what text[start:end] is: inside a value they
        typed ("Garcia" under "name" is no place), or made of titles ("Nom,Prénom")."""
        if _inside(self.values, start, end):
            return True
        words = list(NAME_WORD.finditer(text, start, end))
        return bool(words) and all(_inside(self.titles, w.start(), w.end()) for w in words)


def _inside(spans: list, start: int, end: int) -> bool:
    """Whether [start, end) lies in one of `spans`, (start, end, ...) in text order."""
    i = bisect_right(spans, (start, math.inf)) - 1
    return i >= 0 and end <= spans[i][1]


# Cell delimiters, the strongest first: a Markdown row may hold commas, a TSV row
# semicolons. Quotes group a CSV cell ("Dupont, Jean"); in a Markdown cell a `"` is text.
_CELL = {
    "|": re.compile(r"[^|\n]*"),
    **{d: re.compile(rf'[^{d}"\n]*(?:"[^"\n]*"[^{d}"\n]*)*') for d in "\t;,"},
}
_MOST_TITLE_WORDS = 4  # "Numéro de sécurité sociale"; longer is a sentence
_VAGUE_TITLES = frozenset({"name", "nom"})
# Titles that say a table lists things, not people: beside one, "Name" titles options,
# services or fields (normalized like the titles above).
_THING_TITLES = frozenset("""
    description desc purpose summary type kind default value values usage example version
    option options parameter argument command flag field method endpoint path url link
    package module service component feature required returns
""".split())
_FEWEST_NAMES = 2  # one capitalised cell under "Name" is too little to call it people
_EDGES = " \t\r\"'*_"  # spaces, quotes and Markdown emphasis around a cell's value
# A form's label alone on its line: "Nom :", "Date of birth:".
_LABEL = re.compile(r"[ \t*_]*([^\W\d_][^:\n]{0,40}?)[ \t*_]*:[ \t*_\r]*")


def find(text: str) -> Columns:
    """The values under a column title that names personal data, and the titles.

    A table is a title line followed by lines with as many cells, split at the same
    delimiter (`|`, tab, `;` or `,`); a form label is a title alone on its line, its value
    on the next one."""
    found = Columns([], [])
    lines, pos = [], 0
    for line in text.split("\n"):
        lines.append((pos, pos + len(line)))
        pos += len(line) + 1
    i = 0
    while i < len(lines):
        rows = _table(text, lines, i, found)
        if not rows:
            _form(text, lines, i, found)
        i += 1 + rows
    return found


def _table(text: str, lines: list[tuple[int, int]], i: int, found: Columns) -> int:
    """Read the table titled by lines[i] into `found`; the number of rows read."""
    start, end = lines[i]
    for delim, cell in _CELL.items():
        if text.find(delim, start, end) < 0:
            continue
        titles = _split(cell, delim, text, start, end)
        if not titles or any(len(text[s:e].split()) > _MOST_TITLE_WORDS for s, e in titles):
            continue
        columns = {k: entity for k, (s, e) in enumerate(titles)
                   if (entity := column_entity(text[s:e]))}
        if not columns:
            continue
        rows = []
        for j in range(i + 1, len(lines)):
            row = _split(cell, delim, text, *lines[j])
            if row is None or len(row) != len(titles):
                break
            rows.append(row)
        if not rows or _vague(text, titles, columns, rows):
            continue
        for row in rows:
            for k, entity in columns.items():
                s, e = _trim(text, *row[k])
                if _a_value(text[s:e], entity):
                    found.values.append((s, e, entity))
        found.titles.extend(_trim(text, s, e) for s, e in titles if _a_title(text[s:e]))
        return len(rows)
    return 0


def _vague(text: str, titles: list[tuple[int, int]], columns: dict[int, str],
           rows: list[list[tuple[int, int]]]) -> bool:
    """Whether "Name" or "Nom", the only title naming personal data, may title things.

    It also titles options and services ("| Name | Description |"). Its cells are people
    when no other title says the rows are things, and every cell of the column reads as
    a name ("id,Nom,Ville" over "1,Moreau,Lyon")."""
    if len(columns) > 1:
        return False
    (column,) = columns
    start, end = titles[column]
    if _normalize_header(text[start:end]) not in _VAGUE_TITLES:
        return False
    if any(_normalize_header(text[s:e]) in _THING_TITLES for s, e in titles):
        return True
    cells = [text[s:e] for s, e in (_trim(text, *row[column]) for row in rows)]
    cells = [c for c in cells if c.strip("-: ")]  # no empty cell, no Markdown rule "---"
    return len(cells) < _FEWEST_NAMES or not all(_a_name(c) for c in cells)


def _form(text: str, lines: list[tuple[int, int]], i: int, found: Columns) -> None:
    """Read a form label at lines[i] ("Nom :") and its value on the next line."""
    label = _LABEL.fullmatch(text, *lines[i])
    if not label or len(label.group(1).split()) > _MOST_TITLE_WORDS:
        return
    entity = column_entity(label.group(1))
    if entity is None or i + 1 == len(lines):
        return
    s, e = _trim(text, *lines[i + 1])
    if _a_value(text[s:e], entity):
        found.values.append((s, e, entity))
    if _a_title(label.group(1)):
        found.titles.append(label.span(1))


def _split(cell: re.Pattern, delim: str, text: str, start: int,
           end: int) -> list[tuple[int, int]] | None:
    """The cells of the line text[start:end], or None when a quote is left open."""
    cells = []
    while True:
        match = cell.match(text, start, end)
        assert match is not None  # every _CELL pattern matches the empty string
        stop = match.end()
        cells.append((start, stop))
        if stop == end:
            return cells
        if text[stop] != delim:
            return None
        start = stop + 1


def _trim(text: str, start: int, end: int) -> tuple[int, int]:
    while start < end and text[start] in _EDGES:
        start += 1
    while end > start and text[end - 1] in _EDGES:
        end -= 1
    return start, end


def _a_value(cell: str, entity: str) -> bool:
    """Whether a cell holds a value of its column's kind: a name; an e-mail address with
    an `@`; any other value with a digit, an address in several words ("12 rue du Lac",
    not "localhost:8080"). Placeholders already in the text are left alone, so scrubbing
    a scrubbed table changes nothing."""
    if entity == "PERSON":
        return _a_name(cell)
    if ANY_TOKEN_RE.search(cell):
        return False
    if entity == "EMAIL_ADDRESS":
        return "@" in cell
    digit = any(c.isdigit() for c in cell)
    if entity == "ADDRESS":
        return digit and " " in cell
    return digit


def _a_name(cell: str) -> bool:
    """Whether a cell reads as a person's name: one to four capitalised words, with name
    particles between them ("Jean de La Fontaine", "DUPONT, Jean"), none of them
    technical, and not a lone column title ("Total", "Python", "TODO" are no names)."""
    words = cell.replace(",", " ").split()
    names = [w for w in words if w not in PARTICLES]
    return (0 < len(words) <= _MOST_TITLE_WORDS
            and any(len(w.rstrip(".")) > 1 for w in names)
            and all(NAME_WORD.fullmatch(w) for w in words)
            and all(w[0].isupper() and not is_identifier(w)
                    and w.rstrip(".").casefold() not in TECH_WORDS for w in names)
            and not (len(names) == 1 and names[0].casefold() in COLUMN_TITLES))
