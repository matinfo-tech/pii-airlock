"""CSV and JSON — scrub per cell / per string value, preserve structure.

Uses the standard library only (no pandas needed) so these formats work in the
core install.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from ..numbers import scrub_numbers
from ..tables import column_entity
from .base import Handler, Scrubber, Tokenizer


class CsvHandler(Handler):
    reads_binary = False
    many_texts = True
    binary_output = False
    out_suffix = ".csv"

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> str:
        assert isinstance(self.raw, str)
        rows = list(csv.reader(io.StringIO(self.raw)))
        out = io.StringIO()
        writer = csv.writer(out)
        columns: dict[int, str] = {}
        if rows and tokenize is not None:
            columns = {i: e for i, cell in enumerate(rows[0]) if (e := column_entity(cell))}
        if columns:  # first row is a header: keep it as is
            writer.writerow(rows[0])
            rows = rows[1:]
        # PII columns first, so their values are known when other cells are
        # scrubbed (a name in a "notes" column is caught too).
        tokens = [
            {i: tokenize(columns[i], cell.strip()) for i, cell in enumerate(row)
             if i in columns and cell.strip()}
            for row in rows
        ] if columns and tokenize is not None else [{} for _ in rows]
        for row, row_tokens in zip(rows, tokens, strict=True):
            writer.writerow([row_tokens.get(i) or scrub(cell) for i, cell in enumerate(row)])
        return out.getvalue()


class JsonHandler(Handler):
    reads_binary = False
    many_texts = True
    binary_output = False
    out_suffix = ".json"

    def scrub(self, scrub: Scrubber, tokenize: Tokenizer | None = None) -> str:
        assert isinstance(self.raw, str)
        data = json.loads(self.raw)
        # Strings first, then numbers (phone, card) with their key as context.
        data = scrub_numbers(_walk(data, scrub), scrub)
        return json.dumps(data, ensure_ascii=False, indent=2)


def _walk(obj: Any, scrub: Scrubber) -> Any:
    if isinstance(obj, str):
        return scrub(obj)
    if isinstance(obj, list):
        return [_walk(x, scrub) for x in obj]
    if isinstance(obj, dict):
        # Keys too: emails / names used as keys are common in exports.
        return {scrub(k): _walk(v, scrub) for k, v in obj.items()}
    return obj
