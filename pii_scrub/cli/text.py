"""scrub, restore and detect: the commands that read a text or a file."""

from __future__ import annotations

import json
import sys
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import NoReturn

import typer

from .. import mapping_crypto
from ..mapping import ANY_TOKEN_RE, AmbiguousRestore, Mapping, merge_for_restore
from ..token_key import new_mapping
from .common import _build_config, app


def _policy_tokenizer(config, mapping):
    """`mapping.token_for` that obeys `entity_actions` (CSV columns chosen by header)."""
    from ..engine import PolicyBlocked

    def tokenize(entity: str, value: str) -> str:
        action = config.action_for(entity)
        if action == "block":
            raise PolicyBlocked(Counter({entity: 1}))
        if action == "allow":
            return value
        if action == "redact":
            return f"[{entity}]"
        return mapping.token_for(entity, value)

    return tokenize


def _read_input(file: Path | None, binary: bool) -> str | bytes:
    try:
        if file is None:
            return sys.stdin.buffer.read() if binary else sys.stdin.read()
        if binary:
            return file.read_bytes()
        # newline="": the line endings as they are ("\r\n" stays), so the output keeps them
        with file.open(encoding="utf-8", newline="") as fh:
            return fh.read()
    except UnicodeDecodeError:
        _cannot_read(file, "it is not UTF-8 text. `scrub` reads .docx and .pdf files, and "
                           "any other file as UTF-8 text (.txt, .md, .csv, .tsv, .json...)")


def _cannot_read(file: Path | None, why: str) -> NoReturn:
    """One line and exit 1 for a file that is not what it should be: never a traceback."""
    typer.echo(f"Cannot read {file.name if file else 'stdin'}: {why}.", err=True)
    raise typer.Exit(code=1)


def _write_output(out: Path | None, data: str | bytes) -> None:
    if out is None:
        if isinstance(data, bytes):
            sys.stdout.buffer.write(data)
        else:
            sys.stdout.write(data)
        return
    if isinstance(data, bytes):
        out.write_bytes(data)
    else:
        with out.open("w", encoding="utf-8", newline="") as fh:  # no "\r\n" added on Windows
            fh.write(data)
    typer.echo(f"Wrote {out}", err=True)


def _default_map_path(file: Path | None) -> Path:
    base = file.name if file else "stdin"
    return _maps_home() / f"{base}.pii-map.json"


def _maps_home() -> Path:
    """Where `scrub` keeps mappings: the project's .pii-airlock/maps/, else the state dir.

    Never next to the file: mapping files hold real PII and must not be committed."""
    from ..mapping_store import default_state_dir
    from ..project import find_project, maps_dir, private_dir

    root = find_project()
    return private_dir(maps_dir(root) if root else default_state_dir() / "maps")


@app.command()
def scrub(
    file: Path | None = typer.Argument(None, help="Input file; omit to read stdin."),
    lang: str | None = typer.Option(None, "--lang", help="Languages, e.g. 'fr,en'."),
    fmt: str = typer.Option("auto", "--format", help="Force a format (text/csv/json/docx/pdf)."),
    map_path: Path | None = typer.Option(None, "--map", help="Mapping file path."),
    no_map: bool = typer.Option(False, "--no-map", help="Irreversible: don't write a mapping."),
    encrypt_map: bool = typer.Option(
        False, "--encrypt-map",
        help="Encrypt the mapping file with this machine's key (restore needs the same key).",
    ),
    threshold: float | None = typer.Option(None, "--threshold", help="Min confidence 0-1."),
    out: Path | None = typer.Option(None, "-o", "--out", help="Output file; omit for stdout."),
) -> None:
    """Replace PII with stable tokens, optionally saving a reversible mapping."""
    # lazy: every command (and each hook call) loads this module, only these two read files
    from ..binary import listing
    from ..engine import PolicyBlocked, ScrubEngine, collect_texts
    from ..formats import MissingExtra, Unreadable, get_handler_class

    config = _build_config(lang, threshold)
    handler_cls = get_handler_class(file, fmt)
    raw = _read_input(file, handler_cls.reads_binary)

    mapping = new_mapping(config)
    handler = handler_cls(raw)

    def run(transform):
        return handler.scrub(transform, _policy_tokenizer(config, mapping))

    try:
        if handler_cls.many_texts and config.analysis_cache_size > 0:
            # Dry run with an identity tokenizer: lists the cells to analyze
            # (header-profiled columns need none) without minting tokens.
            texts = collect_texts(lambda grab: handler.scrub(grab, lambda _e, v: v))
            # One-shot process: hold the whole file's findings, not just the default.
            size = max(config.analysis_cache_size, len(texts) * len(config.languages))
            engine = ScrubEngine(replace(config, analysis_cache_size=size))
            # A value found in any cell is scrubbed in every cell.
            result = engine.scrub_all(run, mapping, texts)
        else:
            engine = ScrubEngine(config)
            result = run(lambda t: engine.scrub(t, mapping))
    except MissingExtra as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1) from None
    except Unreadable as exc:
        _cannot_read(file, str(exc))
    except PolicyBlocked as exc:
        typer.echo(f"Not scrubbed, nothing written: {exc}.", err=True)
        raise typer.Exit(code=1) from None

    names = listing([name.lstrip("/") for name, _type in handler.unchecked])
    if names and not handler.binary_output and not result.strip():
        typer.echo(f"Not scrubbed, nothing written: no text could be read ({names}). A page "
                   "that is a picture (a scan) needs OCR first.", err=True)
        raise typer.Exit(code=1)
    _write_output(out, result)
    if names and handler.binary_output:
        typer.echo(f"Not checked, left as they are: {names}. Pictures and files of other types "
                   "inside the document cannot be read: check them before you share it.",
                   err=True)
    elif names:
        typer.echo(f"Not read, so not in the output: {names}. A page that is a picture (a "
                   "scan) needs OCR first; scrub a file attached to it on its own.", err=True)

    if not no_map:
        target = map_path or _default_map_path(file)
        encrypt = encrypt_map or map_path is None  # the default location is always encrypted
        key = mapping_crypto.default_key() if encrypt else None
        mapping.save(target, encrypt_key=key)
        kind = "Encrypted mapping" if encrypt else "Mapping"
        typer.echo(f"{kind} ({len(mapping)} entries) saved to {target}", err=True)


def _load_map(path: Path) -> Mapping:
    """Load a mapping file; an encrypted one is opened with this machine's key."""
    with path.open("rb") as fh:
        sealed = mapping_crypto.is_sealed(fh.read(len(mapping_crypto.MAGIC)))
    return Mapping.load(path, encrypt_key=mapping_crypto.default_key() if sealed else None)


@app.command()
def restore(
    file: Path | None = typer.Argument(None, help="Scrubbed file; omit to read stdin."),
    map_path: Path | None = typer.Option(
        None, "--map", help="Mapping file from `scrub`; default: every mapping of this project."),
    out: Path | None = typer.Option(None, "-o", "--out", help="Output file; omit for stdout."),
) -> None:
    """Swap tokens back to their original values."""
    if map_path is not None and not map_path.is_file():
        typer.echo(f"Mapping file not found: {map_path}", err=True)
        raise typer.Exit(code=1)
    paths = [map_path] if map_path else sorted(_maps_home().glob("*.pii-map.json"))
    if not paths:
        typer.echo(f"No mapping in {_maps_home()}: run `scrub` first, or pass --map.", err=True)
        raise typer.Exit(code=1)
    mappings: dict[str, Mapping] = {}
    skipped: list[str] = []
    for path in paths:
        try:
            mappings[path.name] = _load_map(path)
        except mapping_crypto.MappingDecryptError as exc:
            if map_path is not None:  # the one mapping asked for
                typer.echo(str(exc), err=True)
                raise typer.Exit(code=1) from None
            skipped.append(path.name)
    if skipped:
        typer.echo(f"Skipped, cannot decrypt: {', '.join(skipped)}", err=True)
    text = _read_input(file, binary=False)
    assert isinstance(text, str)
    try:
        restored = merge_for_restore(mappings, text).restore(text)
    except AmbiguousRestore as exc:
        typer.echo(f"Not restored: {exc}. Pass --map with the mapping made for this text.",
                   err=True)
        raise typer.Exit(code=1) from None
    left = sorted({m.group(0) for m in ANY_TOKEN_RE.finditer(restored)})
    if left and skipped:  # they may be in a mapping that could not be read
        typer.echo(f"Not restored: {', '.join(left[:5])} not found in the mappings that "
                   f"could be read (skipped: {', '.join(skipped)}).", err=True)
        raise typer.Exit(code=1)
    _write_output(out, restored)


@app.command()
def detect(
    file: Path | None = typer.Argument(None, help="Input file; omit to read stdin."),
    lang: str | None = typer.Option(None, "--lang", help="Languages, e.g. 'fr,en'."),
    threshold: float | None = typer.Option(None, "--threshold", help="Min confidence 0-1."),
    as_json: bool = typer.Option(
        False, "--json", help="A JSON list of {entity, start, end, score, text}."),
) -> None:
    """Dry run: list what `scrub` would replace, changing nothing. Exit 1 if anything is found."""
    from ..engine import ScrubEngine, _dedupe_overlaps
    from ..formats import get_handler_class

    if file is not None and get_handler_class(file).reads_binary:
        _cannot_read(file, "`detect` reads text only; `scrub FILE -o OUT` reads Word and "
                           "PDF files")
    config = _build_config(lang, threshold)
    text = _read_input(file, binary=False)
    assert isinstance(text, str)

    # As `scrub` replaces them: overlapping detections are one value.
    found = _dedupe_overlaps(ScrubEngine(config).detect(text))
    if as_json:
        typer.echo(json.dumps([{"entity": d.entity_type, "start": d.start, "end": d.end,
                                "score": d.score, "text": d.text(text)} for d in found],
                              ensure_ascii=False))
    elif not found:
        typer.echo("No PII detected.")
    else:
        for d in found:
            snippet = d.text(text).replace("\n", " ")
            typer.echo(f"{d.entity_type:<16} {d.score:.2f}  [{d.start}:{d.end}]  {snippet!r}")
    if found:
        raise typer.Exit(code=1)
