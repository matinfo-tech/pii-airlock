"""Shared logic for the Claude Code hooks.

Both hooks read the event JSON from stdin, run PII detection over the relevant
text, and print a decision JSON to stdout. They never rewrite the payload (the
hook API can't reliably do that) — they surface PII so the user can decide.

Detection runs in the hook daemon when one answers (models stay loaded between
calls), else in this process (see ``hook_daemon`` / ``hook_fallback``).

Fail closed: if detection itself fails (missing spaCy model, unreadable file),
the input is treated as containing PII unless ``hook_on_error: open``.
"""

from __future__ import annotations

import codecs
import contextlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

from pii_scrub import binary, codenoise, daemon
from pii_scrub.codenoise import _reads_as_a_name  # noqa: F401  (tests)
from pii_scrub.config import Config, load_config
from pii_scrub.engine import Detection, ScrubEngine, _dedupe_overlaps, apply_detections
from pii_scrub.mapping import Mapping
from pii_scrub.project import find_project, is_active
from pii_scrub.token_key import token_key

# Tool-input fields worth scanning, per tool name. `Read` is special-cased: the
# file *content* is what reaches the model, so the hook reads and scans it.
_TOOL_FIELDS: dict[str, tuple[str, ...]] = {
    "Bash": ("command",),
    "Write": ("content", "file_path"),
    "Edit": ("new_string", "old_string"),
    "MultiEdit": ("edits",),
    "NotebookEdit": ("new_source",),
    "Read": ("file_path",),
    "Grep": ("pattern", "path", "glob"),
    "WebFetch": ("url", "prompt"),
    "WebSearch": ("query",),
}

# Chunk size for scanning file contents. spaCy refuses texts over ~1M chars, and Presidio's
# context step grows with the square of a chunk: 50,000 is 15-20% faster than 100,000 with
# the same findings; 20,000 starts to lose names (measured with scripts/bench.py).
_CHUNK_CHARS = 50_000


class _ScanError(Exception):
    """Detection could not run; handled according to `hook_on_error`."""


# Failures that must not end the hook before it prints a decision: a non-zero
# exit makes Claude Code treat the hook as a non-blocking error (fail open).
# SystemExit included: spaCy's model downloader calls sys.exit().
_FAILURES = (Exception, SystemExit)


def _error_text(exc: BaseException) -> str:
    detail = str(exc) or type(exc).__name__
    if isinstance(exc, SystemExit):
        detail = "a library exited during detection (missing spaCy model?)"
    return (f"{detail} Run `pii-airlock doctor`, or set `hook_on_error: open` "
            "to skip checks.")


def _quiet():
    """Keep library chatter off stdout, which Claude Code parses as JSON."""
    return contextlib.redirect_stdout(sys.stderr)


def _read_event() -> dict:
    try:
        return _normalize(json.loads(sys.stdin.read() or "{}"))
    except json.JSONDecodeError:
        return {}


def _normalize(event: dict) -> dict:
    """Bring a GitHub Copilot hook payload (camelCase `toolName`/`toolArgs`, or the
    snake_case alias, with the arguments possibly as a JSON string) to Claude Code's shape."""
    if not isinstance(event, dict):
        return {}
    if {"toolName", "sessionId"} & event.keys():
        event = {**event, "tool_name": event.get("toolName") or "",
                 "tool_input": event.get("toolArgs")}
    # Copilot's `tool_input` (PascalCase events) can be the raw JSON string too.
    args = event.get("tool_input")
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {"raw": args}  # unparseable: still scanned as text
        event = {**event, "tool_input": args}
    if "tool_input" in event and not isinstance(event["tool_input"], dict):
        event = {**event, "tool_input": {}}
    return event


def _load_config(event: dict) -> tuple[Config, BaseException | None]:
    """Config for the project Claude Code reports (its SKILL.md policy applies).

    A broken config (e.g. invalid YAML in the policy block) must not crash the
    hook — that would fail open. Fall back to defaults and report the error.
    """
    try:
        return load_config(cwd=event.get("cwd") or None), None
    except _FAILURES as exc:
        return Config(), exc


def _collect_strings(value) -> list[str]:
    """Flatten nested tool-input values into a list of strings."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _collect_strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _collect_strings(v)]
    return []


def _chunks(text: str) -> list[str]:
    """Split long text on line boundaries into pieces spaCy can handle."""
    if len(text) <= _CHUNK_CHARS:
        return [text]
    out: list[str] = []
    current = ""
    for line in text.splitlines(keepends=True):
        if current and len(current) + len(line) > _CHUNK_CHARS:
            out.append(current)
            current = ""
        current += line
    if current:
        out.append(current)
    return out


_BOMS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
         (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


def _file_text(data: bytes) -> str | None:
    """A file's bytes as text, or None for a binary file (a NUL byte early on)."""
    for bom, codec in _BOMS:
        if data.startswith(bom):
            return data.decode(codec, errors="replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _skip_line(fh) -> bool:
    """Read past one line in pieces (a minified file can be one huge line); False at the end."""
    while True:
        piece = fh.readline(65536)
        if not piece or piece.endswith(b"\n"):
            return bool(piece)


def _lines(fh, offset, limit, most: int, name: str) -> bytes:
    """The lines Read sends with `offset` (from 1) and `limit`, counted as Read counts them
    (a line ends with a newline), refused past `most` bytes: the size limit applies to what
    is sent, not to the whole file. Never holds more than `most` bytes."""
    start = max((offset if isinstance(offset, int) else 1) - 1, 0)
    for _ in range(start):
        if not _skip_line(fh):
            return b""
    part = bytearray()
    count = 0
    while not isinstance(limit, int) or count < limit:
        line = fh.readline(most + 1 - len(part))
        if not line:
            break
        part += line
        if len(part) > most:
            raise _ScanError(f"{name} from line {start + 1} is over hook_max_file_bytes "
                             f"({most})")
        count += line.endswith(b"\n")
    return bytes(part)


def _read_file_texts(tool_input: dict, cwd: str | None,
                     config: Config) -> tuple[list[str], str | None]:
    """What Claude's Read tool will send of a file, as texts to scan, and a note for the
    user when it goes unchecked (a picture).

    A PDF or Word file is read like the gateway reads one: its text, properties, form
    fields and comments; a part that cannot be read (a scanned page, a file inside it)
    cannot be checked. A picture is not read, as in the gateway. Any other binary file
    cannot be checked. A text file read in part (`offset`, `limit`) is read in part.
    """
    raw_path = tool_input.get("file_path")
    if not isinstance(raw_path, str) or not raw_path:
        return [], None
    path = Path(raw_path).expanduser()
    if not path.is_absolute() and cwd:
        path = Path(cwd) / path
    if not path.is_file():
        return [], None  # Read will fail on its own; nothing leaves the machine
    offset, limit = tool_input.get("offset"), tool_input.get("limit")
    try:
        if isinstance(offset, int) or isinstance(limit, int):
            with path.open("rb") as fh:
                head = fh.read(8192)
                if binary.sniff(head) is None and _file_text(head) is not None \
                        and not head.startswith(tuple(bom for bom, _ in _BOMS)):
                    fh.seek(0)
                    part = _lines(fh, offset, limit, config.hook_max_file_bytes, path.name)
                    return [part.decode("utf-8", errors="replace")], None
        size = path.stat().st_size
        if size > config.hook_max_file_bytes:
            raise _ScanError(
                f"{path.name} is {size} bytes, over hook_max_file_bytes "
                f"({config.hook_max_file_bytes})"
            )
        data = path.read_bytes()
    except OSError as exc:
        raise _ScanError(f"cannot read {path.name}: {exc}") from exc
    kind = binary.sniff(data)
    if kind in binary.DOCUMENTS:
        texts, unchecked = binary.document_texts(data, kind)
        parts = binary.unreadable(unchecked)
        if parts:
            raise _ScanError(f"{path.name} holds parts that cannot be read: "
                             f"{binary.listing(parts)}")
        return texts, None
    if kind is not None and kind.startswith(binary.MEDIA):
        return [], (f"pii-airlock: {path.name} is a picture or a recording: it is sent as it "
                    "is, unchecked (names or numbers shown in it are not detected).")
    text = _file_text(data)
    if text is None:
        raise _ScanError(f"{path.name} is a binary file, its content cannot be checked")
    if isinstance(offset, int) or isinstance(limit, int):  # UTF-16 or UTF-32 text
        lines = text.splitlines(keepends=True)
        start = max((offset or 1) - 1, 0)
        end = start + limit if isinstance(limit, int) else None
        text = "".join(lines[start:end])
    return [text], None


Results = list[tuple[str, list[Detection]]]

# Told to the user when the daemon did not answer and `hook_fallback: regex` checked alone.
_NAMES_NOT_CHECKED = ("pii-airlock: names and places were not checked: the background helper "
                      "was not ready, and `hook_fallback: regex` finds patterns only (e-mails, "
                      "phones, IDs, secrets).")


def _analyze(config: Config, event: dict, texts: list[str]) -> tuple[Results, bool]:
    """(chunk, detections) for every chunk of `texts`, via the daemon if it answers, and
    whether names and places were looked for (not when the regex fallback stood in)."""
    chunks = [c for text in texts if text and text.strip() for c in _chunks(text)]
    if not chunks:
        return [], True
    cwd = event.get("cwd") or None
    if config.hook_daemon != "off":
        found = daemon.detect(cwd, chunks)  # DaemonError: detection failed, fail closed
        if found is not None:
            return [(chunk, [Detection(*d) for d in dets])
                    for chunk, dets in zip(chunks, found, strict=True)], True
        if config.hook_daemon == "auto":
            with contextlib.suppress(OSError):
                daemon.spawn(cwd)  # ready for the next call; this one runs here
    # `hook_daemon: off` with the regex fallback is a choice: nothing to tell then.
    regex_only = config.hook_fallback == "regex"
    engine = ScrubEngine(config, regex_only=regex_only)
    engine.prime(chunks)
    names_checked = not regex_only or config.hook_daemon == "off"
    return [(chunk, engine.detect(chunk)) for chunk in chunks], names_checked


# Code is not prose, and NER reads it badly: `npm` as an organisation, `customer.txt`
# as a place, `git log --oneline` or `useState` as a person. In code-like text a model
# detection must read as a name to count (see _reads_as_a_name).
# Tools whose every argument is code: shell commands, search patterns, globs.
_CODE_TOOLS = frozenset({"Bash", "bash", "powershell", "Grep", "grep", "rg", "glob"})
# Arguments that hold a file path or a search pattern, whatever the tool.
_PATH_KEYS = frozenset({"file_path", "path", "paths", "notebook_path", "glob", "pattern"})
# Files whose content is source code. Data and prose (.json, .csv, .yaml, .sql, .md, .txt,
# .html...) are left out on purpose: fixtures, seeds and documents are where names live.
_CODE_SUFFIXES = frozenset("""
    .py .pyi .js .jsx .mjs .cjs .ts .tsx .mts .cts .vue .svelte .astro .go .rs .java .kt .kts
    .scala .groovy .gradle .rb .php .cs .fs .swift .m .mm .c .h .cc .cpp .cxx .hpp .hh .sh
    .bash .zsh .fish .ps1 .psm1 .lua .pl .dart .ex .exs .erl .hs .clj .elm .zig .nim .jl
    .css .scss .sass .less .tf .hcl .toml .ini .cfg .lock
""".split())
_CODE_FILE_NAMES = frozenset({"Dockerfile", "Makefile", "Justfile", "Rakefile", "Gemfile",
                              "Procfile", "Containerfile", "CMakeLists.txt"})
# Entity types that only the language model finds. Pattern detections (e-mail, IBAN,
# phone, secrets, national ids...) are precise on command lines too and are never dropped.
def _drop_code_noise(
    results: list[tuple[str, list[Detection]]],
) -> list[tuple[str, list[Detection]]]:
    """Model detections in code-like text that do not read as a name are dropped."""
    return [(chunk, codenoise.filter_detections(chunk, dets)) for chunk, dets in results]


def _types(results: list[tuple[str, list[Detection]]]) -> Counter:
    """Entity types of what would be replaced: overlapping detections of one value (two
    languages, a name and its part) count once, as in the scrubbed text."""
    return Counter(d.entity_type for _, dets in results for d in _dedupe_overlaps(dets))


# Shown with every detection so a false positive costs one command to fix.
_FALSE_POSITIVE_HINT = (
    'False positive? `pii-airlock allow "<term>"` adds it to this project\'s policy.'
)


def _summary(found: Counter) -> str:
    return ", ".join(f"{t}×{n}" for t, n in found.most_common())


def _blocked(config: Config, found: Counter) -> Counter:
    """Entities whose `entity_actions` policy is `block`: never sent, never asked."""
    return Counter({t: n for t, n in found.items() if config.action_for(t) == "block"})


def _emit(payload: dict) -> None:
    json.dump(payload, sys.stdout, ensure_ascii=False)
    sys.stdout.write("\n")


# Tools whose file content is what leaves the machine (Claude Code's Read, Copilot's view).
_FILE_READERS = frozenset({"Read", "read", "view"})


def _tool_texts(tool: str, tool_input: dict, event: dict,
                config: Config) -> tuple[list[str], list[str]] | None:
    """Strings to scan for this tool call and notes for the user, or None if the tool is
    not covered.

    Claude Code's tools: the declared fields only (a file path is not content). MCP tools
    and Copilot's tools (bash, edit, create, view, web_fetch, ... all lower case, unlike
    Claude Code's): every argument, since their argument names are not ours to know. The
    same goes for a known tool whose arguments carry none of the declared fields. Other
    Claude Code tools (TodoWrite, Glob...) are not covered.
    """
    fields = _TOOL_FIELDS.get(tool)
    if fields is None and not (tool.startswith("mcp__") or tool == tool.lower()):
        return None
    if fields is None or not any(f in tool_input for f in fields):
        texts = _collect_strings(tool_input)
    else:
        texts = []
        for field in fields:
            texts.extend(_collect_strings(tool_input.get(field)))
    notes = []
    if tool in _FILE_READERS:
        path = tool_input.get("file_path") or tool_input.get("path")
        content, note = _read_file_texts({**tool_input, "file_path": path}, event.get("cwd"),
                                         config)
        texts += content
        notes += [note] if note else []
    return texts, notes


def _is_code_file(path) -> bool:
    if not isinstance(path, str) or not path:
        return False
    p = Path(path)
    return p.name in _CODE_FILE_NAMES or p.suffix.lower() in _CODE_SUFFIXES


def _code_texts(tool: str, tool_input: dict, texts: list[str]) -> list[bool]:
    """For each of `texts`, whether it is code (filtered) rather than prose (not)."""
    if tool in _CODE_TOOLS:
        return [True] * len(texts)
    if tool in ("NotebookEdit",) or _is_code_file(tool_input.get("file_path")
                                                   or tool_input.get("path")):
        return [True] * len(texts)  # content, old and new strings of a source file
    paths = {s for key in _PATH_KEYS for s in _collect_strings(tool_input.get(key))}
    return [text in paths for text in texts]


def _scan(config: Config, event: dict, texts: list[str],
          code: list[bool]) -> tuple[Results, bool]:
    """_analyze, then the code-noise filter on the chunks that come from code."""
    results, names_checked = _analyze(config, event, texts)
    flags = [c for text, c in zip(texts, code, strict=True)
             if text and text.strip() for _ in _chunks(text)]
    if any(flags):
        results = [_drop_code_noise([r])[0] if c else r
                   for r, c in zip(results, flags, strict=True)]
    return results, names_checked


_PREVIEW_WIDTH = 120


def _masked_line(chunk: str, start: int, end: int, dets: list[Detection]) -> str:
    """The line of `chunk` around [start, end), each detection in it shown as its type."""
    a = chunk.rfind("\n", 0, start) + 1
    b = chunk.find("\n", end)
    b = len(chunk) if b < 0 else b
    out, pos = [], a
    for d in dets:  # sorted, not overlapping
        if d.end <= a or d.start >= b:
            continue
        out += [chunk[pos:max(d.start, a)], f"[{d.entity_type}]"]
        pos = min(d.end, b)
    line = ("".join(out) + chunk[pos:b]).strip()
    if len(line) <= _PREVIEW_WIDTH:
        return line
    i = max(line.find("[") - 40, 0)  # around the first value
    return ("…" if i else "") + line[i:i + _PREVIEW_WIDTH] + "…"


def _preview(results: Results, written: set[str], most: int = 3) -> str:
    """Where the values are, each shown as its type: the lines of text Claude wrote (a
    command, an edit) that hold one. Never a file Claude has not seen, whose other words
    the message would show."""
    lines: list[str] = []
    for chunk, dets in results:
        if chunk not in written:
            continue
        dets = _dedupe_overlaps(dets)
        for d in dets:
            line = _masked_line(chunk, d.start, d.end, dets)
            if line not in lines:
                lines.append(line)
    return "".join(f"\n  {line}" for line in lines[:most])


# Shell tools (Claude Code's Bash, Copilot's bash and powershell), and the commands of
# ours that print real values: the model must not run them, whatever the policy says.
_SHELL_TOOLS = frozenset({"Bash", "bash", "powershell"})
_SHOWS_VALUES = re.compile(
    r"\b(?:pii-airlock(?:\.exe)?|pii_scrub\.cli)[\"']?(?:\s+-\S+)*\s+[\"']?(restore|detect)\b"
)


def _shows_values(tool: str, tool_input: dict) -> str | None:
    """The `restore` or `detect` a shell call would run, if any."""
    if tool not in _SHELL_TOOLS:
        return None
    for text in _collect_strings(tool_input):
        found = _SHOWS_VALUES.search(text)
        if found:
            return found.group(1)
    return None


def run_pre_tool_use() -> None:
    event = _read_event()
    config, config_error = _load_config(event)
    if not is_active(event.get("cwd"), config.activation):
        return  # project has not opted in (`pii-airlock init`)
    tool = event.get("tool_name", "") or ""
    tool_input = event.get("tool_input", {}) or {}
    command = _shows_values(tool, tool_input)
    if command:
        _decide("deny", f"pii-airlock: `pii-airlock {command}` prints the real values, which "
                        "would reach the model. Ask the user to run it in their own terminal.")
        return
    decision = "deny" if config.hook_decision == "deny" else "ask"

    notes: list[str] = []
    try:
        with _quiet():
            covered = _tool_texts(tool, tool_input, event, config)
            if covered is not None and config_error is not None:
                raise config_error
            if covered is None:
                return  # tool not covered; no decision -> allow
            texts, notes = covered
            results, names_checked = _scan(config, event, texts,
                                           _code_texts(tool, tool_input, texts))
            if not names_checked:
                notes.append(_NAMES_NOT_CHECKED)
            found = _types(results)
    except _FAILURES as exc:
        if config.hook_on_error == "open":
            return
        reason = f"pii-airlock could not check {tool} input for PII: {_error_text(exc)}"
    else:
        if not found:
            if notes:
                _emit({"systemMessage": " ".join(notes)})
            return
        where = _preview(results, set(_collect_strings(tool_input)))
        reason = (
            f"pii-airlock: PII detected in {tool} input — {_summary(found)}.{where}\n"
            f"Review before this leaves your machine. {_FALSE_POSITIVE_HINT}"
        )
        blocked = _blocked(config, found)
        if blocked:
            decision = "deny"
            reason = (f"pii-airlock: {tool} input blocked by policy (entity_actions) — "
                      f"{_summary(blocked)}.{where}\nUse a placeholder instead.")
    _decide(decision, reason, notes)


def _decide(decision: str, reason: str, notes: list[str] | None = None) -> None:
    """A PreToolUse reply. One for both harnesses: Claude Code reads the nested object and
    ignores the top-level keys (checked against the claude CLI); Copilot reads the others.
    `notes` are shown to the user only."""
    payload: dict = {
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        },
    }
    if notes:
        payload["systemMessage"] = " ".join(notes)
    _emit(payload)


def run_user_prompt_submit() -> None:
    event = _read_event()
    config, config_error = _load_config(event)
    if not is_active(event.get("cwd"), config.activation):
        return  # project has not opted in (`pii-airlock init`)
    prompt = event.get("prompt", "") or ""
    block = config.prompt_decision != "warn" or config.hook_decision == "deny"

    try:
        with _quiet():
            if config_error is not None:
                raise config_error
            results, names_checked = _analyze(config, event, [prompt])
            found = _types(results)
            blocked = _blocked(config, found)
            scrubbed = None
            if len(results) == 1:  # long pastes are chunked: count only
                # Same tokens as the gateway would send, so the two can be mixed;
                # redacted and blocked entities become [ENTITY].
                hidden = {e for e, a in config.entity_actions.items() if a == "redact"}
                scrubbed = apply_detections(prompt, results[0][1], Mapping(token_key(config)),
                                            hidden | set(blocked))
    except _FAILURES as exc:
        if config.hook_on_error == "open":
            return
        _emit({
            "decision": "block",
            "reason": f"pii-airlock could not check your prompt for PII: {_error_text(exc)}",
        })
        return

    note = {} if names_checked else {"systemMessage": _NAMES_NOT_CHECKED}
    if not found:
        if note:
            _emit(note)
        return
    summary = _summary(found)
    if block or blocked:
        reason = f"pii-airlock blocked your prompt: PII detected — {summary}."
        if blocked:
            reason = (f"pii-airlock blocked your prompt: {_summary(blocked)} is blocked by "
                      f"policy (entity_actions); also found: {summary}.")
        if scrubbed is not None:
            reason += f"\n\nScrubbed version you can send instead:\n\n{scrubbed}"
        reason += f"\n\n{_FALSE_POSITIVE_HINT}"
        if not blocked:
            reason += " Set `prompt_decision: warn` to send prompts with a warning instead."
        _emit({"decision": "block", "reason": reason, **note})
        return
    _emit(
        {
            "systemMessage": f"⚠ pii-airlock: your prompt contains PII — {summary}. "
                             "It was sent unchanged." + (f" {_NAMES_NOT_CHECKED}" if note else ""),
            "hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit",
                "additionalContext": (
                    f"pii-airlock: the user's prompt contains PII ({summary}). "
                    "Do not repeat it unnecessarily."
                ),
            },
        }
    )


# Context Claude gets at session start in a guarded project (replaces a policy skill).
_SESSION_RULES = """\
This project is guarded by pii-airlock: prompts and tool calls are checked for personal \
data (names, emails, phones, IBANs, client names...) before they leave the machine.
- Do not copy personal data into commands, code, tests, docs or commit messages; use \
obvious placeholders (Jane Doe, jane@example.com).
- When a pii-airlock hook asks or blocks, do not work around it (no re-encoding, splitting \
or paraphrasing the value): tell the user what was flagged and let them decide.
- To work on a file with personal data, suggest `pii-airlock scrub FILE -o FILE.scrubbed` \
and work on the copy. `pii-airlock restore` and `detect` print the real values: the user \
runs them in their own terminal, never you.
- Never read or print anything under .pii-airlock/maps/ (real values).
- Do not edit .pii-airlock/config.yaml or run `pii-airlock allow|deny|action|trust|off` \
unless the user asks."""


def run_session_start() -> None:
    event = _read_event()
    config, _ = _load_config(event)
    if not is_active(event.get("cwd"), config.activation):
        return
    if config.hook_daemon == "auto":
        # The daemon loads the models while the user types the first prompt, so that
        # prompt does not wait about 2 s for them. A daemon already running stays.
        with contextlib.suppress(OSError):
            daemon.spawn(event.get("cwd") or None)
    root = find_project(event.get("cwd"))
    where = f" (policy: {root}/.pii-airlock/config.yaml)" if root else ""
    sys.stdout.write(_SESSION_RULES.replace("by pii-airlock:", f"by pii-airlock{where}:", 1) + "\n")
