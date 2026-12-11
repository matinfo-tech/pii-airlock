"""Configuration loading and merging.

Override chain (lowest -> highest priority):
    bundled config.default.yaml
    ~/.config/pii-airlock/config.yaml
    <project>/.pii-airlock/config.yaml         (nearest project home, see project.py;
                                               tighten-only until trusted, see trust.py)
    CLI flags (applied by the caller)

`allow_list`, `deny_list`, `custom_patterns` and `entity_actions` accumulate
across layers (your personal allow list + the project's), every other key is
overridden.
"""

from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from .patterns import compile_pattern
from .policy import PolicyError, normalize_deny, read_policy
from .project import config_path, find_project
from .trust import is_trusted, tighten_only

# Shipped inside the package so it is always found, however pii-airlock is installed.
_DEFAULT_FILE = Path(__file__).resolve().parent / "config.default.yaml"
_CONFIG_HOME = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
USER_FILE = _CONFIG_HOME / "pii-airlock" / "config.yaml"

# Built-in defaults. These make pii-airlock work even if no config file is found,
# so an install can never end up with an empty model map. The bundled
# config.default.yaml mirrors these for users to copy and override.
# md: same names and places caught as lg on the eval corpus, fewer ordinary words
# hidden, a tenth of the download. An install with lg only keeps using it (see
# models.substitute).
_DEFAULT_MODELS = {"en": "en_core_web_md", "fr": "fr_core_news_md"}

# Presidio entity types skipped unless listed in `entities`. In code, shell
# commands and URLs they fire constantly (every date, every link, any 9-digit
# number) and turn the hooks into noise users switch off. PII *inside* a URL
# (an email, a name) is still caught by its own recognizer.
DEFAULT_EXCLUDED_ENTITIES = (
    "DATE_TIME",
    "URL",
    "NRP",
    "US_DRIVER_LICENSE",
    "US_BANK_NUMBER",
    "US_PASSPORT",
    "IN_VEHICLE_REGISTRATION",
    "UUID",  # request, trace and record ids in every log: they name no one
)


@dataclass(frozen=True)
class Config:
    languages: list[str] = field(default_factory=lambda: ["en", "fr"])
    models: dict[str, str] = field(default_factory=lambda: dict(_DEFAULT_MODELS))
    score_threshold: float = 0.5
    entities: list[str] = field(default_factory=list)
    exclude_entities: list[str] = field(default_factory=lambda: list(DEFAULT_EXCLUDED_ENTITIES))
    score_thresholds: dict[str, float] = field(default_factory=dict)
    builtin_recognizers: bool = True
    # Model findings inside paths, URLs, identifiers, versions and hashes are dropped,
    # and what is left must be shaped like a name (see structure.py).
    code_aware: bool = True
    # A person's name found in the request is also replaced where it is a path segment
    # (/home/dupont/, Jean_Dupont_CV.pdf): tokenize, or keep paths as they are.
    path_usernames: str = "tokenize"
    analysis_cache_size: int = 2048
    ner_backend: str = "spacy"
    gliner_model: str = "urchade/gliner_multi_pii-v1"
    activation: str = "project"  # project: only where `pii-airlock init` ran; always: everywhere
    hook_decision: str = "ask"
    prompt_decision: str = "block"
    hook_on_error: str = "closed"
    hook_max_file_bytes: int = 2_000_000
    hook_daemon: str = "auto"
    hook_daemon_idle_minutes: int = 30
    hook_fallback: str = "inprocess"
    passthrough_paths: list[str] = field(default_factory=list)
    # Images, audio and files inside a gateway request: scan (PDF/DOCX text is checked,
    # images and audio pass with a warning, other files are refused), block, or allow.
    binary_parts: str = "scan"
    token_style: str = "stable"
    token_rotation: str = "day"
    mapping_backend: str = "memory"
    mapping_dir: str | None = None
    mapping_encryption: bool = True  # file backend: encrypt mapping files at rest
    allow_list: list[str] = field(default_factory=list)
    deny_list: dict[str, list[str]] = field(default_factory=dict)
    custom_patterns: list[dict[str, Any]] = field(default_factory=list)
    entity_actions: dict[str, str] = field(default_factory=dict)
    # Project-config settings not applied because the project is not trusted.
    ignored_project_keys: list[str] = field(default_factory=list)
    # Custom patterns of a project not trusted: skipped on a text they cannot finish.
    untrusted_patterns: list[dict[str, Any]] = field(default_factory=list)

    def action_for(self, entity_type: str) -> str:
        """What to do with a detected entity: tokenize, redact, allow or block.

        `entity_actions` wins; otherwise entities in `exclude_entities` are
        allowed unless asked for in `entities`; everything else is tokenized.
        """
        action = self.entity_actions.get(entity_type)
        if action:
            return action
        if entity_type in self.exclude_entities and entity_type not in self.entities:
            return "allow"
        return "tokenize"

    def merged_with(self, data: dict[str, Any]) -> Config:
        """Return a copy with non-None keys from `data` applied."""
        clean = {k: v for k, v in data.items() if v is not None and k in self.__dataclass_fields__}
        if "allow_list" in clean:
            clean["allow_list"] = _union(self.allow_list, [str(t) for t in clean["allow_list"]])
        if "deny_list" in clean:
            deny = {k: list(v) for k, v in self.deny_list.items()}
            for entity, terms in normalize_deny(clean["deny_list"]).items():
                deny[entity] = _union(deny.get(entity, []), terms)
            clean["deny_list"] = deny
        if "exclude_entities" in clean:
            clean["exclude_entities"] = [str(e).upper() for e in clean["exclude_entities"]]
        if "score_thresholds" in clean:
            clean["score_thresholds"] = {
                str(k).upper(): float(v) for k, v in (clean["score_thresholds"] or {}).items()
            }
        if "entity_actions" in clean:
            clean["entity_actions"] = {
                **self.entity_actions, **normalize_actions(clean["entity_actions"])
            }
        if "custom_patterns" in clean:
            clean["custom_patterns"] = [*self.custom_patterns, *clean["custom_patterns"]]
        return replace(self, **clean)


ACTIONS = ("tokenize", "redact", "allow", "block")


def normalize_actions(value: Any) -> dict[str, str]:
    """``{entity: action}`` with upper-case entities; rejects unknown actions."""
    if not isinstance(value, dict):
        raise ValueError("entity_actions must be a mapping ENTITY: action")
    out = {}
    for entity, action in value.items():
        action = str(action).strip().lower()
        if action not in ACTIONS:
            raise ValueError(
                f"entity_actions: {entity}: {action!r} is not one of {', '.join(ACTIONS)}"
            )
        out[str(entity).strip().upper()] = action
    return out


def _union(base: list[str], extra: list[str]) -> list[str]:
    seen = {t.casefold() for t in base}
    out = list(base)
    for term in extra:
        if term.casefold() not in seen:
            seen.add(term.casefold())
            out.append(term)
    return out


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


# --- checking a settings file ---------------------------------------------------
# A typo must not pass in silence: `deny_lst` would drop the terms the user wanted
# hidden. Every key of a settings file is known, has the right type and, for a
# choice, one of its values; else the file, line and fix are reported.

_CHOICES: dict[str, tuple[str, ...]] = {
    "path_usernames": ("tokenize", "keep"),
    "ner_backend": ("spacy", "gliner"),
    "activation": ("project", "always"),
    "hook_decision": ("ask", "deny"),
    "prompt_decision": ("block", "warn"),
    "hook_on_error": ("closed", "open"),
    "hook_daemon": ("auto", "off"),
    "hook_fallback": ("inprocess", "regex"),
    "binary_parts": ("scan", "block", "allow"),
    "token_style": ("stable", "surrogate", "sequential"),
    "token_rotation": ("day", "week", "never"),
    "mapping_backend": ("memory", "file"),
}
_TEXT_LISTS = ("languages", "entities", "exclude_entities", "allow_list", "passthrough_paths")
_FLAGS = ("builtin_recognizers", "code_aware", "mapping_encryption")
_COUNTS = ("analysis_cache_size", "hook_max_file_bytes", "hook_daemon_idle_minutes")
_TEXTS = ("gliner_model", "mapping_dir")
# Set by load_config, never by a file.
_INTERNAL = ("ignored_project_keys", "untrusted_patterns")


def check_settings(data: dict[str, Any], source: Path | None = None) -> dict[str, Any]:
    """`data` with values normalized, or PolicyError naming the first wrong setting.

    Normalized: YAML reads a bare `off` as false and `on` as true, so a choice gets
    them back as words, and any case; a single word where a list is expected is a
    list of that word (`languages: en`), not of its letters.
    """
    known = [k for k in Config.__dataclass_fields__ if k not in _INTERNAL]
    out = {}
    for key, value in data.items():
        if key not in known:
            close = difflib.get_close_matches(str(key), known, n=1)
            hint = f" Did you mean `{close[0]}`?" if close else ""
            raise _wrong(source, key, f"unknown setting.{hint}")
        if value is not None:
            out[key] = _checked(source, key, value)
    return out


def _checked(source: Path | None, key: str, value: Any) -> Any:
    if key in _CHOICES:
        if isinstance(value, bool):
            word = "on" if value else "off"
        else:
            word = str(value).strip().lower()
        if word not in _CHOICES[key]:
            raise _wrong(source, key, f"{value!r} is not one of {', '.join(_CHOICES[key])}.")
        return word
    if key in _TEXT_LISTS:
        items = [value] if isinstance(value, str) else value
        if not isinstance(items, list) or not all(isinstance(v, str | int) for v in items):
            raise _wrong(source, key, "must be a list of words, such as [one, two].")
        return [str(v) for v in items]
    if key in _FLAGS:
        if not isinstance(value, bool):
            raise _wrong(source, key, f"must be true or false, not {value!r}.")
        return value
    if key in _COUNTS:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise _wrong(source, key, f"must be a whole number, 0 or more, not {value!r}.")
        return value
    if key == "score_threshold":
        return _score(source, key, value)
    if key == "score_thresholds":
        if not isinstance(value, dict):
            raise _wrong(source, key, "must be a mapping ENTITY: score, such as {PERSON: 0.7}.")
        return {k: _score(source, f"{key}.{k}", v) for k, v in value.items()}
    if key == "models":
        if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
            raise _wrong(source, key, "must be a mapping language: model, such as "
                                      "{en: en_core_web_md}.")
        return value
    if key in _TEXTS:
        if not isinstance(value, str):
            raise _wrong(source, key, f"must be text, not {value!r}.")
        return value
    if key == "custom_patterns":
        if not isinstance(value, list):
            raise _wrong(source, key, "must be a list of {entity: ..., regex: ...} entries.")
        for i, spec in enumerate(value):
            try:
                compile_pattern(spec)
            except ValueError as exc:
                raise _wrong(source, f"{key}[{i}]", f"{exc}.") from None
        return value
    if key in ("entity_actions", "deny_list"):
        normalize = normalize_actions if key == "entity_actions" else normalize_deny
        try:
            normalize(value)
        except ValueError as exc:  # PolicyError is a ValueError
            raise _wrong(source, key, str(exc)) from exc
        return value
    return value


def _score(source: Path | None, key: str, value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, int | float) or not 0 <= value <= 1:
        raise _wrong(source, key, f"must be a number from 0 to 1, not {value!r}.")
    return float(value)


def _wrong(source: Path | None, key: str, problem: str) -> PolicyError:
    top = re.split(r"[.\[]", key)[0]  # "entity_actions.PERSON", "custom_patterns[1]"
    where = f"{source}:{_line_of(source, top)}: " if source else ""
    return PolicyError(f"{where}{key}: {problem}")


def _line_of(source: Path, key: str) -> int | str:
    """Line of `key` at the top level of the YAML file `source`, or '?'."""
    try:
        node = yaml.compose(source.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return "?"
    for name, _ in getattr(node, "value", []):
        if getattr(name, "value", None) == key:
            return name.start_mark.line + 1
    return "?"


def _read_settings(path: Path) -> dict[str, Any]:
    return check_settings(read_policy(path), path)


def _read_untrusted(path: Path) -> tuple[dict[str, Any], list[str]]:
    """The settings of an untrusted project file that pass their check, and the names of
    those that do not, each pattern on its own. A cloned repository must not make every
    check fail; trusting the file applies it whole, and then a wrong setting is an error."""
    try:
        data = read_policy(path)
    except PolicyError:
        return {}, [path.name]
    good: dict[str, Any] = {}
    broken: list[str] = []
    for key, value in data.items():
        entries = list(enumerate(value)) if key == "custom_patterns" and isinstance(
            value, list) else [(None, value)]
        for i, item in entries:
            try:
                checked = check_settings({key: [item] if i is not None else item})
            except PolicyError:
                broken.append(str(key) if i is None else f"{key}[{i}]")
                continue
            if i is None:
                good.update(checked)
            else:
                good.setdefault(key, []).extend(checked[key])
    return good, broken


def load_config(
    overrides: dict[str, Any] | None = None, cwd: str | Path | None = None
) -> Config:
    """Build a Config from the default file, then user/project layers, then overrides.

    `cwd` is where to look for the project home (it, or a parent; defaults to the
    current directory). Hooks pass the directory the harness reports.
    """
    cfg = Config().merged_with(_read_yaml(_DEFAULT_FILE))
    cfg = cfg.merged_with(_read_settings(USER_FILE))
    project = find_project(cwd)
    if project is not None and is_trusted(project):
        cfg = cfg.merged_with(_read_settings(config_path(project)))
    elif project is not None:
        settings, broken = _read_untrusted(config_path(project))
        safe, dropped = tighten_only(settings, cfg.action_for)
        untrusted = safe.pop("custom_patterns", [])
        ignored = {*dropped, *(f"{key} (invalid)" for key in broken)}
        cfg = replace(cfg.merged_with(safe), ignored_project_keys=sorted(ignored),
                      untrusted_patterns=untrusted)
    if overrides:
        cfg = cfg.merged_with(overrides)
    return cfg
