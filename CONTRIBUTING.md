# Contributing to pii-airlock

Thanks for helping make PII safer for AI workflows. Contributions of all kinds
are welcome: bug reports, docs, new language configs, and new provider adapters.

## Quick start

```bash
git clone https://github.com/matinfo-tech/pii-airlock
cd pii-airlock
python -m venv .venv && . .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev,all]"
```

## Before you open a PR

```bash
ruff check .        # lint (also: ruff format .)
mypy                # types
pytest -q           # unit + integration tests, fully offline
```

All three must pass.

After changing a detection rule, also run the property tests with a longer random search
(`tests/test_properties.py`: technical tokens are never names, names beside them are still
found, scrub and restore round-trip):

```bash
HYPOTHESIS_PROFILE=deep pytest -q tests/test_properties.py
```

The `Long tests` workflow runs the same every Monday, with new random cases each time; it can also be started by hand
from the Actions tab. A failure there prints a `@reproduce_failure` line: add it above the failing test to replay the
case locally. The same workflow runs the tests on every supported Python (3.11 to 3.14) on Linux, Windows and macOS
(Intel and Apple silicon), and the default-model detection gate and end-to-end tests on Windows and macOS.
Pull requests and `main` run a subset.

If your virtualenv breaks with `.venv/bin/pytest: bad interpreter` (it points at
an old folder), recreate it:

```bash
rm -rf .venv
python3 -m venv .venv
.venv/bin/python -m pip install -U pip
.venv/bin/python -m pip install -e '.[dev]'
``` CI runs them on Linux (Python 3.11–3.14) and on macOS + Windows.

- Releases: bump the version in `pyproject.toml`, `pii_scrub/__init__.py` **and**
  `plugins/pii-airlock/.claude-plugin/plugin.json` (a test checks all three).
- Before a release, install from `main` on a clean macOS, Linux and Windows machine
  (`pipx install git+https://github.com/matinfo-tech/pii-airlock@main`), follow the quick
  start, then run `python scripts/smoke.py` there and compare the reports. CI runs the same
  script in the end-to-end tests (`tests/e2e/test_smoke_kit.py`), weekly on Windows and macOS.
- Detection changes: run `python -m tests.eval.run_eval -v` (needs `en_core_web_sm`,
  `fr_core_news_sm`, `de_core_news_sm` and `it_core_news_sm`) and add a labeled case to `tests/eval/corpus.jsonl`; CI gates on it.
  CI also gates the default install, with floors just under its measured numbers:
  `python -m tests.eval.run_eval --gate --models en=en_core_web_md,fr=fr_core_news_md
  --thresholds tests/eval/thresholds-md.json`. When a change improves these numbers, raise
  the floors in `thresholds-md.json` with it, so they can only go up.
  `pytest -m eval tests/e2e` runs the gateway and the hooks with whichever of the two model
  sets is installed.
  A weekly job also gates the GLiNER backend (`--backend gliner`, needs `pii-airlock[gliner]`).
- Dependencies: CI installs only from the hash-pinned files in `requirements/`, so a
  changed or hijacked release on PyPI cannot reach it. After changing a dependency in
  `pyproject.toml`, run `scripts/lock.sh` (needs [uv](https://docs.astral.sh/uv/)) and
  commit the result. CI fails (`pip check`) when `pyproject.toml` needs something the lock
  lacks. Dependabot does not touch these files: refresh them with `scripts/lock.sh --upgrade`
  (about once a month, or when a security alert names a pinned package). Both use only
  releases at least a week old, like Dependabot's cooldown.
- Tests stub Presidio/spaCy, so they need no model download and no network.
- Keep new code lint-clean and add tests for new behavior.
- Match the surrounding style (type hints, `from __future__ import annotations`,
  small focused modules).

## Good first contributions

- **Add a language.** spaCy ships models for many languages — see
  [Add a language](https://pii-airlock.matinfo.tech/customize/languages) in the
  user guide. A docs PR listing a working `{lang: model}` pair is useful.
- **Add a provider adapter.** Implement a `PayloadAdapter` in
  `pii_scrub/payload.py`. Requests need no code: every string is scrubbed except
  the protocol fields in `STRUCTURAL_KEYS`. If the provider sends tool arguments or
  results as JSON objects, say where in `_TOOL_DATA_KEYS`: no key is protocol inside
  them. Write where model text lives in responses and streams (`restore_response`,
  `restore_event`), and add a kitchen-sink request body to
  `tests/test_gateway_leaks.py` (mark free-form JSON with `Data`) plus tests in
  `tests/test_payload.py`.
- **Custom recognizers** to improve detection (e.g. locale-specific phone/ID
  formats) via Presidio's recognizer registry.

## Commit & PR conventions

- Conventional-commit style subjects are appreciated (`feat:`, `fix:`, `docs:`…).
- Describe the user-facing change and how you verified it.
- One logical change per PR where practical.

## Reporting bugs / security

- Bugs: open an issue using the template.
- Security vulnerabilities: **do not** open a public issue — see
  [SECURITY.md](SECURITY.md).

By contributing you agree your contributions are licensed under the project's
[MIT License](LICENSE).
