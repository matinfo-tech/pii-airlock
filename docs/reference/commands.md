# Commands

A cheat sheet. Run any command with `--help` for the full list of options.

## Setup and checks

| Command | What it does |
|---|---|
| `pii-airlock init` | Guided first-time setup (`--no-hooks` skips the hooks, `--skip-models` the model download) |
| `pii-airlock download-models` | Download the language models (`--lang fr,en` to choose) |
| `pii-airlock doctor` | Health check (`--deep` also loads each model and runs it, a few seconds) |
| `pii-airlock update` | Check for a new version and upgrade with the tool that installed it (`--check` only looks, `-y` does not ask) |
| `pii-airlock uninstall` | Remove the hooks, then show how to remove the program (`--purge` also deletes models, key, mappings and settings; `-y` does not ask) |
| `pii-airlock --version` | Show the version |

## Clean text and files

| Command | What it does |
|---|---|
| `pii-airlock scrub [file]` | Replace personal data with placeholders. Reads standard input if no file is given. |
| `pii-airlock restore [file]` | Put the originals back. Finds the stored maps itself, and stops if two give a placeholder different values; `--map M` picks one map, `-o FILE` writes to a file. |
| `pii-airlock detect [file]` | List what `scrub` would replace, change nothing. `--json` for scripts; `--lang` and `--threshold` as for `scrub`. Asks the background helper when it is running, which has the models loaded, so it answers in a fraction of a second instead of seconds. |

`scrub` options:

| Option | Meaning |
|---|---|
| `-o, --out FILE` | Write to a file instead of the screen |
| `--map FILE` | Save the map elsewhere, as plain JSON ([data handling](/reference/data-handling)) |
| `--no-map` | One-way cleanup |
| `--encrypt-map` | Encrypt the map for this computer |
| `--lang fr,en` | Languages to look for |
| `--threshold 0.7` | Minimum confidence, 0 to 1 |
| `--format` | Force `text`, `csv`, `json`, `docx` or `pdf` |

## Gateway

| Command | What it does |
|---|---|
| `pii-airlock proxy` | Start the gateway on `127.0.0.1:8745` |
| `pii-airlock proxy --port 8800` | Use another port |
| `pii-airlock proxy --host 0.0.0.0` | Listen on all network interfaces. Only do this if you understand the exposure. |
| `pii-airlock proxy --lang fr,en` | Languages to look for |
| `pii-airlock proxy --show-messages` | Show scrubbed outgoing and restored incoming message text on stderr. **May expose personal data.** |
| `--openai-url`, `--anthropic-url`, `--gemini-url` | Send to a different upstream address |

`--show-messages` is off by default and never saved in configuration. It creates no message log file
automatically, but capturing or redirecting stderr can persist sensitive text. Do not share the output.
See [Gateway message display](/use/gateway#inspect-message-text-opt-in) for the format and privacy warning.

## Hooks (Claude Code and Copilot)

| Command | What it does |
|---|---|
| `pii-airlock status` | Is this project guarded, by which hooks, with which rules |
| `pii-airlock off` / `on` | Pause / resume this project on this machine |
| `pii-airlock install-hook` | Register hooks by hand: `--scope project\|user`, `--event tool\|prompt`, `--target copilot` |
| `pii-airlock daemon status \| start \| stop` | Control the helper that keeps models loaded; `status` also shows where its log is |
| `pii-airlock daemon run` | Run the helper in this terminal, its log on screen (to find out why it stops) |

## Your rules

| Command | What it does |
|---|---|
| `pii-airlock allow "TERM"` | Never treat this as personal data |
| `pii-airlock deny "TERM" --as LABEL` | Always treat this as sensitive |
| `pii-airlock action TYPE tokenize\|redact\|allow\|block` | Choose what happens to a type |
| `pii-airlock trust` | Accept this project's settings after reviewing them |

`allow`, `deny` and `action` take `--scope project` (default) or `--scope user`.

## Exit codes

| Command | 0 | 1 |
|---|---|---|
| `scrub` | Written | Nothing written: a blocked type (`entity_actions: block`), a file it cannot read, a PDF with no text, a broken settings file |
| `restore` | Written | Nothing written: no map, a map it cannot open, a placeholder two maps disagree on, or one left that only a skipped map could fill |
| `detect` | Nothing found | Something found, or a file it cannot read |
| `doctor` | Ready | A problem marked ✗ |
| `update` | Up to date, or updated | PyPI could not be reached and nothing was run, or the upgrade failed (with its own exit code) |
| `allow`, `deny`, `action`, `trust`, `on`, `off` | Done | Not a guarded project, a wrong `--scope`, or a settings file it cannot read |

A wrong option or argument exits with 2, as in most command-line tools.
