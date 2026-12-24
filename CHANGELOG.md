# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Opt-in `pii-airlock proxy --show-messages` displays scrubbed outgoing and restored incoming message text
  on stderr, with a startup privacy warning. Off by default and never saved in configuration; no automatic
  message file logging. Restored text may expose personal data, and redirected console output can persist it.

### Fixed

- The gateway restores SSE streams whose CRLF line endings are split across network chunks, and
  accepts CR-only line endings. Successful `POST …/responses` replies (including Codex) normalize
  SSE content types and use SSE when the client requested it but the upstream labels the response
  as plain text, octet-stream, or omits its content type. JSON replies are unchanged.
- Streaming mappings are deleted even if closing the upstream response fails. Gateway access
  logging is now explicitly disabled.

## [1.2.1] - 2026-12-18

Hooks no longer restart the hook daemon on every call when it does not stay up, and the daemon log
now says why it started, stopped or was not used. Docs: installing Python 3.14 on Windows.

### Fixed

- A hook no longer starts a new hook daemon on every call when the daemon does not stay up (seen on Windows,
  where each prompt then took about 8 seconds). After a started daemon fails to answer, hooks check in their own
  process for 5 minutes, and `pii-airlock daemon status` says so.
- The daemon log now tells why: each line has a time and a process id; it records how long the models took to
  load, why the daemon stopped, refused a client or exited at start, requests slower than 1 second, and why a
  hook could not use it. A crash in a native library writes the stack of every thread there. The log never holds
  text or detections. `pii-airlock daemon status` shows where the log is.

### Changed

- Docs: on Windows, Install and Quick start first add Python 3.14 (`py install 3.14`) next to the
  3.15 that python.org now installs: `pipx install --python 3.14` uses an installed Python and
  failed on a new computer. Troubleshooting has an entry for that error, and the Windows commands
  to reinstall on 3.14.

## [1.2.0] - 2026-12-18

Faster start-up. `doctor` no longer loads the language models, `detect` uses the running
helper's, the gateway loads them before it opens its port, hooks start without the rest of the
command, and a cold hook no longer loads them twice. Detection is unchanged. `scripts/bench.py --startup` shows where a command's time goes, on Windows too.
Also new docs on how pii-airlock compares with other tools, and on the browser extension.

### Added

- Docs: How it compares, a new page on what pii-airlock adds to Presidio, and how it relates to
  LangChain's reversible anonymizer, LiteLLM's Presidio guardrail, cloud detection services and an AI
  provider's privacy terms. What it detects gains How detection works: what spaCy, Presidio and
  pii-airlock each do, and why a name found by spaCy always scores 0.85.
- Docs: the PII Airlock browser extension, a separate project for ChatGPT, claude.ai and other chat
  websites, which the command cannot reach. A card on the home page with its Chrome and Firefox store
  links, a tab in the setup picker, and a page on how it differs from the command. Pick your setup,
  the FAQ and Safety and limits point to it.
- `scripts/bench.py --startup`: where one command's time goes (Python start, imports, model load, a
  hook with and without the helper, import time by package), in about a minute. It now runs on
  Windows, and the script file alone is enough. Troubleshooting has a section on commands that take
  several seconds, with how to run it.

### Changed

- `doctor` no longer loads each spaCy model, which took seconds (12 on a Windows computer we
  were sent numbers from): it checks that each one is installed, with the packages it needs, in
  about 0.1 second. `doctor --deep` also loads each model and runs it on a sentence, as `doctor`
  did; on Python 3.15 and later, where spaCy cannot load a model, plain `doctor` still does. A hook
  error now points to `doctor --deep`, and the smoke kit runs it.
- The gateway (`pii-airlock proxy`) loads the models before it opens its port, so the first
  request no longer waits for them (16 s on that Windows computer). A model that cannot load stops
  the gateway at start with one line saying why, instead of at the first request. `proxy.run()`
  takes an `engine`.
- A hook (`pii-airlock hook <event>`) starts without loading Typer, Click and the other
  commands: 39 fewer modules to read on each prompt and tool call. The command's entry point is
  now `pii_airlock._launch:main`; `pii_airlock.cli:app` is unchanged, so an older launcher keeps
  working until the next upgrade rewrites it.
- `detect` asks the background helper when it is running, whose models are loaded, instead of
  loading them in its own process: a fraction of a second instead of seconds. It never starts
  the helper, and checks in its own process when the helper is off, stopped or fails. A request
  to the helper may set `languages` and `score_threshold` (what `--lang` and `--threshold`
  change) and nothing else. `scrub` still loads the models itself.
- Docs: a new logo, the shield and padlock of the PII Airlock browser extension in the docs' teal,
  now shared by both projects (site, favicon, README, social image). The site has crisp corners and
  no gradient title, glow or hover lift.

### Fixed

- A spaCy model that needs a package pii-airlock does not install, such as a transformer model
  (`en_core_web_trf` needs `spacy-curated-transformers`), is reported by name in `doctor` and when
  detection starts, instead of a spaCy error with advice to reinstall pii-airlock or change Python.
- A hook that found the background helper stopped started it and also loaded the models itself,
  so both loaded the same models at the same time, doubling the disk and processor work of a cold
  start. The hook now waits for the helper it started (up to 10 seconds for it to answer), and
  the helper checks the text; it loads the models itself only if the helper cannot start.

## [1.1.1] - 2026-12-13

Documentation only: no change to the code, the command or detection. `pii-airlock-core` gets its
own page on PyPI, about the library.

### Changed

- `pii-airlock-core` has its own PyPI page, about the library; it showed the command's README.
- Docs: the home page compares the two packages (the command for you, the library for your code),
  and What is pii-airlock?, Install, the FAQ and the README say which one to install. Use it from
  Python moves to Start here and gains model pinning, other languages, GLiNER, loading the models
  at start-up, an example with a model's SDK and an API reference.

## [1.1.0] - 2026-12-13

pii-airlock can now be used as a Python library: `from pii_airlock import anonymize, restore`,
and installed alone with `pip install pii-airlock-core`. The command, the hooks, the gateway and
your settings work as before, and `pip install pii-airlock`, pipx and Homebrew still install
everything. Detection no longer makes any network request (see Security).

### Added

- A Python API: `from pii_airlock import anonymize, restore`, and `Airlock` for your own
  settings, models loaded once, and many texts at once. It reads no settings file and creates
  no key file unless you ask for them (`Airlock.from_user_settings()`). The names you can import
  from `pii_airlock` are the public API, covered by semantic versioning; the modules inside are
  internal. See [Use it from Python](https://pii-airlock.matinfo.tech/use/python-library).
- The library alone: `pip install pii-airlock-core`. It is the same `pii_airlock` package without
  the command, the gateway, and Word and PDF reading, so it installs fewer packages (no
  `cryptography`, which an Intel Mac has to compile). `pip install pii-airlock`, pipx and Homebrew
  install everything as before; `pii-airlock` now installs `pii-airlock-core[all]` at the same version.
  A feature that needs a package the library alone lacks says how to install it.
- `Mapping.to_dict()` and `Mapping.from_dict()` keep a mapping without a file.
- Every error pii-airlock raises on purpose is an `AirlockError`, and a missing model raises
  `ModelNotAvailable`. Each keeps its former base (`ValueError`, `RuntimeError`).

### Changed

- The Python package is now named `pii_airlock`, to match the name you install. The
  `pii-airlock` command, the hooks, the gateway and your settings are unchanged.
- One mapping can be shared between threads.
- A file that is not a pii-airlock mapping is refused when loaded, instead of being read as an
  empty mapping.
- The missing-model message also gives `python -m spacy download <model>`.
- `pii-airlock uninstall`, for a pip install, gives `pip uninstall pii-airlock pii-airlock-core`.
- Installing the unreleased version from GitHub takes both projects of the repository: see
  [Advanced install](https://pii-airlock.matinfo.tech/reference/install-advanced).

### Security

- Detection now makes no network request. The first email found made Presidio's domain check
  (tldextract) download the public suffix list from publicsuffix.org, falling back to GitHub,
  and save it under `~/.cache/python-tldextract`. No personal data was sent, but the request
  left the machine. The list bundled with tldextract is now read instead, in memory.

## [1.0.0] - 2026-12-12

The first stable release. Upgrading is recommended: it fixes more cases where personal data or
secrets left the machine in clear, and cases where a repository you cloned could weaken your
protection (see Security). Detection is measured on labeled texts and gated in CI on Linux,
macOS and Windows; the numbers and the known limits are on the
[Detection quality](https://pii-airlock.matinfo.tech/reference/detection-quality) page. It needs
Python 3.11 to 3.14.

### Added

- `detect --json` prints what was found as a JSON list, for scripts.
- `doctor` checks the key file (missing, damaged, readable by other users) and whether the
  current project's settings are trusted.
- `scripts/smoke.py` runs the same checks on any computer after an install, on fake data: each
  file type, the Claude Code and Copilot hooks with and without the daemon, and the gateway with
  a fake provider. It needs only Python and pii-airlock, and changes nothing in your setup. See
  [Check that it works](https://pii-airlock.matinfo.tech/guide/check-it-works). CI runs it too,
  every week on Windows and macOS.

### Changed

- The docs page [What is pii-airlock?](https://pii-airlock.matinfo.tech/guide/what-is-it) opens "How it works"
  with a figure: what stays on your machine, what the AI tool sees.
- `pii-airlock --help` lists the commands by group: working on a text (`scrub`, `restore`,
  `detect`), setting up (`download-models`, `init`, `update`, `uninstall`, `install-hook`),
  checking (`status`, `doctor`), the project (`off`, `on`, `trust`, `allow`, `deny`, `action`),
  then `proxy`, `hook` and `daemon`. The commands themselves are unchanged.
- `detect` exits with code 1 when it finds personal data (0 when it finds none), and shows one
  line per value `scrub` would replace: overlapping findings (`Marie-Claire` and
  `Marie-Claire Dubois-Martin`) are no longer listed twice. It refuses a Word file or a PDF,
  which it would have read as raw bytes, and points to `scrub`.
- A hook message about a command or an edit now shows where the value is: the line, with each
  value replaced by its type (`--author="[PERSON] <[EMAIL_ADDRESS]>"`). For a file Claude asks
  to read, only the types are shown, as before.
- A Read of some lines of a file (`offset`, `limit`) is checked against `hook_max_file_bytes`
  by the size of those lines, not of the whole file: a few lines of a large log are checked
  instead of refused. Lines are counted as Read counts them.
- Long texts are checked much faster and with far less memory: 200 KB in 2.4 seconds instead
  of 11, and a 2 MB file in about 70 seconds and 1.7 GB instead of 3 minutes and 13 GB. With the
  daemon, a 2 MB file no longer runs past its 120-second wait and gets checked a second time in
  the hook (5.4 minutes before). Detection is unchanged (same results on the quality corpora).
  Measured with the new `scripts/bench.py`.
- The background helper (hook daemon) now starts when a Claude Code session starts, so the first
  prompt no longer waits about 2 seconds for the models to load.
- Every command and hook call starts about 6 ms faster: the file readers, the built-in recognizers
  and the `regex` module load only when they are used. With the helper running, a hook call on
  2 KB of text takes about 139 ms instead of 144 (p95). The FAQ said hooks add about 60 ms; it
  is about a tenth of a second, and the FAQ now says so.
- The [detection quality](https://pii-airlock.matinfo.tech/reference/detection-quality) page
  gives the current numbers on the larger test sets, adds secrets and names the model misses,
  and lists the limits that remain.

### Fixed

- On Python 3.15, where spaCy cannot load a model, `pii-airlock init` said "Done" and every prompt was then
  blocked. `init` now loads each model and stops with the reason and the command to reinstall on 3.14. That
  command, in `init`, `doctor` and the hooks, now matches how pii-airlock was installed (pipx, uv, Homebrew or
  pip); it always named pipx. The install page adds a uv command, `uv tool install --python 3.14 pii-airlock`.
- `scrub` on a CSV or JSON file changed more than the personal data. A JSON file was always re-indented, its
  escapes decoded (`é`, `\/`), its numbers rewritten (`1.10` became `1.1`, `1e3` became `1000.0`) and its
  final line break dropped. A CSV file got CRLF line endings and lost quotes it did not need, and a file with
  `;` or tabs was read as one column, so a whole row went to the model as one text (`Paul` was left in clear in
  `2;Paul Lefort;Nantes;ok`). Each file is now edited in place: only the replaced values change, and its own
  delimiter is used. Text files keep their line endings too (on Windows, `scrub -o` wrote CRLF). A damaged JSON
  file stops with one line (`Cannot read data.json: it is not valid JSON (line 1, column 7)`) instead of a
  traceback.
- Surnames in a table column titled only `Name` or `Nom` were left to the model, which misses most
  surnames written alone: in `id,Nom,Ville` with 10 surnames, 8 were sent in clear. Such a column
  counted only next to an e-mail, phone or address column. It now also counts when every cell
  under it reads as a name and no other title says the rows are things (`Description`, `Type`,
  `Default`, `Version`…).

- A file with Windows line endings (`\r\n`) was checked less well than the same file with Unix ones. The rules
  about lines did not apply: column titles of a Markdown table such as `Area` or `Owner` were flagged as names
  (reading a README on Windows asked for confirmation), and in code a name alone on its line could be dropped. Every
  rule now reads such a file as it reads the Unix one. Found by the new weekly tests on Windows.
- When the name model found only part of a name, the rest was sent in clear: "Please call Ms Ayşe
  Yılmaz back" became "Please call `<PERSON_1>` Yılmaz back". This happened most with letters such
  as `ı` or `ễ`, and with a name in quotes (`client="David Miller"`). A name found by the model now
  takes in the name-shaped words right next to it on the same line, skipping function words,
  technical words and the capital that starts a sentence. On 120 test sentences with accented and
  non-Western names, partial leaks went from 4 to 0 with the default models.
- With the GLiNER backend, a bare 10-digit number was still replaced as `UK_NHS` (phone numbers,
  timestamps): the GLiNER backend built its own list of recognizers and kept Presidio's
  `UK_NHS` and `IT_VAT_CODE`, which need no keyword. It now uses the same list as the spaCy
  backend.
- A PDF whose attached file has a type name that is not UTF-8 was refused as "not a valid PDF".
  It is now read, and the attachment is listed as a part that cannot be checked. Found by the
  type checker (`mypy`), which now runs in CI.
- Mappings, Claude Code's `settings.json`, the Copilot hook file, policy files, trust
  decisions and the daemon's address file are now written whole or not at all (a temporary file,
  then a rename). A crash or a full disk mid-save used to leave a truncated file: for a mapping,
  the real values it held were lost. A settings file that is a symlink (dotfiles) stays a
  symlink.
- The commands reference lists every command's exit codes and the options it was missing, and
  the install page says `[docx]`, `[pdf]`, `[proxy]` and `[all]` add nothing (only `[gliner]`
  does).
- A single text of more than 1,000,000 characters (a large log or export given to `scrub`, or
  one message to the gateway) stopped with a spaCy error. The model now reads a long text in
  pieces of 50,000 characters cut at a line end, as the hooks already did: 1.2 MB is checked in
  52 seconds, and 200 KB in 7.3 seconds instead of 12.3, with the same findings.
- With `hook_fallback: regex`, a check made while the background helper was not ready found no
  names or places, and nothing said so. The hooks now add a note when that happens.
- A picture or a recording Claude read went to the model unchecked without a word. The hook now
  says so in a note (it still lets the Read through, as the gateway does).
- `scrub`, `detect` and `restore` showed a Python traceback for an Excel or PowerPoint file, a
  picture, or a damaged Word file or PDF. They now print one line (`Cannot read book.xlsx: it
  is not UTF-8 text…`), write nothing and exit with code 1. The supported files are listed in
  the docs.
- A name in a table pasted as text was often missed or typed as a place: alone in a cell, `Petit`
  or `Garcia` has no context for the model. A column title (`Nom`, `Prénom`, `last_name`,
  `Date of birth`, `AVS`…) now types the values below it in CSV, TSV and Markdown tables and in
  forms with the label on its own line (`Nom :` then `Petit`), as the CSV file handler already
  did. The titles themselves are no longer replaced as names. A column titled only `Name` or
  `Nom` counts when the table has another column of personal data, so developer tables
  (`| Name | Description |`) are left alone.
- In code, a first name opening a comment (`# Marie fixed the totals`, `// Jean wrote this`,
  `-- Sophie owns this table`) was dropped by the code filter as the capital opening a line. A
  comment is now checked as prose.
- A name the model found whole once and only in part elsewhere (`YILMAZ` of `IŞIK YILMAZ`) left
  the other part in clear there. The whole name is now replaced.
- A CSV column titled `IP address` or `MAC address` was masked as a postal address; its values
  are now checked like any cell (the IP address recognizer finds them).
- A name with a Turkish dotless ı (`Kılıç Arslan`) found again in capitals (`KILIÇ ARSLAN`)
  stopped the whole check with an error: the gateway refused the request and the hooks treated
  it as sensitive. Both spellings are now replaced.
- Any 10-digit number that passed the UK NHS checksum, one in 11 (timestamps, order numbers),
  was replaced as `UK_NHS`, and also reported as a phone number. `UK_NHS` now needs a keyword
  such as `NHS number` or `nhs_number`, like the other national IDs. On the developer corpus, extra
  detections went from 2.3 to 1.3 per 1,000 words.
- The gateway refused normal requests as unreadable files: a long text with no spaces (a
  tab-separated table, a list with one item per line), and every Gemini conversation that sends
  back a `thoughtSignature`. The table is now cleaned as text, and the signature is passed on
  unchanged, like Anthropic's.
- `hook_daemon: off` did not turn the background helper off: YAML reads a bare `off` as
  `false`, so the setting was not recognized. Choice settings now accept `off` and `on` without
  quotes, and any letter case.
- A mistake in a settings file was ignored without a word. A misspelled key such as `deny_lst`
  dropped the terms it held, and they left the machine. Unknown settings, values that are not
  one of the choices and wrong types are now reported with the file, the line and the closest
  valid name; the hooks fail closed until it is fixed.
- `allow_list` and `deny_list` terms only matched with the same accents and separators:
  `Hélène` did not match `Helene`, and `Jean Dupont` did not match `Jean_Dupont_CV.pdf`. Terms
  now match whatever the accents, and spaces, `_` and `-` between words are the same.
- A single word where a list is expected (`languages: en`, `allow_list: Acme`, a deny label
  with one term) was split into letters. It is now a list of that word.
- `doctor` and `status` crashed with a traceback on a broken settings file, although the hooks
  send the user to `doctor`. They now show the problem on one line, and other commands print a
  one-line error. `doctor` also warns when `hook_fallback: regex` is set, since names and places
  are then not detected while the daemon is down.
- `scrub` on a scanned PDF wrote an empty file and exited with code 0, as if it had been cleaned.
  It now writes nothing and exits with code 1 when no page has text, and names the pages it
  could not read otherwise.

### Security

- Gateway: an entry of `passthrough_paths` matched anywhere in the path, so `files` also let
  `openai/v1/filesX` or `openai/v1/uploads/files` through unchecked. An entry is now a path
  prefix written `<provider>/<path>` (`openai/v1/files`), whole segments only, and a path with
  `..` or `%` is never forwarded raw. If you listed a bare fragment such as `files`, write the
  full path.
- Gateway: when restoring a reply failed (a reply nested too deep to read), the request's
  mapping stayed on disk with the file backend. It is now always deleted.
- Claude could run `pii-airlock restore` or `pii-airlock detect` in a shell and read the real
  values they print. The hook now always blocks both; you run them in your own terminal.
- Gateway: the name of an OpenAI chat participant (`messages[].name`, such as `Jean_Dupont`)
  was sent without a check. It is now cleaned as the words it stands for and sent as
  `PERSON_1`, a form the API accepts.
- A repository could turn the hooks off for whoever cloned it: a `.pii-airlock/off` file
  committed with it paused the project. A pause (`pii-airlock off`) is now kept in your state
  directory, `~/.local/state/pii-airlock/`, like trust decisions; a file in the project is
  ignored. A project you paused with an earlier version is guarded again until you run
  `pii-airlock off` once more.
- A project you have not trusted could lower your own action for a type: `redact` where your
  file says `block`. Its actions now apply only when they raise the one that applies without
  it (`allow`, `tokenize`, `redact`, `block`), so it may also tokenize a type that is allowed
  by default, such as URLs.
- A custom pattern that does not compile, from a cloned repository, failed only at detection, on
  every text, and with `hook_on_error: open` the hooks let each one through unchecked. Patterns
  are now checked when the settings are read, with the file and line of the wrong one, and run
  on the `regex` module, which does not get stuck on nested repeats such as `(a+)+$` (2.4
  seconds on 27 characters before, doubling with each one), with 1 second per text: one of
  yours that cannot finish stops the check, one from a project you have not trusted is
  skipped there.
- A wrong setting in a project you have not trusted (a typo, a pattern that does not compile, a
  file that is not YAML) made every check fail. It is now left out, shown by
  `pii-airlock status` as `(invalid)`, and the rest of the file applies. Once you trust the
  file, a wrong setting is an error with its file and line, as in your own files.
- Common secrets left the machine in clear: an AWS secret key with a `/`, a short
  `DB_PASSWORD=hunter22` or `password: s3cr3t!`, `Authorization: Basic` and `Bearer` values, a
  Slack webhook URL, a URL password with `@` in it, PGP private keys, and Slack app, Stripe webhook,
  npm, PyPI, Azure and Twilio keys. All are now detected. Code around the same words
  (`password: str`, `password=password`, `password = get_password()`) is no longer flagged. On
  the test corpus, secrets found went from 41% to 100%; on the developer corpus, extra
  detections went from 2.8 to 1.3 per 1,000 words.
- Numbers in JSON were never checked: a phone or card number stored as a number
  (`"phone": 33612345678`) left the machine in clear, from `scrub` on a `.json` file and from the
  gateway in tool arguments and results. Whole numbers of 7 digits or more are now checked with
  their key as context, all of a document in one pass; a personal one becomes a placeholder
  string.
- When two detections overlapped, only the better-scored one was replaced, and the rest of the
  other stayed in clear: a `deny_list` term inside a name gave `Jean <CLIENT_1>`, and a phone
  number gave `+39 <UK_NHS_1>`. Overlapping detections are now replaced as one span covering
  them all. On the test corpus, phone numbers fully hidden went from 79% to 100%.
- A name with accents written as separate marks (decomposed Unicode: macOS file names, some
  copy-paste) was not detected, so `Hélène Lefèvre` left the machine in clear. Text is now read
  in its composed form, and only the name is replaced: the rest keeps its exact bytes.
- A `custom_patterns` entry with a `score` above 1, below 0 or not a number is refused with a
  clear error, like an invalid `regex`.
- With `binary_parts: allow`, a long text with no spaces (a tab-separated table, a list with one
  item per line) was taken for binary data and sent without cleaning. Only one block that
  decodes as base64 now counts as binary; base64 that decodes to text is decoded, cleaned and
  re-encoded.
- An Italian codice fiscale was found only when Italian was a configured language, and French
  VAT and passport numbers were never found: `RSSMRA85T10A562S` and `FR40303265045` left the
  machine in clear. They are now checked in any language, by their check letter or key; a
  passport number needs the word `passeport` or `passport` before it.
- The gateway forwarded the body of a GET, HEAD or DELETE request without scrubbing it, so a
  client that sent a prompt with one of these methods sent it in clear. A body is now scrubbed,
  or refused, whatever the method.
- `restore` without `--map` applied every mapping of the project, newest first. With
  `token_style: sequential`, `<PERSON_1>` exists in each, so a file could get another file's
  person back. `restore` now stops and names the mappings when two give a placeholder different
  values, and restores in one pass. A mapping it cannot decrypt is skipped with a warning
  instead of stopping every restore; it fails only if a placeholder is then left.
- `scrub` on a Word file left personal data in parts other than the text: the manager and
  company properties, custom properties and custom XML, chart text, the people list of
  comment authors, image alt text, document variables and content control names. Every XML
  part of the file is now cleaned with the same rules; names of people (authors, manager,
  company) are emptied or replaced, the program name is kept.
- Files inside a Word file were not looked at. The gateway, with `binary_parts: scan`, sent a Word
  file whose embedded document or spreadsheet held personal data, and `scrub` left them in clear.
  An embedded Word file and HTML merged into the body are now cleaned (and checked by the
  gateway); the page preview picture, which shows the page before cleaning, is removed. Anything
  else inside (a spreadsheet, a picture) is named by `scrub` as not checked, and refused by the
  gateway unless it is a picture.
- PDFs were only partly checked. The gateway sent a PDF whose personal data sat in its properties
  (author, title), XMP metadata, form fields or comments, and a scanned PDF, unchecked. When Claude
  read a PDF, the hooks scanned its raw, mostly compressed bytes, or nothing at all if a NUL byte
  came early, as for any binary file. Every text a PDF carries is now checked, and a Word file
  read by Claude is checked like the gateway does. A part that cannot be read (a page that shows
  something but has no text, an attached file that is not text) is refused by the gateway, and in
  the hooks it counts as sensitive, like any other binary file. Text in UTF-16 is now read.

## [0.10.0] - 2026-12-10

Upgrading is recommended: this release fixes cases where personal data and secrets left the
machine in clear (see Security). It needs Python 3.11 to 3.14; 0.9.2 stays installable on 3.10.

### Added

- `pii-airlock update`: shows the installed and latest versions, and runs the upgrade with the
  tool that installed pii-airlock (pipx, Homebrew, uv or pip) after asking. `--check` only
  looks; `--yes` does not ask.
- `pii-airlock uninstall`: removes the user-level Claude Code and Copilot hooks and stops the
  hook daemon, then shows the command that removes the program. `--purge` also deletes the
  downloaded models, the key, saved mappings and your settings. It asks first, and without a
  terminal it needs `--yes`.
- Docs: a [Detection quality](https://pii-airlock.matinfo.tech/reference/detection-quality)
  page with the measured false-alarm and detection rates, before and after this release, what
  is still missed, and how the numbers are gated.

### Changed

- Far fewer false alarms on developer content. Names, places and organizations that the language
  model finds inside a path, a link, an identifier, a version, a hash, a flag or a package spec
  are dropped (`bin` in `/usr/local/bin/tool`, `/user`, `Traceback`, `useState`), and what is left
  of a finding must still look like a name: not a tool name (`npm`, `Docker`), not a lone
  upper-case word (`CI`, `TODO`), not a command verb opening a line (`Run`, `Compiling`) unless
  the model reads it as a proper noun, not a single word that is a whole Markdown heading or
  table column title (`## Fixed`, `| Owner |`). This covers every text: prompts, files, command
  output, gateway requests, not only shell commands. On a new corpus of 160 developer texts with
  the default models, clean texts went from 49 of 125 to 122 of 125 and false alarms from 61 to 1
  per 1,000 words, with the same names found. The small models (`_sm`) still flag more single
  capitalised words (`Dec`, `Manual`): 97 of 125 clean. New setting `code_aware` (default `true`); a project that is not trusted may only
  turn it off.
- A value found once is looked for again more carefully. A word found on its own is no longer
  replaced inside paths, identifiers and file names: one false alarm on `bin` used to replace
  every `/bin/` in the request. A person's full name and its parts still are, as a whole path
  segment or file-name part (`/home/dupont/`, `Jean_Dupont_CV.pdf`); `path_usernames: keep`
  leaves paths alone. The first word of a name is matched only as written, so "Max Keller"
  no longer turns `max-width` into a placeholder, nor a span such as "Ask Dupont" every "ask".
  In gateway requests, a name found in prose is now also replaced in commands and paths of
  tool calls: before, `/home/dupont/app` was replaced in a tool result but sent in clear in
  the Bash command next to it.
- `UUID` is now off by default, like `DATE_TIME` and `URL`: request, trace and record ids
  fill every log and name no one. `pii-airlock action UUID tokenize` turns it back on.
- Hook messages count each value once: one name found by both language models, or a name and
  its last name, no longer shows as `PERSON×2`.
- A Git remote over SSH (`git@github.com:acme/app.git`) is no longer an e-mail address, and a
  browser version (`Chrome/131.0.0.0`) is no longer an IP address. A variable reference
  (`password: ${DB_PASSWORD}`, `postgres://app:$DB_PASS@db`) is no longer a secret; one with a
  default value (`${DB_PASSWORD:-…}`) still is.
- Fewer false alarms on text in a language you have not installed. Its common words now tell
  the engine which language it is (German, Spanish, Italian, Portuguese and Dutch, and English
  or French when they are not configured), and only what reads as a name is kept there. In
  German text, a single capitalized word after an article or a possessive (`das Budget`) or
  right before the formal `Sie` (`Rufen Sie`) is not a name. With the default English and
  French models, the share of person findings that are real names went from 0.67 to 0.76 on
  the labelled texts, with every name still found. A single configured language now gets this
  check too.
- Programming languages, frameworks and build tools (`Haskell`, `Kotlin`, `Erlang`, `Laravel`,
  `Ecto`, `cmake`) are no longer read as names. Those that are also first names (`Julia`,
  `Crystal`) still are. False alarms per 1,000 words of held-out developer text went from 14.4
  to 11.3 with the default models.
- Names that looked like code or titles are found again: a name with a common inner capital
  (`JoAnn`, `JaMarcus`, `LeeAnn`, `MaryKate`), a first name as a table column title
  (`| Week | Jean | Marie |`; usual column titles such as `Owner` or `Status` stay titles),
  and a name only inside a file name with underscores (`Jean_Dupont_CV.pdf`), which the
  language model now also reads with spaces.
- A single word right before one of pii-airlock's placeholders (`Mail <EMAIL_ADDRESS_…>`) is
  no longer a name: depending on the placeholder's number, the French model sometimes read
  `Mail` as a place, so scrubbing a scrubbed text was not always stable.
- Card and account numbers with dots between the digit groups (`4111.1111.1111.1111`) are now
  found.
- Claude Code's environment block no longer raises false alarms (`Is a git repository`,
  `Today's date`), nor does a word that opens a line and that the model itself does not read as
  a proper noun (`Billing service`), a table row read across its cells (`billing |
  payments-team`), or a word the model read together with a placeholder, so scrubbing a scrubbed
  text is stable. Technical tokens are checked on the model's whole finding, before and after
  the language check. New end-to-end tests run the real models through the gateway (Anthropic,
  OpenAI Chat and Responses, Gemini; plain and streamed) and the Claude Code hooks: no personal
  data leaves, technical tokens leave unchanged, replies are restored exactly, and a request with
  no personal data is forwarded byte for byte.
- `pii-airlock doctor`, `init`, `status` and `download-models` are easier to read: the verdict
  comes first, then one coloured line per item (`✓` ok, `✗` problem, `!` needs review,
  `·` information, dimmed when not found). `doctor` starts with the version and how it was
  installed, and groups its checks under Models and Hooks. `status` groups its lines under
  Hooks and Policy.
- Gateway: a command or a path inside OpenAI tool-call `arguments` is now checked as code, as
  it already was for Anthropic and Gemini tool calls, so fewer tool names and path parts are
  read as names there.

### Removed

- Python 3.10 is no longer supported: it reached its end of life in October 2026 and gets no
  security fixes. pii-airlock now needs Python 3.11 to 3.14; 0.9.2 stays installable on 3.10.
  On Ubuntu 22.04, whose system Python is 3.10, `uv tool install --python 3.13 pii-airlock`
  installs with a newer Python. The install commands for macOS and Windows now ask pipx for
  Python 3.14, since Homebrew and python.org default to 3.15, where spaCy cannot load a model
  yet. CI tests 3.11 to 3.14 on Linux, 3.14 on macOS, 3.11 and 3.14 on Windows, and runs the
  quality gates on 3.14.

### Security

- Gateway: tool-call arguments named `name`, `id`, `type`, `detail`, `format`, `language` (or
  any other protocol key) were forwarded without a check in Anthropic `tool_use` input and in
  Gemini function calls and function results, so `create_contact(name="Jean Dupont")` left
  the machine in clear. The same held for those keys in request `metadata`, prompt
  `variables`, a shell call's `env`, MCP `headers`, and for a JSON schema property with such
  a name. All of these are now scrubbed. Protocol fields themselves (the tool's own name,
  ids, the model) are unchanged.
- When the language model read a name and a code identifier as one finding ("Jean Dupont
  updated useState"), the whole finding was dropped and the name was sent in clear. The
  identifier is now cut out and the name kept. Found by the new property-based tests.
- A name the language model missed in a CSV row or in code was sent in clear when its own
  e-mail address stood next to it: `7,Emily Carter,emily.carter@example.com`,
  `User(name="Maria Rossi", email="maria.rossi@example.com")`,
  `"Luca Bianchi <luca.bianchi@example.com>"`. The words of the address (`maria.rossi`) now
  mark the same capitalized words nearby (`Maria Rossi`, `Rossi, Maria`) as a name, also when
  the hooks run without the language models. Team mailboxes (`support.team@`) are left alone.
- A generated secret under a longer key name was sent in clear: only exact keys such as
  `secret=` or `api_key=` were known, so `AWS_SECRET_ACCESS_KEY=…` or `stripeApiKey: "…"` were
  missed. A key that contains `secret`, `token`, `password`, `credential`, `api_key`,
  `access_key` or `private_key` now marks its value as a secret when the value looks generated
  (16 characters or more, mixing upper case, lower case and digits, or a long hex string).
  Readable values stay visible (`secretName: db-credentials`, `tokenizer: bert-base-cased`).

## [0.9.2] - 2026-11-21

### Added

- Built-in allow list: `pii-airlock`, `PII`, `Airlock`, `Presidio`, `spaCy`, `Anthropic` and
  `Claude Code` are never flagged. Your own `allow_list` is added to it. Bare `Claude` stays
  detectable (it is also a first name). `/pii-airlock:setup` no longer trips the prompt hook.

### Fixed

- An allowed term no longer gets flagged when the name model tags a wider span around it
  (`run pii-airlock`, `/pii-airlock`). The allowed part is cut out, and the rest is kept only if
  it still has a capitalized word. Emails and other pattern matches are never cut.

## [0.9.1] - 2026-11-21

Released to restore a GitHub Release page (0.9.0's was removed; 0.9.0 stays on PyPI).
Detection is unchanged since 0.9.0: see [0.9.0] for what is new and how to upgrade.

### Changed
- The Homebrew tap moved: `brew install matinfo-tech/tap/pii-airlock` (the old
  `matinfo/tap` name keeps working through GitHub's redirect).
- The publish job skips files PyPI already has, so re-creating a Release no longer
  fails.

## [0.9.0] - 2026-11-21

**Upgrading:** run `pii-airlock download-models` once. It fetches the new `_md` default
models into `~/.local/share/pii-airlock/models`, where later upgrades keep them; until
then, your installed models stand in. On Python 3.15, reinstall on 3.14 first:
`pipx reinstall --python python3.14 pii-airlock`. `pii-airlock doctor` checks both.

### Added
- Spanish IDs in any language: `ES_NIF` (DNI/NIF, `12345678Z`) and `ES_NIE` (`X1234567L`),
  validated by their mod-23 check letter.

### Changed
- Default models are now `en_core_web_md` and `fr_core_news_md` (about 40 MB each,
  instead of 400–570 MB for `_lg`). On the eval corpus `_md` catches every name `_lg`
  catches and hides fewer ordinary words; `_sm` leaves part of a name visible. An install that only has
  another size of a configured spaCy model keeps using it, so upgrading does not stop
  detection; `doctor` notes the stand-in and `download-models` fetches `_md`.
- **Upgrades and reinstalls no longer break the install.** `download-models` now stores
  spaCy models in `~/.local/share/pii-airlock/models` (`$XDG_DATA_HOME`), outside the
  Python environment, and pii-airlock loads them from there. pipx, uv or Homebrew
  rebuilding the environment keeps them, and no pip is needed: the `pipx inject <wheel>`
  step is gone. Models are kept per spaCy version; installed model packages still work.
- The gateway (httpx, starlette, uvicorn) and Word / PDF reading are now core
  dependencies: `pipx install pii-airlock` installs everything, and a reinstall can no
  longer drop them. The `proxy`, `docx`, `pdf` and `all` extras remain, empty, so old
  install commands keep working.
- `doctor` loads each model and runs it on a sentence, instead of only checking that it
  is importable, and notes models that only live inside the app's environment.
- URLs, commands and tool or schema definitions in a request are checked like code (the
  hook's name-shape filter, now `pii_airlock/codenoise.py`), so a URL or "Executes a bash
  command" is no longer tokenized as a person or place by small models.
- The eval code gate (`CODE` in `thresholds.json`, was `SHELL`) also scores
  `tests/eval/code_snippets.jsonl`.

### Fixed
- Far fewer words hidden for nothing when several languages are configured. Every
  model reads every text (mixed English/French stays covered), but a model reading
  another language's text tags ordinary phrases: the English model called "Merci
  d'envoyer le contrat à" an organization. Where the words around a finding are in
  another language, only its name-shaped parts are kept now. On the eval corpus, the
  share of non-PII words left readable goes from 0.60 to 0.84, with the same misses;
  the eval reports it (`words kept`) and gates it.
- spaCy 3.8 cannot load models on Python 3.15 (`OverflowError` in its tokenizer), and
  pipx picks the newest Python on a reinstall. `doctor` and the detection error now
  name it and the fix: `pipx reinstall --python python3.14 pii-airlock`.
- `127.0.0.1`, `0.0.0.0`, `::1`, link-local and multicast addresses, and version numbers
  (`Version 1.2.3.4`, `v10.0.0.1`) are no longer flagged as `IP_ADDRESS`: they identify
  no one, and `127.0.0.1` flagged most gateway and server code.
- `doctor` no longer reports a healthy pipx install as broken: a missing `pip` (normal
  under pipx) and missing gateway packages (needed only for `pii-airlock proxy`) are now
  `[info]` lines with the install command, and no longer set exit code 1.
- The tool hook's code filter (0.8.3, shell commands only) now covers all code-like input:
  `Grep` / `grep` / `glob` patterns, file paths, and what is read, written or edited in a
  source file (by extension: `.py`, `.ts`, `.vue`, `.go`, `Dockerfile`...). It also drops
  CamelCase identifiers (`UserService`), keywords (`None`, `True`) and the capital that
  opens a line or comment. Data and documents (`.json`, `.csv`, `.yaml`, `.sql`, `.md`,
  `.txt`) are still scanned as prose. On a new code corpus, clean snippets passing went
  from 21 of 66 to 62 of 66 with the four small models, with no PII missed. Reading a
  source file still often asks: product names in comments read as names.

### Security
- Images, audio and files inside a gateway request are no longer forwarded blindly. New
  setting `binary_parts` (default `scan`): PDF and Word attachments are text-checked and
  the request is refused if they hold personal data; images and audio are forwarded with
  a warning in the gateway log (no OCR); any other file (zip, spreadsheet, unknown) is
  refused. `block` refuses every binary part, `allow` restores the old behaviour. A
  document's verdict is cached by digest (types and counts only), since agents resend
  attachments on every turn.
- The gateway now cleans **every string in a request** except a short, tested list of
  protocol fields (model, role, type, ids, tool names, signatures, `authorization_token`).
  Before, it cleaned a list of known text fields, and a leak test planting a value in every
  field of real OpenAI, Anthropic and Gemini requests found 54 of 98 fields sent unchecked,
  among them OpenAI `prediction.content` (file content), Responses `prompt.variables`,
  `metadata`, `user`, tool and schema descriptions, Anthropic citations, Gemini
  `executableCode` and code output. That test (`tests/test_gateway_leaks.py`) now guards
  every provider.
- Text files sent inline as base64 (`text/*`, JSON, CSV, YAML, SQL) are decoded, cleaned
  and re-encoded.
- Disguised personal data is now found (`pii_airlock/obfuscation.py`): zero-width
  characters, Cyrillic/Greek look-alikes, fullwidth digits and letters, URL / HTML / JSON
  escapes, `[at]` `(dot)` and `at … dot …` e-mails, spaced-out letters, line breaks
  inside an e-mail, and base64 that decodes to PII. Detection runs on a cleaned view and
  the original disguised span is what gets tokenized. On a new corpus
  (`tests/eval/obfuscated.jsonl`), caught went from 19 of 32 to 32 of 32 with no new
  false alarm; the eval gate (`OBFUSCATED`) now requires all of them.

## [0.8.3] - 2026-11-21

### Fixed
- The tool hook no longer stops plain shell commands. Small spaCy models read `npm` as an
  organisation, `customer.txt` as a place and `git log --oneline` as a person, so
  `npm test` or `git commit -m "Fix login"` asked for confirmation (and was denied
  outright under `copilot -p`). In `Bash`, `bash` and `powershell` calls a model
  detection (person, place, organisation) now counts only when it is written like a
  name: whole capitalised words, not a path, flag, file name, tool name or the capital
  opening a sentence. Pattern detections (e-mail, phone, IBAN, card, ids, secrets) and
  `deny` terms are unaffected. On the new shell corpus, clean commands passing went from
  12 of 69 to 68 of 69 with the four small models, with no PII missed.

### Changed
- The eval harness scores shell commands too (`tests/eval/shell_commands.jsonl`) and
  gates on them: at least 95% of clean commands pass, every labelled value is caught.
- The Copilot hook is now validated against a live Copilot CLI session (1.0.114): the
  user-level hook file loads, the reply stops tool calls, and the real `bash`, `view`,
  `create`, `edit`, `grep` and `glob` payloads are scanned. The recorded payloads are
  test fixtures, and the Copilot page lists what was and was not checked live.
- `install-hook --target copilot --scope project` now says that Copilot CLI skips
  `.github/hooks/` until the folder is in `trustedFolders`.

## [0.8.2] - 2026-11-21

### Changed
- The README was rewritten around first-run usage (~120 lines instead of ~720). All
  reference material — gateway internals, hook settings, configuration, recognizers,
  tokens, troubleshooting — now lives only in the user guide at
  <https://pii-airlock.matinfo.tech/>, with deep links from the README.
- The user guide is reorganised into two tiers. "Start here" is one linear path (what is
  it → pick your setup → install → quick start per tool → check), and the detail moved
  into collapsed "Advanced" sections. New pages: a gateway quick start, Install advanced,
  The policy file and trust, Data handling (the single home for map/key/encryption
  content) and a Glossary. The landing page now forks by tool. No existing URL changed.
- `AGENTS.md` is now what the name means to coding agents: instructions for working on
  this repository. The per-tool integration guides it used to hold moved to the user
  guide (`use/gateway`, `use/copilot`).
- The repository moved to the `matinfo-tech` organisation:
  <https://github.com/matinfo-tech/pii-airlock>. The user guide is now at
  <https://pii-airlock.matinfo.tech/> and the Claude Code plugin is added with
  `/plugin marketplace add matinfo-tech/pii-airlock`. The package author is now Matinfo.

## [0.8.0] - 2026-11-06

### Added
- **Project home `.pii-airlock/`**, created by `pii-airlock init`: `config.yaml` (the project
  policy, committed), `.gitignore`, `maps/` (encrypted mappings, local) and `off` (paused).
  Like `.codegraph/`, it is also the switch: the hooks only act at or below a project home.
- `pii-airlock init` now does the whole setup in one step: project home, user-level hooks for
  Claude Code and Copilot (skipped when the plugin is enabled), detection models. The gateway
  is optional and only hinted at.
- `pii-airlock on` / `off` pause a project on this machine (policy and maps are kept);
  `pii-airlock status` shows state, hooks, daemon, policy and maps in one screen.
- `SessionStart` hook: Claude is told the project's PII rules in guarded projects.
- `scrub` keeps its mapping in `.pii-airlock/maps/` (outside a project:
  `~/.local/state/pii-airlock/maps/`), encrypted; `restore` finds it without `--map`.

### Changed
- **Breaking:** hooks are silent outside guarded projects; set `activation: always` in
  `~/.config/pii-airlock/config.yaml` for the old everywhere behaviour.
- **Breaking:** the policy moved to `.pii-airlock/config.yaml`. `.pii-airlock.yaml` and the
  `yaml pii-airlock` block in `.claude/skills/pii-airlock/SKILL.md` are no longer read; user
  rules go in `~/.config/pii-airlock/config.yaml` (`--scope user`).
- **Breaking:** `pii-airlock policy init` / `policy show` are gone: use `init` / `status`.
- The plugin launcher only blocks for a missing CLI inside guarded projects.

## [0.7.0] - 2026-11-01

### Added
- The hook daemon now runs on Windows too, so hooks take ~60 ms there instead of 0.5-3 s per call.
  It uses loopback TCP with a secret token (a file only the user can read); the client checks
  the daemon's proof of the token before sending any text, so a process on a stale port never
  sees a request. Unix sockets stay the transport elsewhere. `pii-airlock daemon status` shows
  which one is in use.

## [0.6.0] - 2026-10-31

### Added
- GitHub Copilot: `pii-airlock install-hook --target copilot` writes a `preToolUse` hook file
  for the Copilot CLI and cloud agent. The hook understands Copilot's payload (camelCase,
  `toolArgs` as JSON text), scans every tool argument and answers in Copilot's format.
  AGENTS.md documents VS Code custom-endpoint models through the gateway and what stays
  uncovered (default models, inline suggestions, prompts in the CLI).
- The `PreToolUse` reply now also carries top-level `permissionDecision` fields, which Copilot
  reads (Claude Code ignores them); the hook also scans every argument of MCP and lower-case
  (Copilot) tools, and accepts `tool_input` given as a JSON string.

## [0.5.0] - 2026-10-31

### Added
- Claude Code plugin: `/plugin marketplace add matinfo-tech/pii-airlock`, then
  `/plugin install pii-airlock@pii-airlock`. Registers the hooks, adds a `/pii-airlock:setup`
  skill, and fails closed (blocks) when the CLI is not installed. A test keeps the plugin's
  hooks and version in step with `install-hook` and `pyproject.toml`.
- `pii-airlock scrub --encrypt-map` writes the mapping file encrypted (same scheme as the
  gateway's file store); `restore --map` detects and opens it with the machine's key.
- German and Italian identifiers: `DE_TAX_ID` (Steuer-IdNr., checksum + keyword), `DE_TAX_NUMBER`,
  and `IT_VAT_CODE` (`IT` prefix or `P.IVA` keyword, Luhn). National phone formats for
  Germany and Italy (`030 12345678`, `0170 1234567`, `06 12345678`, `333 1234567`).

### Fixed
- Presidio's `IT_VAT_CODE` fired on any 11-digit run, such as a German phone number: replaced
  by the stricter built-in rule. Phone numbers inside another identifier (IBAN, card, tax ID)
  are no longer reported separately.

## [0.4.0] - 2026-10-31

### Security
- Project config is no longer blindly trusted. A cloned repo's `.pii-airlock.yaml` /
  `SKILL.md` could ship `hook_on_error: open`, `entity_actions: {PERSON: allow}`,
  `passthrough_paths` or `mapping_dir` and switch protections off. Until you trust the
  project (`pii-airlock trust`; your own `allow` / `deny` / `action` edits keep a trusted
  project trusted, a `git pull` that changes the files does not) only settings that
  tighten apply: deny-list terms, custom patterns, `block`/`redact` actions, `deny` /
  `block` / `closed` decisions. `policy show` lists what is ignored.
- DOCX: footnotes, endnotes and comments that python-docx keeps as raw bytes are scrubbed
  too, plus comment and tracked-change authors, field codes and hyperlink targets.
- Propagation no longer blanks common words: a value found alone ("Will", "Server")
  matches its exact spelling only; name parts still match in any case.
- Header-profiled CSV columns now obey `entity_actions` (block / redact / allow); they used
  to be tokenized and stored in the mapping regardless. Redacted persons no longer reach
  surrogate fakes (and so the saved mapping).
- Gateway and `scrub` (CSV/JSON/DOCX): a value detected in one message (or cell) is now
  scrubbed in every other one, *earlier* ones included. Before, "Jean Dupont" found
  only in the last message left a bare "dupont" in an earlier message in clear.
- Gateway: OpenAI **Responses API** (Codex CLI) requests were forwarded with PII in
  clear; `input`, `instructions`, function-call arguments and outputs are now scrubbed,
  and `output[]` / `response.*.delta` events restored.
- Gateway: tool traffic is scrubbed for all providers — Anthropic `tool_use` /
  `tool_result` / text `document`, OpenAI `tool_calls` and `tool` messages, Gemini
  `functionCall` / `functionResponse`. Tool-call arguments are restored (JSON-escaped).
- Gateway now **fails closed**: bodies sent to endpoints it cannot scrub (file uploads,
  audio, …) are refused with 403, and non-JSON bodies on scrubbed endpoints with 400.
  New `passthrough_paths` config opts specific paths out.
- Gateway also scrubs embeddings, moderations, Anthropic `count_tokens` / message
  batches, and Gemini `countTokens` / `embedContent`.
- Detection now runs for **every configured language** and merges results; pattern
  recognizers (email, phone, IBAN, credit card, …) are registered for every language,
  so a non-English first language no longer disables them.
- Hooks: `Read` now scans the file content, not just its path; `Grep`, `WebFetch`,
  `WebSearch`, `NotebookEdit` and MCP tools are checked too.
- Hooks: prompts with PII are **blocked by default** (`prompt_decision: block`) and the
  user is shown a scrubbed version. Previously the prompt was sent with only a note to
  the model.
- Hooks **fail closed** when detection can't run (`hook_on_error: closed`), instead of
  silently letting the input through.

### Added
- Per-entity policy `entity_actions: {ENTITY: tokenize|redact|allow|block}` and
  `pii-airlock action ENTITY ACTION [--scope user]`: `redact` writes an irreversible
  `[ENTITY]` that never enters a mapping; `allow` ignores the type; `block` refuses
  the request (gateway 403, `scrub` exit 1 with nothing written, hooks deny and block
  prompts regardless of `hook_decision` / `prompt_decision`) without echoing the value.
  Accumulates across user and project policy; `exclude_entities` is now shorthand
  for `allow`.
- `ner_backend: gliner`: one multilingual GLiNER model (`gliner_model`, default
  `urchade/gliner_multi_pii-v1`) instead of a spaCy model per language; extra
  `pii-airlock[gliner]`, model fetched by `download-models`, shown in `doctor`. Long
  texts scanned in overlapping windows; patterns keep emails/phones/IDs. On the eval
  corpus: PERSON precision 0.95 (spaCy sm 0.68), overall 0.98 (0.67), recall 1.00.
- Eval harness: `--backend gliner`.
- Surrogate mode (`token_style: surrogate`): realistic, stable fakes instead of tokens
  (`Jasper Iverson`, `jasper.iverson@example.com`, same-shape phones, Luhn-valid cards,
  checksum-valid IBANs, RFC 5737 IPs), restored in responses, streams (fakes split
  across chunks) and tool-call arguments. Name parts and email local parts share the
  full name's fakes. Fakes never collide with the input or each other; other
  entities keep tokens. Mapping files (v2) store the fakes.
- Stable tokens (default): `<PERSON_558644>` is an HMAC of the value with a local key
  (`~/.local/state/pii-airlock/token.key`, owner-only), so a value keeps one token
  across requests, files, processes, trimmed histories and subagents, and prompt
  caches keep hitting. `token_rotation: day|week|never` (default `day`: unlinkable
  across days). `token_style: sequential` restores `<PERSON_1>` numbering.
- Hook daemon: hooks no longer load the spaCy models on every tool call (0.5-3 s).
  The first call starts a background daemon (Unix socket, user-only, idle exit after
  `hook_daemon_idle_minutes`); later calls take ~60 ms. Project policy is reloaded per
  call, a daemon running older code steps aside, failures still fail closed.
  `pii-airlock daemon start|stop|status|run`, shown in `doctor`. `hook_daemon: off`
  disables it (no daemon on Windows).
- `hook_fallback: regex`: when no daemon answers, hooks can use patterns only
  (emails, phones, IBAN, cards, IPs, IDs, secrets, deny list) instead of loading
  models; names and places are not detected in that mode.
- Analysis cache: model findings are remembered per text (by digest, no copy of the
  text kept), so the conversation history chat clients resend on every turn is not
  analyzed again (~8x faster on a 20-turn chat). `analysis_cache_size`, 0 disables.
- Batched analysis: the gateway, `scrub` on CSV/JSON/DOCX and hook file scans run
  all their strings through spaCy as one batch (about 2x faster than one by one).
- Detection eval harness (`tests/eval`): labeled EN+FR corpus of fake PII, per-entity
  recall / precision / leak-free report (`python -m tests.eval.run_eval -v`) and a CI job
  that fails below `thresholds.json`.
- Built-in recognizers (regex + checksum, every language): French NIR, Swiss AHV/AVS,
  SIRET/SIREN, FR/CH national phone formats, and secrets (cloud/API keys, JWTs,
  private keys, URL and assignment passwords). `builtin_recognizers: false` disables.
- Per-project policy in `.claude/skills/pii-airlock/SKILL.md` (a Claude Code skill plus
  a `yaml pii-airlock` config block); user-level skill for personal rules.
- Policy keys `allow_list`, `deny_list`, `custom_patterns`, accumulated across layers.
- Commands `pii-airlock policy init|show`, `pii-airlock allow`, `pii-airlock deny`.
  Hook messages show the one-command fix for a false positive.
- Mapping files are encrypted at rest (AES-256-GCM, key derived from `token.key`) with the
  file mapping backend. `mapping_encryption: false` opts out; existing plain files still load.
  New dependency: `cryptography`.

### Changed
- Tokens default to the stable format (`<PERSON_558644>` instead of `<PERSON_1>`);
  set `token_style: sequential` for the old numbering.
- Other mentions of a detected value are scrubbed too, including parts of person
  names ("Dupont" after "Jean Dupont"), and values found earlier in the same
  request or file. NER often finds a name once and misses the rest.
- CSV: columns whose header marks personal data (`Nom`, `Prénom`, `email`,
  `Téléphone`, `IBAN`, `date of birth`, …, EN/FR/DE) are tokenized cell by cell,
  even when NER can't recognize a lone value; the header row is kept.
- Tokens are numbered in reading order (`<PERSON_1>` is the first person mentioned).
- Noisy entity types are skipped by default (`exclude_entities`: `DATE_TIME`, `URL`,
  `NRP`, `US_DRIVER_LICENSE`, `US_BANK_NUMBER`, `US_PASSPORT`,
  `IN_VEHICLE_REGISTRATION`): every web fetch, date or long number in a command used
  to trigger a hook prompt. List one in `entities` (or set `exclude_entities: []`)
  to keep it. New `score_thresholds` sets a minimum score per entity type.
- A weekly CI job (`eval-gliner.yml`, also manual) runs the eval with the GLiNER backend
  against `tests/eval/thresholds-gliner.json`, without the torch install on every push.
- The eval corpus covers German and Italian too (`de_core_news_sm`, `it_core_news_sm`).

### Fixed
- Hooks apply the policy of the project Claude Code reports (event `cwd`), not the
  hook process's directory; a malformed policy block fails closed instead of crashing
  the hook.
- Streaming restore keeps one buffer per choice / content block / tool call, and
  releases held-back text before the block or choice ends — no more synthetic chunk
  after `message_stop` / `[DONE]` and no missing `event:` line (Anthropic SDK errors).
- `install-hook` upgrades the tool matcher of an existing pii-airlock entry.
- International phone numbers (`+49 30 ...`, `+39 02 ...`) leaked in German and Italian
  text: Presidio scores a bare number 0.4 and only boosts it on English context words.
  A built-in rule now catches any `+CC` number.
- Digit groups inside an IBAN or card number are no longer also reported as a phone number.

## [0.2.3] - 2026-06-20

### Fixed
- Test-suite noise cleanup: proxy tests now suppress the Starlette TestClient
  import deprecation warning without breaking Ruff import-order checks.
- Pytest warning-filter misconfiguration was removed to avoid repeated
  `PytestConfigWarning` spam.

## [0.2.2] - 2026-06-20

### Fixed
- `download-models` in pip-less environments (common with `pipx`) now exits
  successfully when configured models are already installed, instead of always
  failing.

### Changed
- README and AGENTS docs now include user-first troubleshooting for common
  setup errors (`bad interpreter`, `No module named spacy`, missing proxy deps).

### Added
- Pluggable mapping stores (`memory` and `file`) with a shared factory, plus
  proxy wiring for configurable mapping backends (`mapping_backend`,
  `mapping_dir`) to support more scalable deployment patterns.
- New usability commands:
  - `pii-airlock init` for guided first-time gateway setup
  - `pii-airlock doctor` for one-command local health checks

## [0.2.1] - 2026-06-20

### Fixed
- **pipx compatibility:** added an explicit `click>=8.0` runtime dependency so
  `pii-airlock download-models` no longer fails in isolated installs with
  `ModuleNotFoundError: click`.
- **Model installer reliability:** `download-models` now detects pip-less
  interpreters (common with `pipx`) and prints exact `pipx inject` commands for
  each model wheel instead of running a no-op install path.
- **Model install verification:** after each `spacy download`, installation is
  now verified in a fresh interpreter. If verification fails, the command exits
  non-zero and prints direct wheel-install fallback commands.

## [0.2.0] - 2026-06-20

### Added
- **Universal gateway** (`pii-airlock proxy`): a local reverse proxy that scrubs
  PII out of outbound requests and restores it in responses (including SSE
  streams), for any provider. Base-URL shim — no TLS interception.
- **Payload adapters** (`pii_airlock/payload.py`): provider-agnostic core with
  OpenAI-compatible, Anthropic, and Gemini adapters. Adding a provider is one
  small adapter.
- `StreamRestorer` reassembles placeholder tokens split across stream chunks.
- `[proxy]` optional dependency group (httpx, starlette, uvicorn).
- `AGENTS.md` per-agent integration guide; SECURITY, CONTRIBUTING, CODE_OF_CONDUCT.

### Changed
- Detection is now serialized with a lock so the engine is safe to share across
  threads (used by the gateway).
- Mapping files are created `0600` atomically via `os.open` (no world-readable
  window on POSIX).
- README rewritten for accuracy: explicit guarantees & limitations; the false
  "no data ever leaves your machine" blanket claim was removed (the gateway
  forwards *scrubbed* traffic).
- CI now runs on Linux, macOS and Windows.

### Removed
- Unused `csv` extra (CSV/JSON handling uses the standard library).

## [0.1.0] - 2026-06-20

### Added
- Reversible CLI: `scrub`, `restore`, `detect`, `download-models`.
- Deterministic placeholder tokens (`<TYPE_N>`) with a reversible mapping store.
- Multilingual detection on Microsoft Presidio + spaCy (English + French defaults).
- Format handlers: plain text, CSV, JSON (stdlib), `.docx` and PDF (optional extras).
- Claude Code guardrail hooks: `PreToolUse` and `UserPromptSubmit`, plus
  `install-hook`.
- Config override chain: bundled defaults → user → project → CLI flags.

[Unreleased]: https://github.com/matinfo-tech/pii-airlock/compare/v1.2.1...HEAD
[1.2.1]: https://github.com/matinfo-tech/pii-airlock/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/matinfo-tech/pii-airlock/compare/v1.1.1...v1.2.0
[1.1.1]: https://github.com/matinfo-tech/pii-airlock/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/matinfo-tech/pii-airlock/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.10.0...v1.0.0
[0.10.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.9.2...v0.10.0
[0.9.2]: https://github.com/matinfo-tech/pii-airlock/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/matinfo-tech/pii-airlock/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.8.3...v0.9.0
[0.8.3]: https://github.com/matinfo-tech/pii-airlock/compare/v0.8.2...v0.8.3
[0.8.2]: https://github.com/matinfo-tech/pii-airlock/compare/v0.8.0...v0.8.2
[0.8.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.2.3...v0.4.0
[0.2.3]: https://github.com/matinfo-tech/pii-airlock/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/matinfo-tech/pii-airlock/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/matinfo-tech/pii-airlock/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/matinfo-tech/pii-airlock/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/matinfo-tech/pii-airlock/releases/tag/v0.1.0
