# Check that it works

Four quick tests, from simplest to most complete, then one that runs every check at once. None of them needs an
AI account.

## 1. The built-in health check

```bash
pii-airlock doctor
```

On a healthy install the first line reads `Everything is ready.` Then come the version and how it was
installed, then the checks, grouped under **Models** and **Hooks**. A `✓` is fine, a `✗` marks a problem,
a `·` is information only.

```text
✨ Everything is ready.

  ✓ pii-airlock 1.0.0  (pipx, /Users/you/.local/pipx/venvs/pii-airlock)
  ✓ Python 3.13.13  (/Users/you/.local/pipx/venvs/pii-airlock/bin/python)
  · Settings: defaults (no /Users/you/.config/pii-airlock/config.yaml)
  · Key: none yet, made on first use (/Users/you/.local/state/pii-airlock/token.key)
  ✓ Fallback: inprocess
  ✓ Gateway: ready
  ✓ Mapping self-test

Models:  spaCy, /Users/you/.local/share/pii-airlock/models
  ✓ en_core_web_md
  ✓ fr_core_news_md

Hooks:
  ✓ Claude Code: hooks (user)
  · Not hooked: GitHub Copilot
  · Hook daemon: not running (starts on the next hook call)
```

| Line | Meaning if it shows `✗` (or `·`) |
|---|---|
| Gateway | The installation is incomplete. Run `pipx reinstall pii-airlock`. |
| Mapping self-test | An internal self-test failed. Reinstall and report a bug if it persists. |
| A model, `missing` | Name-spotting models are not installed. Run `pii-airlock download-models`. |
| A model, other reason | The model is there but spaCy cannot run it, usually on a Python that is too new. The line says what to run. |
| A model, `·` | Information only: a stand-in size is used, or the model lives inside pipx's environment, which a reinstall replaces. `pii-airlock download-models` fixes both. |
| Hooks | Information only. Which AI tools are guarded, and whether the speed-up helper for hooks is running. |

## 2. Hide and restore a sentence

Use obviously fake data.

```bash
echo "Contact John Smith at john@example.com" | pii-airlock scrub -o /tmp/scrubbed.txt
cat /tmp/scrubbed.txt
```

You should see placeholders instead of the name and email:

```text
Contact <PERSON_482913> at <EMAIL_ADDRESS_093117>
```

Your numbers will differ. Now put the originals back:

```bash
pii-airlock restore /tmp/scrubbed.txt
```

```text
Contact John Smith at john@example.com
```

::: tip Windows
Use a folder you own instead of `/tmp`, for example `$env:TEMP\scrubbed.txt`.
:::

## 3. Only look, change nothing

```bash
pii-airlock detect notes.txt
```

It lists what it found, with a confidence score, without altering the file. Handy to see what would be hidden.

## 4. Test the gateway

Start `pii-airlock proxy`, then point your AI client at it as described in
[Other AI apps and SDKs](/use/gateway). Send a message that includes a fake name and email. Your client should
still show them. Your provider's dashboard or logs should show placeholders such as `<EMAIL_ADDRESS_093117>`.

::: tip Where the mapping went
`scrub` kept the mapping (the real values, encrypted) in `.pii-airlock/maps/`; that is how `restore` found it.
See [Data handling](/reference/data-handling).
:::

## 5. Run every check at once

The smoke test runs the same checks on any computer, on fake data: files of each kind (text, Markdown, CSV, JSON,
Word, PDF), the hooks of Claude Code and GitHub Copilot, with and without the background helper, and the gateway
with a fake provider. It needs only Python and pii-airlock, and changes nothing in your setup: it works in a
temporary folder, with its own settings, and deletes it at the end.

::: code-group
```bash [macOS / Linux]
curl -fsSLO https://raw.githubusercontent.com/matinfo-tech/pii-airlock/main/scripts/smoke.py
python3 smoke.py
```
```powershell [Windows]
iwr https://raw.githubusercontent.com/matinfo-tech/pii-airlock/main/scripts/smoke.py -OutFile smoke.py
py smoke.py
```
:::

It prints one line per check, `PASS` or `FAIL` with the reason, and a summary such as `25 passed, 0 failed`. It
takes about a minute. If a check fails, [open an issue](https://github.com/matinfo-tech/pii-airlock/issues) with the
whole report: it holds only the fake data of the test.
