# Install

The recommended way is **pipx**, which gives pii-airlock its own private environment on any system.
Other methods (Homebrew, pip, the Claude Code plugin, development builds):
[Install, advanced](/reference/install-advanced).

## Install pipx

::: code-group
```bash [macOS]
brew install pipx
pipx ensurepath
```
```bash [Linux (Debian/Ubuntu)]
sudo apt install pipx
pipx ensurepath
```
```powershell [Windows]
py -m pip install --user pipx
py -m pipx ensurepath
```
:::

Close and reopen your terminal afterwards so the new command is found.

## Install pii-airlock

pii-airlock runs on Python 3.11 to 3.14.

::: code-group
```bash [macOS]
brew install python@3.14
pipx install --python python3.14 pii-airlock
```
```bash [Linux]
pipx install pii-airlock
```
```powershell [Windows]
pipx install --python 3.14 pii-airlock
```
:::

::: tip Already use uv?
One command on every system. uv downloads Python 3.14 if you do not have it:
`uv tool install --python 3.14 pii-airlock`. Keep `--python 3.14`: `uv python install` alone gives 3.15 (see below).
:::

Then set up your project with `pii-airlock init`. This installs everything: the command-line tools, the hooks, the
gateway, and Word and PDF support.

::: warning Why Python 3.14 on macOS and Windows
Homebrew's default Python, and the newest one on python.org, is now 3.15. spaCy, which pii-airlock uses to spot
names, cannot load a model on Python 3.15 yet, so the commands above ask for 3.14. On Linux the system Python
(3.12 on Ubuntu 24.04, 3.13 on Debian 13) works as is. If you installed on 3.15, `pii-airlock init` and
`pii-airlock doctor` say the models cannot load and give the command that reinstalls on 3.14 with the tool you
used, such as `pipx reinstall --python python3.14 pii-airlock` or
`uv tool install --reinstall --python 3.14 pii-airlock`. Your downloaded models are kept.
:::

::: tip Intel Mac
Apple Silicon Macs need nothing more. On an Intel Mac, install a compiler first:
`xcode-select --install`, then `brew install openssl@3 rust`. pii-airlock encrypts its mappings with
`cryptography`, which no longer ships ready-made files for Intel Macs, so pip builds it on your machine
(a few minutes, once). See [Troubleshooting](/guide/troubleshooting#the-install-fails-on-an-intel-mac).
:::

## Download the language models

pii-airlock needs language models to recognise names. They are not bundled.
`pii-airlock init` downloads them for you; to do it separately:

```bash
pii-airlock download-models
```

Run it once. English and French are the defaults. To add other languages, see
[Add a language](/customize/languages).

The models are stored in `~/.local/share/pii-airlock/models`, outside pipx's environment, so
upgrading or reinstalling pii-airlock keeps them. When an upgrade brings a spaCy version that needs
newer models, `pii-airlock doctor` says so and `download-models` fetches them.

## Optional: GLiNER

One model for many languages instead of one spaCy model per language. It is large (it pulls PyTorch):

```bash
pipx inject pii-airlock 'pii-airlock[gliner]'
```

It is the only optional extra. Word, PDF and the gateway are part of every install: `[docx]`, `[pdf]`,
`[proxy]` and `[all]` still exist so older install commands keep working, but they add nothing.

## Update and uninstall

```bash
pii-airlock update              # new version? it runs the right upgrade for you
pii-airlock uninstall           # removes the hooks, then shows the last command
```

`update` recognises how pii-airlock was installed (pipx, Homebrew, uv or pip), shows the installed
and latest versions, and asks before running `pipx upgrade pii-airlock` (or `brew upgrade`,
`uv tool upgrade`, `pip install --upgrade`). `--check` only looks. It contacts pypi.org for the
version number and nothing else. On Windows it shows the command for you to run.

`uninstall` lists what it will remove and asks first: the Claude Code and Copilot hooks it
installed for your user, and the hook daemon. Your models, key, mappings and settings stay, so a
reinstall picks up where you left off. To delete them too:

```bash
pii-airlock uninstall --purge
```

::: warning The key opens your mappings
`--purge` deletes the key in `~/.local/state/pii-airlock`. Mappings saved in your projects can no
longer be restored afterwards.
:::

It ends with the command that removes the program itself, for example `pipx uninstall pii-airlock`.
If you use the Claude Code plugin, remove it first with `/plugin uninstall pii-airlock@pii-airlock`.
Each project's `.pii-airlock/` folder is left alone: delete it in the repository if you want.

## Next step

[Quick start](/guide/quick-start), or [check that it works](/guide/check-it-works).
