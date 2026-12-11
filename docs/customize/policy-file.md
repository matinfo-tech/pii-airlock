# The policy file and trust

For when the two commands on [Tell it what is sensitive](/customize/allow-and-deny) are not enough:
your own patterns, how setting layers combine, and what happens with a policy someone else wrote.

## The project policy file

`pii-airlock init` creates `.pii-airlock/config.yaml`. It is a plain YAML file, committed with the
project, so your team shares it. `allow`, `deny` and `action` edit it; you can also edit it by hand:

```yaml
allow_list: [Acme SA]
deny_list:
  CODENAME: [Project Phoenix]
custom_patterns:
  - {entity: CONTRACT_ID, regex: 'CT-\d{6}'}
```

List terms match whole words, whatever the case, the accents and the separators: `Project Phoenix` also
matches `PROJECT PHOENIX`, `project_phoenix` or `Project-Phoenix`, and a term `Hélène Lefèvre` also matches
`Helene Lefevre`. A term is not found inside a longer word: `Rossi` does not match `Rossini`.

`custom_patterns` hides anything that matches a regular expression. The example hides contract numbers
like `CT-123456`, under the label `CONTRACT_ID`. A pattern is checked when the file is read: one that does not
compile is reported with its file and line. Each pattern gets 1 second per text; one of yours that cannot finish
stops the check (a text it could not check is not called clean), so keep patterns simple.

The file takes any setting from the [settings reference](/reference/settings), not just lists.

## Where settings live

pii-airlock combines several layers. Later ones win:

1. Built-in defaults
2. Your personal file `~/.config/pii-airlock/config.yaml`
3. The project policy `.pii-airlock/config.yaml`
4. Command-line options

Allow lists, deny lists and custom patterns **add up** across layers. Every other setting is replaced by the later layer.

## Trusting a project you downloaded

A project's settings can *loosen* protection, for example by allowing a name. So for a repository you did not
write, pii-airlock only applies the settings that **tighten** protection until you say otherwise.

After reading `.pii-airlock/config.yaml`, accept it:

```bash
pii-airlock trust
```

Do this again after a `git pull` that changes it. `pii-airlock status` tells you what is currently being ignored.
Until you trust the file, a setting in it that is wrong (a typo, a pattern that does not compile, a file that is
not YAML) is left out too, marked `(invalid)`, and the rest applies: a repository cannot stop your checks. Once you
trust it, a wrong setting is an error with its file and line, as in your own files. Your own rules in
`~/.config/pii-airlock/config.yaml` are always trusted.

What counts as "tightening": deny-list terms, custom patterns, an action that goes up from the one that applies
without the project (`allow`, then `tokenize`, `redact`, `block`), and the `deny`, `block` and `closed` decisions.
What counts as "loosening": `allow_list`, `hook_on_error: open`, `entity_actions: {PERSON: allow}`, or `redact` for a
type your own file blocks, and the like. A custom pattern from such a project that cannot finish on a text within
its second is skipped there, rather than stop your checks. A policy that `init` created, and your own `allow`, `deny` and
`action` edits, are trusted already. A teammate who clones the repo runs `pii-airlock init` too: the shared file then
applies, but only the tightening part, until they review it and run `pii-airlock trust`.
