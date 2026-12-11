# Detection quality

How often pii-airlock finds personal data, how often it flags something that is not, and how this is kept from
getting worse. All numbers come from test sets of fake data in the repository (`tests/eval/`). You can run them yourself.

## What is measured

| Test set | What is in it |
|---|---|
| Labeled texts (153 values) | Messages and documents in English, French, German, Italian and Spanish with names, places, e-mails, phones, IBANs, national ids and secrets |
| Developer content (160 texts) | What a coding agent sends: prompts with paths, command output, stack traces, logs, ids, manifests, configuration, Markdown, diffs. 125 hold no personal data, 35 hold a name or an e-mail next to technical text |
| Held-out developer content (80 texts) | The same kinds of text, written separately and never used to tune the rules. It shows how the rules do on text nobody tuned them for |
| Code-like inputs (135) | Shell commands, search patterns and code snippets |
| Disguised values (45) | Personal data hidden with invisible characters, look-alike letters, escapes, `[at]`, base64 |

For developer content, a text counts as **clean** when nothing in it would be replaced. A false alarm there stops the
agent, or puts a placeholder where it expects a path.

## Results with the default models

These numbers use English and French, `en_core_web_md` and `fr_core_news_md`. "Before" is version 0.9.2.

| | Before | Now |
|---|---|---|
| Developer texts with no false alarm | 49 of 125 | **122 of 125** |
| False alarms per 1,000 words of developer text | 60.8 | **1.6** |
| Technical tokens left untouched (paths, ids, versions...) | 334 of 438 | **437 of 438** |
| Held-out developer texts with no false alarm | 4 of 60 | **40 of 60** |
| False alarms per 1,000 words of held-out text | 85.6 | **11.3** |
| Code-like inputs with no false alarm | 77 of 135 | **132 of 135** |
| Disguised values found | 31 of 32 | **32 of 32** |
| Names found (recall) | 1.00 | **1.00** |
| Personal data values hidden in developer texts | 53 of 56 | **56 of 56** |
| Personal data values hidden in held-out developer texts | not measured | **55 of 55** |
| Share of person findings that are real names | 0.60 | **0.76** |
| Share of place findings that are real places | 0.34 | **0.72** |

Most of the gain comes from technical tokens: a path, link, identifier, version, hash or flag is never read as a name
any more (see [Developer content](/reference/detected-types#developer-content)). Programming languages and frameworks
(`Haskell`, `Kotlin`, `Laravel`) are not names either. Text in a language you have not installed is recognized from
its common words (German, Spanish, Italian, Portuguese and Dutch, as well as English and French), and only what
reads as a name is kept there: with the default English and French models, `Das Wetter ist schön` or
`Bitte prüfen Sie das Budget` is no longer flagged, while `Petra Schneider` in the same text still is.

The small models (`_sm`) flag more ordinary capitalized words such as `Dec`, `Manual` or `Owner`. With the small
models for English, French, German and Italian, 97 of the 125 developer texts are clean. This is one more reason to
keep the default `_md` models.

## What it still gets wrong

- **Capitalized words that are not names.** A third of the held-out texts still have a false alarm. Most are a
  single capitalized word the model reads as a name: an ordinary English word on its own (`Retry`, `Channel`,
  `Invalid`), a programming language that is also a first name (`Julia`, `Crystal`: kept on purpose), or a German
  noun in a short text where there is too little German to tell (`Fehler`). When it happens in your project, run
  [`pii-airlock allow "<term>"`](/customize/allow-and-deny), or [add the language](/customize/languages).
- **Names the model does not see.** A name in code (`User(name="Maria Rossi")`) can be missed by the language
  model. When the person's own e-mail address is next to it (`maria.rossi@…`), the name is found from the address.
  In a table pasted as text (CSV, TSV, Markdown) or a form with its label on a line of its own (`Nom :` then
  `Petit`), a column title such as `Nom`, `Prénom`, `last_name` or `Date of birth` types the values below it, and
  the titles themselves are not read as names. A column titled only `Name` or `Nom` counts when the table has
  another column of personal data (e-mail, phone, address): `| Name | Description |` also lists options and
  services. Elsewhere a name is still left to the model.
- **A name only inside a file name.** A name whose words are joined by underscores is found (`Jean_Dupont_CV.pdf`,
  `Offer_Maria_Rossi.docx`), sometimes with a word next to it (`Offer_Maria`). Written with hyphens, dots or in lower
  case (`jean.dupont.cv.pdf`), it is replaced only when the name also appears somewhere else in the request.
- **Names that look like titles or code.** A first name that is the only word of a Markdown heading (`## Sarah`) is
  read as a title; a first name as a table column title (`| Week | Jean | Marie |`) is found. A name with an unusual
  inner capital may be read as code; common ones (`JoAnn`, `LaToya`, `McDonald`, `MaryKate`) are found.

See [Safety and limits](/guide/safety) for what pii-airlock cannot promise in general.

## How it is kept from getting worse

Every pull request runs:

- **Two quality gates**: one on the small models in four languages, and one on the default models. The default-model
  floors sit just under the numbers above, so a change that adds false alarms or loses a name fails. A change that
  improves the numbers also raises the floors.
- **End-to-end tests with the real models**: requests in the Anthropic, OpenAI (Chat and Responses) and Gemini
  formats, plain and streamed, go through the gateway. No personal data may leave, technical text must leave
  unchanged, the reply must come back exactly, and a request with no personal data must be forwarded unchanged.
  The Claude Code hooks are tested the same way on commands, files and prompts.
- **Property-based tests**: generated paths, commands, identifiers, versions, hashes and links (150 cases per test on
  every run; 3,000 new random cases per test every week and before a rule change). Even when the model is made to call them names, they are
  never replaced, and a name next to them is still found.

To check your own setup, run `python -m tests.eval.run_eval -v` from a clone of the repository (see
[Contributing](https://github.com/matinfo-tech/pii-airlock/blob/main/CONTRIBUTING.md)).

## Report a false alarm or a miss

Open an issue with a **made-up** example that shows the problem, never real data. Give the text, what was replaced or
missed, and the output of `pii-airlock doctor`. Each report becomes a labeled case in the test sets, so the gates guard
against it from then on.
