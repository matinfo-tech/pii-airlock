# What it detects

pii-airlock combines [Microsoft Presidio](https://microsoft.github.io/presidio/), a language model for names, and its own
checked recognizers. Use these type names with [`pii-airlock action`](/customize/actions).

## Common types

| Type | Examples |
|---|---|
| `PERSON` | Names, and a name written next to its own e-mail address (`Maria Rossi`, `maria.rossi@…`) |
| `EMAIL_ADDRESS` | `jean@acme.fr` |
| `PHONE_NUMBER` | `+33 6 12 34 56 78`, `079 123 45 67` |
| `CREDIT_CARD` | Card numbers |
| `IBAN_CODE` | Bank account numbers |
| `IP_ADDRESS` | `192.168.1.10` (not `127.0.0.1`, `0.0.0.0`, link-local or a version number such as `v1.2.3.4`) |
| `LOCATION` | Cities, addresses |
| `SECRET` | API keys, tokens, private keys, `Authorization` headers, passwords (`DB_PASSWORD=…`, `password: …`, in a URL), a generated value under a key such as `AWS_SECRET_ACCESS_KEY` |

## Extra recognizers that work in any language

These check the number's built-in check digit, so a random number does not trigger them.

| Type | What it is | How it is checked |
|---|---|---|
| `FR_NIR` | French social security number | mod-97 key (including Corsica 2A/2B) |
| `CH_AHV` | Swiss AHV/AVS number `756.xxxx.xxxx.xx` | EAN-13 check digit |
| `FR_SIRET`, `FR_SIREN` | French business IDs (sole traders count as people) | Luhn. SIREN needs a keyword. |
| `FR_VAT_CODE` | French VAT number `FR 40 303 265 045` | key = (12 + 3 × (SIREN mod 97)) mod 97 |
| `FR_PASSPORT` | French passport number `12AB34567` (needs `passeport` or `passport` before it) | format |
| `DE_TAX_ID` | German tax ID (needs a nearby keyword such as `Steuer-ID` or `IdNr`) | ISO 7064 MOD 11,10 |
| `DE_TAX_NUMBER` | German `Steuernummer`, for example `21/815/08150` (needs a keyword) | format |
| `IT_VAT_CODE` | Italian Partita IVA (with the `IT` prefix or a `P.IVA` keyword) | Luhn |
| `IT_FISCAL_CODE` | Italian codice fiscale `RSSMRA85T10A562S`, in any language (also when digits are replaced by letters) | month letter, day and check letter |
| `ES_NIF`, `ES_NIE` | Spanish DNI/NIF `12345678Z` and foreigner NIE `X1234567L` (with or without `.`/`-`) | mod-23 check letter |
| `UK_NHS` | UK NHS number `943 476 5919` (needs a keyword such as `NHS number` or `nhs_number`) | mod-11 check digit |
| `PHONE_NUMBER` | International `+CC …` in any language, plus FR, CH, DE and IT national formats such as `06 12 34 56 78`, `079 123 45 67`, `030 12345678`, `333 1234567` | format |
| `SECRET` | Keys and tokens for AWS, GitHub, GitLab, Slack (tokens and webhook URLs), OpenAI, Anthropic, Google, Stripe (keys and webhook secrets), npm, PyPI and Twilio; JWTs; private keys (PEM, OpenSSH, PGP); the value of an `Authorization` header (`Basic`, `Bearer`, `Token`) and a `Bearer` token anywhere; passwords in URLs, even with `@` or `/` in them. Under a key whose last word is `password`, `pass`, `pwd` or `secret` (`DB_PASSWORD=`, `password:`, `--db-password=`, `"password": "…"`), any value of 4+ characters, except code (`password: str`, `password=password`, a call, a variable) and masks (`****`). Under a key containing `token`, `credential`, `api_key`, `access_key`, `account_key` or `private_key`, a value that looks generated (16+ characters mixing upper case, lower case and digits, base64 or long hex) | format |

## Developer content

[Detection quality](/reference/detection-quality) gives the false-alarm rates on developer content, and what is
still missed.

Paths, links, identifiers, versions, hashes, flags and package names are never a name. When the language
model reads one as a person, a place or an organization (`bin` in `/usr/local/bin/tool`, `Traceback` in a
Python error, `useState`, `Run` at the start of a command), the finding is dropped. When a finding runs into
one (`Jean Dupont wrote /home/dev/deploy.sh`), only the words outside it are kept. What is left must still
look like a name: `npm`, `CI`, `Compiling`, or a programming language or framework (`Haskell`, `Kotlin`,
`Laravel`) do not. Languages that are also first names (`Julia`, `Crystal`) are still flagged. A single word
that is all of a Markdown heading (`## Fixed`) or of a table column title (`| Owner | Contact |`) is a title,
not a name; the table rows and a heading with more words (`## Call with Sarah`, `# Jean Dupont`) are still
checked. A person found as a column title that is not a usual one is kept: a roster names its columns after
people (`| Week | Jean | Marie |`). A name with an inner capital (`JoAnn`, `LaToya`, `McDonald`) is not code.

The capital letter that starts a line proves nothing either. A word that starts a line is not a name
unless the model reads it as one (`Billing service for the store`), nor are two function words
(`Is a git repository`, `Will you check`), nor a place or organization whose only capital is the line's
first letter (`Today's date`). `Will said hi` still is. A finding never runs across a table cell edge
or a pipe (`|`). A single word that the model read together with one of pii-airlock's own placeholders
(`Mail <EMAIL_ADDRESS_660841>`), or that stands right before one, is not a name, so scrubbing a scrubbed
text changes nothing.

Text in a language you have not installed is recognized from its common words: German, Spanish, Italian,
Portuguese and Dutch, and English or French when they are not configured. There, only what reads as a name is
kept (`Das Wetter ist schön` is not a name, `Petra Schneider` is). In German text, a single capitalized word
after an article or a possessive (`das Budget`, `Ihre Bestellung`) or right before the formal `Sie`
(`Rufen Sie`) is a noun or a verb, not a name.

This applies to every text: prompts, files, command output, gateway requests. E-mails, phones, IBANs, ids,
secrets, your `deny_list` and your `custom_patterns` are never affected. To report every model finding
again, set `code_aware: false`.

A name written in a file name with underscores is found on its own (`Jean_Dupont_CV.pdf`): the language
model also reads such file names with spaces in place of the underscores. A name found anywhere in a request is
also replaced where it is a path segment or part of a file name:
`/home/dupont/app` and `Jean_Dupont_CV.pdf` once "Jean Dupont" appears. Only a person's full name and its
parts are looked for there: a word found on its own (`Orion`, `Will`) is never replaced inside a path, an
identifier or a file name, and `max-width` stays as it is after "Max Keller". To leave paths and file names
as they are, set `path_usernames: keep`. A name written only inside a file name, with nothing else naming the
person, is not found.

A Git remote such as `git@github.com:acme/app.git` is not an e-mail address, and a browser version such
as `Chrome/131.0.0.0` is not an IP address. A variable reference such as `password: ${DB_PASSWORD}` or
`postgres://app:$DB_PASS@db` is not a secret; one with a default value (`${DB_PASSWORD:-…}`) still is.

## Disguised values

Every type above is also found when it is disguised: invisible (zero-width) characters, look-alike letters
from other alphabets, fullwidth digits, `%40` / `&#64;` / `\u0040` escapes, `[at]` `(dot)` and
`at … dot …` spellings, letters separated by spaces, card and account numbers with dots between the digit
groups (`4111.1111.1111.1111`), and base64 that decodes to personal data. The
disguised text as written is what gets replaced. Only text that contains such a disguise is analysed a
second time, so clean text costs nothing extra.

Accents written as separate marks (decomposed Unicode, as in macOS file names and some copy-paste) are read
as the letters they form, so `Hélène` is found either way. Only the name is replaced: the rest of the text
keeps its exact bytes.

## Ignored by default

These fire on almost every date, web link and id in logs, so they are off unless you ask:

`DATE_TIME`, `URL`, `NRP`, `US_DRIVER_LICENSE`, `US_BANK_NUMBER`, `US_PASSPORT`, `IN_VEHICLE_REGISTRATION`,
`UUID`

A UUID is a random id for a request, a record or a trace. If your UUIDs identify people (a customer id you
must not share), turn the type back on with `pii-airlock action UUID tokenize`.

An email or name inside a link is still caught by its own recognizer.

To turn one on, set `exclude_entities` to a list without it, or an `action` for that type.
To turn off all the extra recognizers: `builtin_recognizers: false`.
