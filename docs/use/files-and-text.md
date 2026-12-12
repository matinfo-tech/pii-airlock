# Clean a file or some text

Use this when you want to hide personal data by hand, for example before pasting into a website chat
that pii-airlock cannot sit in front of.

## The three-step routine

### 1. Hide

```bash
pii-airlock scrub notes.txt -o notes.clean.txt
```

- `notes.clean.txt` is safe to share. It contains placeholders.
- The **key to undo it** (the mapping) is kept, encrypted, in your project's `.pii-airlock/maps/`
  (outside a project: `~/.local/state/pii-airlock/maps/`). Git ignores it.

You can also pipe text in:

```bash
echo "Contact Jean Dupont at jean@acme.fr" | pii-airlock scrub
```

```text
Contact <PERSON_558644> at <EMAIL_ADDRESS_094087>
```

### 2. Use the clean text with your AI

Paste `notes.clean.txt` into the AI. It answers using the placeholders.

### 3. Restore

Save the answer to a file, say `answer.txt`, then:

```bash
pii-airlock restore answer.txt -o answer.final.txt
```

The placeholders are replaced by the real names and emails. `restore` looks in every mapping of the project. If two
of them give one placeholder different values (`<PERSON_1>` is reused from one file to the next with
`token_style: sequential`), it stops and names them; pass the right one with `--map`. A mapping it cannot decrypt is
skipped with a warning, and `restore` fails only if a placeholder is then left.

::: danger The mapping contains the real data
Never email, upload or commit a map file, and delete mappings when you have finished restoring.
Details on where maps live and how they are protected: [Data handling](/reference/data-handling).
:::

## Which files work?

The extension picks how a file is read (`--format` forces one):

| Extension | Read as | Notes |
|---|---|---|
| `.csv`, `.tsv` | Table | A column title (`Nom`, `email`) types the values below it. Comma, semicolon, tab or vertical bar: the file's own delimiter is used. |
| `.json` | JSON | Every string and key is checked. Whole numbers of 7 digits or more are checked with their key (`"phone": 33612345678`); one found to be personal becomes a placeholder string, and comes back from `restore` as a string. |
| `.docx` | Word | Changed paragraphs lose inline formatting such as a bold word in the middle. |
| `.pdf` | PDF | Text only. You get cleaned text, not a new PDF. |
| Any other (`.txt`, `.md`, `.log`…), or standard input | UTF-8 text | |

A cleaned CSV, JSON or text file is the original with only the personal values replaced. Its layout, quotes,
escapes, numbers and line endings are kept, so a diff shows only what was cleaned. `restore` gives the file back
exactly, with two exceptions in JSON: a value written with escapes (`Gen\u00e8ve`) comes back written plainly
(`Genève`), and a personal number comes back as a string.

Other binary files (Excel `.xlsx`, PowerPoint `.pptx`, pictures, old `.doc`) are not supported. `scrub` stops
with one line, such as `Cannot read book.xlsx: it is not UTF-8 text…`, writes nothing and exits with code 1. So
does a Word file, PDF or JSON file that is damaged, or another format renamed. Export a spreadsheet as CSV first.

In a Word file, every part is cleaned, not only the text you see: headers and footers, notes, comments, tracked
changes, charts, image alt text, link targets, custom XML and the document properties. Author, manager and company
fields are emptied, since a short name there is hard to detect.

Files inside a Word file are handled too:

- A Word file embedded in it is cleaned the same way, and so is HTML or text that Word merges into the body.
- The page preview picture is removed: it shows the first page as it was before cleaning.
- Pictures and files of other types (a spreadsheet, an old embedded object) cannot be read. They are left as they
  are, and `scrub` names them: `Not checked, left as they are: word/embeddings/Sheet1.xlsx`. Check them before
  you share the file.

A PDF gives the cleaned text of its pages. Its other texts are checked too, so a name found there is also replaced
in the pages, but they are not written out: the document properties (author, title), form field values,
comments, bookmarks and the text of attached files. The program that made the file, dates and font settings are
not treated as text.

What cannot be read is not in the output, and `scrub` names it:

- A page that shows something but has no text: a scan, text drawn as shapes, a font with no character map. Run
  OCR on the file first. If no page has text, `scrub` writes nothing and exits with code 1.
- A file attached to the PDF that is not text (a spreadsheet, another PDF): clean it on its own.
- Pictures on a page that has text are not read, nor is text drawn only in a stamp (a comment's own text is).

```bash
pii-airlock scrub report.csv -o report.clean.csv
pii-airlock scrub contract.docx -o contract.clean.docx
pii-airlock scrub scan.pdf > scan.clean.txt
```

## See what it would hide first

```bash
pii-airlock detect notes.txt
```

```text
PERSON           0.85  [9:20]  'Jean Dupont'
EMAIL_ADDRESS    1.00  [24:36]  'jean@acme.fr'
```

Nothing is changed. Each line is one value `scrub` would replace: findings that overlap (a first name and the full
name) are shown as one. The number is the confidence from 0 to 1.

`detect` exits with code 1 when it finds something and 0 when it finds nothing, so a script or a git hook can use
it. `--json` prints the same list as JSON (`entity`, `start`, `end`, `score`, `text`). It reads text; for a Word
file or a PDF, use `scrub`.

## Useful options

| Option | What it does |
|---|---|
| `--no-map` | One-way cleanup. You cannot restore afterwards. |
| `--encrypt-map` | Encrypts the map so it only opens on this computer. |
| `--lang fr,en` | Choose the languages to look for. |
| `--threshold 0.7` | Be pickier. Fewer false alarms, more risk of a miss. |
