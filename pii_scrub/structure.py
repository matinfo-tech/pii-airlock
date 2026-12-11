"""Technical tokens in any text, and what a language model's finding keeps around them.

NER models read developer content badly: in `/user/x/bin/tool` they find an organisation
`/user`, in `Run /usr/bin/tool --help` a person `Run`, in a stack trace a place
`Traceback`. Paths, URLs, identifiers, versions, hashes and flags are never a name, so a
person, place or organisation found by the model inside one is dropped, and one that
runs into one keeps only the words outside it. The words left must then still be shaped
like a name. Only model findings are refined: patterns (e-mail, phone, IBAN, ids,
secrets), deny-list terms and custom patterns never are.

Pure functions, no engine import: used by the engine on every text, and by codenoise.
"""

from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from functools import cache
from itertools import accumulate

from . import langguess
from .mapping import ANY_TOKEN_RE

#: Entity types only the language model finds.
NER_TYPES = frozenset({"PERSON", "LOCATION", "ORGANIZATION", "NRP"})

# A word of a name: letters, inner apostrophes and hyphens ("O'Neil", "Jean-Pierre").
NAME_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*\.?")
_LETTERS = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*")

# Words that name a tool, a format, a keyword or a part of a project, never a person.
# Capitalised, they still fill commands, logs, commit messages and code.
TECH_WORDS = frozenset("""
    api aws azure bash build bun cargo ci cli css docker dockerfile eslint git github gitlab
    go gradle homebrew html http https java javascript jest json kubernetes linux macos make
    makefile markdown maven mysql nginx node npm pnpm postgres prettier pytest python react
    readme redis ruby ruff rust shell sql svelte terraform typescript ubuntu vite vue
    webpack windows yaml yarn zsh
    kotlin scala clojure haskell erlang elixir ocaml fsharp csharp cpp fortran cobol perl php
    lua dart zig nim nix nixos nixpkgs gleam elm purescript rescript coffeescript haxe tcl lisp
    racket prolog groovy solidity matlab wasm webassembly mojo swift swiftui objc
    rails laravel symfony hibernate nestjs remix gatsby astro sveltekit redux rxjs ecto
    liveview flutter xamarin ionic electron tauri qt gtk numpy pandas scipy matplotlib pytorch
    tensorflow keras jupyter sklearn junit mockito xunit nunit rspec rubocop bundler composer
    phpunit sbt leiningen rebar opam cabal hackage hex dotnet aspnet blazor actix axum
    bazel cmake ninja meson gcc clang llvm msvc rustc rustup gdb lldb valgrind
    none null nil true false self this super props state string number boolean object array
    error exception class function return import export default const let var async await
    def lambda type interface enum struct impl fn void int float bool dict list tuple str
    bytes any path config settings button input form app main index utils service model
    view component test tests todo fixme
    darwin unix posix wsl ios android xcode vscode vim nvim neovim emacs tmux powershell
    cpython pypy jvm deno nodejs uv pip pipx conda poetry brew apt ripgrep grep sed awk curl
    wget ssh sudo systemd systemctl kubectl helm minikube ansible vagrant postgresql sqlite
    mongodb mariadb elasticsearch kibana grafana prometheus sentry jenkins circleci vercel
    netlify heroku cloudflare nextjs nuxt angular jquery lodash axios prisma sqlalchemy
    alembic celery rabbitmq kafka graphql grpc protobuf openapi swagger oauth jwt tls ssl
    dns tcp udp cpu gpu ram ssd utc gmt mit gpl bsd changelog license fastapi django flask
    pydantic presidio spacy tokio serde vitest playwright cypress babel rollup esbuild
    tailwind tailwindcss webkit safari chrome chromium firefox mozilla gecko khtml macintosh
    traceback stack stacktrace server client port ports flag flags host hostname localhost
    sdk gui tui stdin stdout stderr eof nan undefined infinity warning warn info debug trace
    fatal panic assert ok fail failed failure passed skipped pending running stopped exited
    healthy unhealthy terminated ready status restarts age image container command created
    filesystem size used avail mounted total pid tty stat started time mem rss vsz platform
    rootdir collected plugin plugins version versions package packages dependencies module
    modules release deploy staging production prod dev master origin head upstream branch
    commit merge rebase stash diff patch fork clone checkout wip fixup feat fix chore docs
    refactor perf revert bump compiling compiled finished updating pulled local
    bin dir src lib tmp usr var opt etc dist assets public vendor node_modules
    php os id ids span uuid sha hash url uri
    run add rename replace remove delete create update install uninstall read reads write
    writes performs executes copy recent normal maintained declined approved demande
    iban siret siren tva avs nir ssn chf eur usd gbp
""".split())

# A word joined to a capitalised one inside a name ("McDonald", "LeBlanc", "DiCaprio").
# A name with an inner capital starts with one of these ("McDonald", "LaToya", "JoAnn",
# "MaryKate"). The rest of the word is checked again: "JavaScript" is still code.
_NAME_PREFIXES = ("Mc", "Mac", "De", "Di", "Da", "Du", "La", "Le", "Van", "Von", "O'", "D'",
                  "Jo", "Ja", "Ka", "Ke", "Na", "Ra", "Sha", "Ta", "Ty", "Mary", "Lee", "Anna",
                  "Ann", "Rose")
_LONGEST_PREFIX_FIRST = sorted(_NAME_PREFIXES, key=len, reverse=True)  # "Lee" before "Le"
# What may precede the first word of a line: indentation, comment and list markers, quotes.
LINE_OPENERS = " \t#*-+>/|:;.!?\"'`"


def unix_lines(text: str) -> str:
    """`text` with "\\n" line ends and the same length, so every offset still holds:
    "\\r\\n" (Windows) becomes " \\n", a lone "\\r" (old Mac) "\\n"."""
    return text.replace("\r\n", " \n").replace("\r", "\n")


def is_identifier(word: str) -> bool:
    """CamelCase like `UserService` or `setCount`, which a name is not ("McDonald" is)."""
    for prefix in _LONGEST_PREFIX_FIRST:
        if word.startswith(prefix) and len(word) > len(prefix):
            word = word[len(prefix):]
            break
    return (any(a.islower() and b.isupper() for a, b in zip(word, word[1:], strict=False))
            or _ACRONYM_PREFIX.match(word) is not None)


# "ESNext", "XMLHttpRequest", "IOError": an acronym glued to a word.
_ACRONYM_PREFIX = re.compile(r"[A-Z]{2,}[a-z]")


# --- technical spans ---------------------------------------------------------

_PATH_CHARS = r"[^\s\"'`<>|;,()\[\]{}]"
# Every pattern starts where its token starts (a lookbehind on its own characters), so
# none rescans a long run from each position inside it: linear time on any input.
# Cut a finding that runs into one: these are never part of a name.
_STRONG = [re.compile(p) for p in (
    r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]*://[^\s?#\"'`<>()\[\]{}]*",  # URL to its query
    r"(?<![\w-])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
    r"\b(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,}\b",             # hex hash, git sha
    r"(?<![\w.])v?\d+(?:\.\d+)+(?:[-+][0-9A-Za-z.]+)*\b",             # version, dotted number
    r"(?<![\w/\\.~])(?:~|\.{1,2})?/{1,2}[\w.@%+~*-]" + _PATH_CHARS + r"*",  # /abs ~/x ./x
    r"\b[A-Za-z]:\\" + _PATH_CHARS + r"*",                            # C:\Windows
    r"(?<![\w.-])[\w-]+(?:\.[\w-]+)*\.[a-z][a-z0-9]{0,9}\b",          # file.ext, Math.max
    r"(?<![\w>-])\w+(?:->\w+)+",                                      # PHP $obj->method
    r"(?<![\w.])\w+(?:\.\w+){2,}\b",                                  # a.b.c chains
    r"(?<![\w:])\w+(?:::\w+)+",                                       # Rust and C++ paths
    r"\b\w*[A-Za-z0-9]_[A-Za-z0-9]\w*",                               # snake_case
    r"(?<![\w-])--?[a-z][\w-]*",                                      # --flag, -rw-r--r--
    r"(?<![\w.-])\w[\w.-]*(?==)",                                     # KEY= (not the value)
    r"(?<![\w.-])\w[\w.-]*(?=:\w)",                                   # node:internal
    r"(?<![\w.-])[\w.-]+(?:\[[\w,]+\])?(?:[<>=!~]=|[<>]|@\^?)[\w.*^~<>=,!-]+",  # pyyaml>=6
    r"(?<![\w.])\.[\w-]+/?",                                          # .env, .venv/
    r"(?<![\w*])\*{1,2}(?:\.[\w*]+|/[\w*./]*)?",                      # *.log, **/x
    r"\b[a-z_]\w*\([^()\s]*\)",                                       # render(user)
    r"\[[a-z0-9_.-]+\]",                                              # [logging], [1.4.2]
)]
# Drop a finding that lies wholly inside one; a finding running past keeps its words.
_WEAK = [re.compile(p) for p in (
    r"(?<![\w-])[a-z0-9]+(?:-[a-z0-9]+)+\b",                          # max-width
    r"\b\w+(?=\()",                                                   # call(
    r"(?<![\w-])[A-Z][a-z]+(?:-[a-z]+)+\b",                           # Fast-forward
    r"\b(?=\w*\d)(?=\w*[A-Za-z])\w+\b",                               # letters and digits
)]
_RELATIVE_PATH = re.compile(r"(?<![\w/@.-])[\w.@-]+(?:/[\w.@-]+)+/?")
_WORDLIKE = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:\.[A-Za-z][A-Za-z0-9]*)*\b")


def _technical_path(path: str) -> bool:
    """A relative path, unlike "Paris/Lyon" or "Documents/Jean": three segments or more,
    a file extension, or nothing capitalised."""
    parts = [p for p in path.split("/") if p]
    return (len(parts) >= 3 or "." in parts[-1].lstrip(".")
            or not any(p[:1].isupper() for p in parts))


class TechnicalSpans(tuple):
    """(start, end, strong) spans sorted by start, with lookups that do not scan them all.

    A long text has thousands of spans and of model findings: checking each finding
    against every span grows with the square of the text.
    """

    def __new__(cls, spans) -> TechnicalSpans:
        return super().__new__(cls, sorted(spans))

    def __init__(self, spans) -> None:
        self._starts = [s for s, _, _ in self]
        # _reach[i]: the furthest end among the first i + 1 spans.
        self._reach = list(accumulate((e for _, e, _ in self), max))
        self._longest = max((e - s for s, e, _ in self), default=0)

    def covers(self, start: int, end: int) -> bool:
        """True if one span holds all of text[start:end]."""
        i = bisect_right(self._starts, start)
        return i > 0 and self._reach[i - 1] >= end

    def overlapping(self, start: int, end: int) -> list[tuple[int, int, bool]]:
        """The spans that share at least one character with text[start:end]."""
        first = bisect_right(self._starts, start - self._longest)
        last = bisect_left(self._starts, end)
        return [span for span in self[first:last] if span[1] > start]


def technical_spans(text: str) -> TechnicalSpans:
    """(start, end, strong) of every technical token in `text`, sorted by start."""
    spans = [(m.start(), m.end(), True) for m in ANY_TOKEN_RE.finditer(text)]
    for rx in _STRONG:
        spans += [(m.start(), m.end(), True) for m in rx.finditer(text) if m.end() > m.start()]
    spans += [(m.start(), m.end(), True) for m in _RELATIVE_PATH.finditer(text)
              if _technical_path(m.group())]
    for rx in _WEAK:
        spans += [(m.start(), m.end(), False) for m in rx.finditer(text)]
    # CamelCase, with the dotted chain it ends ("System.InvalidOperationException"). Code
    # identifiers ("useState") and chains cut a finding, so "Jean Dupont updated useState"
    # keeps the name; a brand ("GitHub Actions") is part of the phrase around it.
    for m in _WORDLIKE.finditer(text):
        token = m.group()
        if any(map(is_identifier, token.split("."))):
            spans.append((m.start(), m.end(), token[0].islower() or "." in token))
    return TechnicalSpans(spans)


# --- names inside file names -------------------------------------------------
# "Jean_Dupont_CV.pdf", "Offer_Maria_Rossi_2026.docx": the model cannot read a name whose
# words are joined by underscores. Spaces in their place keep every offset, so the model
# reads this view and its findings point at the same characters in the original.

_UNDERSCORED = re.compile(r"(?<![\w.-])[^\W_]+(?:_[^\W_]+)+(?:\.[A-Za-z0-9]{1,5})?(?![\w-])")
_CAPITALIZED = re.compile(r"[A-ZÀ-Þ][a-zß-ÿ]+")
_NAME_RUN = re.compile(r"[A-ZÀ-Þ][a-zß-ÿ]+(?: [A-ZÀ-Þ][a-zß-ÿ]+)+")


def underscored_view(text: str) -> tuple[str, list[tuple[int, int]]]:
    """`text` with spaces for the underscores of tokens that may hold a name (two
    capitalized parts in a row), and where those tokens are. ("", []) when there are none."""
    tokens = []
    for m in _UNDERSCORED.finditer(text):
        parts = m.group().rsplit(".", 1)[0].split("_")
        if any(_CAPITALIZED.fullmatch(a) and _CAPITALIZED.fullmatch(b)
               for a, b in zip(parts, parts[1:], strict=False)):
            tokens.append(m.span())
    if not tokens:
        return "", []
    chars = list(text)
    for start, end in tokens:
        for i in range(start, end):
            if chars[i] == "_":
                chars[i] = " "
    return "".join(chars), tokens


def token_lines(text: str, tokens: list[tuple[int, int]]
                ) -> list[tuple[int, int, list[tuple[int, int]]]]:
    """(start, end, tokens) of each line holding some of `tokens` (in text order).

    The model reads these lines only, not the whole text a second time."""
    out: list[tuple[int, int, list[tuple[int, int]]]] = []
    for token in tokens:
        start = text.rfind("\n", 0, token[0]) + 1
        end = text.find("\n", token[1])
        end = len(text) if end < 0 else end
        if out and out[-1][0] == start:
            out[-1][2].append(token)
        else:
            out.append((start, end, [token]))
    return out


def names_in_view(view: str, start: int, end: int,
                  tokens: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The full names (two capitalized words or more, none technical) of a model's
    PERSON finding at view[start:end] that lie inside one of `tokens`."""
    out = []
    for a, b in tokens:
        lo, hi = max(start, a), min(end, b)
        for m in _NAME_RUN.finditer(view, lo, hi):
            if not any(w.casefold() in TECH_WORDS for w in m.group().split()):
                out.append(m.span())
    return out


# --- widening a name the model cut short ---------------------------------------
# The model can stop at a letter it rarely saw ("Ms Ayşe" of "Ms Ayşe Yılmaz") or start
# one word late ("Yilmaz" of "Frau Ayse Yilmaz"). The placeholder then sits next to the
# rest of the name, in clear.

_MAX_WIDEN = 3  # words added on each side, at most
# A word right after a space or tab, possibly with a possessive "'s", not glued to more.
_WORD_AFTER = re.compile(r"[ \t]+([^\W\d_]+(?:['’-][^\W\d_]+)*?)(?:['’]s)?(?![\w@/\\'’-])")
# A word right before a space or tab, not glued to what precedes it.
_WORD_BEFORE = re.compile(r"(?<![\w@/\\.'’-])([^\W\d_]+(?:['’-][^\W\d_]+)*)[ \t]+\Z")
_WORD_PARTS = re.compile(r"['’-]")
# What ends a sentence or opens a line item: the capital of the next word proves nothing.
# Unlike `langguess`, an opening quote or bracket does not count: `client="David Miller"`.
_BREAKS = ".!?:;\n•*#>|-"


@cache
def _common_words() -> frozenset[str]:
    """Technical words and the function words of every common language, lowercase."""
    return TECH_WORDS.union(*map(langguess.stop_words, langguess.VOTERS))


def _name_shaped(word: str, caps: bool) -> bool:
    """Capitalized like a name: "Yılmaz", "Nin-Garcia", "O'Brien"; "YILMAZ" in capitals."""
    if caps:
        return len(word) > 1 and word.isupper()
    return all(p[:1].isupper() and not any(c.isupper() for c in p[1:])
               for p in _WORD_PARTS.split(word))


def _after_break(text: str, pos: int) -> bool:
    i = pos - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i < 0 or text[i] in _BREAKS


def _word_beside(text: str, start: int, end: int, spans: TechnicalSpans,
                 right: bool) -> tuple[int, int] | None:
    """The word next to text[start:end] on one side, unless it is part of a technical token."""
    if right:
        m = _WORD_AFTER.match(text, end)
    else:
        m = _WORD_BEFORE.search(text, max(start - 80, 0), start)
    if m is None or spans.overlapping(*m.span(1)):
        return None
    return m.span(1)


def _name_word(text: str, span: tuple[int, int], caps: bool, right: bool) -> bool:
    word = text[span[0]:span[1]]
    return (_name_shaped(word, caps) and word.casefold() not in _common_words()
            and (right or not _after_break(text, span[0])))


def _name_beside(text: str, start: int, end: int, caps: bool, spans: TechnicalSpans,
                 right: bool) -> tuple[int, int] | None:
    """The name word next to text[start:end] on one side, with a particle ("van", "de")
    in between if there is one. On the left, a word that opens a sentence is no evidence:
    every sentence starts with a capital."""
    word = _word_beside(text, start, end, spans, right)
    if word is None:
        return None
    if text[word[0]:word[1]] in langguess.PARTICLES:
        beyond = _word_beside(text, *word, spans, right)
        if beyond is None or not _name_word(text, beyond, caps, right):
            return None
        return (word[0], beyond[1]) if right else (beyond[0], word[1])
    return word if _name_word(text, word, caps, right) else None


def widen_name(text: str, start: int, end: int,
               spans: TechnicalSpans | None = None) -> tuple[int, int]:
    """text[start:end], a PERSON finding, with the name words right next to it.

    Only words on the same line, separated by spaces, shaped like a name and neither a
    function word of a common language nor a technical one.
    """
    if spans is None:
        spans = technical_spans(text)
    words = _LETTERS.findall(text, start, end)
    if not words:
        return start, end
    for right in (True, False):
        edge = words[-1] if right else words[0]
        caps = len(edge) > 1 and edge.isupper()
        for _ in range(_MAX_WIDEN):
            found = _name_beside(text, start, end, caps, spans, right)
            if found is None:
                break
            start, end = (start, found[1]) if right else (found[0], end)
    return start, end


# --- refining a model finding ------------------------------------------------


def _line_start(text: str, start: int) -> bool:
    return not text[text.rfind("\n", 0, start) + 1:start].strip(LINE_OPENERS)


def _pieces(text: str, start: int, end: int,
            cuts: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The parts of text[start:end] outside `cuts`, one per line, trimmed to words."""
    out, pos = [], start
    for s, e in sorted(cuts) + [(end, end)]:
        if s > pos:
            for m in re.finditer(r"[^\n]+", text[pos:min(s, end)]):
                words = list(NAME_WORD.finditer(text, pos + m.start(), pos + m.end()))
                if words:
                    out.append((words[0].start(), words[-1].end()))
        pos = max(pos, e)
        if pos >= end:
            break
    return out


_HEADING = re.compile(r" {0,3}#{1,6}[ \t]")
_TABLE_RULE_CHARS = frozenset("|-: \t")


def _whole_title(text: str, start: int, end: int) -> bool:
    """Whether text[start:end] is all of a Markdown heading or of a table header cell.

    Both name a section or a column ("## Fixed", "| Owner | Contact |"). Table rows
    below the header, and a heading with more words ("## Call with Sarah"), are prose.
    """
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end < 0 else line_end
    heading = _HEADING.match(text, line_start, line_end)
    if heading:
        title = text[heading.end():line_end]
    else:
        rule_end = text.find("\n", line_end + 1)
        rule = text[line_end + 1:] if rule_end < 0 else text[line_end + 1:rule_end]
        if line_end == len(text) or "---" not in rule or not set(rule) <= _TABLE_RULE_CHARS:
            return False
        left = text.rfind("|", line_start, start)
        right = text.find("|", end, line_end)
        title = text[left + 1 if left >= 0 else line_start:right if right >= 0 else line_end]
    return _LETTERS.findall(title) == _LETTERS.findall(text, start, end)


# Words that title a table's column, which small models also read as people.
COLUMN_TITLES = frozenset("""
    area owner owners status name names team role type kind priority date due deadline
    description notes note summary title id version value key total amount price cost
    comment comments result results action actions item items task tasks category region
    country city email phone address source target input output details link url assignee
    assignees reviewer reviewers author authors contact contacts maintainer maintainers
    state stage phase week month year day quarter sprint milestone ticket issue component
    module service feature features environment default required example option options
    parameter argument command purpose label tag tags size count score level step steps
    progress estimate effort impact risk scope goal goals lead manager members
    search billing support docs documentation schedule start end time location
""".split())


def _table_line(text: str, start: int) -> bool:
    line_start = text.rfind("\n", 0, start) + 1
    return text[line_start:start].lstrip().startswith("|")


_NEXT_WORD = re.compile(r" ([a-z]+)\b")
_NEXT_PLACEHOLDER = re.compile(r"[ \t]*" + ANY_TOKEN_RE.pattern)
_PIPE = re.compile(r"\|")  # a table cell's edge, a shell pipe: never inside a name


def _opens_a_sentence(text: str, start: int, end: int, words: list[str]) -> bool:
    """An English function word opening a line, before another one or a placeholder:
    "Is a git repository", "Will you check", "Since <PERSON_1> changed". "Will said hi",
    "Will: can you" and "Will, please" keep the name."""
    if len(words) != 1 or not words[0][0].isupper() or not _line_start(text, start):
        return False
    function_words = langguess.stop_words("en")
    if words[0].casefold() not in function_words:
        return False
    if _NEXT_PLACEHOLDER.match(text, end):
        return True
    after = _NEXT_WORD.match(text, end)
    return after is not None and after.group(1) in function_words


def _shaped_like_a_name(text: str, entity: str, start: int, end: int, tag: str) -> bool:
    """Whether what is left of a finding can still be a name.

    `tag` is the model's part of speech for the finding: "PROPN" when a word of it is a
    proper noun, "OTHER" when none is, "" when unknown (patterns, GLiNER, tests).
    """
    words = [w.rstrip(".") for w in _LETTERS.findall(text, start, end) if len(w) > 1]
    if not words or all(w.casefold() in TECH_WORDS for w in words):
        return False
    if any(is_identifier(w) for w in words):
        return False
    # One word as a whole title ("## Fixed", "## Billing API"); "# Jean Dupont" is a name.
    # A person found in a table header stays, unless the word is a usual column title: a
    # roster names its columns after people ("| Week | Jean | Marie |").
    if len([w for w in words if w.casefold() not in TECH_WORDS]) == 1 and _whole_title(
            text, start, end) and not (entity == "PERSON" and _table_line(text, start)
                                       and words[0].casefold() not in COLUMN_TITLES):
        return False
    capitalised = [w for w in words if w[0].isupper() and not w.isupper()]
    shouting = all(w.isupper() for w in words)
    if _opens_a_sentence(text, start, end, words):
        return False
    # A capitalised word opening a line is a verb or a label ("Run", "Compiling",
    # "Billing service") unless the model read it as a proper noun.
    if (len(words) == 1 and capitalised and tag not in ("PROPN", "")
            and _line_start(text, start)):
        return False
    if entity != "PERSON":  # organisations and places are proper nouns
        if len(words) > 1 and capitalised[:1] == words[:1] and _line_start(text, start):
            capitalised = capitalised[1:]  # a line's first capital: "Today's date" is no place
        return bool(capitalised)
    if len(words) > 1:
        return True  # "jean dupont", "JEAN DUPONT": people type names any way they like
    word = words[0]
    if shouting:
        return tag == "PROPN" and len(word) >= 4
    if not capitalised:
        return tag in ("PROPN", "")  # "ask sarah": only if the model saw a proper noun
    return True


def refine(text: str, entity: str, start: int, end: int,
           spans: TechnicalSpans, tag: str = "") -> list[tuple[int, int]]:
    """The parts of a model finding at text[start:end] that still count (see module doc).

    Dropped when it lies inside a technical token; cut where it runs into a strong one or
    across a table cell or a pipe (what is left needs a capitalised word); split at line
    breaks; each remaining part kept only if shaped like a name."""
    if entity not in NER_TYPES:
        return [(start, end)]
    if spans.covers(start, end):
        return []
    cuts = [(s, e) for s, e, strong in spans.overlapping(start, end) if strong]
    # The model read one of our placeholders as part of a name ("Mail <EMAIL_ADDRESS_1>"),
    # or the word in front of one on its own: one word there is context, a full name still
    # counts. So scrubbing a scrubbed text finds nothing new.
    placeholder = (any(ANY_TOKEN_RE.fullmatch(text, s, e) for s, e in cuts)
                   or _before_placeholder(text, end))
    cuts += [(m.start(), m.end()) for m in _PIPE.finditer(text, start, end)]
    return [(s, e) for s, e in _pieces(text, start, end, cuts)
            if not spans.covers(s, e)
            and _shaped_like_a_name(text, entity, s, e, tag)
            and (not cuts or _capitalised(text, s, e))
            and not (placeholder and len(_LETTERS.findall(text, s, e)) == 1)]


def _before_placeholder(text: str, end: int) -> bool:
    """Whether a placeholder for anything but a person follows (a first name may precede
    "<PERSON_1>", a verb or a label precedes "<EMAIL_ADDRESS_1>")."""
    m = _NEXT_PLACEHOLDER.match(text, end)
    return m is not None and not m.group(1).startswith("PERSON_")


def _capitalised(text: str, start: int, end: int) -> bool:
    """What is left of a finding cut by a technical token counts only with a capitalised
    word, as with allow-list terms: "run" in "run pii-airlock:setup" is not a name."""
    return any(w[0].isupper() for w in _LETTERS.findall(text, start, end))
