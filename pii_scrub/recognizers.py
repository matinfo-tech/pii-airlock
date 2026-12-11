"""Built-in pattern recognizers that Presidio lacks: FR/CH identifiers and secrets.

Plain regex + checksum, no spaCy: they run for every language and cost
microseconds. Each rule may validate its match (checksum) and may report only
a capture group (e.g. the value after ``password=``, not the key name).

Secrets are not PII, but API keys and passwords are the most common sensitive
data in coding-agent traffic, so they get the same treatment.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

# (entity_type, start, end, score)
Finding = tuple[str, int, int, float]


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def _luhn(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _valid_nir(match: str) -> bool:
    """French social security number: 13 chars + 2-digit key = 97 - (n mod 97)."""
    raw = re.sub(r"\s", "", match).upper()
    body, key = raw[:13], raw[13:]
    # Corsica: departments 2A / 2B are replaced by 19 / 18 for the key.
    body = body.replace("2A", "19", 1) if body[5:7] == "2A" else body
    body = body.replace("2B", "18", 1) if body[5:7] == "2B" else body
    return body.isdigit() and int(key) == 97 - int(body) % 97


def _valid_ahv(match: str) -> bool:
    """Swiss AHV/AVS number (756.xxxx.xxxx.xx): EAN-13 check digit."""
    d = _digits(match)
    if len(d) != 13:
        return False
    total = sum(int(c) * (3 if i % 2 else 1) for i, c in enumerate(d[:12]))
    return (10 - total % 10) % 10 == int(d[12])


def _valid_steuer_id(match: str) -> bool:
    """German tax ID (Steuer-IdNr.): 11 digits, ISO 7064 MOD 11,10 check digit."""
    d = _digits(match)
    if len(d) != 11 or d[0] == "0":
        return False
    product = 10
    for ch in d[:10]:
        product = 2 * ((int(ch) + product) % 10 or 10) % 11
    check = 11 - product
    return int(d[10]) == (0 if check == 10 else check)


_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def _valid_dni(match: str) -> bool:
    """Spanish DNI/NIF (8 digits + letter) or NIE (X/Y/Z + 7 digits + letter): mod 23."""
    raw = re.sub(r"[\s.\-]", "", match).upper()
    number = str("XYZ".index(raw[0])) + raw[1:-1] if raw[0] in "XYZ" else raw[:-1]
    return number.isdigit() and len(number) == 8 and _DNI_LETTERS[int(number) % 23] == raw[-1]


def _valid_nhs(match: str) -> bool:
    """UK NHS number: weights 10..2 on the first 9 digits, mod 11 (10 is never issued)."""
    d = [int(c) for c in _digits(match)]
    if len(d) != 10:
        return False
    check = 11 - sum(w * x for w, x in zip(range(10, 1, -1), d[:9], strict=True)) % 11
    return check % 11 == d[9]


def _valid_luhn(match: str) -> bool:
    return _luhn(_digits(match))


def _valid_fr_vat(match: str) -> bool:
    """French VAT number FR + key + SIREN: key = (12 + 3 * (SIREN mod 97)) mod 97."""
    raw = re.sub(r"\s", "", match)[2:]
    return raw.isdigit() and int(raw[:2]) == (12 + 3 * (int(raw[2:]) % 97)) % 97


# Codice fiscale: a letter or digit at an odd position (1st, 3rd...) counts by this
# table, at an even position by its rank (0-9, A=0...Z=25); the sum mod 26 is the last
# letter. Where two people would get the same code, digits become letters (omocodia).
_CF_ODD = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   (1, 0, 5, 7, 9, 13, 15, 17, 19, 21) * 2
                   + (2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23), strict=True))
_CF_DIGITS = str.maketrans("LMNPQRSTUV", "0123456789")


def _valid_fiscal_code(match: str) -> bool:
    """Italian codice fiscale: a real day of the month, and its check letter."""
    code = match.upper()
    day = int(code[9:11].translate(_CF_DIGITS))
    if not (1 <= day <= 31 or 41 <= day <= 71):  # women: day + 40
        return False
    total = sum(_CF_ODD[c] if i % 2 == 0 else int(c) if c.isdigit() else ord(c) - 65
                for i, c in enumerate(code[:15]))
    return chr(65 + total % 26) == code[15]


@dataclass(frozen=True)
class Rule:
    entity: str
    regex: re.Pattern
    score: float = 0.95
    validate: Callable[[str], bool] | None = None
    group: int = 0  # capture group to report (0 = whole match)


def _rx(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


_SEP = r"[ .\-]?"

RULES: tuple[Rule, ...] = (
    # --- France / Switzerland ------------------------------------------------
    Rule("FR_NIR",
         _rx(r"(?<![\w])[12378] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[AB]) ?"
             r"\d{3} ?\d{3} ?\d{2}(?![\w])", re.I),
         validate=_valid_nir),
    Rule("CH_AHV", _rx(r"(?<![\w.])756" + _SEP + r"\d{4}" + _SEP + r"\d{4}" + _SEP
                       + r"\d{2}(?![\w])"),
         validate=_valid_ahv),
    Rule("FR_SIRET", _rx(r"(?<![\w])\d{3} ?\d{3} ?\d{3} ?\d{5}(?![\w])"),
         score=0.85, validate=_valid_luhn),
    # A bare 9-digit number passes Luhn 1 time in 10: require the keyword.
    Rule("FR_SIREN", _rx(r"\bSIREN\b\W{0,5}(\d{3} ?\d{3} ?\d{3})(?![\w])", re.I),
         score=0.85, validate=_valid_luhn, group=1),
    # International format in any language: Presidio scores a bare number 0.4 and
    # only boosts it on English context words, so "Rufen Sie ... +49 30 ..." leaked.
    Rule("PHONE_NUMBER", _rx(r"(?<![\w+])\+\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,5}(?![\w])"),
         score=0.7, validate=lambda m: 8 <= len(_digits(m)) <= 15),
    # --- Germany / Italy -----------------------------------------------------
    # A bare 11-digit number passes the checksum 1 time in 10: require the keyword.
    Rule("DE_TAX_ID",
         _rx(r"\b(?:Steuer-?ID|Steuer-?Identifikationsnummer|IdNr\.?)[^\d\n]{0,25}?"
             r"(\d{2} ?\d{3} ?\d{3} ?\d{3})(?![\w])", re.I),
         score=0.85, validate=_valid_steuer_id, group=1),
    Rule("DE_TAX_NUMBER",
         _rx(r"\bSteuernummer[^\d\n]{0,25}?(\d{2,3}/\d{3}/\d{4,5}|\d{10,13})(?![\w])", re.I),
         score=0.85, group=1),
    # Presidio's IT_VAT_CODE also fires on German phone numbers; with the IT prefix
    # and the checksum there is no doubt.
    Rule("IT_VAT_CODE", _rx(r"(?<![\w])IT ?\d{11}(?![\w])"),
         validate=_valid_luhn),
    Rule("IT_VAT_CODE", _rx(r"\b(?:Partita ?IVA|P\.? ?IVA)[^\d\n]{0,15}(\d{11})(?![\w])", re.I),
         validate=_valid_luhn, group=1),
    # Presidio checks the codice fiscale only for Italian; the layout (letters, digits,
    # a month letter) and the check letter make it safe in any language.
    Rule("IT_FISCAL_CODE",
         _rx(r"(?<![\w])[A-Z]{6}[\dLMNPQRSTUV]{2}[ABCDEHLMPRST][\dLMNPQRSTUV]{2}[A-Z]"
             r"[\dLMNPQRSTUV]{3}[A-Z](?![\w])", re.I),
         validate=_valid_fiscal_code),
    # --- France --------------------------------------------------------------
    Rule("FR_VAT_CODE", _rx(r"(?<![\w])FR ?\d{2} ?\d{3} ?\d{3} ?\d{3}(?![\w])"),
         validate=_valid_fr_vat),
    # No check digit: the keyword is required.
    Rule("FR_PASSPORT",
         _rx(r"\bpass(?:e)?port\b[^\w\n]{0,5}(?:(?:n°|no\.?|num(?:ber|éro)?)[^\w\n]{0,5})?"
             r"(\d{2}[A-Z]{2}\d{5})(?![\w])", re.I),
         score=0.85, group=1),
    # National phone formats (a separator is required: bare digit runs are ambiguous).
    Rule("PHONE_NUMBER",
         _rx(r"(?<![\w+/])0[1-9]\d{1,4}(?:[ /\-]\d{3,4}[ \-]?\d{2,5}|[ /\-]\d{4,9})(?![\w])"),
         score=0.75, validate=lambda m: 9 <= len(_digits(m)) <= 13),
    Rule("PHONE_NUMBER",
         _rx(r"(?<![\w+])(?:0\d{1,3}[ ./\-]\d{4}[ ./\-]?\d{2,4}|0\d{1,3}[ ./\-]\d{6,8}"
             r"|3\d{2}[ ./\-]\d{6,7}|3\d{2}[ ./\-]\d{3}[ ./\-]?\d{3,4})(?![\w])"),
         score=0.75, validate=lambda m: 9 <= len(_digits(m)) <= 11),
    # National formats Presidio's phone recognizer (US/UK/DE/... regions) misses.
    Rule("PHONE_NUMBER",
         _rx(r"(?<![\w+])(?:\+33 ?(?:\(0\) ?)?|0033 ?|0)[1-9](?:[ .\-]?\d{2}){4}(?![\w])"),
         score=0.8),
    Rule("PHONE_NUMBER",
         _rx(r"(?<![\w+])(?:\+41 ?(?:\(0\) ?)?|0041 ?|0)[1-9]\d[ .\-]?\d{3}"
             r"[ .\-]?\d{2}[ .\-]?\d{2}(?![\w])"),
         score=0.8),
    # --- United Kingdom ------------------------------------------------------
    # A bare 10-digit number passes the checksum 1 time in 11 (timestamps, ids):
    # require the keyword. Letters around it, not \b: "nhs_number" is a JSON key.
    Rule("UK_NHS",
         _rx(r"(?<![a-z])(?:NHS|National Health Service)(?![a-z])[^\d\n]{0,25}?"
             r"(\d{3}[ \-]?\d{3}[ \-]?\d{4})(?![\w])", re.I),
         validate=_valid_nhs, group=1),
    # --- Spain -------------------------------------------------------------
    # The check letter makes a random 8-digit+letter string pass 1 time in 23.
    Rule("ES_NIF", _rx(r"(?<![\w.\-])\d{2}\.?\d{3}\.?\d{3}[ \-]?[A-Za-z](?![\w])"),
         score=0.9, validate=_valid_dni),
    Rule("ES_NIE", _rx(r"(?<![\w.\-])[XYZxyz][ \-]?\d{7}[ \-]?[A-Za-z](?![\w])"),
         score=0.9, validate=_valid_dni),
    # --- secrets -----------------------------------------------------------
    Rule("SECRET", _rx(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
                       r"-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----"), score=1.0),
    Rule("SECRET", _rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), score=1.0),
    Rule("SECRET", _rx(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})"), score=1.0),
    Rule("SECRET", _rx(r"\b(?:xox[abprs]-[A-Za-z0-9-]{10,}|xapp-\d-[A-Za-z0-9-]{10,})"),
         score=1.0),
    # Stripe webhook, npm, GitLab and PyPI tokens; a Twilio API key; a Slack webhook path.
    Rule("SECRET", _rx(r"\b(?:whsec_[A-Za-z0-9+/=]{24,}|npm_[A-Za-z0-9]{36,}|glpat-[\w-]{20,}"
                       r"|pypi-AgE[\w-]{30,})"), score=1.0),
    Rule("SECRET", _rx(r"\bSK[0-9a-f]{32}\b"), score=0.95),
    Rule("SECRET", _rx(r"\bhooks\.slack\.com/(?:services|workflows|triggers)/([\w/-]{20,})"),
         score=1.0, group=1),
    Rule("SECRET", _rx(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}"), score=1.0),
    Rule("SECRET", _rx(r"\bAIza[0-9A-Za-z_\-]{35}\b"), score=1.0),
    Rule("SECRET", _rx(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{20,}"), score=1.0),
    Rule("SECRET", _rx(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"), score=0.95),
    # Password in a URL: scheme://user:PASSWORD@host. It may hold "@" or "/": it runs to
    # the last "@" before the host. "host:8080/npm/@scope/pkg@1.2" is a port and a path.
    Rule("SECRET", _rx(r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:(\S{3,})@[\w.-]+(?::\d+)?"
                       r"(?=[/\s?#\"'`]|$)", re.I),
         score=0.95, group=1,
         validate=lambda v: not _variable_reference(v) and not _PORT_PATH.match(v)),
    # The value of an Authorization header, whatever the scheme; a bearer token in a log.
    Rule("SECRET", _rx(r"\b(?:Proxy-)?Authorization[\"']?[ \t]*[:=][ \t]*[\"']?"
                       r"(?:(?:Basic|Bearer|Token|Bot)[ \t]+)?([\w.~+/=-]{8,})", re.I),
         score=0.95, group=1),
    Rule("SECRET", _rx(r"\bBearer[ \t]+([\w.~+/=-]{20,})"), score=0.9, group=1,
         validate=lambda v: any(c.isdigit() for c in v)),
)

_PORT_PATH: re.Pattern[str] = re.compile(r"\d{1,5}(?:/|$)")


# "${DB_PASSWORD}" or "$DB_PASSWORD" in a config or .env template names a variable, it holds
# no value. "${DB_PASSWORD:-hunter2}" carries a default value, so it is still a secret.
_REFERENCE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Z_][A-Z0-9_]*")


def _variable_reference(value: str) -> bool:
    return _REFERENCE.fullmatch(value) is not None


def _valid_iban(match: str) -> bool:
    """ISO 13616 check: move the first 4 chars to the end, letters to 10..35, mod 97."""
    raw = re.sub(r"\s", "", match).upper()
    if not 15 <= len(raw) <= 34:
        return False
    digits = "".join(str(int(c, 36)) for c in raw[4:] + raw[:4])
    return int(digits) % 97 == 1


def _valid_ipv4(match: str) -> bool:
    return all(int(octet) <= 255 for octet in match.split("."))


# Used instead of spaCy/Presidio by the hooks' `hook_fallback: regex` mode: the
# pattern-based entities Presidio would find. No NER, so no PERSON or LOCATION.
_EMAIL = _rx(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])")

FALLBACK_RULES: tuple[Rule, ...] = (
    Rule("EMAIL_ADDRESS", _EMAIL, score=1.0),
    Rule("IP_ADDRESS", _rx(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"),
         score=0.6, validate=_valid_ipv4),
    Rule("IBAN_CODE", _rx(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
         score=1.0, validate=_valid_iban),
    Rule("CREDIT_CARD", _rx(r"(?<![\w-])(?:\d[ -]?){12,18}\d(?![\w-])"),
         score=1.0, validate=_valid_luhn),
    Rule("PHONE_NUMBER", _rx(r"(?<![\w+])\+\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?){2,5}(?![\w])"),
         score=0.7, validate=lambda m: 8 <= len(_digits(m)) <= 15),
)


def _run(rules: tuple[Rule, ...], text: str) -> list[Finding]:
    out: list[Finding] = []
    for rule in rules:
        for m in rule.regex.finditer(text):
            value = m.group(rule.group)
            if not value or (rule.validate and not rule.validate(value)):
                continue
            start, end = m.span(rule.group)
            out.append((rule.entity, start, end, rule.score))
    return out


def detect_builtin(text: str) -> list[Finding]:
    """Run every built-in rule over `text`."""
    return _run(RULES, text) + names_from_emails(text) + secret_assignments(text)


# --- a name next to its own e-mail address -------------------------------------
# "2,Michael Brown,michael.brown@example.com", User(name="Maria Rossi",
# email="maria.rossi@example.com"), "Luca Bianchi <luca.bianchi@example.com>": the
# language model often misses a name in a CSV row or in code, but the address says
# which words it is.

_LOCAL_PARTS = re.compile(r"[._+-]")
#: Characters searched on each side of the address.
NAME_WINDOW = 160
# Mailboxes of a team or a service, not of a person: "Support Team <support.team@...>".
_ROLE_WORDS = frozenset("""
    abuse accounts admin alerts billing bot careers contact data dev devops do help hello
    hr info it jobs legal mail mailer marketing media news newsletter no noreply not
    notifications office ops orders payments postmaster press privacy reply root sales
    security service shop store support system team test web webmaster
""".split())


def names_from_emails(text: str) -> list[Finding]:
    """PERSON where the words of an address's local part ("maria.rossi") appear near it,
    capitalized, as "Maria Rossi" or "Rossi, Maria"."""
    out: list[Finding] = []
    for m in _EMAIL.finditer(text):
        parts = [p for p in _LOCAL_PARTS.split(m.group().split("@", 1)[0]) if p]
        if not (2 <= len(parts) <= 3) or not all(p.isalpha() and len(p) >= 2 for p in parts):
            continue
        if any(p.lower() in _ROLE_WORDS for p in parts):
            continue
        lo, hi = max(m.start() - NAME_WINDOW, 0), min(m.end() + NAME_WINDOW, len(text))
        for rx in _name_patterns(parts):
            for found in rx.finditer(text, lo, hi):
                if all(w[0].isupper() for w in found.group().replace(",", " ").split()):
                    out.append(("PERSON", found.start(), found.end(), 0.9))
    return out


def _name_patterns(parts: list[str]) -> list[re.Pattern]:
    """The local-part words as written ("Maria Rossi") and last name first ("Rossi, Maria")."""
    words = [re.escape(p) for p in parts]
    as_written = r"[ \t]+".join(words)
    last_first = r"(?:,[ \t]*|[ \t]+)".join(reversed(words))
    return [re.compile(r"(?<![\w@.-])" + body + r"(?![\w@-])", re.IGNORECASE)
            for body in (as_written, last_first)]


# --- a secret under a key that says so ------------------------------------------
# "DB_PASSWORD=hunter22", "password: s3cr3t!", "AWS_SECRET_ACCESS_KEY=Zt8v...": the key
# says what the value is. A password is chosen by a person, so any value counts. Under
# other secret keys ("stripeApiKey", "secretName") only a value that looks generated
# counts, so "secretName: db-credentials" stays readable.

_ASSIGNMENT = re.compile(
    r"(?<![\w.])([A-Za-z][\w.-]{0,63})[\"']?([ \t]*)([:=])[ \t]*([\"']?)([^\s\"'`,;&]+)")
_VALUE_END = re.compile(r"[\s\"'`,;]")
#: a value up to this long is searched for key=value pairs of its own ("args: --password=x");
#: a longer one only after a "?" (a query string), so a long line stays linear
_RESCAN = 256
_SECRET_KEY = re.compile(
    r"pass(?:word|wd)|secret|token|credential|private[_.-]?key|access[_.-]?key|api[_.-]?key"
    r"|account[_.-]?key|(?:^|[_.-])sig$",
    re.IGNORECASE)
_HEX = re.compile(r"[0-9a-f]{32,}|[0-9A-F]{32,}")
_KEY_WORDS = re.compile(r"[_.-]|(?<=[a-z0-9])(?=[A-Z])")
_PASSWORD_WORDS = frozenset({"password", "passwd", "pwd", "pass", "passphrase", "secret"})
# Not a password: a call, an index, a placeholder or a type ("<your password>", "str"),
# an attribute ("request.form"), a mask.
_CODE = re.compile(r"[()\[\]{}<>]|^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
_NOT_VALUES = frozenset("""
    any bool boolean false hidden int none nil null object optional required str string
    text true undefined
""".split())


def _generated(value: str) -> bool:
    if _variable_reference(value) or _path(value):
        return False
    mixed = (any(c.islower() for c in value) and any(c.isupper() for c in value)
             and any(c.isdigit() for c in value))
    return mixed or _HEX.fullmatch(value) is not None


def _path(value: str) -> bool:
    """A path ("projects/demo/secrets/Abc123", "/var/run/x"), not base64 ("wJalr/K7MDENG/bPx")."""
    return "/" in value and (value.startswith(("/", "~", ".")) or any(
        part.isalpha() and part.islower() for part in value.split("/")))


def _password(text: str, m: re.Match, key: str, word: str, value: str) -> bool:
    if len(value) < 4 or _variable_reference(value):
        return False
    if value.startswith("${"):  # a variable with a default: "${DB_PASSWORD:-hunter2}"
        return True
    if (_CODE.search(value) or value.lower() in _NOT_VALUES
            or value.lower() in (key.lower(), word) or not value.strip("*xX.")):
        return False
    before = text[text.rfind("\n", 0, m.start()) + 1:m.start(1)].rstrip(" \t\"'")
    if before[-1:] in ("{", "(", ","):  # an argument or a JSON field: a literal is quoted
        return bool(m.group(4))
    if before and before != "-" and not before.endswith(("--", ";", "&", "?")):
        # Inside a sentence: a glued assignment ("set password=Tr0ub4dor&3"), or a value
        # that is not a plain word ("password: Xk9#mP2v", not "The secret: keep it simple").
        glued = m.group(3) == "=" and not m.group(2) and m.start(4) == m.end(3)
        return glued or not value.isalpha()
    if m.group(3) == "=" and m.group(2):  # "password = x": code, unless x is quoted
        return bool(m.group(4)) or not value.replace("_", "").isalpha()
    return not text[m.end():].lstrip(" \t").startswith("=")  # "password: Secret = ..." is a type


def secret_assignments(text: str) -> list[Finding]:
    """SECRET for a value assigned to a key naming a secret: any password, or a
    generated-looking value under another secret key."""
    out: list[Finding] = []
    pos = 0
    while m := _ASSIGNMENT.search(text, pos):
        key, start, end = m.group(1), m.start(5), m.end(5)
        if text.startswith("&", end) and text[m.start(1) - 1:m.start(1)] not in ("?", "&"):
            # "&" ends a query parameter, elsewhere it is part of the value: "Tr0ub4dor&3"
            stop = _VALUE_END.search(text, end)
            end = stop.start() if stop else len(text)
        value = text[start:end]
        word = _KEY_WORDS.split(key)[-1].lower()
        if word in _PASSWORD_WORDS:
            found, score = _password(text, m, key, word, value), 0.9
        else:
            found = len(value) >= 16 and bool(_SECRET_KEY.search(key)) and _generated(value)
            score = 0.85
        if found:
            out.append(("SECRET", start, end, score))
            pos = end
        elif len(value) <= _RESCAN:
            pos = start
        else:
            query = value.find("?")
            pos = start + query + 1 if query >= 0 else end
    return out


def detect_fallback(text: str) -> list[Finding]:
    """Pattern-only stand-in for the Presidio analyzer (see FALLBACK_RULES)."""
    return _run(FALLBACK_RULES, text)
