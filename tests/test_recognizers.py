"""Built-in FR/CH identifier and secret recognizers (no spaCy)."""

import pytest

from pii_scrub.recognizers import detect_builtin


def _found(text):
    return {(e, text[s:x]) for e, s, x, _ in detect_builtin(text)}


@pytest.mark.parametrize("text, entity, value", [
    ("NIR : 1 85 05 78 006 084 91.", "FR_NIR", "1 85 05 78 006 084 91"),
    ("nir 185057800608491", "FR_NIR", "185057800608491"),
    ("Corse: 190012B12345642", "FR_NIR", "190012B12345642"),
    ("AVS 756.9217.0769.85", "CH_AHV", "756.9217.0769.85"),
    ("DNI 12345678Z", "ES_NIF", "12345678Z"),
    ("NIF: 12.345.678-Z", "ES_NIF", "12.345.678-Z"),
    ("dni 00000000t", "ES_NIF", "00000000t"),
    ("NIE X1234567L", "ES_NIE", "X1234567L"),
    ("nie Y-1234567-X", "ES_NIE", "Y-1234567-X"),
    ("NIE Z7654321H", "ES_NIE", "Z7654321H"),
    ("SIRET 732 829 320 00074", "FR_SIRET", "732 829 320 00074"),
    ("SIREN: 732829320", "FR_SIREN", "732829320"),
    ("Tél. 06 12 34 56 78", "PHONE_NUMBER", "06 12 34 56 78"),
    ("call +33 6 12 34 56 78", "PHONE_NUMBER", "+33 6 12 34 56 78"),
    ("Natel 079 123 45 67", "PHONE_NUMBER", "079 123 45 67"),
    ("tel +41 79 123 45 67", "PHONE_NUMBER", "+41 79 123 45 67"),
    ("NHS number: 943 476 5919", "UK_NHS", "943 476 5919"),
    ("nhs_number: 9434765919", "UK_NHS", "9434765919"),  # a JSON key
    ("National Health Service no. 943-476-5919", "UK_NHS", "943-476-5919"),
])
def test_identifiers_detected(text, entity, value):
    assert (entity, value) in _found(text)


@pytest.mark.parametrize("text", [
    "NIR 1 85 05 78 006 084 90",      # wrong key
    "AVS 756.9217.0769.84",           # wrong check digit
    "order 732829321",                # 9 digits, no SIREN keyword
    "SIRET 732 829 320 00075",        # Luhn fails
    "version 1.2.3, port 8080",
    "DNI 12345678A",                  # wrong check letter
    "NIE X1234567A",                  # wrong check letter
    "build ab12345678Z",              # part of a longer token
    "created: 9434765919",            # a valid NHS checksum, no NHS keyword
    "NHS number: 943 476 5918",       # wrong check digit
])
def test_invalid_or_unrelated_not_detected(text):
    assert not {e for e, _ in _found(text)} & {"FR_NIR", "CH_AHV", "FR_SIREN", "FR_SIRET",
                                                 "UK_NHS"}



@pytest.mark.parametrize("text, entity, value", [
    ("Codice fiscale: RSSMRA85T10A562S", "IT_FISCAL_CODE", "RSSMRA85T10A562S"),
    ("cf rssmra85t10a562s", "IT_FISCAL_CODE", "rssmra85t10a562s"),
    ("BNCGLI90E55H501A", "IT_FISCAL_CODE", "BNCGLI90E55H501A"),       # a woman: day + 40
    ("omocodia RSSMRA85T10A56NH", "IT_FISCAL_CODE", "RSSMRA85T10A56NH"),  # a digit as a letter
    ("N° TVA FR40303265045", "FR_VAT_CODE", "FR40303265045"),
    ("TVA intracommunautaire : FR 11 123 456 782.", "FR_VAT_CODE", "FR 11 123 456 782"),
    ("Passeport n° 12AB34567", "FR_PASSPORT", "12AB34567"),
    ("passport number: 12AB34567", "FR_PASSPORT", "12AB34567"),
])
def test_italian_and_french_ids_are_detected(text, entity, value):
    assert (entity, value) in _found(text)


@pytest.mark.parametrize("text", [
    "RSSMRA85T10A562T",      # wrong check letter
    "RSSMRA85Z10A562S",      # Z is no month
    "RSSMRA85T35A562G",      # day 35, with its right check letter
    "XRSSMRA85T10A562S",     # part of a longer token
    "FR41303265045",         # wrong key
    "FR40303265045X",
    "order 12AB34567",       # a passport shape with no keyword
])
def test_italian_and_french_ids_need_a_valid_check(text):
    assert not {e for e, _ in _found(text)} & {"IT_FISCAL_CODE", "FR_VAT_CODE", "FR_PASSPORT"}


@pytest.mark.parametrize("text, value", [
    ("export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("token ghp_" + "a" * 36, "ghp_" + "a" * 36),
    ("OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwx", "sk-proj-abcdefghijklmnopqrstuvwx"),
    ("ANTHROPIC_API_KEY=sk-ant-api03-abcdefghijklmnopqrst",
     "sk-ant-api03-abcdefghijklmnopqrst"),
    ("psql postgres://app:s3cr3tpw@db.local/x", "s3cr3tpw"),
    ('password = "hunter2hunter2"', "hunter2hunter2"),
    ("client_secret: Zx9QwErTy123", "Zx9QwErTy123"),
])
def test_secrets_detected(text, value):
    assert ("SECRET", value) in _found(text)


def test_private_key_block():
    key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nabc\n-----END RSA PRIVATE KEY-----"
    assert ("SECRET", key) in _found(f"x\n{key}\ny")


def test_secret_rule_reports_value_not_key_name():
    found = _found("password=correcthorsebattery")
    assert found == {("SECRET", "correcthorsebattery")}


@pytest.mark.parametrize("text", [
    "password: ${ORDERS_DB_PASSWORD}",
    'Password=${LEDGER_DB_PASSWORD}"',
    "DB_PASSWORD=$POSTGRES_PASSWORD",
    "DATABASE_URL=ecto://${DB_USER}:${DB_PASS}@db:5432/app",
])
def test_a_variable_reference_is_not_a_secret(text):
    assert not any(entity == "SECRET" for entity, _ in _found(text))


@pytest.mark.parametrize("text, value", [
    ("password: ${DB_PASSWORD:-hunter2hunter2}", "${DB_PASSWORD:-hunter2hunter2}"),  # default
    ("password=$ecretPassw0rd", "$ecretPassw0rd"),  # starts with $, not a variable name
    ("psql postgres://app:$s3cr3t@db.local/x", "$s3cr3t"),
])
def test_a_value_that_only_looks_like_a_reference_is_still_a_secret(text, value):
    assert ("SECRET", value) in _found(text)


@pytest.mark.parametrize("text, value", [
    ("AWS_SECRET_ACCESS_KEY=Zt8vKq2LmR4xWn7Yp0bJcF5sHd9GaE3uT6iO1eQw",
     "Zt8vKq2LmR4xWn7Yp0bJcF5sHd9GaE3uT6iO1eQw"),
    ('stripeApiKey: "rk_fake_9Qw2Er4Ty6Ui8Op0As"', "rk_fake_9Qw2Er4Ty6Ui8Op0As"),
    ('{"githubToken": "Gx7Hb2Kq9Lm4Np6Rs8Tv1Wy3"}', "Gx7Hb2Kq9Lm4Np6Rs8Tv1Wy3"),
    ("SESSION_SECRET=3f9a1c7e5b2d8f4a6c0e9b1d7f3a5c8e", "3f9a1c7e5b2d8f4a6c0e9b1d7f3a5c8e"),
])
def test_a_generated_value_under_a_secret_key_name_is_a_secret(text, value):
    assert ("SECRET", value) in _found(text)


@pytest.mark.parametrize("text", [
    "secretName: db-credentials-production",       # a name, not a generated value
    "tokenizer: bert-base-multilingual-cased",
    "secretRef: projects/demo/secrets/Abc123DefGhi456",  # a path
    "DB_PASSWORD_FILE=${DB_PASSWORD_FROM_VAULT}",
    "max_tokens=4096000000000000000",
    "GITHUB_TOKEN_SCOPE=repo,workflow,admin",
])
def test_a_readable_value_under_a_secret_key_name_is_not_a_secret(text):
    assert not any(entity == "SECRET" for entity, _ in _found(text))


@pytest.mark.parametrize("text, name", [
    ("1,Sarah Johnson,sarah.johnson@example.com,pro", "Sarah Johnson"),
    ('User(name="Maria Rossi", email="maria.rossi@example.com")', "Maria Rossi"),
    ('admin_contact="Luca Bianchi <luca.bianchi@example.com>"', "Luca Bianchi"),
    ("Rossi, Maria <maria_rossi@example.com>", "Rossi, Maria"),
    ("Jean Pierre Dupont <jean.pierre.dupont@example.org>", "Jean Pierre Dupont"),
])
def test_a_name_next_to_its_own_address_is_a_person(text, name):
    assert ("PERSON", name) in _found(text)


@pytest.mark.parametrize("text", [
    "Support Team <support.team@example.com>",     # a team mailbox
    "write to no-reply@example.com",
    "mail maria.rossi@example.com about the maria rossi bug",  # not capitalised
    "msmith@example.com, Mark Smith",               # one-part local name
    "git@github.com:acme/repo.git",
])
def test_no_person_from_an_address_without_a_matching_name(text):
    assert not any(entity == "PERSON" for entity, _ in _found(text))


def test_a_name_far_from_the_address_is_left_to_the_model():
    from pii_scrub.recognizers import NAME_WINDOW

    text = "Maria Rossi" + " x" * NAME_WINDOW + " maria.rossi@example.com"
    assert not any(entity == "PERSON" for entity, _ in _found(text))


def test_engine_merges_builtin_and_respects_exclusions():
    from types import SimpleNamespace

    from pii_scrub.config import Config
    from pii_scrub.engine import ScrubEngine

    def engine(**cfg):
        eng = ScrubEngine(Config(languages=["en"], **cfg))
        eng.__dict__["_analyzer"] = SimpleNamespace(analyze=lambda **_k: [])
        return eng

    text = "AVS 756.9217.0769.85"
    assert [d.entity_type for d in engine().detect(text)] == ["CH_AHV"]
    assert engine(exclude_entities=["CH_AHV"]).detect(text) == []
    assert engine(builtin_recognizers=False).detect(text) == []


@pytest.mark.parametrize("text,value", [
    ("Rufen Sie mich unter +49 30 901820 an.", "+49 30 901820"),
    ("Chiamami al +39 02 8645 7391 domani.", "+39 02 8645 7391"),
])
def test_international_phone_without_english_context(text, value):
    assert ("PHONE_NUMBER", value) in _found(text)


@pytest.mark.parametrize("text, entity, value", [
    ("Die Steuer-ID lautet 86095742719 laut Bescheid.", "DE_TAX_ID", "86095742719"),
    ("Meine IdNr.: 86 095 742 719.", "DE_TAX_ID", "86 095 742 719"),
    ("Die Steuernummer lautet 21/815/08150 beim Amt.", "DE_TAX_NUMBER", "21/815/08150"),
    ("Partita IVA IT12345678903 della ditta.", "IT_VAT_CODE", "IT12345678903"),
    ("Rufen Sie 030 12345678 an.", "PHONE_NUMBER", "030 12345678"),
    ("Rufen Sie 0170 1234567 an.", "PHONE_NUMBER", "0170 1234567"),
    ("Rufen Sie 089/123456 an.", "PHONE_NUMBER", "089/123456"),
    ("Chiama il 06 12345678 domani.", "PHONE_NUMBER", "06 12345678"),
    ("Chiama il 333 1234567 domani.", "PHONE_NUMBER", "333 1234567"),
    ("Chiama il 02 1234 5678 domani.", "PHONE_NUMBER", "02 1234 5678"),
])
def test_de_it_identifiers_and_national_phones(text, entity, value):
    assert (entity, value) in _found(text)


@pytest.mark.parametrize("text", [
    "Die Steuer-ID 86095742718 hat eine falsche Prüfziffer.",   # bad checksum
    "Bestellnummer 86095742719 wurde versandt.",                # no keyword
    "Partita IVA IT12345678904 della ditta.",                   # bad checksum
    "Am 12.03.2024 um 10:30 kostet es 1234,56 EUR (PLZ 80331).",
    "Order 2024 123456 shipped on 2024-03-12.",
])
def test_de_it_rules_ignore_lookalikes(text):
    assert not {e for e, _ in _found(text)} & {"DE_TAX_ID", "IT_VAT_CODE", "PHONE_NUMBER"}


def test_vat_keyword_without_prefix():
    assert ("IT_VAT_CODE", "12345678903") in _found("P.IVA 12345678903 della ditta.")


@pytest.mark.parametrize("text,ip,flagged", [
    ("server at 127.0.0.1:8745", "127.0.0.1", False),
    ("listen on 0.0.0.0", "0.0.0.0", False),
    ("link-local 169.254.10.20", "169.254.10.20", False),
    ("Version 1.2.3.4 shipped", "1.2.3.4", False),
    ("upgrade to v10.0.0.1 now", "10.0.0.1", False),
    ("The login came from 203.0.113.42 at night", "203.0.113.42", True),
    ("office LAN 192.168.1.20", "192.168.1.20", True),
])
def test_ip_addresses_that_identify_no_one_are_dropped(text, ip, flagged):
    from pii_scrub.engine import _not_a_host

    start = text.index(ip)
    assert _not_a_host(text, start, start + len(ip)) is not flagged


# Built at run time: written out whole, these fakes have the exact shape of real keys,
# and secret scanners (GitHub push protection) refuse the commit.
_SLACK_PATH = "T0000FAKE/B0000FAKE/" + "abcdefghijkl" * 2
_TWILIO_KEY = "SK" + "0123456789abcdef" * 2


@pytest.mark.parametrize("text, value", [
    ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),               # base64 with "/"
    ("DB_PASSWORD=hunter22", "hunter22"),                     # a short password
    ("  password: s3cr3t!", "s3cr3t!"),
    ("SMTP_PASS=Tr0ub4dor", "Tr0ub4dor"),
    ("docker run -e DB_PASSWORD=hunter22 img", "hunter22"),
    ("mysql --password=Zq8wert -u root", "Zq8wert"),
    ('{"user": "app", "password": "hunter22"}', "hunter22"),
    ("Server=db;User Id=app;Password=Tr0ub4dor;", "Tr0ub4dor"),
    ("mets password: Xk9#mP2vLq8z pour la base", "Xk9#mP2vLq8z"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="),
    ('curl -H "Authorization: Bearer 9f8e7d6c5b4a39281706f5e4d3c2b1a0"',
     "9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
    ("token=Bearer 9f8e7d6c5b4a39281706f5e4d3c2b1a0 in the log",
     "9f8e7d6c5b4a39281706f5e4d3c2b1a0"),
    ("https://hooks.slack.com/services/" + _SLACK_PATH, _SLACK_PATH),
    ("postgres://app:p@ss/w0rd@db.internal:5432/app", "p@ss/w0rd"),
    ("xapp-1-A0FAKE0001-1234567890123-abcdef0123456789",
     "xapp-1-A0FAKE0001-1234567890123-abcdef0123456789"),
    ("whsec_abcdefghijklmnopqrstuvwxyz012345", "whsec_abcdefghijklmnopqrstuvwxyz012345"),
    ("_authToken=npm_abcdefghijklmnopqrstuvwxyz0123456789",
     "npm_abcdefghijklmnopqrstuvwxyz0123456789"),
    ("token pypi-AgEIcHlwaS5vcmcCJGFiY2RlZmFrZWZha2VmYWtlZmFrZQ",
     "pypi-AgEIcHlwaS5vcmcCJGFiY2RlZmFrZWZha2VmYWtlZmFrZQ"),
    ("glpat-abcdefghij0123456789", "glpat-abcdefghij0123456789"),
    ("AccountName=fakeacct;AccountKey=Zm9vYmFyZmFrZWtleS9mYWtla2V5K2Zha2VrZXk=;Endpoint",
     "Zm9vYmFyZmFrZWtleS9mYWtla2V5K2Zha2VrZXk="),
    ("https://a.blob.core.windows.net/c?sv=2022-11-02&sp=r&sig=Zm9vYmFy%2FZmFrZSUyQnNpZw%3D",
     "Zm9vYmFy%2FZmFrZSUyQnNpZw%3D"),
    ("TWILIO_API_KEY " + _TWILIO_KEY, _TWILIO_KEY),
])
def test_common_secret_shapes_are_detected(text, value):
    assert ("SECRET", value) in _found(text)


def test_a_pgp_private_key_block():
    key = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF0fake\n-----END PGP PRIVATE KEY BLOCK-----"
    assert ("SECRET", key) in _found(f"backup:\n{key}\n")


@pytest.mark.parametrize("text", [
    "password: string",                              # a type
    "password = request.form['password']",           # code
    "password=password",
    "self.password = password",
    "def login(user, password=None):",
    "connect(user=user, password=user_pw)",          # an argument: a literal is quoted
    "password = user_input",                         # an assignment of a variable
    "db_password: SecretStr = Field(...)",           # an annotation
    "const pwd = getPwd();",
    "password: ********",                            # a mask
    "password: <your password>",
    "password: true",
    "The secret: keep it simple.",                   # prose
    "pass: 3 tests passed",
    "Use a Bearer token in the header.",
    "Authorization: Bearer $TOKEN",
    "https://cdn.example.com:8080/npm/@scope/pkg@1.2.3",  # a port and a path
    "password_hash = bcrypt(password)",
])
def test_code_and_prose_around_secret_words_are_not_secrets(text):
    assert not any(entity == "SECRET" for entity, _ in _found(text))


_QUERY = "https://x.test/p?" + "&".join(f"k{i}=v{i}" for i in range(9000))


@pytest.mark.parametrize("text", ["a=" * 50_000, "k:" * 50_000, _QUERY])
def test_the_secret_scan_stays_linear_on_a_long_line(text):
    import time

    from pii_scrub.recognizers import secret_assignments

    start = time.perf_counter()
    secret_assignments(text)
    assert time.perf_counter() - start < 1.0  # about 20 ms; a quadratic scan takes seconds
