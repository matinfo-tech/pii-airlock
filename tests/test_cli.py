"""CLI tests: download-models, init, doctor, scrub."""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest
import typer
from click import unstyle

import pii_airlock.cli as cli
from pii_airlock import __version__
from pii_airlock.cli import common, health, install, text


def _fake_config(models: dict[str, str], languages: list[str] | None = None) -> SimpleNamespace:
    return SimpleNamespace(models=models, languages=languages or list(models.keys()),
                           hook_daemon="off", ner_backend="spacy",
                           hook_fallback="inprocess")


def _capture_echo(monkeypatch) -> list[tuple[str, bool]]:
    out: list[tuple[str, bool]] = []

    def _echo(message="", err=False, **kwargs):
        out.append((str(message), bool(err)))

    monkeypatch.setattr(typer, "echo", _echo)
    return out


def test_download_models_installs_into_the_model_store(monkeypatch, tmp_path):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(models, "stored", lambda model: None)
    installed: list[str] = []

    def _install(model, progress):
        installed.append(model)
        return tmp_path / f"{model}-1.0"

    monkeypatch.setattr(models, "install", _install)

    install.download_models(None)

    assert installed == ["en_model"]
    assert out[-1][0] == "Done."


def test_download_models_skips_a_stored_model(monkeypatch, tmp_path):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(models, "stored", lambda model: tmp_path / "en_model-1.0")
    monkeypatch.setattr(models, "install", lambda *a, **k: (_ for _ in ()).throw(AssertionError))

    install.download_models(None)

    assert "already in" in out[0][0] and out[-1][0] == "Done."


def test_download_models_reports_failed_models(monkeypatch):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(models, "stored", lambda model: None)

    def _install(model, progress):
        raise RuntimeError("download of en_model failed: offline")

    monkeypatch.setattr(models, "install", _install)

    with pytest.raises(typer.Exit) as exc:
        install.download_models(None)

    assert exc.value.exit_code == 1
    rendered = unstyle("\n".join(text for text, _ in out))
    assert "offline" in rendered and "Failed to install: en_model" in rendered


def test_init_reports_ready(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(install, "download_models", lambda lang: None)
    monkeypatch.setattr(
        install, "_env_export_examples", lambda host, port: ["export OPENAI_BASE_URL=..."]
    )

    monkeypatch.setattr(install, "_model_problem", lambda model: None)

    install.init(hooks=False, skip_models=False, host="127.0.0.1", port=8745)

    rendered = unstyle("\n".join(text for text, _ in out))
    assert "✨ Done." in rendered and "✓ Guarding" in rendered
    assert "pii-airlock proxy" in rendered


def test_init_fails_when_the_models_do_not_load(monkeypatch, tmp_path):
    # Python 3.15: the models download, but spaCy cannot load them. `init` said "Done" and
    # every prompt was then blocked.
    monkeypatch.chdir(tmp_path)
    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(install, "_model_installed", lambda model: True)
    monkeypatch.setattr(install, "_model_problem",
                        lambda model: "spaCy 3.8 cannot load models on Python 3.15. Reinstall")

    with pytest.raises(typer.Exit) as exc:
        install.init(hooks=False, skip_models=False, host="127.0.0.1", port=8745)

    assert exc.value.exit_code == 1
    rendered = unstyle("\n".join(text for text, _ in out))
    assert "✗ en_model: spaCy 3.8 cannot load models on Python 3.15" in rendered
    assert "Detection models installed" not in rendered and "✨ Done." not in rendered


def test_init_skip_models_does_not_load_them(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    _capture_echo(monkeypatch)
    monkeypatch.setattr(
        install, "_build_config", lambda lang, threshold: _fake_config({"en": "en_model"})
    )
    monkeypatch.setattr(install, "_model_installed", lambda model: True)

    def _never(model):
        raise AssertionError("--skip-models must not load a model")

    monkeypatch.setattr(install, "_model_problem", _never)

    install.init(hooks=False, skip_models=True, host="127.0.0.1", port=8745)


def test_doctor_exits_nonzero_when_missing_requirements(monkeypatch):
    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_model"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: False)
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")

    with pytest.raises(typer.Exit) as exc:
        health.doctor()

    assert exc.value.exit_code == 1
    assert unstyle(out[0][0]) == "✗ 1 problem to fix."
    rendered = unstyle("\n".join(text for text, _ in out))
    assert f"✓ pii-airlock {__version__}  (" in rendered
    assert "✗ en_model: missing" in rendered
    assert "download-models" in rendered


def test_doctor_flags_a_model_a_reinstall_would_drop(monkeypatch):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_model"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(health, "_model_problem", lambda model: None)
    monkeypatch.setattr(models, "in_environment_only", lambda model: True)
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")

    health.doctor()  # no typer.Exit: it works today

    rendered = unstyle("\n".join(text for text, _ in out))
    assert "✗" not in rendered and "Everything is ready." in rendered
    assert "· en_model: en_model is only inside the app's environment" in rendered


def test_doctor_fails_when_gateway_deps_are_gone(monkeypatch):
    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_model"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: ["uvicorn"])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(health, "_model_problem", lambda model: None)
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")

    with pytest.raises(typer.Exit):
        health.doctor()

    assert "✗ Gateway: missing uvicorn" in unstyle("\n".join(t for t, _ in out))


def test_doctor_fails_when_a_model_imports_but_does_not_load(monkeypatch):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_model"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(models, "in_environment_only", lambda model: False)
    monkeypatch.setattr(health, "_model_problem", lambda model: "spaCy 3.8 cannot load models")
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")

    with pytest.raises(typer.Exit):
        health.doctor(deep=True)

    rendered = unstyle("\n".join(t for t, _ in out))
    assert "✗ en_model: spaCy 3.8 cannot load models" in rendered
    assert "Load test" not in rendered


def _never_load(model):
    raise AssertionError(f"doctor loaded {model} without --deep")


def _doctor_models(monkeypatch, python=(3, 14, 0), load=_never_load,
                   needs=None, deep=False) -> tuple[int, str]:
    """(exit code, report) of `doctor` with one installed model.

    `load` stands for loading the model (None if it runs), `needs` for the packages it
    lacks; `python` is the Python version doctor sees.
    """
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_model"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(health, "_model_problem", load)
    monkeypatch.setattr(models, "requirements_problem", lambda model: needs)
    monkeypatch.setattr(models, "in_environment_only", lambda model: False)
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")
    monkeypatch.setattr(sys, "version_info", python)
    code = 0
    try:
        health.doctor(deep=deep)
    except typer.Exit as exc:
        code = exc.exit_code
    return code, unstyle("\n".join(t for t, _ in out))


def test_doctor_does_not_load_the_models_by_default(monkeypatch):
    code, report = _doctor_models(monkeypatch)

    assert code == 0 and "Everything is ready." in report
    assert "✓ en_model" in report
    assert "· Load test: skipped (`pii-airlock doctor --deep` loads each model)" in report


def test_doctor_still_flags_a_model_that_needs_a_missing_package(monkeypatch):
    code, report = _doctor_models(monkeypatch, needs="en_model needs spacy-curated-transformers")

    assert code == 1
    assert "✗ en_model: en_model needs spacy-curated-transformers" in report


def test_doctor_deep_loads_each_model(monkeypatch):
    loaded: list[str] = []

    def load(model):
        loaded.append(model)
        return None

    code, report = _doctor_models(monkeypatch, load=load, deep=True)

    assert loaded == ["en_model"]
    assert code == 0 and "✓ en_model" in report and "Load test" not in report


def test_doctor_loads_the_models_on_a_python_spacy_cannot_run(monkeypatch):
    """spaCy 3.8 cannot load a model on Python 3.15: only loading shows it, so plain
    `doctor` loads them there."""
    code, report = _doctor_models(monkeypatch, python=(3, 15, 0),
                                  load=lambda model: "spaCy 3.8 cannot load models")

    assert code == 1
    assert "✗ en_model: spaCy 3.8 cannot load models" in report


def _guard(root, text):
    """Make `root` a guarded project with `text` as its (trusted) policy."""
    from pii_airlock.project import config_path, init_project
    from pii_airlock.trust import trust

    init_project(root)
    config_path(root).write_text(text)
    trust(root)


def test_scrub_refuses_a_file_with_a_blocked_entity(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from pii_airlock.engine import ScrubEngine

    def analyze(text, language, entities):
        i = text.find("jean@acme.fr")
        return [] if i < 0 else [SimpleNamespace(entity_type="EMAIL_ADDRESS", start=i,
                                                 end=i + 12, score=1.0)]

    # No spaCy model needed (nor the machine's own config): the analyzer is stubbed.
    monkeypatch.setattr(ScrubEngine, "_analyzer", SimpleNamespace(analyze=analyze))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "entity_actions: {EMAIL_ADDRESS: block}\n")
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "in.txt"
    src.write_text("mail jean@acme.fr please")
    result = CliRunner().invoke(cli.app, ["scrub", str(src), "--no-map", "-o",
                                         str(tmp_path / "out.txt")])
    assert result.exit_code == 1 and "EMAIL_ADDRESS×1" in result.output
    assert not (tmp_path / "out.txt").exists()


def test_header_profiled_csv_columns_obey_entity_actions(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    _guard(tmp_path, 
        "entity_actions: {EMAIL_ADDRESS: redact}\nlanguages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("pii_airlock.engine.ScrubEngine._analyzer",
                        __import__("types").SimpleNamespace(analyze=lambda **_k: []))
    src = tmp_path / "p.csv"
    src.write_text("id,email\n1,jean@acme.fr\n")
    out = tmp_path / "o.csv"
    result = CliRunner().invoke(cli.app, ["scrub", str(src), "--map", str(tmp_path / "m.json"),
                                         "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "[EMAIL_ADDRESS]" in out.read_text()
    assert "jean@acme.fr" not in (tmp_path / "m.json").read_text()


@pytest.mark.parametrize("name,raw", [
    ("p.csv", b"id;email\r\n1;jean@acme.fr\r\n"),
    ("p.json", b'{\r\n    "email": "jean@acme.fr",\r\n    "n": 1.10\r\n}\r\n'),
    ("notes.txt", b"mail jean@acme.fr\nthen call\n"),
], ids=["csv-crlf", "json-crlf", "text-lf"])
def test_scrub_then_restore_gives_back_the_file_byte_for_byte(tmp_path, monkeypatch, name, raw):
    from typer.testing import CliRunner

    def analyze(text, language, entities):
        i = text.find("jean@acme.fr")
        return [] if i < 0 else [SimpleNamespace(entity_type="EMAIL_ADDRESS", start=i,
                                                 end=i + 12, score=1.0)]

    monkeypatch.setattr("pii_airlock.engine.ScrubEngine._analyzer",
                        SimpleNamespace(analyze=analyze))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "languages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    src, out, back = tmp_path / name, tmp_path / f"out-{name}", tmp_path / f"back-{name}"
    src.write_bytes(raw)
    mapping = str(tmp_path / "m.json")
    result = CliRunner().invoke(cli.app, ["scrub", str(src), "--map", mapping, "-o", str(out)])
    assert result.exit_code == 0, result.output
    scrubbed = out.read_bytes()
    assert b"jean@acme.fr" not in scrubbed
    assert scrubbed.count(b"\r\n") == raw.count(b"\r\n")  # line endings as they were
    result = CliRunner().invoke(cli.app, ["restore", str(out), "--map", mapping, "-o", str(back)])
    assert result.exit_code == 0, result.output
    assert back.read_bytes() == raw


def _scrub_email(tmp_path, monkeypatch, *extra):
    """Run `scrub` on a one-email file with the analyzer stubbed; returns the paths."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from pii_airlock.engine import ScrubEngine

    def analyze(text, **_k):
        from presidio_analyzer import RecognizerResult

        i = text.find("jean@acme.fr")
        return [RecognizerResult("EMAIL_ADDRESS", i, i + 12, 1.0)] if i >= 0 else []

    monkeypatch.setattr(ScrubEngine, "_analyzer", SimpleNamespace(analyze=analyze))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "languages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    src, out, mp = tmp_path / "in.txt", tmp_path / "out.txt", tmp_path / "m.pii-map.json"
    src.write_text("mail jean@acme.fr please")
    args = ["--map", str(mp)]
    if "--map-default" in extra:
        args, extra = [], tuple(e for e in extra if e != "--map-default")
    result = CliRunner().invoke(cli.app, ["scrub", str(src), *args, "-o", str(out), *extra])
    assert result.exit_code == 0, result.output
    return out, mp


def test_scrub_map_is_plain_json_by_default(tmp_path, monkeypatch):
    _, mp = _scrub_email(tmp_path, monkeypatch)
    assert "jean@acme.fr" in mp.read_text()


def test_encrypt_map_round_trips_through_restore(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    out, mp = _scrub_email(tmp_path, monkeypatch, "--encrypt-map")
    assert b"jean@acme.fr" not in mp.read_bytes()
    restored = CliRunner().invoke(cli.app, ["restore", str(out), "--map", str(mp)])
    assert restored.exit_code == 0, restored.output
    assert "jean@acme.fr" in restored.output


def test_restore_reports_a_map_encrypted_with_another_key(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    out, mp = _scrub_email(tmp_path, monkeypatch, "--encrypt-map")
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "other-machine"))
    from pii_airlock import token_key

    token_key._master_key.cache_clear()
    result = CliRunner().invoke(cli.app, ["restore", str(out), "--map", str(mp)])
    assert result.exit_code == 1 and "cannot decrypt" in result.output


def test_scrub_keeps_the_map_in_the_project_encrypted_and_restore_finds_it(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    out, _ = _scrub_email(tmp_path, monkeypatch, "--map-default")
    maps = list((tmp_path / ".pii-airlock" / "maps").glob("*.pii-map.json"))
    assert [m.name for m in maps] == ["in.txt.pii-map.json"]
    assert b"jean@acme.fr" not in maps[0].read_bytes()
    restored = CliRunner().invoke(cli.app, ["restore", str(out)])
    assert restored.exit_code == 0, restored.output
    assert "jean@acme.fr" in restored.output


def _maps(tmp_path, monkeypatch, **mappings):
    """Map files named after `mappings` in a maps folder `restore` reads by default."""
    from pii_airlock import token_key

    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    token_key._master_key.cache_clear()
    home = tmp_path / "maps"
    home.mkdir()
    monkeypatch.setattr(text, "_maps_home", lambda: home)
    for name, (mapping, key) in mappings.items():
        mapping.save(home / f"{name}.pii-map.json", encrypt_key=key)
    return home


def _person(*values):
    from pii_airlock.mapping import Mapping

    m = Mapping()
    for value in values:
        m.token_for("PERSON", value)
    return m


def test_restore_refuses_a_token_two_mappings_disagree_on(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    _maps(tmp_path, monkeypatch, a=(_person("Jean Dupont"), None),
          b=(_person("Marie Curie"), None))
    result = CliRunner().invoke(cli.app, ["restore"], input="Write to <PERSON_1> today.")
    assert result.exit_code == 1
    assert "<PERSON_1>" in result.output and "--map" in result.output
    assert "Jean" not in result.output and "Marie" not in result.output


def test_restore_skips_a_mapping_it_cannot_decrypt(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from pii_airlock import mapping_crypto

    home = _maps(tmp_path, monkeypatch, other=(_person("Marie Curie"), os.urandom(32)))
    _person("Jean Dupont").save(home / "mine.pii-map.json",
                                encrypt_key=mapping_crypto.default_key())
    result = CliRunner().invoke(cli.app, ["restore"], input="Write to <PERSON_1> today.")
    assert result.exit_code == 0, result.output
    assert "Write to Jean Dupont today." in result.output
    assert "other.pii-map.json" in result.output  # the warning names it


def test_restore_fails_when_a_token_is_left_and_a_mapping_was_skipped(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    _maps(tmp_path, monkeypatch, other=(_person("Marie Curie"), os.urandom(32)))
    result = CliRunner().invoke(cli.app, ["restore"], input="Write to <PERSON_1> today.")
    assert result.exit_code == 1
    assert "<PERSON_1>" in result.output and "other.pii-map.json" in result.output


def test_doctor_names_a_stand_in_model(monkeypatch):
    from pii_airlock import models

    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(
        health, "_config_or_error", lambda: (_fake_config({"en": "en_core_web_md"}), None)
    )
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(health, "_model_problem", lambda model: None)
    monkeypatch.setattr(models, "in_environment_only", lambda model: False)
    monkeypatch.setattr(models, "substitute", lambda model: "en_core_web_lg")
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")

    health.doctor()

    rendered = unstyle("\n".join(t for t, _ in out))
    assert "· en_core_web_md: stand-in en_core_web_lg is used" in rendered


def test_report_lines_colour_the_mark_and_flag_problems():
    ok = common._line("ok", "Model load", "ok")
    assert unstyle(ok) == "  ✓ Model load" and "\x1b[32m" in ok  # green, "ok" detail dropped
    fail = common._line("fail", "Gateway", "missing uvicorn")
    assert unstyle(fail) == "  ✗ Gateway: missing uvicorn" and "\x1b[31m" in fail
    assert unstyle(common._line("info", "Python 3.13", "(/usr/bin/python)", indent=0)) == (
        "· Python 3.13  (/usr/bin/python)")
    assert "\x1b[2m" in common._line("absent", "Not hooked", "GitHub Copilot")  # dimmed
    # The mark stays bold: no "normal intensity" reset after it.
    assert "\x1b[22m" not in common._line("ok", "Settings", "/x")
    assert unstyle(common._headline("ready", "Everything is ready.")) == "✨ Everything is ready."


def test_scrub_names_the_parts_of_a_word_file_it_could_not_check(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from pii_airlock.engine import ScrubEngine
    from tests.test_formats import _XLSX_TYPE, _embedding, _with_body

    monkeypatch.setattr(ScrubEngine, "_analyzer", SimpleNamespace(analyze=lambda **_k: []))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "languages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    src = tmp_path / "report.docx"
    src.write_bytes(_with_body("Report", _embedding("Sheet1.xlsx", b"PK\x03\x04 x", _XLSX_TYPE)))
    result = CliRunner().invoke(cli.app, ["scrub", str(src), "--no-map", "-o",
                                         str(tmp_path / "out.docx")])
    assert result.exit_code == 0, result.output
    assert "Not checked, left as they are: word/embeddings/Sheet1.xlsx." in result.output


def _scrub_pdf(tmp_path, monkeypatch, raw: bytes):
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from pii_airlock.engine import ScrubEngine

    monkeypatch.setattr(ScrubEngine, "_analyzer", SimpleNamespace(analyze=lambda **_k: []))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "languages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    src, out = tmp_path / "scan.pdf", tmp_path / "out.txt"
    src.write_bytes(raw)
    return CliRunner().invoke(cli.app, ["scrub", str(src), "--no-map", "-o", str(out)]), out


def test_scrub_of_a_pdf_with_no_readable_text_fails_and_writes_nothing(tmp_path, monkeypatch):
    from tests.pdfs import PICTURE, pdf

    result, out = _scrub_pdf(tmp_path, monkeypatch, pdf(PICTURE, PICTURE))
    assert result.exit_code == 1
    assert "no text could be read (page 1, page 2)" in result.output
    assert not out.exists()


def test_scrub_of_a_pdf_names_the_pages_missing_from_the_output(tmp_path, monkeypatch):
    from tests.pdfs import PICTURE, pdf, text

    result, out = _scrub_pdf(tmp_path, monkeypatch, pdf(text("Cover page"), PICTURE))
    assert result.exit_code == 0, result.output
    assert "Not read, so not in the output: page 2." in result.output
    assert out.read_text().strip() == "Cover page"


def _cli(tmp_path, monkeypatch, *args):
    """Run the CLI in a guarded project with no model: the analyzer finds nothing."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from pii_airlock.engine import ScrubEngine

    monkeypatch.setattr(ScrubEngine, "_analyzer", SimpleNamespace(analyze=lambda **_k: []))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    _guard(tmp_path, "languages: [en]\nmodels: {en: x}\n")
    monkeypatch.chdir(tmp_path)
    return CliRunner().invoke(cli.app, list(args))


def _zip(*parts: str) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        for part in parts:
            z.writestr(part, "<x/>")
    return buf.getvalue()


@pytest.mark.parametrize("name,data", [
    ("book.xlsx", _zip("xl/workbook.xml")),
    ("deck.pptx", _zip("ppt/presentation.xml")),
    ("photo.png", b"\x89PNG\r\n\x1a\n" + bytes(64)),
    ("broken.docx", b"PK\x03\x04 not a zip"),
    ("book.docx", _zip("xl/workbook.xml")),
    ("broken.pdf", b"%PDF-1.7 no objects"),
])
@pytest.mark.parametrize("command", ["scrub", "detect"])
def test_a_file_that_cannot_be_read_gives_one_line_and_exit_1(tmp_path, monkeypatch, name,
                                                              data, command):
    src, out = tmp_path / name, tmp_path / "out"
    src.write_bytes(data)
    args = [command, str(src)] + (["--no-map", "-o", str(out)] if command == "scrub" else [])
    result = _cli(tmp_path, monkeypatch, *args)
    assert result.exit_code == 1, result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert f"Cannot read {name}:" in result.output and "Traceback" not in result.output
    assert not out.exists()


def _detect(tmp_path, monkeypatch, text, *extra):
    from pii_airlock.engine import Detection, ScrubEngine

    def detect(self, t, language=None, known=()):
        i = t.find("Jean Dupont")
        # A name and a deny-list term inside it: scrub replaces one span.
        return [] if i < 0 else [Detection("PERSON", i, i + 11, 0.85),
                                 Detection("CLIENT", i + 5, i + 11, 1.0)]

    monkeypatch.setattr(ScrubEngine, "detect", detect)
    src = tmp_path / "notes.txt"
    src.write_text(text)
    return _cli(tmp_path, monkeypatch, "detect", str(src), *extra)


def _daemon_answers(monkeypatch, answer):
    """A running daemon that gives `answer(cwd, texts, overrides)`; the calls, recorded."""
    from pii_airlock import daemon

    calls = []

    def detect(cwd, texts, overrides=None):
        calls.append((cwd, texts, overrides))
        return answer(cwd, texts, overrides)

    monkeypatch.setattr(daemon, "detect", detect)
    return calls


def _no_engine(monkeypatch):
    from pii_airlock.engine import ScrubEngine

    def fail(self, *_a, **_k):
        raise AssertionError("detect loaded the models although the daemon answered")

    monkeypatch.setattr(ScrubEngine, "detect", fail)


@pytest.mark.parametrize("extra", [[], ["--json"]])
def test_detect_asks_a_running_daemon(tmp_path, monkeypatch, extra):
    """Its models are loaded: no load of seconds in this process. Same report as here."""
    here = _detect(tmp_path, monkeypatch, "call Jean Dupont today", *extra)
    calls = _daemon_answers(monkeypatch, lambda cwd, texts, overrides: [
        [("PERSON", 5, 16, 0.85), ("CLIENT", 10, 16, 1.0)]])
    _no_engine(monkeypatch)

    result = _cli(tmp_path, monkeypatch, "detect", str(tmp_path / "notes.txt"), *extra)

    assert (result.exit_code, result.output) == (here.exit_code, here.output)
    assert calls == [(str(tmp_path), ["call Jean Dupont today"], {})]


def test_detect_sends_its_lang_and_threshold_to_the_daemon(tmp_path, monkeypatch):
    calls = _daemon_answers(monkeypatch, lambda cwd, texts, overrides: [[]])
    _no_engine(monkeypatch)
    (tmp_path / "notes.txt").write_text("nothing here")

    result = _cli(tmp_path, monkeypatch, "detect", str(tmp_path / "notes.txt"),
                  "--lang", "fr", "--threshold", "0.7")

    assert result.exit_code == 0
    assert calls[0][2] == {"languages": ["fr"], "score_threshold": 0.7}


@pytest.mark.parametrize("reply", ["none", "error"])
def test_detect_runs_here_when_the_daemon_does_not_answer(tmp_path, monkeypatch, reply):
    from pii_airlock import daemon

    def answer(cwd, texts, overrides):
        if reply == "error":
            raise daemon.DaemonError("model not installed")
        return None

    calls = _daemon_answers(monkeypatch, answer)
    result = _detect(tmp_path, monkeypatch, "call Jean Dupont today")

    assert len(calls) == 1
    assert result.exit_code == 1 and "'Jean Dupont'" in result.output


def test_detect_with_the_daemon_off_never_asks_it(tmp_path, monkeypatch):
    calls = _daemon_answers(monkeypatch, lambda *_a: pytest.fail("asked the daemon"))
    monkeypatch.setattr(text, "_build_config",
                        lambda lang, threshold: common.load_config({"hook_daemon": "off"}))

    result = _detect(tmp_path, monkeypatch, "call Jean Dupont today")

    assert result.exit_code == 1 and calls == []


def test_detect_never_starts_a_daemon(tmp_path, monkeypatch):
    from pii_airlock import daemon

    monkeypatch.setattr(daemon, "spawn", lambda cwd=None: pytest.fail("started a daemon"))
    assert _detect(tmp_path, monkeypatch, "call Jean Dupont today").exit_code == 1


def test_detect_exits_1_with_one_line_per_replaced_value(tmp_path, monkeypatch):
    result = _detect(tmp_path, monkeypatch, "call Jean Dupont today")
    assert result.exit_code == 1
    lines = result.output.strip().splitlines()
    assert len(lines) == 1 and "'Jean Dupont'" in lines[0] and "[5:16]" in lines[0]


def test_detect_json(tmp_path, monkeypatch):
    import json

    result = _detect(tmp_path, monkeypatch, "call Jean Dupont today", "--json")
    assert result.exit_code == 1
    assert json.loads(result.output) == [
        {"entity": "CLIENT", "start": 5, "end": 16, "score": 1.0, "text": "Jean Dupont"}]


@pytest.mark.parametrize("extra,output", [((), "No PII detected.\n"), (("--json",), "[]\n")])
def test_detect_exits_0_when_nothing_is_found(tmp_path, monkeypatch, extra, output):
    result = _detect(tmp_path, monkeypatch, "nothing to see", *extra)
    assert (result.exit_code, result.output) == (0, output)


def _doctor(monkeypatch) -> tuple[int, str]:
    """(exit code, report) of `doctor` with the models and the gateway in place."""
    out = _capture_echo(monkeypatch)
    monkeypatch.setattr(health, "_config_or_error", lambda: (_fake_config({"en": "m"}), None))
    monkeypatch.setattr(health, "_missing_proxy_deps", lambda: [])
    monkeypatch.setattr(health, "_model_installed", lambda model: True)
    monkeypatch.setattr(health, "_model_problem", lambda model: None)
    monkeypatch.setattr(health, "_daemon_status", lambda config: "not running")
    code = 0
    try:
        health.doctor()
    except typer.Exit as exc:
        code = exc.exit_code
    return code, unstyle("\n".join(t for t, _ in out))


def test_doctor_reports_the_key_file(monkeypatch):
    from pii_airlock.token_key import key_path

    code, report = _doctor(monkeypatch)
    assert code == 0 and "· Key: none yet, made on first use" in report
    path = key_path()
    path.parent.mkdir(parents=True)
    path.write_bytes(bytes(32))
    path.chmod(0o600)
    assert f"✓ Key: {path}" in _doctor(monkeypatch)[1]
    if os.name != "nt":  # Windows has no group or other bits to check
        path.chmod(0o644)
        code, report = _doctor(monkeypatch)
        assert code == 0 and "! Key: other users can read it (chmod 600" in report
    path.write_bytes(b"short")
    code, report = _doctor(monkeypatch)
    assert code == 1 and "✗ Key: corrupt (5 bytes, not 32)" in report


def test_doctor_reports_a_project_that_is_not_trusted(project, monkeypatch):
    from pii_airlock.project import config_path

    code, report = _doctor(monkeypatch)
    assert code == 0 and f"✓ Project: {project} (trusted)" in report
    config_path(project).write_text("hook_on_error: open\n")  # as after a `git pull`
    code, report = _doctor(monkeypatch)
    assert code == 0
    assert "! Project: settings not trusted, only stricter ones apply" in report
    assert "`pii-airlock trust`" in report


@pytest.mark.parametrize("extra,show_messages", [([], False), (["--show-messages"], True)],
                         ids=["default-off", "enabled"])
def test_proxy_passes_show_messages_to_run(monkeypatch, extra, show_messages):
    from typer.testing import CliRunner

    from pii_airlock import engine, proxy
    from pii_airlock.cli import services

    config = _fake_config({"en": "en_model"})
    fake_engine = object()
    calls = []

    def build_engine(passed_config):
        assert passed_config is config
        return fake_engine

    monkeypatch.setattr(services, "_build_config", lambda lang, threshold: config)
    monkeypatch.setattr(engine, "ScrubEngine", build_engine)
    monkeypatch.setattr(proxy, "run", lambda **kwargs: calls.append(kwargs))

    result = CliRunner().invoke(cli.app, ["proxy", *extra])

    assert result.exit_code == 0, result.output
    assert calls == [{
        "host": "127.0.0.1",
        "port": 8745,
        "upstreams": None,
        "engine": fake_engine,
        "show_messages": show_messages,
    }]
    assert calls[0]["show_messages"] is show_messages
    assert not hasattr(config, "show_messages")


def test_proxy_help_warns_about_personal_data(monkeypatch):
    from typer.testing import CliRunner

    from pii_airlock.cli import services

    monkeypatch.setattr(
        services, "_build_config", lambda *_a: pytest.fail("--help must not load settings")
    )

    result = CliRunner().invoke(cli.app, ["proxy", "--help"])

    assert result.exit_code == 0, result.output
    help_text = " ".join(unstyle(result.output).replace("│", " ").split())
    assert "--show-messages" in help_text
    assert "Restored incoming text may expose personal data." in help_text


def test_daemon_status_says_when_hooks_pause_new_starts(monkeypatch):
    from pii_airlock import daemon

    config = SimpleNamespace(hook_daemon="auto")
    monkeypatch.setattr(daemon, "call", lambda message, timeout=None: None)
    assert health._daemon_status(config) == "not running (starts on the next hook call)"
    daemon.mark_start_failed()
    status = health._daemon_status(config)
    assert "did not answer" in status and "own process until" in status


def test_daemon_status_shows_the_log(monkeypatch):
    from pii_airlock import daemon
    from pii_airlock.cli import services

    monkeypatch.setattr(services, "_daemon_status", lambda config: "not running")
    echoed = _capture_echo(monkeypatch)
    services.daemon_status()
    assert [text for text, _ in echoed] == ["not running", f"Log: {daemon.log_path()}"]


def test_daemon_run_reports_crashes_through_the_daemon_entry_point(monkeypatch, tmp_path):
    from pii_airlock import daemon
    from pii_airlock.cli import services

    calls = []
    monkeypatch.setattr(daemon, "main", lambda argv: calls.append(argv) or 0)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(typer.Exit) as stopped:
        services.daemon_run()
    assert stopped.value.exit_code == 0 and calls == [["--cwd", str(tmp_path)]]
