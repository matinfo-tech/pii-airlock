"""Settings files are checked: a typo or a wrong value is reported, never ignored."""

from __future__ import annotations

import pytest

from pii_scrub import config as config_mod
from pii_scrub.config import check_settings, load_config
from pii_scrub.policy import PolicyError


def _user_config(text: str):
    config_mod.USER_FILE.write_text(text, encoding="utf-8")
    return load_config()


def test_a_bare_off_turns_the_daemon_off():
    """YAML reads `off` as false: the setting must still mean off."""
    config = _user_config("hook_daemon: off\nhook_fallback: REGEX\n")
    assert config.hook_daemon == "off"
    assert config.hook_fallback == "regex"


def test_an_unknown_setting_names_the_file_line_and_closest_key():
    with pytest.raises(PolicyError) as error:
        _user_config("languages: [en]\n\ndeny_lst:\n  - Project Falcon\n")
    message = str(error.value)
    assert f"{config_mod.USER_FILE}:3: deny_lst: unknown setting" in message
    assert "Did you mean `deny_list`?" in message


@pytest.mark.parametrize("text,problem", [
    ("hook_daemon: on\n", "not one of auto, off"),
    ("prompt_decision: allow\n", "not one of block, warn"),
    ("score_threshold: high\n", "number from 0 to 1"),
    ("score_thresholds: {PERSON: 2}\n", "score_thresholds.PERSON: must be a number"),
    ("hook_max_file_bytes: -1\n", "whole number"),
    ("code_aware: maybe\n", "true or false"),
    ("entity_actions: {IBAN_CODE: hide}\n", "'hide' is not one of"),
    ("languages: {en: true}\n", "list of words"),
    ("deny_list: 42\n", "deny_list: deny_list must be a list of terms"),
    ("ignored_project_keys: [x]\n", "unknown setting"),
])
def test_a_wrong_value_is_reported(text, problem):
    with pytest.raises(PolicyError, match="user-config.yaml:1: ") as error:
        _user_config(text)
    assert problem in str(error.value)


def test_a_single_word_is_a_list_of_one_word_not_of_letters():
    config = _user_config("languages: en\nallow_list: Acme\ndeny_list: {EMPLOYEE: Falcon}\n")
    assert config.languages == ["en"]
    assert "Acme" in config.allow_list and "A" not in config.allow_list
    assert config.deny_list["EMPLOYEE"] == ["Falcon"]


def test_the_bundled_defaults_pass_the_check():
    data = config_mod._read_yaml(config_mod._DEFAULT_FILE)
    assert check_settings(data, config_mod._DEFAULT_FILE)


def test_a_project_config_is_checked_before_it_is_tightened(tmp_path):
    from pii_scrub.project import config_path, init_project

    init_project(tmp_path)
    config_path(tmp_path).write_text("prompt_decison: warn\nhook_decision: deny\n",
                                     encoding="utf-8")
    cfg = load_config(cwd=tmp_path)  # not trusted: the typo is left out, the rest applies
    assert cfg.ignored_project_keys == ["prompt_decison (invalid)"]
    assert cfg.hook_decision == "deny"


def test_doctor_and_status_report_a_wrong_settings_file_instead_of_crashing():
    from click import unstyle
    from typer.testing import CliRunner

    from pii_scrub.cli import app

    config_mod.USER_FILE.write_text("hook_deamon: off\n", encoding="utf-8")
    runner = CliRunner()
    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 1
    assert "✗ Settings" in unstyle(doctor.output)
    assert "Did you mean `hook_daemon`?" in doctor.output
    status = runner.invoke(app, ["status"])
    assert status.exit_code == 0
    assert "hook_deamon: unknown setting" in status.output
    detect = runner.invoke(app, ["detect", "Hello"])
    assert detect.exit_code == 1
    assert detect.output.startswith("pii-airlock: ") and "Traceback" not in detect.output


def test_doctor_warns_when_the_regex_fallback_hides_names():
    from click import unstyle
    from typer.testing import CliRunner

    from pii_scrub.cli import app

    config_mod.USER_FILE.write_text("hook_fallback: regex\n", encoding="utf-8")
    out = unstyle(CliRunner().invoke(app, ["doctor"]).output)
    assert "! Fallback" in out and "names and places are not detected" in out
