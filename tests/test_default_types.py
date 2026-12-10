"""Entity types that are off unless asked for."""

from pii_scrub.config import _DEFAULT_FILE, Config, _read_yaml


def test_uuid_is_off_by_default_and_can_be_turned_back_on():
    bundled = Config().merged_with(_read_yaml(_DEFAULT_FILE))
    for cfg in (Config(), bundled):
        assert cfg.action_for("UUID") == "allow"
    assert Config(entity_actions={"UUID": "tokenize"}).action_for("UUID") == "tokenize"
    assert Config(entities=["UUID"]).action_for("UUID") == "tokenize"


def test_the_bundled_defaults_match_the_built_in_ones():
    bundled = Config().merged_with(_read_yaml(_DEFAULT_FILE))
    assert sorted(bundled.exclude_entities) == sorted(Config().exclude_entities)
