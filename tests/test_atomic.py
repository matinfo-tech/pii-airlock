"""Files written whole or not at all: a crash mid-write keeps the previous version."""

from __future__ import annotations

import os
import stat

import pytest

from pii_scrub import atomic
from pii_scrub.mapping import Mapping


def _fail_rename(monkeypatch):
    def replace(src, dst):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(atomic.os, "replace", replace)


def test_a_failed_write_keeps_the_previous_file_and_leaves_no_temp(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    path.write_text('{"hooks": {}}\n')
    _fail_rename(monkeypatch)
    with pytest.raises(OSError):
        atomic.write(path, '{"hooks": {"half"')
    assert path.read_text() == '{"hooks": {}}\n'
    assert [p.name for p in tmp_path.iterdir()] == ["settings.json"]


def test_a_mapping_survives_a_save_that_fails(tmp_path, monkeypatch):
    path = tmp_path / "notes.txt.pii-map.json"
    first = Mapping()
    token = first.token_for("PERSON", "Jean Dupont")
    first.save(path)
    second = Mapping()
    second.token_for("PERSON", "Marie Curie")
    _fail_rename(monkeypatch)
    with pytest.raises(OSError):
        second.save(path)
    assert Mapping.load(path).restore(token) == "Jean Dupont"


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes")
def test_modes(tmp_path):
    shared = tmp_path / "settings.json"
    shared.write_text("{}")
    shared.chmod(0o644)
    atomic.write(shared, "{}\n")
    assert stat.S_IMODE(shared.stat().st_mode) == 0o644  # an existing file keeps its mode
    private = tmp_path / "map.json"
    private.write_text("{}")
    private.chmod(0o644)
    atomic.write(private, "{}", mode=0o600)
    assert stat.S_IMODE(private.stat().st_mode) == 0o600  # a map is always owner-only


@pytest.mark.skipif(os.name == "nt", reason="symlinks need privileges on Windows")
def test_a_symlinked_file_stays_a_symlink(tmp_path):
    """Dotfile managers link ~/.claude/settings.json: the link is kept, its target updated."""
    target = tmp_path / "dotfiles" / "settings.json"
    target.parent.mkdir()
    target.write_text("{}")
    link = tmp_path / "settings.json"
    link.symlink_to(target)
    atomic.write(link, '{"hooks": {}}')
    assert link.is_symlink() and target.read_text() == '{"hooks": {}}'
