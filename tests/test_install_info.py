"""How pii-airlock was installed, and the commands `update` / `uninstall` give for it."""

from __future__ import annotations

import sys

from pii_scrub import install_info


def test_homebrew_is_recognised_from_the_cellar(tmp_path):
    prefix = tmp_path / "Cellar" / "pii-airlock" / "0.9.2" / "libexec"
    found = install_info.detect(prefix, editable=False)
    assert found.method == "homebrew"
    assert found.upgrade == ("brew", "upgrade", "pii-airlock")
    assert found.remove == ("brew", "uninstall", "pii-airlock")


def test_pipx_and_uv_are_recognised_from_their_marker_files(tmp_path):
    (tmp_path / "pipx_metadata.json").write_text("{}")
    assert install_info.detect(tmp_path, editable=False).upgrade == (
        "pipx", "upgrade", "pii-airlock")

    uv = tmp_path / "uv"
    uv.mkdir()
    (uv / "uv-receipt.toml").write_text("")
    found = install_info.detect(uv, editable=False)
    assert found.method == "uv"
    assert found.remove == ("uv", "tool", "uninstall", "pii-airlock")


def test_anything_else_is_pip_in_the_running_python(tmp_path):
    found = install_info.detect(tmp_path, editable=False)
    assert found.method == "pip"
    assert found.upgrade == (sys.executable, "-m", "pip", "install", "--upgrade", "pii-airlock")


def test_a_development_checkout_has_no_upgrade_command(tmp_path):
    found = install_info.detect(tmp_path / "Cellar", editable=True)
    assert found.method == "dev" and found.upgrade is None


def test_version_comparison():
    assert install_info.is_newer("0.10.0", "0.9.2")
    assert not install_info.is_newer("0.9.2", "0.9.2")
    assert not install_info.is_newer("not-a-version", "0.9.2")


def test_command_text_quotes_paths_with_spaces():
    assert install_info.command_text(("/My Python/python", "-m", "pip")) == (
        "'/My Python/python' -m pip")
