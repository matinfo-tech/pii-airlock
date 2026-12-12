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


_METHODS = ("pipx", "uv", "homebrew", "pip", "dev")


def _installs(tmp_path):
    """One install per method. Made before `os.name` is patched: pathlib reads it."""
    markers = {"pipx": "pipx_metadata.json", "uv": "uv-receipt.toml"}
    found = {}
    for method in _METHODS:
        prefix = tmp_path / ("Cellar" if method == "homebrew" else method)
        prefix.mkdir()
        if method in markers:
            (prefix / markers[method]).write_text("")
        found[method] = install_info.detect(prefix, editable=method == "dev")
    return found


def _reinstall_all(tmp_path, monkeypatch, system, python=None):
    installs = _installs(tmp_path)
    monkeypatch.setattr(install_info.os, "name", system)
    return {method: install_info.reinstall(found, python) for method, found in installs.items()}


def test_reinstall_uses_the_tool_that_installed_it(tmp_path, monkeypatch):
    assert _reinstall_all(tmp_path, monkeypatch, "posix") == {
        "pipx": ("pipx", "reinstall", "pii-airlock"),
        "uv": ("uv", "tool", "install", "--reinstall", "pii-airlock"),
        "homebrew": ("brew", "reinstall", "pii-airlock"),
        "pip": (sys.executable, "-m", "pip", "install", "--force-reinstall", "pii-airlock"),
        "dev": None,
    }


def test_reinstall_on_another_python(tmp_path, monkeypatch):
    assert _reinstall_all(tmp_path, monkeypatch, "posix", "3.14") == {
        "pipx": ("pipx", "reinstall", "--python", "python3.14", "pii-airlock"),
        "uv": ("uv", "tool", "install", "--reinstall", "--python", "3.14", "pii-airlock"),
        "homebrew": None,  # the formula chooses its Python
        "pip": ("python3.14", "-m", "pip", "install", "pii-airlock"),
        "dev": None,
    }


def test_reinstall_on_another_python_on_windows(tmp_path, monkeypatch):
    found = _reinstall_all(tmp_path, monkeypatch, "nt", "3.14")
    assert found["pipx"] == ("pipx", "reinstall", "--python", "3.14", "pii-airlock")
    assert found["pip"] == ("py", "-3.14", "-m", "pip", "install", "pii-airlock")
