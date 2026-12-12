"""The smoke kit (scripts/smoke.py) on this checkout's command (pytest -m eval).

The kit is what a person runs after installing, on any computer; here it runs on every
pull request, and every week on Windows and macOS (long-tests.yml), so a check that fails
on one of them fails in CI first.
"""

from __future__ import annotations

import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

from tests.e2e.conftest import MODEL_SETS, _installed

pytestmark = pytest.mark.eval

ROOT = Path(__file__).resolve().parents[2]


def test_the_smoke_kit_passes_on_this_checkout():
    exe = "pii-airlock.exe" if sys.platform == "win32" else "pii-airlock"
    cli = Path(sysconfig.get_path("scripts")) / exe
    if not cli.is_file():
        pytest.skip("pii-airlock is not installed here (pip install -e .)")
    if not _installed(MODEL_SETS["shipped"]):  # the kit runs the default settings
        pytest.skip("the default models are not installed")
    env = {**os.environ, "PYTHONPATH": str(ROOT)}  # this checkout, whatever is installed
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "smoke.py"), "--cli", str(cli)],
                            capture_output=True, text=True, encoding="utf-8", env=env,
                            timeout=900, check=False)
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]
