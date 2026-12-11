"""Start-up cost: every hook call is a new process, so what it imports is paid each time."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Loaded only by what needs them: the file handlers by `scrub` and `detect` on a file,
# the `regex` module by a custom pattern, the built-in recognizers by a detection run in
# this process (with the daemon up, the hook only sends the text and reads the answer).
_LAZY = ("regex", "pii_scrub.formats", "pii_scrub.recognizers",
         "presidio_analyzer", "spacy", "gliner", "torch")


def test_the_cli_and_the_hooks_start_without_detection_or_file_code():
    code = ("import sys\nimport pii_scrub.cli, pii_scrub.hooks._common, pii_scrub.daemon\n"
            f"print(' '.join(m for m in {_LAZY!r} if m in sys.modules))")
    out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True,
                         text=True, check=True).stdout
    assert out.split() == []
