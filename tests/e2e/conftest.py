"""Real spaCy models end to end (pytest -m eval): one engine per installed model set.

`small` is what the CI eval job downloads; `shipped` is the default install. A set runs
only when its own models are installed (no stand-in of another size), so each result
says what that set does.
"""

from __future__ import annotations

import pytest

from pii_scrub import models as model_store
from tests.eval.run_eval import SMALL_MODELS, _engine

MODEL_SETS = {
    "small": SMALL_MODELS,
    "shipped": {"en": "en_core_web_md", "fr": "fr_core_news_md"},
}

# Fake data only. One person, written in prose, in a tool call and in an e-mail.
PII = ["Sarah Johnson", "Sarah", "Johnson", "sarah.johnson@example.com"]

ENVIRONMENT = ("Working directory: /Users/dev/projects/acme-api\nIs a git repository: true\n"
               "Platform: darwin\nOS Version: Darwin 24.1.0\nToday's date: 2026-12-10")
PROMPT = ("Since Sarah Johnson changed src/billing/invoice.py, "
          "/Users/dev/projects/acme-api/bin/run-tests fails on useState in "
          "web/src/App.tsx. Mail sarah.johnson@example.com when it is fixed.")
CLEAN_PROMPT = ("Since commit 3f9c2a1b changed src/billing/invoice.py, "
                "/Users/dev/projects/acme-api/bin/run-tests fails on useState in "
                "web/src/App.tsx. Run it again with --maxfail=1 when it is fixed.")
COMMAND = "pytest -q tests/test_billing.py --maxfail=1"
OUTPUT = ('Traceback (most recent call last):\n'
          '  File "/Users/dev/projects/acme-api/src/billing/invoice.py", line 42, in total\n'
          '    return sum(line.amount for line in lines)\n'
          "AttributeError: 'NoneType' object has no attribute 'amount'\n"
          "FAILED tests/test_billing.py::test_total - AttributeError\n"
          "1 failed, 41 passed in 2.31s")
CONTACT = {"name": "Sarah Johnson", "email": "sarah.johnson@example.com"}

# Technical tokens that must leave the machine exactly as written.
KEEP = ["/Users/dev/projects/acme-api", "Darwin 24.1.0", "src/billing/invoice.py",
        "/Users/dev/projects/acme-api/bin/run-tests", "useState", "web/src/App.tsx", COMMAND,
        "Traceback (most recent call last)", "AttributeError",
        "tests/test_billing.py::test_total", "1 failed, 41 passed in 2.31s"]


def _installed(models: dict[str, str]) -> bool:
    """Each model itself, not another size standing in for it."""
    return all(m in str(model_store.locate(m) or "") for m in models.values())


@pytest.fixture(scope="session", params=sorted(MODEL_SETS))
def engine(request):
    pytest.importorskip("presidio_analyzer")
    models = MODEL_SETS[request.param]
    if not _installed(models):
        pytest.skip(f"models not installed: {', '.join(models.values())}")
    return _engine(models, "spacy")
