"""pii-airlock command-line interface.

Each module adds its commands to `app` when imported; the order below is the order of
`pii-airlock --help`.
"""

from __future__ import annotations

from .common import app

# isort: off
from . import text  # noqa: F401  scrub, restore, detect
from . import install  # noqa: F401  download-models, init, update, uninstall, install-hook
from . import health  # noqa: F401  status, doctor
from . import project  # noqa: F401  off, on, trust, allow, deny, action
from . import services  # noqa: F401  proxy, hook, daemon
# isort: on

__all__ = ["app"]
