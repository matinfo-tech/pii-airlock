"""Wall-clock checks that a busy CI runner does not fail by chance."""

from __future__ import annotations

import time
from collections.abc import Callable


def runs_within(seconds: float, work: Callable[[], object], tries: int = 3) -> bool:
    """Whether one of `tries` runs of `work` finishes within `seconds`.

    A shared runner can stall one run (2.06 s once on macOS Intel, for a scan that takes
    about 0.07 s on a laptop). A real slowdown, such as a scan that restarts at every
    position, is slow on every run. Only for work that caches nothing between runs.
    """
    for _ in range(tries):
        start = time.perf_counter()
        work()
        if time.perf_counter() - start < seconds:
            return True
    return False
