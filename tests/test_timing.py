"""The wall-clock helper forgives one stalled run, not a slow one."""

from __future__ import annotations

import time

from tests.timing import runs_within


def test_work_slow_on_every_run_fails_after_three_tries():
    calls = []
    assert not runs_within(0.01, lambda: (calls.append(1), time.sleep(0.02)))
    assert len(calls) == 3


def test_one_stalled_run_is_forgiven():
    delays = iter([0.05, 0.0])
    assert runs_within(0.02, lambda: time.sleep(next(delays)))
