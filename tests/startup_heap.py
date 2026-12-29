"""Isolate tests that change the process-wide startup heap."""

import gc
from collections.abc import Iterator
from contextlib import contextmanager

from agent_bom.api import server_storage


def _reset_startup_heap() -> None:
    # An unfrozen heap with a cached startup call skips the next API freeze.
    gc.unfreeze()
    server_storage._freeze_startup_heap.cache_clear()


@contextmanager
def isolated_startup_heap() -> Iterator[None]:
    _reset_startup_heap()
    try:
        yield
    finally:
        _reset_startup_heap()
