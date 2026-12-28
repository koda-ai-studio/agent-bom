"""A shared retry budget for the reads of one addressed graph page."""

import asyncio
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from time import monotonic
from typing import Any, TypeVar

from agent_bom import config
from agent_bom.api.current_graph import CURRENT_PREFIX
from agent_bom.api.postgres_transport import postgres_operational_errors

_Result = TypeVar("_Result")


@dataclass
class _Budget:
    deadline: float
    retries: int = 0


_budget: ContextVar[_Budget | None] = ContextVar("graph_page_recovery", default=None)


@contextmanager
def page_recovery(enabled: bool, scan: str) -> Iterator[None]:
    addressed = enabled and scan and not scan.startswith(CURRENT_PREFIX)
    token = _budget.set(_Budget(monotonic() + config.FAILOVER_GRACE_SECONDS) if addressed else None)
    try:
        yield
    finally:
        _budget.reset(token)


async def read_store(fn: Callable[..., _Result], /, *args: Any, **kwargs: Any) -> _Result:
    """Keep the reservation and tenant context. Never detach a still-running query."""
    budget = _budget.get()
    while True:
        try:
            return await asyncio.to_thread(fn, *args, **kwargs)
        except postgres_operational_errors() as exc:
            # Includes pool timeouts. Exclude cancellations, auth and transaction errors.
            state = getattr(exc, "sqlstate", None)
            if (
                budget is None
                or budget.retries >= config.FAILOVER_GRACE_SECONDS // 10
                or state not in {None, "08003", "08006", "57P01", "57P02", "57P03"}
            ):
                raise
            delay = min(5, 0.5 * (2**budget.retries))
            if monotonic() + delay >= budget.deadline:
                raise
            budget.retries += 1
            await asyncio.sleep(delay)
            if monotonic() >= budget.deadline:
                raise
