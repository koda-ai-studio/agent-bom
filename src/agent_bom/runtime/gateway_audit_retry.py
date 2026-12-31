"""Short recovery window for idempotent, pre-execution audit delivery."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx

from agent_bom import config
from agent_bom.runtime.gateway_contracts import GatewayAuditSender


def receipt_deadline() -> float:
    """End of the recovery window for a caller arriving now."""
    return asyncio.get_running_loop().time() + config.FAILOVER_GRACE_SECONDS


@asynccontextmanager
async def queue_slot(lock: asyncio.Lock, deadline: float | None) -> AsyncIterator[bool]:
    """Hold ``lock``, or yield False once ``deadline`` passes in the queue.

    Waiting counts against the caller's own window, so failed attempts ahead of
    it cannot stack up. False means no delivery was attempted for this caller.
    """
    acquired = True
    try:
        async with asyncio.timeout_at(deadline):
            await lock.acquire()
    except TimeoutError:
        acquired = False
    try:
        yield acquired
    finally:
        if acquired:
            lock.release()


async def send_for_receipt(sender: GatewayAuditSender, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
    """Replay only the same keyed batch, never a tool or a rejected receipt."""
    retries = config.FAILOVER_GRACE_SECONDS // 5
    for attempt in range(retries + 1):
        try:
            return await sender(payload, headers)
        except (httpx.HTTPStatusError, httpx.TimeoutException, httpx.NetworkError) as exc:
            if attempt == retries or not payload.get("idempotency_key"):
                raise
            delay = min(2**attempt, 5)
            if isinstance(exc, httpx.HTTPStatusError):
                if exc.response.status_code != 503:
                    raise
                retry = exc.response.headers.get("Retry-After", "0")
                if not retry.isascii() or not retry.isdecimal() or len(retry) > 2 or int(retry) >= config.FAILOVER_GRACE_SECONDS:
                    raise
                delay = max(delay, int(retry))
            await asyncio.sleep(delay)
    raise AssertionError("unreachable")
