"""Short recovery window for idempotent, pre-execution audit delivery."""

import asyncio
from typing import Any

import httpx

from agent_bom import config
from agent_bom.runtime.gateway_contracts import GatewayAuditSender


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
