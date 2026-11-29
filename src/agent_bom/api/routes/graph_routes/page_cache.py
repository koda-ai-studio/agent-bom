"""Per-process cache of ``GET /v1/graph`` node pages, kept as the gzip body the client receives.

A node page is a pure function of the snapshot rows at one paging revision,
the normalized request and, for the current estate, the coverage the wrapper
reports; it is never filtered by role. The key carries each of those plus the
role (conservatively), the tenant and the store, so an entry can answer only a
request whose fresh computation would produce the same bytes. Every snapshot
write issues a new paging revision, so nothing is invalidated explicitly: old
entries stop matching and age out of the byte-bounded LRU. Pages whose path
count depends on process state (no stored path index) are never cached.
"""

from __future__ import annotations

import gzip
import json
import threading
from collections import OrderedDict
from typing import Any, cast

from fastapi import Request
from fastapi.responses import JSONResponse, Response

from agent_bom.api.routes.graph_routes import _runtime
from agent_bom.api.routes.graph_routes.path_count import index_backed
from agent_bom.graph.adjacency_page import CURRENT_ESTATE_SCAN_PREFIX

_MAX_BYTES = 64 * 1024 * 1024
_MAX_ENTRY_BYTES = 16 * 1024 * 1024
_MAX_ENTRIES = 512
_LOCK = threading.Lock()
_CACHE: OrderedDict[tuple[Any, ...], bytes] = OrderedDict()
_BYTES = 0


def clear() -> None:
    global _BYTES
    with _LOCK:
        _CACHE.clear()
        _BYTES = 0


def size_bytes() -> int:
    with _LOCK:
        return _BYTES


def cache_key(*, store: Any, tenant: str, identity: tuple[str, str], request: tuple[Any, ...], role: str, coverage: Any) -> tuple[Any, ...]:
    """The entry key: store, tenant, (scan, paging revision), normalized request, role and coverage."""
    coverage_key = json.dumps(coverage, sort_keys=True, default=str) if coverage is not None else ""
    return (id(store), tenant, identity[0], identity[1], request, role, coverage_key)


def get(key: tuple[Any, ...]) -> bytes | None:
    with _LOCK:
        body = _CACHE.get(key)
        if body is not None:
            _CACHE.move_to_end(key)
        return body


def put(key: tuple[Any, ...], body: bytes) -> None:
    global _BYTES
    if len(body) > _MAX_ENTRY_BYTES:
        return
    with _LOCK:
        previous = _CACHE.pop(key, None)
        _BYTES -= len(previous or b"")
        _CACHE[key] = body
        _BYTES += len(body)
        while _CACHE and (_BYTES > _MAX_BYTES or len(_CACHE) > _MAX_ENTRIES):
            _old, evicted = _CACHE.popitem(last=False)
            _BYTES -= len(evicted)


def compress(body: bytes) -> bytes:
    """The body as the API's gzip middleware would send it (level 6)."""
    return gzip.compress(body, compresslevel=6, mtime=0)


def respond(request: Request, compressed: bytes) -> Response:
    """The cached page in the encoding the client accepts."""
    if "gzip" in request.headers.get("accept-encoding", "").lower():
        return Response(
            content=compressed,
            media_type=JSONResponse.media_type,
            headers={"Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
        )
    return Response(content=gzip.decompress(compressed), media_type=JSONResponse.media_type, headers={"Vary": "Accept-Encoding"})


def request_role(request: Request) -> str:
    return str(getattr(request.state, "api_key_role", "") or "")


def lookup(request: Request, store: Any, *, tenant: str, identity: tuple[str, str] | None) -> tuple[Any, Response | None]:
    """``(key, cached response or None)`` for one node-page request; no key without a pinned revision.

    The request part of the key is the query string as sent, so equivalent spellings miss rather than share.
    """
    if identity is None:
        return None, None
    parts = tuple(sorted(request.query_params.multi_items()))
    coverage = None
    reader = getattr(store, "current_view_coverage", None)
    if identity[0].startswith(CURRENT_ESTATE_SCAN_PREFIX) and callable(reader):
        coverage = reader(tenant_id=tenant, scan_id=identity[0])
    key = cache_key(store=store, tenant=tenant, identity=identity, request=parts, role=request_role(request), coverage=coverage)
    body = get(key)
    return key, (respond(request, body) if body is not None else None)


async def encoded(request: Request, key: tuple[Any, ...] | None, encode: Any, /, **kwargs: Any) -> Response:
    """Encode the page off the event loop (``kwargs`` carry its ``tenant`` and ``identity``), then keep it when allowed."""
    response = await _runtime._graph_compute_call(encode, **kwargs)
    tenant, identity = kwargs["tenant"], kwargs["identity"]
    if key is None or identity is None:
        return cast(Response, response)
    return cast(Response, await _runtime._graph_compute_call(remember, request, key, response, tenant=tenant, identity=identity))


def remember(request: Request, key: tuple[Any, ...], response: Response, *, tenant: str, identity: tuple[str, str]) -> Response:
    """Keep a computed page when its path count came from the stored index; answer in the client's encoding."""
    if response.status_code != 200 or not index_backed(tenant, identity[0], identity[1]):
        return response
    compressed = compress(bytes(response.body))
    put(key, compressed)
    return respond(request, compressed)


__all__ = ["cache_key", "clear", "compress", "encoded", "get", "lookup", "put", "remember", "request_role", "respond", "size_bytes"]
