"""API-key verification must not block the event loop or serialize scrypt.

``APIKeyMiddleware.dispatch`` awaits ``store.verify(raw_key)``, whose
``KeyStore.verify`` runs ``hashlib.scrypt`` (~21ms of CPU) — historically while
holding ``self._lock``. That stalled the async event loop for every auth and
serialized all concurrent verifies. The fix:

- ``KeyStore.verify`` holds ``_lock`` only long enough to snapshot the key list;
  the scrypt derivation runs lock-free, so concurrent verifies do not serialize.
- ``APIKeyMiddleware`` offloads ``store.verify`` to a worker thread
  (``anyio.to_thread.run_sync``) so the CPU work never runs on the loop.

Correctness (accept valid / reject invalid / respect revocation + expiry) is
preserved.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from starlette.testclient import TestClient

from agent_bom.api import auth as auth_mod
from agent_bom.api import middleware as middleware_mod
from agent_bom.api.auth import KeyStore, Role, create_api_key


def test_verify_runs_scrypt_outside_the_lock(monkeypatch):
    store = KeyStore()
    raw_key, api_key = create_api_key("svc", Role.ADMIN, tenant_id="t")
    store.add(api_key)

    real_verify = auth_mod.verify_api_key
    observed_unlocked: list[bool] = []

    def _instrumented(raw, stored_keys):
        # If the lock is still held here, the scrypt work is serialized behind it.
        acquired = store._lock.acquire(blocking=False)
        observed_unlocked.append(acquired)
        if acquired:
            store._lock.release()
        return real_verify(raw, stored_keys)

    monkeypatch.setattr(auth_mod, "verify_api_key", _instrumented)

    result = store.verify(raw_key)
    assert result is not None and result.key_id == api_key.key_id
    assert observed_unlocked == [True], "scrypt/verify must run outside KeyStore._lock"


def test_verify_correctness_preserved():
    store = KeyStore()
    raw_valid, valid = create_api_key("valid", Role.ADMIN, tenant_id="t")
    store.add(valid)

    raw_revoked, revoked = create_api_key("revoked", Role.ADMIN, tenant_id="t")
    store.add(revoked)
    removed = store.remove(revoked.key_id)
    assert removed is True

    raw_expired, expired = create_api_key("expired", Role.ADMIN, tenant_id="t")
    # Past expiry is rejected at creation, so set it directly to exercise the
    # is_usable() expiry path inside verify.
    expired.expires_at = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    store.add(expired)

    assert store.verify(raw_valid) is not None
    assert store.verify(raw_revoked) is None
    assert store.verify(raw_expired) is None
    assert store.verify("abom_not_a_real_key") is None


def _spy_run_sync(monkeypatch):
    real = middleware_mod.anyio.to_thread.run_sync
    offloaded: list[str] = []

    async def _spy(fn, /, *args, **kwargs):
        offloaded.append(getattr(fn, "__name__", repr(fn)))
        return await real(fn, *args, **kwargs)

    monkeypatch.setattr(middleware_mod.anyio.to_thread, "run_sync", _spy)
    return offloaded


def test_api_key_middleware_offloads_verify(monkeypatch):
    """APIKeyMiddleware.dispatch must offload the RBAC scrypt verify off the loop."""
    from agent_bom.api import server as api_server
    from agent_bom.api.auth import get_key_store, set_key_store

    # A configured credential (SCIM bearer) keeps APIKeyMiddleware installed even
    # under the conftest's unauthenticated opt-in, so the RBAC verify path runs.
    monkeypatch.setenv("AGENT_BOM_SCIM_BEARER_TOKEN", "scim-secret")
    api_server.configure_api(api_key=None)
    original = get_key_store()
    store = KeyStore()
    raw_key, api_key = create_api_key("alice@example.com", Role.ADMIN, tenant_id="tenant-alpha")
    store.add(api_key)
    set_key_store(store)

    offloaded = _spy_run_sync(monkeypatch)

    client = TestClient(api_server.app)
    try:
        response = client.get("/v1/auth/policy", headers={"Authorization": f"Bearer {raw_key}"})
    finally:
        set_key_store(original)

    assert response.status_code == 200, response.text
    assert "verify" in offloaded, f"middleware must offload store.verify off the loop; saw {offloaded}"


def test_rate_limit_tenant_scope_offloads_verify(monkeypatch):
    """RateLimitMiddleware bucketing must offload its scrypt verify off the loop.

    In the anonymous/demo deployment APIKeyMiddleware is removed, so this is the
    only key verification on the request path.
    """
    import asyncio
    from types import SimpleNamespace

    from agent_bom.api.auth import get_key_store, set_key_store

    original = get_key_store()
    store = KeyStore()
    raw_key, api_key = create_api_key("svc", Role.ADMIN, tenant_id="tenant-beta")
    store.add(api_key)
    set_key_store(store)

    offloaded = _spy_run_sync(monkeypatch)
    mw = middleware_mod.RateLimitMiddleware(lambda scope, receive, send: None)
    request = SimpleNamespace(state=SimpleNamespace(tenant_id="", auth_method=""), headers={})

    try:
        scope = asyncio.run(mw._resolve_tenant_scope(request, raw_key))
    finally:
        set_key_store(original)

    assert scope == "tenant-beta"
    assert "verify" in offloaded, f"rate-limit bucketing must offload verify; saw {offloaded}"


def test_proxy_audit_is_off_loop_and_completed_before_handler(monkeypatch):
    """Durable audit writes must not stall concurrent requests on the ASGI loop."""
    import threading

    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from agent_bom.api import audit_log

    secret = "proxy-audit-test-secret-at-least-32-characters"
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH", "1")
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH_SECRET", secret)
    events = []

    def record(action, **kwargs):
        events.append((action, threading.get_ident(), kwargs))

    async def handler(request):
        assert len(events) == 1, "audit must finish before dispatch"
        assert events[0][1] != threading.get_ident(), "audit storage must run off the event loop"
        return JSONResponse({"tenant": request.state.tenant_id})

    monkeypatch.setattr(audit_log, "log_action", record)
    app = Starlette(routes=[Route("/v1/auth/policy", handler)])
    app.add_middleware(middleware_mod.APIKeyMiddleware, api_key="")
    headers = {
        "X-Agent-Bom-Role": "admin",
        "X-Agent-Bom-Tenant-ID": "tenant-alpha",
        "X-Agent-Bom-Subject": "fixture-operator",
        "X-Agent-Bom-Proxy-Secret": secret,
    }
    with TestClient(app) as client:
        assert client.get("/v1/auth/policy", headers=headers).json() == {"tenant": "tenant-alpha"}
        denied = client.get("/v1/auth/policy", headers={**headers, "X-Agent-Bom-Proxy-Secret": "wrong"})
    assert denied.status_code == 401
    assert len(events) == 1
    assert events[0][0] == "auth.proxy_header_authenticated"
    assert events[0][2]["tenant_id"] == "tenant-alpha"
    assert events[0][2]["actor"] == "fixture-operator"


def test_proxy_audit_failure_stops_dispatch_until_recovery(monkeypatch, caplog):
    import secrets

    from starlette.applications import Starlette
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    from agent_bom.api import audit_log

    secret = secrets.token_urlsafe(32)
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH", "1")
    monkeypatch.setenv("AGENT_BOM_TRUST_PROXY_AUTH_SECRET", secret)
    attempts = []
    handled = []

    def record(action, **kwargs):
        attempts.append((action, kwargs["tenant_id"]))
        if len(attempts) <= 2:
            raise RuntimeError(secret)

    async def handler(request):
        handled.append(request.state.tenant_id)
        return JSONResponse({"ok": True})

    monkeypatch.setattr(audit_log, "log_action", record)
    app = Starlette(routes=[Route("/v1/scan", handler, methods=["GET", "POST"])])
    app.add_middleware(middleware_mod.APIKeyMiddleware, api_key="")
    headers = {
        "X-Agent-Bom-Role": "admin",
        "X-Agent-Bom-Tenant-ID": "tenant-alpha",
        "X-Agent-Bom-Subject": "fixture-operator",
        "X-Agent-Bom-Proxy-Secret": secret,
    }
    with TestClient(app) as client:
        for method in ("GET", "POST"):
            response = client.request(method, "/v1/scan", headers=headers)
            assert response.status_code == 503
            assert response.json()["error"]["code"] == "SERVICE_UNAVAILABLE"
            assert response.headers["Retry-After"] == "5"
            assert secret not in response.text and secret not in caplog.text
            assert handled == []
        recovered = client.post("/v1/scan", headers={**headers, "X-Agent-Bom-Tenant-ID": "tenant-beta"})
    assert recovered.status_code == 200
    assert handled == ["tenant-beta"]
    assert attempts == [("auth.proxy_header_authenticated", tenant) for tenant in ("tenant-alpha", "tenant-alpha", "tenant-beta")]
