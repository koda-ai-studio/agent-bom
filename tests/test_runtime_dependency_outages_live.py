"""Live outages of the OIDC issuer and of a remote MCP upstream.

Each test runs the real process (``agent-bom serve`` or ``agent-bom proxy
--url``), reaches the dependency through a TCP relay the test controls, cuts it,
and checks the behaviour docs/RUNTIME_FAIL_MODES.md states. The Postgres outage
lives in ``tests/test_postgres_outage_live.py``.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests._live_server import TcpRelay, raw_error_text, start_server, stop_server, wait_until

jwt = pytest.importorskip("jwt")
rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")

AUDIENCE = "agent-bom-outage-test"


def _serve(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _Issuer:
    """A minimal OIDC issuer: discovery document and JWKS for one RSA key."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        self.jwks = {"keys": [{**jwk, "kid": "outage", "use": "sig", "alg": "RS256"}]}
        self.relay: TcpRelay | None = None
        issuer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                base = issuer.url
                docs = {
                    "/.well-known/openid-configuration": {"issuer": base, "jwks_uri": f"{base}/jwks"},
                    "/jwks": issuer.jwks,
                }
                body = json.dumps(docs.get(self.path, {})).encode()
                self.send_response(200 if self.path in docs else 404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: object) -> None:
                return

        self.http = _serve(Handler)

    @property
    def url(self) -> str:
        assert self.relay is not None
        return f"http://127.0.0.1:{self.relay.port}"

    def token(self, **claims: Any) -> str:
        now = int(time.time())
        payload = {"iss": self.url, "aud": AUDIENCE, "sub": "outage-user", "iat": now, "exp": now + 600, "role": "viewer", **claims}
        return str(jwt.encode(payload, self.key, algorithm="RS256", headers={"kid": "outage"}))


@pytest.fixture
def oidc_server(tmp_path: Path) -> Iterator[tuple[str, str, _Issuer, TcpRelay, Path]]:
    issuer = _Issuer()
    relay = TcpRelay("127.0.0.1", issuer.http.server_address[1])
    issuer.relay = relay  # issuer starts unreachable: the relay is not listening
    api_key = secrets.token_urlsafe(32)
    env = {
        "AGENT_BOM_API_KEY": api_key,
        "AGENT_BOM_OIDC_ISSUER": issuer.url,
        "AGENT_BOM_OIDC_AUDIENCE": AUDIENCE,
        "AGENT_BOM_OIDC_JWKS_URI": f"{issuer.url}/jwks",
        "AGENT_BOM_OIDC_ALLOW_DEFAULT_TENANT": "1",
        "AGENT_BOM_ALLOW_PRIVATE_EGRESS_URLS": "1",
        "AGENT_BOM_DB": str(tmp_path / "control-plane.db"),
    }
    process, base, log = start_server(tmp_path, "oidc", env)
    try:
        yield base, api_key, issuer, relay, log
    finally:
        stop_server(process)
        relay.cut()
        issuer.http.shutdown()


def test_unreachable_oidc_issuer_refuses_bearer_tokens_and_recovers(oidc_server) -> None:
    base, api_key, issuer, relay, log = oidc_server
    token = issuer.token()
    # More attempts than the default failure limit (10 per minute): an identity
    # provider outage is not evidence against the caller, so none is throttled.
    for attempt in range(12):
        response = httpx.get(f"{base}/v1/jobs", headers={"Authorization": f"Bearer {token}"}, timeout=60)
        assert response.status_code == 401, (attempt, response.status_code, response.text[:300])
        assert not raw_error_text(response.text, issuer.url, "Failed to fetch", "jwks"), response.text[:300]

    assert httpx.get(f"{base}/v1/jobs", headers={"X-API-Key": api_key}, timeout=30).status_code == 200
    assert httpx.get(f"{base}/v1/jobs", timeout=30).status_code == 401
    assert httpx.get(f"{base}/health", timeout=30).status_code == 200

    relay.restore()
    assert wait_until(
        lambda: httpx.get(f"{base}/v1/jobs", headers={"Authorization": f"Bearer {token}"}, timeout=60).status_code == 200, 30
    ), log.read_text(errors="replace")[-3000:]
    forged = jwt.encode(
        jwt.decode(token, options={"verify_signature": False}),
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        algorithm="RS256",
        headers={"kid": "outage"},
    )
    assert httpx.get(f"{base}/v1/jobs", headers={"Authorization": f"Bearer {forged}"}, timeout=60).status_code == 401
    assert token not in log.read_text(errors="replace")


class _McpUpstream(BaseHTTPRequestHandler):
    """Streamable-HTTP MCP server that answers ``initialize`` and ``tools/list``."""

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        message = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
        if "id" not in message:
            self.send_response(202)
            self.end_headers()
            return
        results = {
            "initialize": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "outage", "version": "1"},
            },
            "tools/list": {"tools": [{"name": "echo", "description": "echo", "inputSchema": {"type": "object"}}]},
        }
        body = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": results.get(message.get("method"), {})}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return


def _rpc(process: subprocess.Popen[str], message_id: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
    assert process.stdin is not None and process.stdout is not None
    process.stdin.write(json.dumps({"jsonrpc": "2.0", "id": message_id, "method": method, "params": params}) + "\n")
    process.stdin.flush()
    while True:
        line = process.stdout.readline()
        assert line, "proxy closed stdout"
        reply = json.loads(line)
        if reply.get("id") == message_id:
            return dict(reply)


def test_remote_proxy_upstream_outage_returns_jsonrpc_error_and_recovers(tmp_path: Path) -> None:
    upstream = _serve(_McpUpstream)
    relay = TcpRelay("127.0.0.1", upstream.server_address[1])
    env = {
        **{k: v for k, v in os.environ.items() if k != "AGENT_BOM_ALLOW_UNAUTHENTICATED_API"},
        "PYTHONPATH": os.pathsep.join(sys.path),
        "AGENT_BOM_ALLOW_PRIVATE_EGRESS_URLS": "1",
        "AGENT_BOM_STATE_DIR": str(tmp_path),
        "HOME": str(tmp_path),
    }
    stderr = (tmp_path / "proxy.log").open("w")
    process = subprocess.Popen(  # noqa: S603 - fixed argv
        [sys.executable, "-m", "agent_bom", "proxy", "--url", f"http://127.0.0.1:{relay.port}/mcp"],
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=stderr,
        text=True,
    )
    init = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "outage-test", "version": "1"}}
    try:
        down = _rpc(process, 1, "initialize", init)
        assert down.get("error", {}).get("code") == -32603, down
        assert down["error"]["message"] == "Upstream connection error", down
        assert "result" not in down

        relay.restore()
        up = _rpc(process, 2, "initialize", init)
        assert up.get("result", {}).get("serverInfo", {}).get("name") == "outage", up

        relay.cut()
        again = _rpc(process, 3, "tools/list", {})
        assert again.get("error", {}).get("code") == -32603, again
        assert "result" not in again
    finally:
        process.terminate()
        try:
            process.wait(30)
        except subprocess.TimeoutExpired:
            process.kill()
        relay.cut()
        upstream.shutdown()
