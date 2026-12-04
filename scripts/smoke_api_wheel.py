#!/usr/bin/env python3
"""Boot an installed wheel's HTTP API and check that it answers requests.

Run this with the Python interpreter from a clean environment containing only an
unlocked ``pip install "dist/agent_bom-*.whl[api]"``. The locked test
environment never sees the dependency versions a fresh install resolves, so a
new release of a transitive dependency can break every request while the
locked suite stays green. This script starts the real ``agent-bom serve`` and
checks that requests are routed, authentication is enforced and an
authenticated read succeeds.
"""

from __future__ import annotations

import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

_BOOT_TIMEOUT_SECONDS = 120


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _status(url: str, headers: dict[str, str] | None = None) -> int:
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 - loopback URL built above
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def _wait_until_listening(base: str, server: subprocess.Popen[bytes]) -> None:
    deadline = time.monotonic() + _BOOT_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if server.poll() is not None:
            raise SystemExit(f"agent-bom serve exited with {server.returncode} before listening")
        try:
            _status(f"{base}/health")
            return
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            time.sleep(0.5)
    raise SystemExit(f"agent-bom serve did not listen within {_BOOT_TIMEOUT_SECONDS} s")


def main() -> int:
    executable = Path(sys.executable).with_name("agent-bom")
    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    api_key = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="agent-bom-api-smoke-") as state, tempfile.TemporaryFile() as log:
        env = {**os.environ, "AGENT_BOM_STATE_DIR": state, "HOME": state, "AGENT_BOM_API_KEY": api_key}
        server = subprocess.Popen(  # noqa: S603 - fixed argv, installed console script
            [str(executable), "serve", "--host", "127.0.0.1", "--port", str(port)],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            _wait_until_listening(base, server)
            checks = {
                "GET /health": (_status(f"{base}/health"), 200),
                "GET /openapi.json": (_status(f"{base}/openapi.json"), 200),
                "GET /v1/overview without a key": (_status(f"{base}/v1/overview"), 401),
                "GET /v1/overview with a key": (_status(f"{base}/v1/overview", {"X-API-Key": api_key}), 200),
            }
        finally:
            server.terminate()
            try:
                server.wait(30)
            except subprocess.TimeoutExpired:
                server.kill()
        failed = {name: got for name, (got, want) in checks.items() if got != want}
        for name, (got, want) in checks.items():
            print(f"{'ok  ' if got == want else 'FAIL'} {name}: {got} (want {want})")
        if failed:
            log.seek(0)
            sys.stdout.write(log.read().decode("utf-8", "replace")[-6000:])
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
