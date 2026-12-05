"""Browser sign-in smoke for the deploy lane.

Runs ``ui/e2e-deployed`` with Playwright against a deployed UI origin: sign in
the way the deployment documents, see seeded data, reload, sign out. Compose
serves the UI on one origin that already forwards ``/v1`` to the API. On Helm
the pilot profile routes by path at its ingress; kind has no ingress
controller, so :class:`PathRouter` forwards the same path prefixes the pilot
values give the API and everything else to the UI.
"""

from __future__ import annotations

import http.client
import os
import shutil
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from common import REPO_ROOT, RESULTS_DIR, LaneResult, run_measured, tail

UI_DIR = REPO_ROOT / "ui"
CONFIG = "playwright.deployed.config.ts"
# ``controlPlane.ingress.hosts[0].apiPaths`` in the SQLite pilot values; a unit test keeps them in step.
PILOT_API_PATHS = ("/v1", "/scim", "/health", "/docs", "/redoc", "/openapi.json", "/ws")
_HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade"}


def routes_to_api(path: str, api_paths: tuple[str, ...] = PILOT_API_PATHS) -> bool:
    """Ingress ``Prefix`` matching: whole path segments, so ``/v1x`` is not ``/v1``."""
    bare = path.split("?", 1)[0]
    return any(bare == prefix or bare.startswith(prefix.rstrip("/") + "/") for prefix in api_paths)


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Chromium resets keep-alive connections it no longer needs; that is not a lane failure.
        if isinstance(sys.exc_info()[1], ConnectionError):
            return
        super().handle_error(request, client_address)


class PathRouter:
    """A loopback reverse proxy that splits requests the way the pilot ingress does."""

    def __init__(self, api_base: str, ui_base: str, api_paths: tuple[str, ...] = PILOT_API_PATHS) -> None:
        targets = {True: urllib.parse.urlsplit(api_base), False: urllib.parse.urlsplit(ui_base)}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _forward(self) -> None:
                # Origin-form paths only: an absolute or scheme-relative target
                # never reaches http.client, so the upstream host stays fixed.
                path = self.path
                if not path.startswith("/") or path.startswith("//") or any(ch in path for ch in "\r\n"):
                    self.send_error(400, "origin-form request target required")
                    return
                target = targets[routes_to_api(path, api_paths)]
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else None
                headers = {key: value for key, value in self.headers.items() if key.lower() not in _HOP_BY_HOP}
                connection = http.client.HTTPConnection(target.hostname or "127.0.0.1", target.port, timeout=120)
                try:
                    connection.request(self.command, path, body=body, headers=headers)
                    upstream = connection.getresponse()
                    payload = upstream.read()
                    status, reason, upstream_headers = upstream.status, upstream.reason, upstream.getheaders()
                except OSError as exc:
                    status, reason, upstream_headers, payload = (
                        502,
                        "Bad Gateway",
                        [],
                        f"upstream unavailable: {type(exc).__name__}".encode(),
                    )
                finally:
                    connection.close()
                try:
                    self.send_response(status, reason)
                    for key, value in upstream_headers:
                        if key.lower() in _HOP_BY_HOP or key.lower() == "content-length":
                            continue
                        if any(ch in f"{key}{value}" for ch in "\r\n"):
                            continue  # never let an upstream header split the response
                        self.send_header(key, value)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                except ConnectionError:
                    # The browser abandoned the request (a navigation cancels in-flight fetches).
                    self.close_connection = True

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_HEAD = _forward  # noqa: N815 - BaseHTTPRequestHandler dispatch names

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - signature from the base class
                return

        self.server = _QuietServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> PathRouter:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def smoke_command() -> list[str]:
    return ["npx", "playwright", "test", "--config", CONFIG]


def smoke_env(base_url: str, api_key: str | None, output_dir: str, base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env.pop("AGENT_BOM_SMOKE_API_KEY", None)
    env.update({"AGENT_BOM_SMOKE_BASE_URL": base_url, "AGENT_BOM_SMOKE_OUTPUT_DIR": output_dir, "CI": env.get("CI", "1")})
    if api_key:
        env["AGENT_BOM_SMOKE_API_KEY"] = api_key
    return env


def run_browser_smoke(result: LaneResult, prefix: str, base_url: str, api_key: str | None = None) -> bool:
    """Run the deployed sign-in spec; one check, with the Playwright tail as its detail."""
    if shutil.which("npx") is None or not (UI_DIR / "node_modules" / "@playwright" / "test").exists():
        return result.check(f"{prefix}_browser_login_smoke", False, "Playwright is not installed: run npm ci in ui/")
    output_dir = str(RESULTS_DIR / "playwright" / prefix)
    run = run_measured(smoke_command(), env=smoke_env(base_url, api_key, output_dir), cwd=UI_DIR, timeout=600)
    result.measurements[f"{prefix}_browser_login_smoke_seconds"] = run.seconds
    output = run.stdout + run.stderr
    # A skipped test is not a pass: exactly the test for this deployment's documented sign-in must run.
    passed = run.returncode == 0 and "1 passed" in output and "failed" not in output
    if api_key:
        output = output.replace(api_key, "[redacted]")
    return result.check(f"{prefix}_browser_login_smoke", passed, f"exit {run.returncode}\n{tail(output, 30)}")
