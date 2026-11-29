"""A private API process for the connected-scale qualification.

Every instance gets its own HOME, state directory and free port, signs in
callers through the trusted-proxy headers (so tenants are real tenants), and
samples its own resident set size, children included, while it runs.
"""

from __future__ import annotations

import os
import secrets
import socket
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import psutil

ROOT = Path(__file__).resolve().parents[1]


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def quantiles(values: list[float]) -> dict[str, float | int]:
    """p50/p95/max in milliseconds; ``count`` says how many samples back them."""
    if not values:
        return {"count": 0}
    ordered = sorted(values)

    def pick(pct: float) -> float:
        return ordered[min(len(ordered) - 1, int(round(pct * (len(ordered) - 1))))]

    return {
        "count": len(ordered),
        "p50_ms": round(statistics.median(ordered) * 1000, 1),
        "p95_ms": round(pick(0.95) * 1000, 1),
        "max_ms": round(ordered[-1] * 1000, 1),
    }


@dataclass
class RssSampler:
    pid: int
    interval: float = 0.25
    peak_bytes: int = 0
    _stop: threading.Event = field(default_factory=threading.Event)
    _thread: threading.Thread | None = None

    def current(self) -> int:
        try:
            proc = psutil.Process(self.pid)
            return proc.memory_info().rss + sum(child.memory_info().rss for child in proc.children(recursive=True))
        except psutil.Error:
            return 0

    def _run(self) -> None:
        while not self._stop.is_set():
            self.peak_bytes = max(self.peak_bytes, self.current())
            self._stop.wait(self.interval)

    def start(self) -> RssSampler:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def reset(self) -> None:
        self.peak_bytes = self.current()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join()


class ApiInstance:
    """``uvicorn agent_bom.api.server:app`` over a seeded graph database."""

    def __init__(self, workdir: Path, graph_db: Path, *, nice: int = 5) -> None:
        self.workdir = workdir
        self.port = free_port()
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.secret = secrets.token_hex(24)
        home = workdir / "home"
        state = workdir / "state"
        home.mkdir(parents=True, exist_ok=True)
        state.mkdir(parents=True, exist_ok=True)
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("AGENT_BOM_", "DATABASE_URL", "PG")) and key not in {"HOME"}
        }
        env.update(
            {
                "HOME": str(home),
                "AGENT_BOM_HOME": str(home / ".agent-bom"),
                "AGENT_BOM_STATE_DIR": str(state),
                "AGENT_BOM_DB": str(state / "api.db"),
                "AGENT_BOM_GRAPH_DB": str(graph_db),
                "AGENT_BOM_TRUST_PROXY_AUTH": "1",
                "AGENT_BOM_TRUST_PROXY_AUTH_SECRET": self.secret,
                "PYTHONPATH": str(ROOT / "src"),
            }
        )
        self.log_path = workdir / "api.log"
        self._log = self.log_path.open("wb")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "agent_bom.api.server:app", "--host", "127.0.0.1", "--port", str(self.port)],
            env=env,
            cwd=workdir,
            stdout=self._log,
            stderr=subprocess.STDOUT,
            preexec_fn=(lambda: os.nice(nice)) if nice else None,
        )
        self.rss = RssSampler(self.process.pid).start()

    def headers(self, tenant: str, role: str = "admin") -> dict[str, str]:
        return {
            "X-Agent-Bom-Role": role,
            "X-Agent-Bom-Tenant-ID": tenant,
            "X-Agent-Bom-Subject": f"qualification@{tenant}",
            "X-Agent-Bom-Proxy-Secret": self.secret,
        }

    def wait_ready(self, timeout: float = 180.0) -> float:
        began = time.monotonic()
        with httpx.Client(base_url=self.base_url, timeout=2) as client:
            while time.monotonic() - began < timeout:
                if self.process.poll() is not None:
                    raise RuntimeError(f"API exited during start-up; see {self.log_path}")
                try:
                    if client.get("/health").status_code == 200:
                        return time.monotonic() - began
                except httpx.HTTPError:
                    pass  # still starting
                time.sleep(0.2)
        raise TimeoutError(f"API not ready after {timeout:.0f} s; see {self.log_path}")

    def stop(self) -> dict[str, Any]:
        self.rss.stop()
        self.process.terminate()
        try:
            self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self._log.close()
        return {"peak_rss_mib": round(self.rss.peak_bytes / 2**20)}
