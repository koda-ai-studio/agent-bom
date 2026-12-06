"""Stored findings digests under concurrent ingests and after a crash, with real API and ingest processes.

Each test runs ``agent-bom api`` as its own process on a SQLite file, so pushes
ingest in the API's spawned child exactly as deployed. Waits are bounded
polls of a state, never sleeps that assume a duration.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from scripts.generate_graph_benchmark_estate import generate_estate

psutil = pytest.importorskip("psutil")

PROXY_SECRET = "digest-processes-proxy-secret-0123456789"
ASYNC = {"Prefer": "respond-async"}
TERMINAL = {"stored", "failed"}


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _until(check: Callable[[], Any], timeout: float, what: str, poll: float = 0.1) -> Any:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(poll)
    raise AssertionError(f"timed out after {timeout}s waiting for {what}")


class Api:
    """One ``agent-bom api`` process; start retries a new port only when the port was taken."""

    def __init__(self, workdir: Path, name: str) -> None:
        self.workdir = workdir
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("AGENT_BOM_PUSH_INGEST")}
        self.env.update(
            PYTHONPATH=os.pathsep.join(sys.path),
            HOME=str(workdir / "home"),
            AGENT_BOM_STATE_DIR=str(workdir / "state"),
            AGENT_BOM_DB=str(workdir / "api.db"),
            AGENT_BOM_SKIP_UPDATE_CHECK="1",
            AGENT_BOM_AUDIT_HMAC_KEY="digest-processes-synthetic-audit-key",
            AGENT_BOM_TRUST_PROXY_AUTH="1",
            AGENT_BOM_TRUST_PROXY_AUTH_SECRET=PROXY_SECRET,
        )
        self.name = name
        self.process: subprocess.Popen[bytes] | None = None
        self.base = ""
        self.log = workdir / f"{name}.log"

    def start(self) -> Api:
        for attempt in range(5):
            port = _free_port()
            self.base = f"http://127.0.0.1:{port}"
            with self.log.open("ab") as log:
                self.process = subprocess.Popen(  # noqa: S603 - fixed argv
                    [sys.executable, "-m", "agent_bom", "api", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                    env=self.env,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            if self._wait_ready(180):
                return self
            if "address already in use" in self.tail().lower() and attempt < 4:
                continue
            raise AssertionError(f"{self.name} did not become ready:\n{self.tail()}")
        raise AssertionError("no free port")

    def _wait_ready(self, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        assert self.process is not None
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return False
            try:
                if httpx.get(f"{self.base}/readyz", timeout=5).status_code == 200:
                    return True
            except httpx.HTTPError:
                pass  # not listening yet
            time.sleep(0.2)
        return False

    def tail(self) -> str:
        return self.log.read_text(errors="replace")[-4000:] if self.log.exists() else ""

    def headers(self, tenant: str) -> dict[str, str]:
        return {"X-Agent-Bom-Role": "admin", "X-Agent-Bom-Tenant-ID": tenant, "X-Agent-Bom-Proxy-Secret": PROXY_SECRET}

    def push(self, tenant: str, body: dict[str, Any]) -> dict[str, Any]:
        response = httpx.post(f"{self.base}/v1/results/push", json=body, headers={**self.headers(tenant), **ASYNC}, timeout=120)
        assert response.status_code in {200, 201, 202}, response.text
        return response.json()

    def status(self, tenant: str, receipt: dict[str, Any]) -> str:
        url = receipt["status_url"]
        response = httpx.get(url if url.startswith("http") else f"{self.base}{url}", headers=self.headers(tenant), timeout=30)
        return str(response.json().get("status")) if response.status_code == 200 else ""

    def findings(self, tenant: str) -> dict[str, Any]:
        response = httpx.get(f"{self.base}/v1/findings", params={"limit": 500}, headers=self.headers(tenant), timeout=60)
        assert response.status_code == 200, response.text
        return response.json()

    def ingest_children(self) -> list[Any]:
        assert self.process is not None
        try:
            children = psutil.Process(self.process.pid).children(recursive=True)
        except psutil.NoSuchProcess:
            return []
        return [child for child in children if "resource_tracker" not in " ".join(_cmdline(child))]

    def stop(self, sig: int = signal.SIGTERM) -> None:
        if self.process is None or self.process.poll() is not None:
            return
        self.process.send_signal(sig)
        try:
            self.process.wait(30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(30)


def _alive(process: Any) -> bool:
    """Whether a process still runs; one that exits between the two reads has exited."""
    try:
        return process.is_running() and process.status() != psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return False


def _cmdline(process: Any) -> list[str]:
    try:
        return list(process.cmdline())
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return []


def _estate(agents: int, rate: float, seed: int, key: str) -> dict[str, Any]:
    report, _ = generate_estate(agents=agents, seed=seed, vulnerable_package_rate=rate)
    return {**report, "source_id": f"source-{key}", "idempotency_key": key}


def _digest_rows(db: Path) -> list[tuple[Any, ...]]:
    with sqlite3.connect(db) as conn:
        return conn.execute("SELECT tenant_id, job_id, job_version, slim_job, packed_rows FROM scan_finding_digests").fetchall()


def _versions(db: Path) -> dict[tuple[str, str], str]:
    from agent_bom.api.store import SQLiteJobStore

    store = SQLiteJobStore(str(db))
    with sqlite3.connect(db) as conn:
        tenants = [row[0] for row in conn.execute("SELECT DISTINCT tenant_id FROM jobs")]
    return {(tenant, job_id): version for tenant in tenants for job_id, version in store.done_job_versions(tenant)}


def _assert_digests_exact(db: Path) -> None:
    """Every stored digest belongs to a completed job at its current version, and holds only that job's rows."""
    from agent_bom.api.finding_fold_jobs import _unpack

    versions = _versions(db)
    for tenant, job_id, version, slim_job, packed in _digest_rows(db):
        assert versions.get((tenant, job_id)) == version, f"orphan or stale digest {tenant}/{job_id}"
        slim = json.loads(slim_job)
        assert (slim["tenant_id"], slim["job_id"]) == (tenant, job_id)
        scan_id = str((slim.get("result") or {}).get("scan_id") or job_id)
        for row in _unpack(bytes(packed)):
            assert str(row.get("scan_id") or scan_id) == scan_id, f"{tenant}/{job_id} holds a row of scan {row.get('scan_id')}"


def _assert_stored_equals_rebuilt(db: Path, tenant: str, job_id: str) -> None:
    from agent_bom.api import stores
    from agent_bom.api.finding_fold_jobs import _unpack
    from agent_bom.api.finding_read_context import finding_read_scope
    from agent_bom.api.scan_finding_projection import _iter_scan_findings
    from agent_bom.api.store import SQLiteJobStore

    store = SQLiteJobStore(str(db))
    original = stores._store
    stores.set_job_store(store)
    try:
        [digest] = list(store.finding_digests(tenant, [job_id]))
        [(_version, job)] = store.jobs_with_versions(tenant, [job_id])
        with finding_read_scope():
            rebuilt = _iter_scan_findings(job)
    finally:
        stores.set_job_store(original)
    assert json.dumps(_unpack(digest["packed_rows"]), sort_keys=True, default=str) == json.dumps(rebuilt, sort_keys=True, default=str)


@pytest.fixture
def api(tmp_path: Path):
    server = Api(tmp_path, "api")
    yield server
    server.stop()


def test_concurrent_ingests_store_exact_digests_and_reads_stay_tenant_correct(api: Api) -> None:
    api.start()
    pushes = [
        ("tenant-a", _estate(25, 0.08, 7, "a-small")),
        ("tenant-a", _estate(89, 1.0, 2147, "a-audited")),
        ("tenant-b", _estate(25, 0.08, 11, "b-small")),
    ]
    scan_ids = {tenant: {body["scan_id"] for t, body in pushes if t == tenant} for tenant, _ in pushes}
    receipts: list[tuple[str, dict[str, Any]]] = []
    threads = [threading.Thread(target=lambda t=t, b=b: receipts.append((t, api.push(t, b)))) for t, b in pushes]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert len(receipts) == 3

    reads: dict[str, list[int]] = {"tenant-a": [], "tenant-b": []}

    def all_terminal() -> bool:
        for tenant in reads:
            body = api.findings(tenant)  # bounded by the client timeout
            reads[tenant].append(int(body["total"]))
            assert {str(row.get("scan_id")) for row in body["findings"]} <= scan_ids[tenant]
        return all(api.status(tenant, receipt) in TERMINAL for tenant, receipt in receipts)

    _until(all_terminal, 600, "every concurrent push to finish", poll=0.5)
    assert [api.status(tenant, receipt) for tenant, receipt in receipts] == ["stored"] * 3

    final = {tenant: api.findings(tenant) for tenant in reads}
    for tenant, body in final.items():
        assert body["total"] > 0
        assert {str(row.get("scan_id")) for row in body["findings"]} <= scan_ids[tenant]
        assert max(reads[tenant]) <= body["total"]
    db = api.workdir / "api.db"
    stored = {(tenant, job_id) for tenant, job_id, *_ in _digest_rows(db)}
    assert stored == {(tenant, receipt["job_id"]) for tenant, receipt in receipts}
    _assert_digests_exact(db)
    for tenant, job_id in stored:
        _assert_stored_equals_rebuilt(db, tenant, job_id)


def _push_and_kill_mid_ingest(api: Api, kill: Callable[[], None]) -> dict[str, Any]:
    receipt = api.push("tenant-a", _estate(1000, 0.08, 7, "mid-ingest"))
    # The child is ingesting once the job left admission and the child is busy; the ingest takes tens of seconds.
    _until(lambda: api.status("tenant-a", receipt) not in {"", "queued", "admitted"}, 120, "the ingest to start")
    assert api.status("tenant-a", receipt) not in TERMINAL, "ingest finished before the kill; the estate is too small"
    kill()
    return receipt


def _assert_reads_match_a_rebuild(api: Api) -> None:
    """The read with stored digests equals a fresh process's read with none: never a silently short result."""
    served = api.findings("tenant-a")
    api.stop()
    with sqlite3.connect(api.workdir / "api.db") as conn:
        conn.execute("DELETE FROM scan_finding_digests")
    api.start()
    rebuilt = api.findings("tenant-a")
    assert (served["total"], sorted(row.get("id", "") for row in served["findings"])) == (
        rebuilt["total"],
        sorted(row.get("id", "") for row in rebuilt["findings"]),
    )


def _assert_fresh_ingest_and_warm_child(api: Api) -> None:
    receipt = api.push("tenant-a", _estate(25, 0.08, 99, "after-restart"))
    assert _until(lambda: (s := api.status("tenant-a", receipt)) in TERMINAL and s, 300, "a fresh ingest") == "stored"
    _until(lambda: api.ingest_children(), 120, "the warm ingest child")
    _assert_digests_exact(api.workdir / "api.db")


def test_killing_the_api_mid_ingest_leaves_a_defined_job_and_no_partial_digest(api: Api) -> None:
    api.start()
    children: list[Any] = []

    def kill_api() -> None:
        children.extend(api.ingest_children())
        api.stop(signal.SIGKILL)

    receipt = _push_and_kill_mid_ingest(api, kill_api)
    _until(
        lambda: not any(_alive(child) for child in children),
        60,
        "orphaned children to exit",
    )
    _assert_digests_exact(api.workdir / "api.db")

    api.start()
    final = _until(lambda: (s := api.status("tenant-a", receipt)) in TERMINAL and s, 600, "the interrupted push to settle")
    assert final in TERMINAL
    _assert_digests_exact(api.workdir / "api.db")
    _assert_reads_match_a_rebuild(api)
    _assert_fresh_ingest_and_warm_child(api)


def test_killing_the_ingest_child_fails_the_job_and_the_api_recovers(api: Api) -> None:
    api.start()

    def kill_child() -> None:
        busy = api.ingest_children()
        assert busy
        for child in busy:
            child.kill()

    receipt = _push_and_kill_mid_ingest(api, kill_child)
    assert _until(lambda: (s := api.status("tenant-a", receipt)) in TERMINAL and s, 300, "the job to fail") == "failed"
    _assert_digests_exact(api.workdir / "api.db")
    assert api.findings("tenant-a")["total"] == 0
    _assert_fresh_ingest_and_warm_child(api)
    _assert_reads_match_a_rebuild(api)
