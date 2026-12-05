"""Worker half of pushed-result ingest: persist an admitted push off the request path.

The scan executor and the distributed claim-loop both hand a claimed job to
``_run_scan_sync``; a job that carries an admitted push report is routed here
instead of the scan pipeline. The graph persistence call is the same one the
synchronous push path makes, only invoked from the worker.
"""

from __future__ import annotations

import threading
import uuid
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from time import monotonic
from typing import Any

from agent_bom.api.finding_digest_persist import store_job_with_digest
from agent_bom.api.graph_commit_hooks import run_commit_hooks
from agent_bom.api.graph_persistence import persist_graph_snapshot
from agent_bom.api.graph_warmup_slot import foreground_graph_work
from agent_bom.api.hub_ingest import ingest_runtime_findings
from agent_bom.api.job_read_retry import read_job_riding_out_blips
from agent_bom.api.models import JobStatus, PushPayload, ScanJob
from agent_bom.api.observability_events import _logger, _now
from agent_bom.api.pipeline import register_push_ingest_handler
from agent_bom.api.posture_counts_cache import announce_scan_evidence
from agent_bom.api.push_evidence import normalize_pushed_report
from agent_bom.api.push_ingest_process import (
    CONCURRENCY_ENV,
    ChildIngestError,
    child_timeout_seconds,
    ingest_workers,
    process_isolation_enabled,
    run_ingest_child,
)
from agent_bom.api.stores import _get_graph_store, _get_store
from agent_bom.api.trend_comparison import push_scope_id
from agent_bom.api.trend_recording import record_scan_trend_best_effort
from agent_bom.core.settings import env_float, env_int
from agent_bom.db.graph_write_admission import graph_writer_patience
from agent_bom.security import sanitize_error, sanitize_text

INGEST_FAILED_DETAIL = "Pushed result could not be committed"
_ACTIVE = frozenset({JobStatus.PENDING, JobStatus.RUNNING})
# Post-commit hooks (exec read prewarm) registered by the API layer; kept as a
# registry so this worker module never imports the route graph.
_COMMIT_LISTENERS: list[Callable[[str], object]] = []


def register_push_commit_listener(listener: Callable[[str], object]) -> None:
    if listener not in _COMMIT_LISTENERS:
        _COMMIT_LISTENERS.append(listener)


def notify_push_committed(tenant_id: str) -> None:
    """Run post-commit hooks (exec read warm-up); a hook never fails a committed push."""
    for listener in list(_COMMIT_LISTENERS):
        try:
            listener(tenant_id)
        except Exception as exc:  # noqa: BLE001  # broad-except: a warm-up hook must never fail a committed ingest
            _logger.warning("Push commit listener failed: %s: %s", type(exc).__name__, sanitize_text(sanitize_error(exc)))


def is_push_ingest_job(job: ScanJob) -> bool:
    """A queued push carries its admitted report; a queued scan has no result yet."""

    return job.status in _ACTIVE and isinstance(job.result, dict) and job.result.get("pushed") is True


def _store_pushed_job(store: Any, job: ScanJob) -> None:
    """Publish detached evidence before graph enrichment can mutate the writer's report.

    SQL stores serialize on put. The ephemeral store retains references, so it
    needs its own snapshot to keep concurrent current-estate readers stable.
    """
    stored = job.model_copy(deep=True) if getattr(store, "retains_job_objects_in_memory", False) else job
    # Its findings digest commits with the row, so the first findings read never decodes the report.
    store_job_with_digest(store, stored)


def _graph_snapshot_exists(tenant_id: str, scan_id: str) -> bool:
    """Return whether a snapshot for ``scan_id`` is already persisted.

    Fails safe: when the backend cannot answer, report ``True`` so a later
    rollback leaves the snapshot alone rather than risk deleting data this
    push did not write.
    """
    try:
        _resolved, generation = _get_graph_store().snapshot_identity(tenant_id=tenant_id, scan_id=scan_id)
    except Exception as exc:  # noqa: BLE001 - unknown backend state must never authorize a delete
        _logger.warning("Graph snapshot pre-check unavailable: %s: %s", type(exc).__name__, sanitize_text(sanitize_error(exc)))
        return True
    return bool(generation)


def _record_push_trend(job: ScanJob, job_result: dict, *, source_id: str | None, target_scope: Any) -> None:
    """Record the posture trend point once the pushed job is durable (best effort)."""
    record_scan_trend_best_effort(
        job_result,
        tenant_id=job.tenant_id,
        scan_id=job.job_id,
        completed_at=job.completed_at,
        scope_id=push_scope_id(source_id, target_scope),
        headline_posture=True,
    )


def _persist_push_graph(job: ScanJob, report: dict, *, write_generation: str) -> None:
    persist_graph_snapshot(
        job, report, store_factory=_get_graph_store, write_generation=write_generation, finding_sink=ingest_runtime_findings
    )


def _record_ingest_failure(store: Any, job: ScanJob, result: dict, *, graph_scan_id: str, generation: str, preexisted: bool) -> None:
    if not preexisted:
        try:
            _get_graph_store().delete_snapshot(tenant_id=job.tenant_id, scan_id=graph_scan_id, expected_generation=generation)
        except Exception as exc:  # noqa: BLE001  # broad-except: rollback is best effort; the failure is recorded on the job
            _logger.error("Graph rollback failed: %s: %s", type(exc).__name__, sanitize_text(sanitize_error(exc)))
    result.pop("graph_persistence", None)
    job.status = JobStatus.FAILED
    job.completed_at = _now()
    job.error = INGEST_FAILED_DETAIL
    job.progress.append("Ingest failed; retry the push with the same idempotency key")
    store.put(job)


ADMITTED_STATE = "admitted"
WRITER_WAIT_ENV = "AGENT_BOM_PUSH_INGEST_WRITER_WAIT_SECONDS"


def writer_wait_seconds() -> float:
    """How long an admitted push waits behind other graph writers before it fails."""
    return env_float(WRITER_WAIT_ENV, 600.0, minimum=10.0, maximum=3600.0, on_invalid="default")


def ingest_concurrency() -> int:
    """How many admitted pushes one API process ingests at once.

    In the API process (``thread`` isolation) the default is 1: a build is
    CPU-bound Python on the process's interpreter lock and every build ends at
    the single graph writer, so several side by side made every reader returning
    from SQLite wait for the interpreter behind them. Children have their own
    interpreter, so two build while a third push waits; graph writes stay single.
    """
    if process_isolation_enabled():
        return ingest_workers()
    return env_int(CONCURRENCY_ENV, 1, minimum=1, maximum=16, on_invalid="default")


class IngestTurnTimeoutError(TimeoutError):
    """An admitted push waited longer than its writer wait for a turn to ingest."""


_TURNS = threading.Condition()
_turn_queue: deque[object] = deque()


class _TurnCount:
    held = 0


_turns = _TurnCount()


@contextmanager
def ingest_turn(timeout: float) -> Iterator[None]:
    """Hold one of :func:`ingest_concurrency` ingest turns, granted in arrival order."""
    ticket = object()
    deadline = monotonic() + timeout
    with _TURNS:
        _turn_queue.append(ticket)
        try:
            while _turns.held >= ingest_concurrency() or _turn_queue[0] is not ticket:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise IngestTurnTimeoutError("Push ingest turn timed out")
                _TURNS.wait(remaining)
        finally:
            _turn_queue.remove(ticket)
            _TURNS.notify_all()
        _turns.held += 1
    try:
        yield
    finally:
        with _TURNS:
            _turns.held -= 1
            _TURNS.notify_all()


def admitted_push_result(body: PushPayload) -> dict[str, Any]:
    """What the request path stores: the validated payload, normalized later by the worker.

    Normalization (finding collection, summaries, the posture scorecard) is the
    CPU-heavy part of ingest, so it runs here, off the API process's request path.
    The worker validates the stored payload again, so the parsed request body the
    model was validated from (and shares) is stored as is, never dumped beside it.
    """
    parsed = body._parsed_body
    payload = parsed if parsed is not None else body.model_dump(mode="json", exclude_unset=True)
    return {"pushed": True, "ingest_state": ADMITTED_STATE, "payload": payload}


def _normalized_result(job: ScanJob) -> dict:
    result: dict = job.result if isinstance(job.result, dict) else {}
    if result.get("ingest_state") != ADMITTED_STATE:
        return result
    body = PushPayload.model_validate(result.get("payload") or {})
    normalized = normalize_pushed_report(body, fallback_scan_id=job.job_id)
    normalized["pushed"] = True
    job.result = normalized
    job.progress.append(f"Received via push from source={sanitize_text(body.source_id)}")
    return normalized


def run_push_ingest(job: ScanJob) -> None:
    """Persist one admitted push: graph projection, then the terminal job row.

    Admitted pushes take turns (:func:`ingest_turn`). Re-reads the durable row
    once it has its turn, so a redelivered or reclaimed dispatch never re-runs an
    ingest another worker already finished. Where the stores allow it the work
    runs in a child process (:mod:`agent_bom.api.push_ingest_process`).
    """
    store = _get_store()
    try:
        with ingest_turn(writer_wait_seconds()):
            if process_isolation_enabled():
                _ingest_in_child(store, job)
            else:
                _ingest_admitted_push(store, job, notify=True)
    except IngestTurnTimeoutError:
        current = read_job_riding_out_blips(store, job)
        if current is not None and is_push_ingest_job(current):
            _logger.error("Admitted push waited past %s for its ingest turn", WRITER_WAIT_ENV)
            _record_ingest_failure(store, current, {}, graph_scan_id=current.job_id, generation="", preexisted=True)


def _admitted_graph_scan_id(job: ScanJob) -> str:
    """The snapshot id the ingest will write: the report's scan id, else the job id (as normalization picks it)."""
    result = job.result if isinstance(job.result, dict) else {}
    source = result.get("payload") if result.get("ingest_state") == ADMITTED_STATE else result
    scan_id = source.get("scan_id") if isinstance(source, dict) else None
    return str(scan_id or job.job_id)


def _ingest_in_child(store: Any, job: ScanJob) -> None:
    """Hand the ingest to a child; record a crash or timeout as the job's failure, then react here once committed."""
    current = read_job_riding_out_blips(store, job)
    if current is None or not is_push_ingest_job(current):
        return
    graph_scan_id = _admitted_graph_scan_id(current)
    preexisted = _graph_snapshot_exists(current.tenant_id, graph_scan_id)
    generation = uuid.uuid4().hex
    try:
        committed = run_ingest_child(
            ingest_admitted_push_in_this_process,
            current.job_id,
            current.tenant_id,
            generation=generation,
            preexisted=preexisted,
            workers=ingest_concurrency(),
            timeout=child_timeout_seconds(),
        )
    except ChildIngestError as exc:
        _logger.error("Asynchronous push ingest child failed: %s", sanitize_text(sanitize_error(exc)))
        latest = read_job_riding_out_blips(store, current)
        if latest is not None and is_push_ingest_job(latest):
            result = latest.result if isinstance(latest.result, dict) else {}
            _record_ingest_failure(store, latest, result, graph_scan_id=graph_scan_id, generation=generation, preexisted=preexisted)
        return
    if not committed:
        return
    # The same order the in-process ingest keeps: warm-ups started by the commit
    # hooks wait until the rebuild is queued (notify) before they load anything.
    with foreground_graph_work():
        run_commit_hooks(_get_graph_store, tenant_id=current.tenant_id)
        stored = read_job_riding_out_blips(store, current)
        if stored is not None:
            announce_scan_evidence([stored])
        notify_push_committed(current.tenant_id)


def ingest_admitted_push_in_this_process(job_id: str, tenant_id: str, generation: str, preexisted: bool) -> bool:
    """A child's whole ingest of one admitted push; True once it committed. The child pool's entry point."""
    store = _get_store()
    job = store.get(job_id, tenant_id=tenant_id)
    if job is None:
        return False
    return _ingest_admitted_push(store, job, generation=generation, preexisted=preexisted, notify=False)


def _ingest_admitted_push(store: Any, job: ScanJob, *, generation: str | None = None, preexisted: bool | None = None, notify: bool) -> bool:
    """Normalize, persist and commit one admitted push in this process; True once committed."""
    current = read_job_riding_out_blips(store, job)
    if current is None or not is_push_ingest_job(current):
        return False
    try:
        result = _normalized_result(current)
    except Exception as exc:  # noqa: BLE001 - an unparseable admission is recorded as a failed ingest
        _logger.error("Admitted push could not be normalized: %s: %s", type(exc).__name__, sanitize_text(sanitize_error(exc)))
        _record_ingest_failure(store, current, {}, graph_scan_id=current.job_id, generation="", preexisted=True)
        return False
    graph_scan_id = str(result.get("scan_id") or current.job_id)
    if preexisted is None:
        preexisted = _graph_snapshot_exists(current.tenant_id, graph_scan_id)
    generation = generation or uuid.uuid4().hex
    # Commit hooks start the warm-ups during the graph write; they wait until the
    # job is committed and its current-graph rebuild queued (notify), not beside it.
    # The push was already accepted: queue behind the other admitted writers rather
    # than fail it after the request path's 10 s admission wait.
    with foreground_graph_work(), graph_writer_patience(writer_wait_seconds()):
        try:
            _persist_push_graph(current, result, write_generation=generation)
            current.status = JobStatus.DONE
            current.completed_at = _now()
            current.progress.append("Ingest committed")
            _store_pushed_job(store, current)
        except Exception as exc:  # noqa: BLE001  # broad-except: the job row records the failure and the client retries by key
            _logger.error("Asynchronous push ingest failed: %s: %s", type(exc).__name__, sanitize_text(sanitize_error(exc)))
            _record_ingest_failure(store, current, result, graph_scan_id=graph_scan_id, generation=generation, preexisted=preexisted)
            return False
        _record_push_trend(current, result, source_id=current.source_id, target_scope=result.get("target_scope"))
        if notify:
            notify_push_committed(current.tenant_id)
    return True


register_push_ingest_handler(run_push_ingest)
