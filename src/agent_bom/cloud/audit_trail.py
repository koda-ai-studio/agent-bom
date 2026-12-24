"""Read-only cloud audit-trail ingestion — behavioral security-signal extraction.

This is **not** a log/observability platform. agent-bom reads the
security-relevant slice of each cloud's native audit trail (AWS CloudTrail,
Azure Activity Log, GCP Cloud Audit Logs), derives **behavioral graph edges**
("who *did* reach what"), emits a few behavioral findings, and drops the raw
events. Logs stay in the customer's account; agent-bom never stores, indexes,
or re-emits raw log lines.

Design contract
---------------
* **Read-only** — only the providers' read/lookup APIs are ever called
  (``cloudtrail:LookupEvents``, ``Microsoft.Insights/eventtypes/values/read``,
  ``logging.logEntries.list``). No write/mutate API is referenced anywhere.
* **No new IAM role** — reuses the existing read-only connect role (AWS
  ``SecurityAudit``, which already grants ``cloudtrail:LookupEvents``; Azure
  ``Reader``/``Security Reader``; GCP ``roles/viewer``).
* **Opt-in** — disabled unless ``AGENT_BOM_AUDIT_TRAIL`` is truthy. A scan that
  does not set it is a clean no-op; nothing is read.
* **Nothing-silent** — a missing read permission yields a clear, actionable
  warning naming the exact grant required, never a silent skip or a crash.
* **Bounded** — lookback window and event count are capped (env-configurable);
  hitting a cap appends a ``truncated`` warning, never silent truncation.
* **No raw-log retention** — the reader keeps normalized principal, caller
  identity, action, resource, time and outcome only, aggregated into
  ``(principal, resource, action) → count + last_seen`` edges.

:func:`collect_audit_trail` returns the ``status: ok`` payload that
:mod:`agent_bom.graph.cloud_audit_projection` projects.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from agent_bom.cloud.audit_trail_aws import aws_error_types, aws_event_fields
from agent_bom.security import sanitize_error

logger = logging.getLogger(__name__)

# ── Opt-in gate ───────────────────────────────────────────────────────────
_OPT_IN_ENV = "AGENT_BOM_AUDIT_TRAIL"

# ── Bounds (env-configurable; never silently exceeded) ────────────────────
_LOOKBACK_ENV = "AGENT_BOM_AUDIT_TRAIL_LOOKBACK_HOURS"
_MAX_EVENTS_ENV = "AGENT_BOM_AUDIT_TRAIL_MAX_EVENTS"
_DEFAULT_LOOKBACK_HOURS = 24
_DEFAULT_MAX_EVENTS = 2000
_MAX_LOOKBACK_HOURS = 24 * 14  # two weeks — a security slice, not an archive
_HARD_MAX_EVENTS = 20000

# ── Action classification → relationship class ────────────────────────────
# Write/management/invoke verbs map to INVOKED (an action *taken*); read verbs
# map to ACCESSED (data/resource *reached*). Kept deliberately small and
# explicit — the default is ACCESSED so an unknown verb still draws a reach
# edge rather than being dropped.
_INVOKE_VERB_PREFIXES = (
    "create",
    "delete",
    "update",
    "modify",
    "put",
    "set",
    "attach",
    "detach",
    "start",
    "stop",
    "run",
    "invoke",
    "terminate",
    "write",
    "remove",
    "add",
    "assume",
    "authorize",
    "revoke",
    "deploy",
    "reboot",
    "restore",
)

_SENSITIVE_RESOURCE_HINTS = (
    "secret",
    "key",
    "credential",
    "iam",
    "kms",
    "vault",
    "password",
    "token",
    "policy",
    "role",
)


def is_enabled() -> bool:
    """True when audit-trail ingestion is opted in via ``AGENT_BOM_AUDIT_TRAIL``."""
    return os.environ.get(_OPT_IN_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def _bounded_int(env: str, default: int, hard_max: int) -> int:
    raw = os.environ.get(env, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        logger.warning("%s=%r is not an integer; using default %d", env, raw, default)
        return default
    if value <= 0:
        return default
    return min(value, hard_max)


def lookback_hours() -> int:
    """Configured lookback window in hours, clamped to :data:`_MAX_LOOKBACK_HOURS`."""
    return _bounded_int(_LOOKBACK_ENV, _DEFAULT_LOOKBACK_HOURS, _MAX_LOOKBACK_HOURS)


def max_events() -> int:
    """Configured per-provider event cap, clamped to :data:`_HARD_MAX_EVENTS`."""
    return _bounded_int(_MAX_EVENTS_ENV, _DEFAULT_MAX_EVENTS, _HARD_MAX_EVENTS)


def classify_action(action: str) -> str:
    """Map a raw cloud action verb to a relationship class.

    Returns ``"invoked"`` for management/write/mutate verbs and ``"accessed"``
    for everything else (reads + unknown verbs). The action string may be a
    fully-qualified event name (``ec2:RunInstances``, ``Microsoft.Storage/...``);
    the leading service prefix is stripped before matching.
    """
    verb = (action or "").strip()
    if not verb:
        return "accessed"
    # Strip a service prefix: "ec2:RunInstances" -> "RunInstances",
    # "Microsoft.Storage/storageAccounts/write" -> "write".
    for sep in (":", "/"):
        if sep in verb:
            verb = verb.rsplit(sep, 1)[-1]
    low = verb.lower()
    if any(low.startswith(p) for p in _INVOKE_VERB_PREFIXES):
        return "invoked"
    return "accessed"


def _is_sensitive_resource(resource: str) -> bool:
    low = (resource or "").lower()
    return any(hint in low for hint in _SENSITIVE_RESOURCE_HINTS)


# ── Normalized event ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class AuditEvent:
    """A single normalized, security-relevant audit event.

    Carries only the signal needed to draw a behavioral edge — never the raw
    log record. ``time`` is an ISO-8601 string (or empty if absent).
    """

    principal: str
    action: str
    resource: str
    time: str = ""
    outcome: str = "success"  # success, failure, accepted or unknown
    principal_arn: str = ""  # recorded caller identity, typed by the graph
    principal_type: str = ""
    region: str = ""

    def as_tuple(self) -> tuple[str, str, str, str, str]:
        return (self.principal, self.action, self.resource, self.time, self.outcome)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clean(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _iso(value: Any) -> str:
    """Best-effort ISO-8601 normalization of a timestamp-ish value."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return str(value).strip()


# ── Permission-guidance strings (nothing-silent) ──────────────────────────

# Each string names the exact read that was denied. Audit-trail needs no new
# IAM role: it reuses the existing read-only connect role, and these reads sit
# inside the AWS-managed SecurityAudit / Azure Reader / GCP roles/viewer grants
# in standard setups. The guidance covers the rare setup where the existing
# read-only role was narrowed below the managed-policy default.
_GRANT_GUIDANCE = {
    "aws": (
        "cloudtrail:LookupEvents is included in the AWS-managed SecurityAudit policy "
        "your read-only role already uses; confirm the policy was not narrowed"
    ),
    "azure": (
        "Microsoft.Insights/eventtypes/values/read is included in the built-in Reader role "
        "your read-only service principal already uses; confirm the Reader assignment is in place"
    ),
    "gcp": (
        "logging.logEntries.list is included in roles/viewer "
        "your read-only service account already uses; confirm the roles/viewer binding is in place"
    ),
}


def _permission_warning(provider: str, detail: str = "") -> str:
    guidance = _GRANT_GUIDANCE.get(provider, "grant read-only audit-log access")
    base = f"{provider}: audit-trail read denied — {guidance}"
    return f"{base} ({detail})" if detail else base


# ── AWS CloudTrail (read-only LookupEvents) ───────────────────────────────


def read_aws_cloudtrail(
    *,
    region: str | None = None,
    profile: str | None = None,
    now: datetime | None = None,
    session_factory: Any | None = None,
) -> tuple[list[AuditEvent], list[str]]:
    """Read recent management events from CloudTrail via read-only LookupEvents.

    ``session_factory`` (a zero-arg callable returning a boto3-like session) is
    an injection point for tests; production uses the standard boto3 chain.
    Returns ``(events, warnings)``; warnings are actionable, never silent.
    """
    warnings: list[str] = []
    start = (now or _now()) - timedelta(hours=lookback_hours())
    cap = max_events()

    if session_factory is None:
        try:
            import boto3  # noqa: F811

            def session_factory() -> Any:  # type: ignore[misc]
                kwargs: dict[str, Any] = {}
                if region:
                    kwargs["region_name"] = region
                if profile:
                    kwargs["profile_name"] = profile
                return boto3.Session(**kwargs)
        except ImportError:
            return [], ["aws: boto3 not installed; install 'agent-bom[aws]' to enable audit-trail edges"]

    client_errors, credential_errors = aws_error_types()

    try:
        session = session_factory()
        client = session.client("cloudtrail")
    except credential_errors:
        return [], ["aws: no credentials resolved for CloudTrail audit-trail read"]
    except Exception as exc:  # pragma: no cover - defensive
        return [], [f"aws: could not initialize CloudTrail client ({sanitize_error(exc, generic=True)})"]

    events: list[AuditEvent] = []
    truncated = False
    try:
        paginator = client.get_paginator("lookup_events")
        pages = paginator.paginate(
            StartTime=start,
            EndTime=(now or _now()),
            PaginationConfig={"PageSize": 50},
        )
        for page in pages:
            for raw in page.get("Events", []) or []:
                evt = _normalize_aws_event(raw)
                if evt is None:
                    continue
                events.append(evt)
                if len(events) >= cap:
                    truncated = True
                    break
            if truncated:
                break
    except client_errors as exc:
        code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
        if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}:
            return [], [_permission_warning("aws", "cloudtrail:LookupEvents denied")]
        detail = sanitize_error(code) if code else sanitize_error(exc, generic=True)
        return [], [f"aws: CloudTrail LookupEvents failed ({detail})"]
    except Exception as exc:  # pragma: no cover - defensive
        return [], [f"aws: CloudTrail read error ({sanitize_error(exc, generic=True)})"]

    if truncated:
        warnings.append(f"aws: audit-trail capped at {cap} events (raise {_MAX_EVENTS_ENV} to widen)")
    return events, warnings


def _normalize_aws_event(raw: Any) -> AuditEvent | None:
    fields = aws_event_fields(raw)
    return AuditEvent(**fields, time=_iso(raw.get("EventTime"))) if fields else None


# ── Azure Activity Log (read-only) ────────────────────────────────────────


def read_azure_activity_log(
    *,
    subscription_id: str | None = None,
    now: datetime | None = None,
    client_factory: Any | None = None,
) -> tuple[list[AuditEvent], list[str]]:
    """Read recent management events from the Azure Activity Log (read-only).

    ``client_factory`` returns a ``MonitorManagementClient``-like object whose
    ``activity_logs.list(filter=...)`` yields event records; injected for tests.
    """
    warnings: list[str] = []
    start = (now or _now()) - timedelta(hours=lookback_hours())
    cap = max_events()

    resolved_sub = subscription_id or os.environ.get("AZURE_SUBSCRIPTION_ID", "").strip()
    if not resolved_sub:
        return [], [
            "azure: AZURE_SUBSCRIPTION_ID not set; provide a subscription to enable audit-trail edges",
        ]

    if client_factory is None:
        try:
            from azure.identity import DefaultAzureCredential  # type: ignore
            from azure.mgmt.monitor import MonitorManagementClient  # type: ignore

            def client_factory() -> Any:  # type: ignore[misc]
                return MonitorManagementClient(DefaultAzureCredential(), resolved_sub)
        except ImportError:
            return [], ["azure: azure-mgmt-monitor not installed; install 'agent-bom[azure]'"]

    try:
        client = client_factory()
    except Exception as exc:  # pragma: no cover - defensive
        return [], [f"azure: could not initialize Activity Log client ({exc})"]

    events: list[AuditEvent] = []
    truncated = False
    filt = f"eventTimestamp ge '{start.isoformat()}'"
    try:
        for raw in client.activity_logs.list(filter=filt):
            evt = _normalize_azure_event(raw)
            if evt is None:
                continue
            events.append(evt)
            if len(events) >= cap:
                truncated = True
                break
    except Exception as exc:
        name = type(exc).__name__
        msg = str(exc)
        if "Authorization" in msg or "Forbidden" in msg or name in {"HttpResponseError", "ClientAuthenticationError"}:
            return [], [_permission_warning("azure", "Activity Log read denied")]
        return [], [f"azure: Activity Log read failed ({name}: {msg})"]

    if truncated:
        warnings.append(f"azure: audit-trail capped at {cap} events (raise {_MAX_EVENTS_ENV} to widen)")
    return events, warnings


def _azure_attr(raw: Any, name: str) -> Any:
    if isinstance(raw, dict):
        return raw.get(name)
    return getattr(raw, name, None)


def _normalize_azure_event(raw: Any) -> AuditEvent | None:
    caller = _clean(_azure_attr(raw, "caller"))
    operation = _azure_attr(raw, "operation_name")
    action = _clean(_azure_attr(operation, "value") if operation is not None else "")
    resource = _clean(_azure_attr(raw, "resource_id"))
    status_obj = _azure_attr(raw, "status")
    status_val = _clean(_azure_attr(status_obj, "value") if status_obj is not None else "")
    outcome = {
        "succeeded": "success",
        "success": "success",
        "failed": "failure",
        "failure": "failure",
        "accepted": "accepted",
    }.get(status_val.casefold(), "unknown")
    if not caller or not action or not resource:
        return None
    return AuditEvent(
        principal=caller,
        action=action,
        resource=resource,
        time=_iso(_azure_attr(raw, "event_timestamp")),
        outcome=outcome,
    )


# ── GCP Cloud Audit Logs (read-only logging read) ─────────────────────────


def read_gcp_audit_logs(
    *,
    project_id: str | None = None,
    now: datetime | None = None,
    client_factory: Any | None = None,
) -> tuple[list[AuditEvent], list[str]]:
    """Read recent Cloud Audit Log entries (read-only ``logging.logEntries.list``).

    ``client_factory`` returns a ``google.cloud.logging.Client``-like object
    exposing ``list_entries(filter_=..., page_size=...)``; injected for tests.
    """
    warnings: list[str] = []
    start = (now or _now()) - timedelta(hours=lookback_hours())
    cap = max_events()

    resolved_project = project_id or os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
    if not resolved_project:
        return [], [
            "gcp: GOOGLE_CLOUD_PROJECT not set; provide a project to enable audit-trail edges",
        ]

    if client_factory is None:
        try:
            from google.cloud import logging as gcp_logging  # type: ignore

            def client_factory() -> Any:  # type: ignore[misc]
                return gcp_logging.Client(project=resolved_project)
        except ImportError:
            return [], ["gcp: google-cloud-logging not installed; install 'agent-bom[gcp]'"]

    try:
        client = client_factory()
    except Exception as exc:  # pragma: no cover - defensive
        return [], [f"gcp: could not initialize Cloud Logging client ({exc})"]

    events: list[AuditEvent] = []
    truncated = False
    filt = f'logName:"cloudaudit.googleapis.com" AND timestamp >= "{start.replace(microsecond=0).isoformat()}"'
    try:
        for entry in client.list_entries(filter_=filt, page_size=min(cap, 1000)):
            evt = _normalize_gcp_entry(entry)
            if evt is None:
                continue
            events.append(evt)
            if len(events) >= cap:
                truncated = True
                break
    except Exception as exc:
        name = type(exc).__name__
        msg = str(exc)
        if "permission" in msg.lower() or "denied" in msg.lower() or name in {"Forbidden", "PermissionDenied"}:
            return [], [_permission_warning("gcp", "logging.logEntries.list denied")]
        return [], [f"gcp: Cloud Audit Logs read failed ({name}: {msg})"]

    if truncated:
        warnings.append(f"gcp: audit-trail capped at {cap} events (raise {_MAX_EVENTS_ENV} to widen)")
    return events, warnings


def _normalize_gcp_entry(entry: Any) -> AuditEvent | None:
    payload = getattr(entry, "payload", None)
    if not isinstance(payload, dict):
        payload = {}
    auth = payload.get("authenticationInfo") or {}
    principal = _clean(auth.get("principalEmail")) if isinstance(auth, dict) else ""
    action = _clean(payload.get("methodName"))
    resource = _clean(payload.get("resourceName"))
    status = payload.get("status") or {}
    code = status.get("code") if isinstance(status, dict) else None
    outcome = "failure" if code not in (None, 0) else "success"
    ts = getattr(entry, "timestamp", None)
    if not principal or not action or not resource:
        return None
    return AuditEvent(
        principal=principal,
        action=action,
        resource=resource,
        time=_iso(ts),
        outcome=outcome,
    )


# ── Aggregation + payload assembly ─────────────────────────────────────────


@dataclass
class _Aggregate:
    principal: str
    action: str
    resource: str
    relationship: str
    count: int = 0
    last_seen: str = ""
    failures: int = 0
    successes: int = 0
    accepted: int = 0
    last_success: str = ""
    last_failure: str = ""
    sensitive: bool = False
    identity: dict[str, str] | None = None


def aggregate_events(events: Iterable[AuditEvent]) -> list[dict[str, Any]]:
    """Group by caller identity, resource scope and action within a provider account."""
    buckets: dict[tuple[str, ...], _Aggregate] = {}
    for evt in events:
        principal = _clean(evt.principal)
        action = _clean(evt.action)
        resource = _clean(evt.resource)
        if not principal or not action or not resource:
            continue
        arn, kind, region = _clean(evt.principal_arn), _clean(evt.principal_type), _clean(evt.region)
        key = (principal, resource, action, arn, kind, region)
        agg = buckets.get(key)
        if agg is None:
            agg = _Aggregate(
                principal=principal,
                action=action,
                resource=resource,
                relationship=classify_action(action),
                sensitive=_is_sensitive_resource(resource),
                identity={k: v for k, v in (("principal_arn", arn), ("principal_type", kind), ("region", region)) if v},
            )
            buckets[key] = agg
        agg.count += 1
        ts = _iso(evt.time)
        outcome = _clean(evt.outcome).casefold()
        if outcome == "success":
            agg.successes += 1
            agg.last_success = max(agg.last_success, ts)
        elif outcome == "failure":
            agg.failures += 1
            agg.last_failure = max(agg.last_failure, ts)
        elif outcome == "accepted":
            agg.accepted += 1
        if ts and ts > agg.last_seen:
            agg.last_seen = ts

    records = [
        {
            "principal": agg.principal,
            "action": agg.action,
            "resource": agg.resource,
            "relationship": agg.relationship,
            "count": agg.count,
            "last_seen": agg.last_seen,
            "failure_count": agg.failures,
            "success_count": agg.successes,
            "accepted_count": agg.accepted,
            "unknown_count": agg.count - agg.successes - agg.failures - agg.accepted,
            "last_success": agg.last_success,
            "last_failure": agg.last_failure,
            "is_sensitive_resource": agg.sensitive,
            **(agg.identity or {}),
        }
        for _, agg in sorted(buckets.items())
    ]
    return records


def derive_behavioral_findings(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Require confirmed provider success for access. Failures can have causes other than a denial."""
    findings: list[dict[str, Any]] = []
    for rec in records:
        identity: dict[str, Any] = {
            key: rec[key] for key in ("principal", "resource", "action", "principal_arn", "principal_type", "region") if key in rec
        }
        successes = rec.get("success_count", 0)
        failures = rec.get("failure_count", 0)
        if rec.get("is_sensitive_resource") and successes > 0:
            findings.append(
                {
                    **identity,
                    "kind": "sensitive_resource_access",
                    "severity": "medium",
                    "observed_count": successes,
                    "last_seen": rec.get("last_success", ""),
                    "message": f"{rec['principal']} {rec['action']} sensitive resource {rec['resource']} ({successes}x)",
                }
            )
        if failures >= 3:
            findings.append(
                {
                    **identity,
                    "kind": "repeated_access_failure",
                    "severity": "low",
                    "failure_count": failures,
                    "last_seen": rec.get("last_failure", ""),
                    "message": f"{rec['principal']} had {failures} failed {rec['action']} attempts on {rec['resource']}",
                }
            )
    findings.sort(key=lambda f: (f["kind"], f["principal"], f["resource"], f["action"]))
    return findings


def collect_audit_trail(
    *,
    provider: str,
    account: str = "",
    now: datetime | None = None,
    **reader_kwargs: Any,
) -> dict[str, Any]:
    """Collect, aggregate, and package the audit-trail behavioral payload.

    Returns the ``status: ok`` contract consumed by the graph builder's
    ``_add_cloud_audit_behavioral`` layer, or a ``status: skipped`` /
    ``status: error`` envelope carrying actionable warnings. Raw events never
    appear in the returned payload — only aggregated edge records + findings.

    ``provider`` is one of ``"aws" | "azure" | "gcp"``. ``now`` is injected for
    determinism in tests.
    """
    if not is_enabled():
        return {
            "status": "skipped",
            "provider": provider,
            "reason": f"audit-trail ingestion is opt-in; set {_OPT_IN_ENV}=1 to enable",
            "warnings": [],
        }

    readers: dict[str, Callable[..., tuple[list[AuditEvent], list[str]]]] = {
        "aws": read_aws_cloudtrail,
        "azure": read_azure_activity_log,
        "gcp": read_gcp_audit_logs,
    }
    reader = readers.get(provider)
    if reader is None:
        return {
            "status": "error",
            "provider": provider,
            "warnings": [f"unknown audit-trail provider {provider!r}"],
        }

    events, warnings = reader(now=now, **reader_kwargs)
    records = aggregate_events(events)
    findings = derive_behavioral_findings(records)
    return {
        "status": "ok",
        "provider": provider,
        "account": _clean(account),
        "behavioral_edges": records,
        "behavioral_findings": findings,
        "event_count": len(events),  # count only — raw events are dropped here
        "warnings": warnings,
    }


__all__ = [
    "AuditEvent",
    "aggregate_events",
    "classify_action",
    "collect_audit_trail",
    "derive_behavioral_findings",
    "is_enabled",
    "lookback_hours",
    "max_events",
    "read_aws_cloudtrail",
    "read_azure_activity_log",
    "read_gcp_audit_logs",
]
