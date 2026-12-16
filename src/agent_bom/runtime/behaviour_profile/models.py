"""Versioned, secret-free request observations and their bounded profile fold."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

SCHEMA_VERSION = "runtime.behaviour.profile.v1"
MAX_OBSERVATIONS = 512
# A repeat of a known observation only moves last_seen. Persisting that on every
# gateway call rewrites the whole profile under a row lock, so stored last_seen
# may trail the newest call by up to this window. Drift alerts, new records and
# earlier first_seen values are never deferred.
LAST_SEEN_WRITE_WINDOW = timedelta(seconds=60)


def bounded(value: str, *, required: bool = True) -> str:
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > 512 or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid behaviour evidence identifier")
    return value


def timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("Behaviour evidence requires a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def stable_id(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Observation:
    tenant_id: str
    identity_id: str
    issuer: str
    upstream_id: str
    upstream_name: str
    tool: str
    destination: str
    observed_at: str
    profile_id: str
    profile_revision: int
    credential_reference: str = ""
    credential_required: bool = False
    allowed_credentials: tuple[str, ...] = ()
    decision: str = "allow"

    def __post_init__(self) -> None:
        for value in (
            self.tenant_id,
            self.identity_id,
            self.issuer,
            self.upstream_id,
            self.upstream_name,
            self.tool,
            self.destination,
            self.profile_id,
        ):
            bounded(value)
        if type(self.profile_revision) is not int or self.profile_revision < 1 or self.decision not in {"allow", "deny", "quarantine"}:
            raise ValueError("Invalid behaviour binding revision or decision")
        for reference in (self.credential_reference, *self.allowed_credentials):
            if reference and not re.fullmatch(r"connection:[A-Za-z0-9_.-]{1,128}", reference):
                raise ValueError("Behaviour credentials must be connection references")
        if len(self.allowed_credentials) > 256:
            raise ValueError("Too many credential bindings")
        object.__setattr__(self, "observed_at", timestamp(self.observed_at))

    @property
    def scope(self) -> tuple[str, str, str]:
        return self.tenant_id, self.identity_id, self.issuer

    def record(self) -> dict:
        data = asdict(self)
        # Keep only the binding revision, never copy the whole authorization list.
        data.pop("allowed_credentials")
        data.pop("tenant_id")
        data.pop("identity_id")
        data.pop("issuer")
        return data


def empty_profile(tenant_id: str, identity_id: str, issuer: str) -> dict:
    for value in (tenant_id, identity_id, issuer):
        bounded(value)
    return {
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "identity_id": identity_id,
        "issuer": issuer,
        "status": "unobserved",
        "observations": [],
        "alerts": [],
        "truncated": False,
    }


def fold(profile: dict, observation: Observation) -> tuple[dict, list[dict]]:
    """Merge distinct request facts atomically in the store; retries do not inflate counts."""
    validate_scope(profile, observation.scope)
    result = json.loads(json.dumps(profile))
    records = result["observations"]
    upstreams = {record["upstream_id"] for record in records}
    alerts: list[dict] = []
    if upstreams and observation.upstream_id not in upstreams:
        alerts.append({"type": "novel_upstream", "upstream_id": observation.upstream_id})
    if observation.credential_reference and observation.credential_reference not in observation.allowed_credentials:
        alerts.append(
            {
                "type": "credential_outside_binding",
                "upstream_id": observation.upstream_id,
                "credential_reference": observation.credential_reference,
            }
        )
    record = observation.record()
    key = stable_id(
        [
            observation.upstream_id,
            observation.tool,
            observation.destination,
            observation.credential_reference,
            observation.profile_id,
            observation.profile_revision,
            observation.decision,
        ]
    )
    previous = next((item for item in records if item["id"] == key), None)
    if previous is not None:
        previous["first_seen"] = min(previous["first_seen"], observation.observed_at, key=datetime.fromisoformat)
        previous["last_seen"] = max(previous["last_seen"], observation.observed_at, key=datetime.fromisoformat)
        previous["credential_required"] = previous["credential_required"] or observation.credential_required
    elif len(records) < MAX_OBSERVATIONS:
        record.update(id=key, first_seen=observation.observed_at, last_seen=observation.observed_at)
        record.pop("observed_at")
        records.append(record)
    else:
        result["truncated"] = True
    for alert in alerts:
        alert.update(profile_id=observation.profile_id, profile_revision=observation.profile_revision)
        if alert not in result["alerts"]:
            if len(result["alerts"]) < MAX_OBSERVATIONS:
                result["alerts"].append(alert)
            else:
                result["truncated"] = True
    incomplete = result["truncated"] or any(item["credential_required"] and not item["credential_reference"] for item in records)
    result["status"] = "incomplete" if incomplete else "observed"
    return result, alerts


def needs_write(stored: dict, folded: dict, *, last_seen_window: timedelta = LAST_SEEN_WRITE_WINDOW) -> bool:
    """Whether ``folded`` differs from ``stored`` beyond a last_seen move inside the window."""
    before, after = stored["observations"], folded["observations"]
    if stored.keys() != folded.keys() or len(before) != len(after):
        return True
    if any(stored[key] != folded[key] for key in folded if key != "observations"):
        return True
    for old, new in zip(before, after):
        if old == new:
            continue
        if old.keys() != new.keys() or any(old[key] != new[key] for key in new if key != "last_seen"):
            return True
        moved = datetime.fromisoformat(new["last_seen"]) - datetime.fromisoformat(old["last_seen"])
        if moved >= last_seen_window:
            return True
    return False


def validate_scope(profile: dict, scope: tuple[str, str, str]) -> dict:
    if profile.get("schema_version") != SCHEMA_VERSION:
        raise ValueError("Unsupported behaviour profile schema")
    if tuple(profile[key] for key in ("tenant_id", "identity_id", "issuer")) != scope:
        raise ValueError("Behaviour observation scope does not match profile")
    return profile
