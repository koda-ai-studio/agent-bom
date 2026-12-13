"""Persisted behaviour evidence stays scoped, bounded and observational."""

import json
import subprocess
import sys
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from agent_bom.api.behaviour_profile_store import SqlBehaviourProfileStore
from agent_bom.api.storage.sql import SQLiteBackend
from agent_bom.runtime.behaviour_profile.graph import profile_graph
from agent_bom.runtime.behaviour_profile.models import Observation


def observation(**changes):
    values = dict(
        tenant_id="tenant-a",
        identity_id="managed-1",
        issuer="account-a",
        upstream_id="upstream-a",
        upstream_name="same-display-name",
        tool="read",
        destination="https://example.invalid",
        observed_at=datetime(2026, 1, 1, tzinfo=timezone.utc).isoformat(),
        profile_id="binding-1",
        profile_revision=1,
        credential_reference="connection:account-a",
        allowed_credentials=("connection:account-a",),
    )
    values.update(changes)
    return Observation(**values)


@pytest.fixture
def store(tmp_path):
    return SqlBehaviourProfileStore(SQLiteBackend(str(tmp_path / "profiles.db")))


def test_restart_retains_novel_upstream_baseline(tmp_path):
    path = str(tmp_path / "profiles.db")
    first = SqlBehaviourProfileStore(SQLiteBackend(path))
    _, alerts = first.record(observation())
    assert alerts == []
    second = SqlBehaviourProfileStore(SQLiteBackend(path))
    profile, alerts = second.record(observation(upstream_id="upstream-b"))
    assert [alert["type"] for alert in alerts] == ["novel_upstream"]
    assert len(profile["observations"]) == 2
    assert second.record(observation(upstream_id="upstream-b"))[1] == []


@pytest.mark.parametrize("scope", [{"tenant_id": "tenant-b"}, {"issuer": "account-b"}, {"identity_id": "managed-2"}])
def test_same_name_in_another_tenant_account_or_identity_has_no_shared_baseline(store, scope):
    store.record(observation())
    independent = observation(
        **scope, upstream_id="other", credential_reference="connection:account-b", allowed_credentials=("connection:account-b",)
    )
    profile, alerts = store.record(independent)
    assert alerts == []
    assert len(profile["observations"]) == 1
    original = store.get("tenant-a", "managed-1", "account-a")
    assert [record["upstream_id"] for record in original["observations"]] == ["upstream-a"]


def test_credential_binding_compares_ids_not_display_names(store):
    profile, alerts = store.record(observation(credential_reference="connection:account-b"))
    assert [alert["type"] for alert in alerts] == ["credential_outside_binding"]
    assert alerts[0]["credential_reference"] == "connection:account-b"
    assert profile["alerts"] == alerts
    assert "allowed_credentials" not in profile["observations"][0]


def test_retries_and_old_timestamps_do_not_inflate_or_rewind_evidence(store):
    now = observation(observed_at="2026-01-03T00:00:00Z")
    store.record(now)
    store.record(now)
    profile, _ = store.record(replace(now, observed_at="2026-01-01T00:00:00Z"))
    assert len(profile["observations"]) == 1
    record = profile["observations"][0]
    assert record["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert record["last_seen"] == "2026-01-03T00:00:00+00:00"


def test_missing_credential_attribution_and_capacity_are_explicit(store, monkeypatch):
    from agent_bom.runtime.behaviour_profile import models

    monkeypatch.setattr(models, "MAX_OBSERVATIONS", 2)
    profile, _ = store.record(observation(credential_reference="", credential_required=True))
    assert profile["status"] == "incomplete"
    store.record(observation(tool="second"))
    profile, _ = store.record(observation(tool="third"))
    assert profile["truncated"] is True
    assert profile["status"] == "incomplete"
    assert [item["tool"] for item in profile["observations"]] == ["read", "second"]


def test_graph_edges_describe_observed_requests_not_execution(store):
    profile, _ = store.record(observation(decision="deny"))
    graph = profile_graph(profile)
    assert len(graph["nodes"]) == 2 and len(graph["edges"]) == 1
    edge = graph["edges"][0]
    assert edge["type"] == "observed_request" and edge["evidence_type"] == "observed"
    assert edge["decision"] == "deny" and edge["execution_status"] == "not_verified"
    assert edge["observation_id"] == profile["observations"][0]["id"]
    assert "reachable" not in json.dumps(graph)


def test_cross_process_updates_preserve_both_observations(tmp_path):
    path = str(tmp_path / "shared.db")
    store = SqlBehaviourProfileStore(SQLiteBackend(path))
    store.record(observation())
    code = """from tests.test_behaviour_profiles import observation
from agent_bom.api.behaviour_profile_store import SqlBehaviourProfileStore
from agent_bom.api.storage.sql import SQLiteBackend
import sys
store = SqlBehaviourProfileStore(SQLiteBackend(sys.argv[1]))
for i in range(10): store.record(observation(tool=sys.argv[2]))
"""
    children = [subprocess.Popen([sys.executable, "-c", code, path, name]) for name in ("one", "two")]
    for child in children:
        assert child.wait(timeout=30) == 0
    profile = store.get("tenant-a", "managed-1", "account-a")
    assert {record["tool"] for record in profile["observations"]} == {"read", "one", "two"}


@pytest.mark.parametrize(
    "changes",
    [
        {"tenant_id": ""},
        {"identity_id": " "},
        {"issuer": ""},
        {"observed_at": "2026-01-01"},
        {"credential_reference": "raw-value"},
        {"profile_revision": 0},
    ],
)
def test_invalid_identity_or_credential_evidence_is_rejected(changes):
    with pytest.raises(ValueError):
        observation(**changes)


def test_missing_reference_does_not_become_complete_after_auth_changes(store):
    store.record(observation(credential_reference="", credential_required=False))
    profile, _ = store.record(observation(credential_reference="", credential_required=True))
    assert profile["status"] == "incomplete"


def test_fractional_timestamps_sort_by_time_not_text(store):
    store.record(observation(observed_at="2026-01-01T00:00:00.5Z"))
    profile, _ = store.record(observation(observed_at="2026-01-01T00:00:00Z"))
    assert profile["observations"][0]["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert profile["observations"][0]["last_seen"] == "2026-01-01T00:00:00.500000+00:00"


def test_upstream_yaml_preserves_account_and_connection_reference(tmp_path):
    from agent_bom.gateway_upstreams import UpstreamRegistry

    config = tmp_path / "upstreams.yaml"
    config.write_text(
        "upstreams:\n  - name: same-name\n    url: https://example.invalid/mcp\n"
        "    account_id: account-a\n    credential_reference: connection:binding-a\n"
    )
    upstream = UpstreamRegistry.from_yaml(config).get("same-name")
    assert upstream.account_id == "account-a"
    assert upstream.credential_reference == "connection:binding-a"


@pytest.mark.parametrize(
    "fields", [{"credential_reference": "raw value"}, {"account_id": "bad\naccount"}, {"credential_reference": 12}, {"account_id": 12}]
)
def test_upstream_rejects_unbounded_or_non_reference_attribution(fields):
    from agent_bom.gateway_upstreams import UpstreamConfig, UpstreamConfigError

    with pytest.raises(UpstreamConfigError):
        UpstreamConfig(name="same-name", url="https://example.invalid", **fields)


@pytest.mark.parametrize("changed", [{"schema_version": "future"}, {"tenant_id": "other-tenant"}])
def test_corrupt_stored_scope_or_schema_is_not_returned_as_evidence(store, changed):
    profile, _ = store.record(observation())
    profile.update(changed)
    with store.backend.transaction() as tx:
        tx.execute("UPDATE runtime_behaviour_profiles SET data = ? WHERE tenant_id = ?", (json.dumps(profile), "tenant-a"))
    with pytest.raises(ValueError):
        store.get("tenant-a", "managed-1", "account-a")
