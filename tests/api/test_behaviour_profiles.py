"""Managed identity behaviour evidence is readable without name-based attribution."""

import pytest
from starlette.testclient import TestClient

from agent_bom.api.agent_identity_store import InMemoryAgentIdentityStore, issue_identity, set_agent_identity_store


@pytest.fixture
def identity_client():
    from agent_bom.api.server import app

    identities = InMemoryAgentIdentityStore()
    identity, _ = issue_identity(identities, agent_id="same-display-name", tenant_id="default")
    set_agent_identity_store(identities)
    try:
        yield TestClient(app), identity
    finally:
        set_agent_identity_store(None)


def test_unobserved_managed_identity_is_explicit(identity_client):
    client, identity = identity_client
    response = client.get(f"/v1/identities/{identity.identity_id}/behaviour-profile")
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload["status"] == "unobserved"
    assert payload["identity_id"] == identity.identity_id
    assert payload["observations"] == []
    assert payload["graph"]["edges"] == []


def test_pages_include_scoped_observed_edges_and_full_bounded_alerts(identity_client):
    from agent_bom.api.behaviour_profile_store import InMemoryBehaviourProfileStore, set_behaviour_profile_store
    from agent_bom.api.read_models.behaviour_profiles import BehaviourProfileResponse
    from tests.test_behaviour_profiles import observation

    client, identity = identity_client
    store = InMemoryBehaviourProfileStore()
    set_behaviour_profile_store(store)
    try:
        for number in range(3):
            store.record(observation(tenant_id="default", identity_id=identity.identity_id, issuer="agent-bom", upstream_id=str(number)))
        payload = client.get(f"/v1/identities/{identity.identity_id}/behaviour-profile?limit=1&offset=1").json()
        BehaviourProfileResponse.model_validate(payload)
        assert payload["pagination"] == {"limit": 1, "offset": 1, "total": 3, "has_more": True}
        assert len(payload["observations"]) == 1 and len(payload["alerts"]) == 2
        assert payload["graph"]["page_only"] is True
        assert len(payload["graph"]["edges"]) == 1
        other = client.get(f"/v1/identities/{identity.identity_id}/behaviour-profile?issuer=another-account").json()
        assert other["status"] == "unobserved" and other["graph"]["edges"] == []
    finally:
        set_behaviour_profile_store(None)


def test_foreign_identity_is_not_resolved_by_same_display_name(identity_client):
    from agent_bom.api.agent_identity_store import get_agent_identity_store

    client, _ = identity_client
    foreign, _ = issue_identity(get_agent_identity_store(), agent_id="same-display-name", tenant_id="another-tenant")
    response = client.get(f"/v1/identities/{foreign.identity_id}/behaviour-profile")
    assert response.status_code == 404


def test_unavailable_store_does_not_look_unobserved(identity_client, monkeypatch):
    from agent_bom.api import behaviour_profile_store

    client, identity = identity_client

    def unavailable():
        raise OSError("private storage location")

    monkeypatch.setattr(behaviour_profile_store, "get_behaviour_profile_store", unavailable)
    response = client.get(f"/v1/identities/{identity.identity_id}/behaviour-profile")
    assert response.status_code == 503
    assert "private storage location" not in response.text


def test_profile_route_rejects_anonymous_access_under_configured_auth(monkeypatch):
    monkeypatch.setenv("AGENT_BOM_OIDC_ISSUER", "https://identity.example.invalid")
    from fastapi import FastAPI

    from agent_bom.api.routes.behaviour_profiles import router

    isolated = FastAPI()
    isolated.include_router(router, prefix="/v1")
    assert TestClient(isolated).get("/v1/identities/managed-1/behaviour-profile").status_code in {401, 403}
