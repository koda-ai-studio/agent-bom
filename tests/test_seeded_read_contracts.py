"""GET-only response and brief checks share one isolated snapshot per worker.

Trace feature flags and per-test side-scan resets require dedicated seeds.
Empty-tenant, mutating and bootstrap checks also retain their own fixtures.
"""

from starlette.testclient import TestClient

from tests import test_api_read_contracts as dashboard
from tests.api import test_read_contracts_admin as admin


def test_seeded_dashboard_bodies_match_documented_models(shared_demo_estate_client: TestClient) -> None:
    problems: list[str] = []
    for path in sorted(dashboard.TYPED_READS):
        response = shared_demo_estate_client.get(path, headers=dashboard._DEMO_HEADERS)
        if response.status_code != 200:
            problems.append(f"{path}: HTTP {response.status_code}")
            continue
        problems.extend(dashboard._contract_violations(path, response.json()))
    assert not problems, "\n".join(problems)


def test_demo_estate_bodies_match_documented_models(shared_demo_estate_client: TestClient) -> None:
    problems: list[str] = []
    for path in admin._DEMO_READS:
        response = shared_demo_estate_client.get(path)
        if response.status_code != 200:
            problems.append(f"{path}: HTTP {response.status_code}")
            continue
        problems.extend(admin._contract_violations(path, response.json(), admin.TYPED_ADMIN_READS[path]))
    assert not problems, "\n".join(problems)


def test_demo_brief_is_labelled_sample_data(shared_demo_estate_client):
    from agent_bom.cli._brief import render_markdown

    response = shared_demo_estate_client.get("/v1/brief")
    assert response.status_code == 200
    body = response.json()
    assert body.get("sample_data") is True
    assert "Sample data" in render_markdown(body)


def test_comparable_history_has_no_placeholder_reason(shared_demo_estate_client):
    from agent_bom.cli._brief import render_markdown

    rendered = render_markdown(shared_demo_estate_client.get("/v1/brief").json())
    history = rendered.split("## Scope-specific scan history", 1)[1]
    assert "Not recorded" not in history


def test_demo_estate_operator_surfaces_answer_with_documented_errors(shared_demo_estate_client: TestClient) -> None:
    statuses = {
        path: shared_demo_estate_client.get(path).status_code
        for path in (
            "/v1/governance",
            "/v1/governance/findings",
            "/v1/self-posture",
            "/v1/cortex/telemetry",
            "/v1/cortex/health",
            "/v1/cortex/agents/demo/telemetry",
            "/v1/posture/webhooks/outbox",
            "/v1/posture/webhooks/outbox/stats",
        )
    }
    assert statuses == {
        # Governance and Cortex reads spend the operator's own Snowflake
        # identity: admin-only, and the demo's anonymous principal is a viewer.
        "/v1/governance": 403,
        "/v1/governance/findings": 403,
        "/v1/cortex/telemetry": 403,
        "/v1/cortex/health": 403,
        "/v1/cortex/agents/demo/telemetry": 403,
        # The public demo hides self-posture.
        "/v1/self-posture": 404,
        # The outbox is analyst-only; the demo's anonymous principal is a viewer.
        "/v1/posture/webhooks/outbox": 403,
        "/v1/posture/webhooks/outbox/stats": 403,
    }
