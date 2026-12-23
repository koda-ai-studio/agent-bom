"""RunPod stages retain independent coverage on HTTP and GraphQL failures."""

import httpx
import pytest

from agent_bom.cloud import runpod


def _mock_responses(monkeypatch, first, second=None):
    replies = iter([first, second or {"data": {"myself": {"endpoints": [{"id": "endpoint-one", "name": "fixture"}]}}}])

    def request(*args, **kwargs):
        value = next(replies)
        if isinstance(value, httpx.Response):
            return value
        return httpx.Response(200, json=value, request=httpx.Request("POST", "https://example.test"))

    monkeypatch.setattr(runpod.http_client, "sync_request_with_retry", request)


@pytest.mark.parametrize("status,code", [(401, "denied"), (403, "denied"), (429, "throttled"), (503, "unavailable")])
def test_http_failure_keeps_other_stage(monkeypatch, status, code):
    response = httpx.Response(status, text="private-marker", request=httpx.Request("POST", "https://example.test/private-marker"))
    _mock_responses(monkeypatch, response)
    agents, warnings = runpod.discover(api_key="fixture")
    assert [a.name for a in agents] == ["runpod-serverless:fixture"]
    assert len(warnings) == 1
    assert warnings[0].startswith(f"runpod:pods:{code}:")
    assert "private-marker" not in warnings[0]


@pytest.mark.parametrize(
    "code,expected",
    [("FORBIDDEN", "denied"), ("UNAUTHENTICATED", "denied"), ("TOO_MANY_REQUESTS", "throttled"), ("UNKNOWN", "unavailable")],
)
def test_graphql_errors_are_not_empty_success(monkeypatch, code, expected):
    _mock_responses(monkeypatch, {"errors": [{"message": "private-marker", "extensions": {"code": code}}]})
    agents, warnings = runpod.discover(api_key="fixture")
    assert len(agents) == 1
    assert warnings[0].startswith(f"runpod:pods:{expected}:")
    assert "private-marker" not in warnings[0]
    assert "Assessment incomplete" in warnings[0]


@pytest.mark.parametrize(
    "payload", [{}, {"data": {}}, {"data": {"myself": {}}}, {"data": {"myself": {"pods": None}}}, {"data": {"myself": {"pods": "invalid"}}}]
)
def test_missing_collection_is_not_empty_success(monkeypatch, payload):
    _mock_responses(monkeypatch, payload)
    agents, warnings = runpod.discover(api_key="fixture")
    assert len(agents) == 1
    assert len(warnings) == 1
    assert warnings[0].startswith("runpod:pods:unavailable:")


def test_explicit_empty_collections_succeed(monkeypatch):
    _mock_responses(monkeypatch, {"data": {"myself": {"pods": []}}}, {"data": {"myself": {"endpoints": []}}})
    assert runpod.discover(api_key="fixture") == ([], [])


def test_endpoint_failure_keeps_pods(monkeypatch):
    _mock_responses(
        monkeypatch,
        {"data": {"myself": {"pods": [{"id": "pod-one", "name": "fixture"}]}}},
        {"errors": [{"extensions": {"code": "FORBIDDEN"}}]},
    )
    agents, warnings = runpod.discover(api_key="fixture")
    assert [a.name for a in agents] == ["runpod:fixture"]
    assert warnings[0].startswith("runpod:endpoints:denied:")


@pytest.mark.parametrize(
    "errors",
    [
        [{"message": "private-marker"}],
        "private-marker",
        [{"extensions": {"code": []}}],
        [{"extensions": {"code": "FORBIDDEN"}}, {"extensions": {"code": "TOO_MANY_REQUESTS"}}],
    ],
)
def test_unknown_or_mixed_graphql_failures_are_unavailable(monkeypatch, errors):
    _mock_responses(monkeypatch, {"errors": errors, "data": {"myself": {"pods": [{"id": "untrusted-partial"}]}}})
    agents, warnings = runpod.discover(api_key="fixture")
    assert [a.name for a in agents] == ["runpod-serverless:fixture"]
    assert warnings[0].startswith("runpod:pods:unavailable:")
    assert "private-marker" not in warnings[0]


def test_offline_mode_reports_both_stages_incomplete(monkeypatch):
    from agent_bom.http_client import OfflineModeError

    def request(*args, **kwargs):
        raise OfflineModeError("fixture offline")

    monkeypatch.setattr(runpod.http_client, "sync_request_with_retry", request)
    agents, warnings = runpod.discover(api_key="fixture")
    assert agents == []
    assert len(warnings) == 2
    assert warnings[0].startswith("runpod:pods:unavailable:")
    assert warnings[1].startswith("runpod:endpoints:unavailable:")


@pytest.mark.parametrize("failure", [ValueError("private-marker"), httpx.ReadTimeout("private-marker"), None])
def test_pod_image_unassessed_preserves_inventory(monkeypatch, failure, caplog):
    from agent_bom.cloud import container_sbom

    def scan(image):
        raise failure

    _mock_responses(monkeypatch, {"data": {"myself": {"pods": [{"id": "one", "imageName": "fixture:1"}]}}})
    if failure:
        monkeypatch.setattr(container_sbom, "scan_container_image", scan)
    else:
        monkeypatch.setattr(container_sbom, "_dockerhub_token", lambda *args: None)
        monkeypatch.setattr(container_sbom, "scan_container_image", container_sbom.scan_container_image.__wrapped__)
    agents, warnings = runpod.discover(api_key="fixture")
    assert len(agents) == 2
    assert agents[0].mcp_servers[0].packages[0].version == "1"
    assert agents[0].metadata["container_sbom_status"] == "not_assessed"
    assert len(warnings) == 1 and "not assessed" in warnings[0]
    assert "private-marker" not in str(warnings) + caplog.text + str(agents[0].metadata)


def test_image_programming_error_propagates(monkeypatch):
    def broken(image):
        raise RuntimeError("bug")

    monkeypatch.setattr("agent_bom.cloud.container_sbom.scan_container_image", broken)
    _mock_responses(monkeypatch, {"data": {"myself": {"pods": [{"id": "one", "imageName": "fixture:1"}]}}})
    with pytest.raises(RuntimeError):
        runpod.discover(api_key="fixture")


def test_image_config_read_distinguishes_empty_labels_from_unavailable(monkeypatch):
    from agent_bom.cloud import container_sbom

    monkeypatch.setattr(container_sbom, "scan_container_image", container_sbom.scan_container_image.__wrapped__)
    monkeypatch.setattr(container_sbom, "_dockerhub_token", lambda *args: "fixture")
    monkeypatch.setattr(container_sbom, "_fetch_manifest", lambda *args: {"manifest": {"config": {"digest": "fixture"}}})
    responses = iter([None, {"config": {"Labels": {}}}])
    monkeypatch.setattr(container_sbom, "_fetch_config", lambda *args: next(responses))
    pods = [{"id": name, "imageName": f"fixture:{name}"} for name in ("one", "two")]
    _mock_responses(monkeypatch, {"data": {"myself": {"pods": pods}}})
    agents, warnings = runpod.discover(api_key="fixture")
    assert [a.metadata["container_sbom_status"] for a in agents[:2]] == ["not_assessed", "assessed"]
    assert agents[0].metadata["container_sbom"]["findings"] == []
    assert len(warnings) == 1
