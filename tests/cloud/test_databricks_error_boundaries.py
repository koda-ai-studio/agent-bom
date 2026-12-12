"""Expected provider failures degrade; programming defects must stay visible."""

import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

from agent_bom.cloud import databricks


@pytest.fixture
def sdk_errors(monkeypatch):
    errors = ModuleType("databricks.sdk.errors")
    errors.DatabricksError = type("DatabricksError", (Exception,), {})
    for name in ("PermissionDenied", "Unauthenticated", "TooManyRequests", "ResourceExhausted"):
        setattr(errors, name, type(name, (errors.DatabricksError,), {}))
    sdk = ModuleType("databricks.sdk")
    sdk.WorkspaceClient = Mock()
    monkeypatch.setitem(sys.modules, "databricks.sdk", sdk)
    monkeypatch.setitem(sys.modules, "databricks.sdk.errors", errors)
    return sdk, errors


def invoke(stage, failure, sdk_errors):
    sdk, errors = sdk_errors
    read = Mock(side_effect=failure)
    ws = SimpleNamespace(
        clusters=SimpleNamespace(list=read),
        serving_endpoints=SimpleNamespace(list=read),
        libraries=SimpleNamespace(cluster_status=read),
    )
    warnings = []
    if stage == "workspace":
        sdk.WorkspaceClient.side_effect = failure
        return databricks.discover()
    if stage == "libraries":
        return databricks._get_cluster_packages(ws, "fixture", warnings), warnings
    collect = databricks._discover_cluster_agents if stage == "clusters" else databricks._discover_serving_agents
    return collect(ws, "https://fixture.cloud.databricks.com", warnings, errors.PermissionDenied), warnings


@pytest.mark.parametrize("stage", ["workspace", "clusters", "serving", "libraries"])
def test_programming_defects_are_not_empty_inventory(stage, sdk_errors):
    with pytest.raises(RuntimeError, match="fixture defect"):
        invoke(stage, RuntimeError("fixture defect"), sdk_errors)


@pytest.mark.parametrize("stage", ["workspace", "clusters", "serving", "libraries"])
@pytest.mark.parametrize("kind,status", [("PermissionDenied", "denied"), ("TooManyRequests", "throttled")])
def test_sdk_errors_are_safe_incomplete_outcomes(stage, kind, status, sdk_errors):
    _, errors = sdk_errors
    agents, warnings = invoke(stage, getattr(errors, kind)("private-provider-detail"), sdk_errors)
    assert agents == []
    assert any(f":{status}:" in warning for warning in warnings)
    assert all("private-provider-detail" not in warning for warning in warnings)


@pytest.mark.parametrize("code,status", [(403, "denied"), (429, "throttled"), (503, "unavailable")])
def test_http_failures_keep_prior_page_and_typed_status(code, status, sdk_errors):
    import httpx

    from agent_bom.cloud.databricks_errors import read_inventory

    response = httpx.Response(code, request=httpx.Request("GET", "https://fixture.invalid"))

    def pages():
        yield {"id": "earlier-page"}
        response.raise_for_status()

    result = read_inventory("clusters", pages)
    assert result.records == [{"id": "earlier-page"}]
    assert result.status.value == status
    assert len(result.warnings) == 1
    assert f":{status}:" in result.warnings[0]


@pytest.mark.parametrize("records,status", [([], "empty"), ([{"id": "one"}], "complete")])
def test_successful_collection_is_typed_and_has_no_warning(records, status, sdk_errors):
    from agent_bom.cloud.databricks_errors import read_inventory

    result = read_inventory("clusters", lambda: iter(records))
    assert result.records == records
    assert result.status.value == status
    assert result.warnings == []
