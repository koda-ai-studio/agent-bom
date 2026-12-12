"""Tests for agent_bom.cloud.databricks to improve coverage."""

from __future__ import annotations

import sys
from unittest.mock import MagicMock, patch

import pytest

from agent_bom.cloud.base import CloudDiscoveryError


def _mock_databricks_modules():
    """Create mock databricks SDK modules."""
    mock_sdk = MagicMock()
    mock_errors = MagicMock()
    mock_errors.DatabricksError = type("DatabricksError", (Exception,), {})
    mock_errors.PermissionDenied = type("PermissionDenied", (mock_errors.DatabricksError,), {})
    mock_sdk.errors = mock_errors
    return {
        "databricks": mock_sdk,
        "databricks.sdk": mock_sdk,
        "databricks.sdk.errors": mock_errors,
    }


# ---------------------------------------------------------------------------
# discover
# ---------------------------------------------------------------------------


def test_discover_no_sdk():
    import builtins

    original = builtins.__import__

    def mock_import(name, *args, **kwargs):
        if name == "databricks" or name.startswith("databricks."):
            raise ImportError("mocked")
        return original(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=mock_import):
        with pytest.raises(CloudDiscoveryError, match="databricks"):
            from agent_bom.cloud.databricks import discover

            discover()


def test_discover_connection_failure():
    mods = _mock_databricks_modules()
    mock_sdk = mods["databricks.sdk"]
    mock_sdk.WorkspaceClient.side_effect = OSError("connection failed")

    with patch.dict(sys.modules, mods):
        from agent_bom.cloud import databricks

        agents, warnings = databricks.discover(host="https://test.cloud.databricks.com")
        assert any("Could not connect" in w for w in warnings)


@pytest.mark.parametrize("stage", ["connect", "clusters", "serving"])
def test_expired_login_has_safe_reauthentication_guidance(stage):
    mods = _mock_databricks_modules()
    sdk = mods["databricks.sdk"]
    client = sdk.WorkspaceClient.return_value
    client.clusters.list.return_value = []
    client.serving_endpoints.list.return_value = []
    private_detail = "private-" + "credential-value"
    failure = ValueError("OAuth refresh expired: " + private_detail)
    if stage == "connect":
        sdk.WorkspaceClient.side_effect = failure
    elif stage == "clusters":
        client.clusters.list.side_effect = failure
    else:
        client.serving_endpoints.list.side_effect = failure
    with patch.dict(sys.modules, mods):
        from agent_bom.cloud.databricks import discover

        agents, warnings = discover()
    assert not agents
    text = " ".join(warnings)
    assert "databricks auth login --host <workspace-url>" in text
    assert "DATABRICKS_TOKEN" in text
    assert private_detail not in text


def test_discover_empty_clusters():
    mods = _mock_databricks_modules()
    mock_sdk = mods["databricks.sdk"]

    mock_ws = MagicMock()
    mock_ws.clusters.list.return_value = []
    mock_ws.serving_endpoints.list.return_value = []
    mock_sdk.WorkspaceClient.return_value = mock_ws

    with patch.dict(sys.modules, mods):
        from agent_bom.cloud import databricks

        agents, warnings = databricks.discover(host="https://test.cloud.databricks.com")
        assert isinstance(agents, list)


def test_discover_with_host_and_token():
    """With host and token but SDK not installed, should raise."""
    import builtins

    original = builtins.__import__

    def mock_import(name, *args, **kwargs):
        if name == "databricks" or name.startswith("databricks."):
            raise ImportError("mocked")
        return original(name, *args, **kwargs)

    with patch("builtins.__import__", side_effect=mock_import):
        with pytest.raises(CloudDiscoveryError):
            from agent_bom.cloud.databricks import discover

            discover(host="https://test.cloud.databricks.com", token="dapi123")
