"""Schema-risk titles stay readable through output sanitization and keep their finding ids."""

from __future__ import annotations

from agent_bom.parsers.mcp_audit_findings import enforcement_dict_to_finding
from agent_bom.security import sanitize_sensitive_payload


def _row(tool: str) -> dict:
    return {
        "category": "schema_risk",
        "server_name": "playwright",
        "tool_name": tool,
        "reason": "Tool has no usable description.",
        "severity": "low",
        "evidence": {"rule_id": "MCP-TOOL-07-weak-description"},
    }


def test_credential_named_tool_keeps_rule_id_after_sanitizing():
    finding = enforcement_dict_to_finding(_row("browser_press_key"))
    shown = sanitize_sensitive_payload({"title": finding.title})["title"]
    assert "<redacted>" not in shown
    assert "MCP-TOOL-07-weak-description" in shown and "browser_press_key" in shown


def test_title_change_keeps_the_finding_id():
    # Ids of non-CVE findings derive from the title; history must not reset when the wording changes.
    from agent_bom.finding import Asset, Finding, FindingSource, FindingType

    finding = enforcement_dict_to_finding(_row("get_api_key"))
    legacy = Finding(
        finding_type=FindingType.PROMPT_SECURITY,
        source=FindingSource.MCP_SCAN,
        asset=finding.asset,
        severity=finding.severity,
        title="MCP schema risk on get_api_key: MCP-TOOL-07-weak-description / tool",
        evidence=dict(finding.evidence),
    )
    assert isinstance(legacy, Finding) and isinstance(finding.asset, Asset)
    assert finding.id == legacy.id
