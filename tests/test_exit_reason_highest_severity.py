"""The exit reason names the highest severity that tripped the gate, not the first match."""

from types import SimpleNamespace

from agent_bom.cli.agents._post import severity_gate_reason
from agent_bom.finding import FindingType


def _finding(severity: str, finding_type: FindingType):
    return SimpleNamespace(severity=severity, finding_type=finding_type, is_malicious=False)


def _ctx(findings, iac=None):
    report = SimpleNamespace(to_findings=lambda: findings, iac_findings_data=iac)
    return SimpleNamespace(blast_radii=[], delta_result=None, report=report)


def test_critical_finding_after_a_high_one_is_named():
    ctx = _ctx([_finding("high", FindingType.COMBINATION), _finding("critical", FindingType.CREDENTIAL_EXPOSURE)])
    assert severity_gate_reason(ctx, "high") == "found critical finding (CREDENTIAL_EXPOSURE)"


def test_critical_iac_beats_an_earlier_high_and_unknown_ranks_last():
    iac = {
        "findings": [
            {"severity": "high", "rule_id": "R1", "file_path": "a.tf"},
            {"severity": "critical", "rule_id": "R2", "file_path": "b.tf"},
        ]
    }
    ctx = _ctx([_finding("unknown", FindingType.COMBINATION)], iac=iac)
    assert severity_gate_reason(ctx, "high") == "IaC critical misconfiguration (R2 in b.tf)"


def test_unknown_severity_still_fails_closed_when_alone():
    ctx = _ctx([_finding("unknown", FindingType.COMBINATION)])
    assert severity_gate_reason(ctx, "critical") == "found unknown finding (COMBINATION)"
