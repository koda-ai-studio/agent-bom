"""The skill audit console table is capped; the report keeps every finding."""

import io
from types import SimpleNamespace

from rich.console import Console

from agent_bom.cli.agents._discovery_skills import _DISPLAY_LIMIT, _print_skill_audit, _skill_audit_data
from agent_bom.parsers.skill_audit_types import SkillAuditResult, SkillFinding


def _audit(count: int) -> SkillAuditResult:
    findings = [
        SkillFinding(severity="low", category="external_url", title=f"low-{i}", detail="d", source_file="SKILL.md") for i in range(count)
    ]
    findings.append(SkillFinding(severity="critical", category="shell_access", title="worst-one", detail="d", source_file="SKILL.md"))
    return SkillAuditResult(findings=findings, passed=False)


def _render(audit: SkillAuditResult) -> str:
    out = io.StringIO()
    _print_skill_audit(SimpleNamespace(con=Console(file=out, width=160)), audit)
    return out.getvalue()


def test_large_skill_audit_shows_the_worst_rows_then_a_more_row():
    audit = _audit(50)
    text = _render(audit)
    assert "51 finding(s)" in text
    assert text.count("low-") == _DISPLAY_LIMIT - 1
    assert "worst-one" in text
    assert f"+{51 - _DISPLAY_LIMIT} more (see the -f json/html report)" in text
    assert len(_skill_audit_data(audit)["findings"]) == 51


def test_small_skill_audit_has_no_more_row():
    text = _render(_audit(3))
    assert text.count("low-") == 3
    assert "more (see" not in text
