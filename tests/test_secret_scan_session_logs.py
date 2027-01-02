"""Session logs are scanned, and one line can hold several credential types."""

from __future__ import annotations

import json
from pathlib import Path

from agent_bom.scanners.secret_lines import match_credentials
from agent_bom.secret_scanner import scan_content

_AWS = "AK" + "IA" + "Q7RZ2MNB4XCV6TLP"
_ANTHROPIC = "sk-" + "ant-" + "q7Rz2mNb4xCv6tLp9wKd3sHf"


def _types(line: str) -> list[str]:
    return [name for name, _ in match_credentials(line)]


def test_every_credential_type_on_a_line_is_reported() -> None:
    line = json.dumps({"message": f"use {_ANTHROPIC} and {_AWS}"})
    findings = scan_content(line, Path("session.jsonl"), "session.jsonl")
    assert {f.secret_type for f in findings} == {"AWS Access Key", "Anthropic API Key"}
    assert all(_AWS not in str(f) and _ANTHROPIC not in str(f) for f in findings)


def test_assistant_session_directory_is_scanned_when_named(tmp_path: Path, monkeypatch) -> None:
    from agent_bom import secret_scanner

    root = tmp_path / ".claude" / "projects"
    root.mkdir(parents=True)
    (root / "session.jsonl").write_text("{}\n")
    monkeypatch.setattr(secret_scanner, "_read_scannable", lambda *_: json.dumps({"message": _AWS}))
    result = secret_scanner.scan_secrets(root)
    assert result.files_scanned == 1
    assert [f.secret_type for f in result.findings] == ["AWS Access Key"]


def test_generic_pattern_does_not_repeat_a_specific_match() -> None:
    assert _types(f"api_key={_ANTHROPIC}") == ["Anthropic API Key"]


def test_placeholder_does_not_hide_a_real_key_on_the_same_line() -> None:
    assert _types(f"api_key=your-api-key-goes-right-here {_AWS}") == ["AWS Access Key"]
    assert _types("api_key=your-api-key-goes-right-here") == []
    assert _types("AKIAIOSFODNN7EXAMPLE " + _AWS) == ["AWS Access Key"]
