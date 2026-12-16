"""The AI component summary never calls an empty or partial scan "safe"."""

from __future__ import annotations

from types import SimpleNamespace

from rich.console import Console

from agent_bom.cli.agents._discovery_ai import _print_all_safe


def _render(files: int, total: int) -> str:
    console = Console(record=True, width=160)
    report = SimpleNamespace(files_scanned=files, total=total, unique_sdks=set(), unique_models=set())
    _print_all_safe(SimpleNamespace(con=console), report)
    return console.export_text()


def test_zero_files_is_reported_as_nothing_analysed() -> None:
    text = _render(0, 0)
    assert "safe" not in text
    assert "No source files were analysed for AI components" in text


def test_clean_scan_says_what_was_not_found_instead_of_safe() -> None:
    text = _render(12, 3)
    assert "safe" not in text
    assert "12 files scanned — 3 components, no high-risk AI component findings" in text


def test_zero_files_is_a_dim_result_not_a_warning() -> None:
    """A manifest-only project has no source to inventory; that is a result, not a yellow warning."""
    console = Console(record=True, width=160, force_terminal=True, color_system="standard")
    report = SimpleNamespace(files_scanned=0, total=0, unique_sdks=set(), unique_models=set())
    _print_all_safe(SimpleNamespace(con=console), report)
    styled = console.export_text(styles=True)
    assert "No source files were analysed for AI components" in styled
    assert "\x1b[33m" not in styled, "zero source files must not render as a yellow warning"


def test_requirements_only_project_does_not_claim_detected_ai_surfaces(tmp_path) -> None:
    from click.testing import CliRunner

    from agent_bom.cli import main

    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    result = CliRunner().invoke(main, ["scan", str(tmp_path), "--no-scan", "--no-auto-update-db"], catch_exceptions=False)

    output = " ".join(result.output.split())
    assert "Auto-detected project scan surfaces" not in output
    assert "Project scan surfaces enabled by files in the tree: python_agents, ai_inventory" in output
    assert "No agent framework usage detected" in output
