"""Storage modules hand the database fixed SQL: no statement is assembled at runtime.

agent-bom's own code scan flags SQL built by interpolation. A storage module
must not trip it, even where today's inputs are fixed, so the published scan of
this repository stays clean and a later edit cannot slip input into DDL.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import agent_bom
from agent_bom.ast_analyzer import analyze_project


def test_storage_modules_build_no_sql_by_interpolation(tmp_path: Path) -> None:
    storage = Path(agent_bom.__file__).resolve().parent / "api" / "storage"
    for module in storage.glob("*.py"):
        target = tmp_path / "api" / "storage" / module.name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(module, target)
    result = analyze_project(tmp_path)
    active = sorted(f"{Path(f.file_path).name}:{f.line_number}" for f in result.flow_findings if f.category == "sql_string_construction")
    assert active == []
