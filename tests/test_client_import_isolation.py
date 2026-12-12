"""Client consumers must not retain a constructor replaced during lazy imports."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("consumer", ["findings", "runtime"])
def test_client_factory_is_resolved_after_import_time_patch_is_restored(consumer):
    # A fresh interpreter isolates import order without removing modules from
    # the pytest worker or leaving cached command objects behind.
    script = """
import sys
from unittest.mock import patch
from agent_bom import client as api_client

with patch.object(api_client, 'AgentBomClient', side_effect=AssertionError('captured client constructor')):
    from agent_bom.cli import _findings_group
    from agent_bom.cloud import runtime_evidence_client

with patch.object(api_client, 'AgentBomClient') as factory:
    if sys.argv[1] == 'findings':
        result = _findings_group._make_client('https://cp.example.com', 'fixture-key', None, 'tenant-a')
        assert result is factory.return_value
    else:
        factory.return_value.__enter__.return_value.ingest_runtime_evidence.return_value = {'accepted': 1}
        with patch.dict('os.environ', {'AGENT_BOM_API_URL': 'https://cp.example.com',
                                     'AGENT_BOM_API_KEY': 'fixture-key', 'AGENT_BOM_API_TOKEN': ''}):
            result = runtime_evidence_client.push_runtime_evidence(
                source_id='source-a', payload={'signals': [{'kind': 'tool'}]}, reason='test', tenant_id='tenant-a')
        assert result == {'accepted': 1}
        factory.return_value.__enter__.return_value.ingest_runtime_evidence.assert_called_once_with(
            source_id='source-a', signals=[{'kind': 'tool'}], reason='test', validate_only=False)
    factory.assert_called_once_with(base_url='https://cp.example.com', api_key='fixture-key',
                                    bearer_token=None, tenant_id='tenant-a')
"""
    result = subprocess.run([sys.executable, "-c", script, consumer], capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def _eager_client_imports(source: str) -> list[int]:
    def visit(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            return
        if isinstance(node, ast.If) and ast.unparse(node.test) in {"TYPE_CHECKING", "typing.TYPE_CHECKING"}:
            # These imports supply annotations only and do not capture a runtime client.
            for child in node.orelse:
                yield from visit(child)
            return
        if isinstance(node, ast.ImportFrom) and node.module == "agent_bom.client":
            if any(alias.name in {"AgentBomClient", "*"} for alias in node.names):
                yield node.lineno
        for child in ast.iter_child_nodes(node):
            yield from visit(child)

    return list(visit(ast.parse(source)))


def test_import_guard_detects_captured_constructors_but_allows_deferred_and_type_only_imports():
    assert _eager_client_imports("from agent_bom.client import AgentBomClient as Client") == [1]
    assert _eager_client_imports("if True:\n    from agent_bom.client import AgentBomClient") == [2]
    assert _eager_client_imports("def call():\n    from agent_bom.client import AgentBomClient") == []
    assert _eager_client_imports("if TYPE_CHECKING:\n    from agent_bom.client import AgentBomClient") == []
    assert _eager_client_imports("from agent_bom import client") == []


def test_source_consumers_do_not_capture_the_client_constructor_at_import_time():
    root = Path(__file__).resolve().parents[1]
    violations = {
        str(path.relative_to(root)): lines
        for path in (root / "src/agent_bom").rglob("*.py")
        if (lines := _eager_client_imports(path.read_text(encoding="utf-8")))
    }
    assert violations == {}, "Use the client module at call time, or TYPE_CHECKING for annotations"
