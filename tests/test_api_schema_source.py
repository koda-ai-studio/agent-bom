"""Cheap preflight must reject a stale TypeScript API source receipt."""

import hashlib

from scripts.check_api_schema_source import check


def _fixture(tmp_path):
    schema = tmp_path / "docs/openapi/v1.json"
    target = tmp_path / "ui/lib/api-schema.generated.ts"
    schema.parent.mkdir(parents=True)
    target.parent.mkdir(parents=True)
    schema.write_text('{"openapi":"3.1.0","paths":{}}\n')
    digest = hashlib.sha256(schema.read_bytes()).hexdigest()
    target.write_text(f"// Source SHA256: {digest}\nexport interface paths {{}}\n")
    return schema, target


def test_receipt_matches_current_source(tmp_path):
    _fixture(tmp_path)
    assert check(tmp_path) is None


def test_schema_change_requires_real_codegen(tmp_path):
    schema, _ = _fixture(tmp_path)
    schema.write_text('{"openapi":"3.1.0","paths":{"/new":{}}}\n')
    assert "codegen:api-schema" in check(tmp_path)


def test_missing_receipt_is_not_current(tmp_path):
    _, target = _fixture(tmp_path)
    target.write_text("export interface paths {}\n")
    assert check(tmp_path) is not None


def test_missing_generated_file_fails_closed(tmp_path):
    _, target = _fixture(tmp_path)
    target.unlink()
    assert check(tmp_path) is not None
