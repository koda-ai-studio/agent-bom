"""CBOM accuracy corpus: hand-labelled crypto uses per language, precision and recall from exact sets.

Sources live under ``tests/fixtures/accuracy_corpus/crypto_<lang>/`` with a
``.fixture`` suffix so the repository's own scans never read them, and are
restored to their real names in a temporary copy (same convention as
``test_accuracy_corpus.py``). A row counts as a true positive only when file,
line, algorithm and readiness class all match the label.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from agent_bom.cbom.classify import FINDING_CLASSES, INFORMATIONAL_CLASSES
from agent_bom.cbom.scanner import scan_crypto
from tests.cbom_key_fixtures import write_generated_keys

CORPUS = Path(__file__).parent / "fixtures" / "accuracy_corpus"
LABELLED_CLASSES = FINDING_CLASSES | INFORMATIONAL_CLASSES
CASES = ["crypto_python", "crypto_js", "crypto_python_keys"]


def _materialize(case: str, tmp_path: Path) -> Path:
    root = tmp_path / case
    shutil.copytree(CORPUS / case, root, ignore=shutil.ignore_patterns("expected.json"))
    for path in sorted(root.rglob("*.fixture")):
        path.rename(path.with_name(path.name[: -len(".fixture")]))
    write_generated_keys(root, json.loads((CORPUS / case / "expected.json").read_text()).get("generated", []))
    return root


def precision_recall(case: str, tmp_path: Path) -> tuple[float, float, set, set]:
    expected_doc = json.loads((CORPUS / case / "expected.json").read_text())
    expected = {(r["file"], r["line"], r["algorithm"], r["class"]) for r in expected_doc["labelled"]}
    result = scan_crypto(_materialize(case, tmp_path))
    detected = {(a.file, a.line, a.algorithm, a.classification) for a in result.assets if a.classification in LABELLED_CLASSES}
    true_positive = expected & detected
    precision = len(true_positive) / len(detected) if detected else 1.0
    recall = len(true_positive) / len(expected) if expected else 1.0
    return precision, recall, expected - detected, detected - expected


@pytest.mark.parametrize("case", CASES)
def test_crypto_corpus_precision_and_recall(case: str, tmp_path: Path):
    precision, recall, missed, extra = precision_recall(case, tmp_path)
    assert missed == set(), f"false negatives: {sorted(missed)}"
    assert extra == set(), f"false positives: {sorted(extra)}"
    assert (precision, recall) == (1.0, 1.0)


@pytest.mark.parametrize("case", CASES)
def test_crypto_corpus_negative_lines_stay_quiet(case: str, tmp_path: Path):
    expected_doc = json.loads((CORPUS / case / "expected.json").read_text())
    result = scan_crypto(_materialize(case, tmp_path))
    flagged = {(a.file, a.line) for a in result.assets if a.classification in FINDING_CLASSES}
    for group in expected_doc["negative_lines"]:
        assert not {(group["file"], line) for line in group["lines"]} & flagged, group["why"]


def test_corpus_sources_are_not_scanned_in_place():
    """The committed corpus sits under tests/fixtures and carries .fixture names: the repo self-scan never reads it."""
    assert scan_crypto(CORPUS).assets == []


def test_key_loads_record_the_key_file_they_resolved(tmp_path: Path):
    expected_doc = json.loads((CORPUS / "crypto_python_keys" / "expected.json").read_text())
    expected = {(r["file"], r["line"], r["key_file"]) for r in expected_doc["labelled"] if "key_file" in r}
    result = scan_crypto(_materialize("crypto_python_keys", tmp_path))
    assert {(a.file, a.line, a.key_file) for a in result.assets if a.key_file} == expected
    assert all(a.api.rpartition(".")[2].startswith("load_") for a in result.assets if a.key_file)
