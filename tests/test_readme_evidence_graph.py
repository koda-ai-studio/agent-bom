"""The README graph is a projection of receipts, never a hand-authored attack path."""

import copy
import importlib.util
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/render_readme_evidence_graph.py"
NS = {"s": "http://www.w3.org/2000/svg"}


def renderer():
    spec = importlib.util.spec_from_file_location("readme_graph", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("mobile", [False, True])
def test_every_arrow_is_a_labeled_source_relationship(theme, mobile):
    module = renderer()
    proof = module.load_proof()
    svg = ET.fromstring(module.render(proof, theme, mobile))
    source = {(e["source"], e["relationship"], e["target"]): e for e in proof["capture_fixture"]["graph"]["edges"]}
    arrows = svg.findall(".//s:g[@data-relationship]", NS)
    assert len(arrows) == 6
    for arrow in arrows:
        key = tuple(arrow.attrib[f"data-{field}"] for field in ("source", "relationship", "target"))
        assert key in source
        assert arrow.attrib["data-tier"] == source[key]["evidence"]["tier"]
        assert arrow.find("s:path", NS).attrib["marker-end"]
        assert len(arrow.findall("s:text", NS)) >= 2  # relationship and evidence, visible without hover
    text = " ".join(svg.itertext())
    assert "No exploit or cloud access demonstrated" in text
    assert "Local gateway" in text
    assert "Internet" not in text
    assert "AWS_ROLE_SESSION" not in text
    assert len(svg.findall(".//s:g[@data-node]", NS)) == 7


def test_missing_relationship_cannot_be_drawn():
    module = renderer()
    proof = module.load_proof()
    proof["capture_fixture"]["graph"]["edges"] = []
    with pytest.raises(ValueError, match="Missing"):
        module.render(proof, "dark")


def test_modeled_permission_cannot_be_promoted_to_observed():
    module = renderer()
    proof = copy.deepcopy(module.load_proof())
    for edge in proof["capture_fixture"]["graph"]["edges"]:
        if edge["relationship"] == "has_permission":
            edge["evidence"]["tier"] = "runtime_observed"
    with pytest.raises(ValueError, match="tier"):
        module.render(proof, "dark")


def test_runtime_caption_requires_both_receipts():
    module = renderer()
    proof = module.load_proof()
    proof["runtime_control"]["strict_block"] = "unverified"
    with pytest.raises(ValueError, match="gateway"):
        module.render(proof, "dark")


def test_committed_diagrams_match_generator():
    module = renderer()
    proof = module.load_proof()
    for theme in ("light", "dark"):
        for mobile in (False, True):
            name = module.filename(theme, mobile)
            assert (ROOT / "docs/images" / name).read_text() == module.render(proof, theme, mobile)


def test_readme_lead_does_not_present_a_fixture_as_an_internet_attack_path():
    intro = (ROOT / "README.md").read_text().split("## Quick start")[0]
    assert "One exposed agent" not in intro
    assert "readme-evidence-dark.svg" in intro
    assert "modeled permissions" in intro
    assert "not an exploit" in intro
