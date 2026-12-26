"""The dashboard is produced once per run and cannot silently fall back to dev."""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_one_standalone_dashboard_build():
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]
    producer = jobs["ui-standalone"]
    assert producer["permissions"] == {"contents": "read"}
    assert producer["outputs"]["artifact_id"] == "${{ steps.publish.outputs.artifact-id }}"
    for name in ("ui-product-proof", "ui-e2e-shard"):
        job = jobs[name]
        assert "ui-standalone" in job["needs"]
        assert job["permissions"] == {"contents": "read"}
        assert job["steps"][0]["with"]["persist-credentials"] is False
        assert not any("npm run build" in step.get("run", "") for step in job["steps"])
        restore = next(step for step in job["steps"] if step.get("uses") == "./.github/actions/restore-dashboard")
        assert restore["with"]["artifact-id"] == "${{ needs.ui-standalone.outputs.artifact_id }}"
    action = yaml.safe_load((ROOT / ".github/actions/restore-dashboard/action.yml").read_text())
    verify, download, install = action["runs"]["steps"]
    assert "ARTIFACT_ID" in verify["run"] and "artifact-ids" in download["with"]
    assert "github-token" not in download["with"] and "run-id" not in download["with"]
    assert download["with"]["digest-mismatch"] == "error"
    assert "ci_dashboard_build.py" in install["run"]


def test_round_trip_only_stages_the_runtime(tmp_path):
    from scripts.ci_dashboard_build import restore, stage

    root = tmp_path / "src"
    for name in (
        "standalone/server.js",
        "standalone/.next/BUILD_ID",
        "standalone/.next/build-manifest.json",
        "standalone/.next/react-loadable-manifest.json",
        "static/chunks/main.js",
        "cache/index",
        "unrelated",
    ):
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(name)
    artifact = tmp_path / "staged"
    stage(root, artifact, "a" * 40)
    assert not (artifact / "cache").exists() and not (artifact / "unrelated").exists()
    with pytest.raises(ValueError):
        restore(artifact, tmp_path / "other", "b" * 40)
    dest = tmp_path / "installed"
    restore(artifact, dest, "a" * 40)
    assert (dest / "standalone/server.js").read_text() == "standalone/server.js"
    assert (dest / "static/chunks/main.js").exists()
    assert (dest / "build-manifest.json").read_bytes() == (root / "standalone/.next/build-manifest.json").read_bytes()
    assert (dest / "react-loadable-manifest.json").read_bytes() == (root / "standalone/.next/react-loadable-manifest.json").read_bytes()
    (root / "standalone/server.js").unlink()
    with pytest.raises(ValueError):
        stage(root, tmp_path / "incomplete", "a" * 40)


@pytest.mark.parametrize("bad", [".env.local", ".npmrc", ".git", "symlink"])
def test_artifact_refuses_private_and_linked_files(tmp_path, bad):
    from scripts.ci_dashboard_build import stage

    root = tmp_path / "src"
    for name in (
        "standalone/server.js",
        "standalone/.next/BUILD_ID",
        "standalone/.next/build-manifest.json",
        "standalone/.next/react-loadable-manifest.json",
        "static/chunks/main.js",
    ):
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(name)
    file = root / "standalone" / bad
    if bad == "symlink":
        file.symlink_to(root / "standalone/server.js")
    else:
        file.touch()
    with pytest.raises(ValueError):
        stage(root, tmp_path / "artifact", "a" * 40)


def test_standalone_reuses_only_type_metadata_from_main():
    job = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["ui-standalone"]
    steps = job["steps"]
    cache = [step for step in steps if step.get("uses", "").startswith("actions/cache/")]
    assert len(cache) == 2
    restore, save = cache
    assert "actions/cache/restore@" in restore["uses"] and "actions/cache/save@" in save["uses"]
    build = next(s for s in steps if s.get("id") == "build")
    assert steps.index(restore) < steps.index(build) < steps.index(save)
    assert "npm ci" in build["run"] and "npm run build" in build["run"]
    assert save["if"] == "github.ref == 'refs/heads/main' && (github.event_name == 'push' || github.event_name == 'schedule')"
    assert save["with"]["path"] == restore["with"]["path"] == "ui/.next/cache/.tsbuildinfo"
    prefix = restore["with"]["restore-keys"].strip()
    assert "runner.os" in prefix and "ui/package-lock.json" in prefix and "ui/tsconfig.json" in prefix
    assert restore["with"]["key"] == save["with"]["key"] == prefix + "${{ github.sha }}"
