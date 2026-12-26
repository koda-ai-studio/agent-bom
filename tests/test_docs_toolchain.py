"""Keep CI and publication on the same compatible docs renderer."""

import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_docs_builds_share_the_compatible_highlighter_pin():
    commands = []
    for name in ("ci.yml", "docs-build.yml"):
        workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
        commands.extend(
            step["run"]
            for job in workflow["jobs"].values()
            for step in job.get("steps", [])
            if step.get("run", "").startswith("uv tool run") and "mkdocs build --strict" in step["run"]
        )
    assert len(commands) == 2
    assert commands[0] == commands[1]
    # mkdocstrings 1.0.3 uses the pre-12 Highlight constructor.
    assert "--with pymdown-extensions==11.0.2" in commands[0]


def test_release_calls_the_docs_build_without_a_deploy_job():
    """The release summary must not show a skipped Pages deploy on every tag."""
    release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
    docs_job = release["jobs"]["docs-site"]
    assert docs_job["uses"] == "./.github/workflows/docs-build.yml"
    assert "with" not in docs_job
    assert docs_job["permissions"] == {"contents": "read"}

    build = yaml.safe_load((ROOT / ".github/workflows/docs-build.yml").read_text())
    assert list(build["jobs"]) == ["build"]
    assert build.get(True, build.get("on")) == {"workflow_call": None}

    docs = yaml.safe_load((ROOT / ".github/workflows/docs.yml").read_text())
    assert docs["jobs"]["build"]["uses"] == "./.github/workflows/docs-build.yml"
    assert docs["jobs"]["deploy"]["needs"] == "build"
    assert "workflow_call" not in docs.get(True, docs.get("on"))
    assert ".github/workflows/docs-build.yml" in docs.get(True, docs.get("on"))["push"]["paths"]


@pytest.mark.parametrize(("walk", "journey"), [(0, 0), (1, 0), (0, 2), (1, 2)])
def test_demo_browser_checks_overlap_and_both_block_publication(tmp_path, walk, journey):
    bash = shutil.which("bash")
    if not bash:
        pytest.skip("The Pages runner uses Bash")
    steps = yaml.safe_load((ROOT / ".github/workflows/docs-build.yml").read_text())["jobs"]["build"]["steps"]
    index = next(i for i, step in enumerate(steps) if "verify-static-demo.mjs" in step.get("run", ""))
    assert "static-demo-leak-scan.mjs" in steps[index - 1]["run"]
    assert "mv ui/out site/demo" in steps[index + 1]["run"]
    assert steps[index]["shell"] == "bash"
    command = steps[index]["run"]
    # The first process cannot finish before the second starts. A serial
    # implementation will time out in the success case.
    harness = f"""
node() {{
  echo "$@" >> walk
  for i in {{1..50}}; do test -f journey && break; sleep 0.05; done
  test -f journey || return 3
  return {walk}
}}
npm() {{
  echo "$@" >> journey
  return {journey}
}}
"""
    result = subprocess.run([bash, "-eo", "pipefail", "-c", harness + command], cwd=tmp_path, timeout=10, check=False)
    assert (tmp_path / "walk").read_text().splitlines() == ["scripts/verify-static-demo.mjs --out out --base-path /agent-bom/demo"]
    assert (tmp_path / "journey").read_text().splitlines() == ["run test:static-demo"]
    assert (result.returncode == 0) == (walk == journey == 0)
