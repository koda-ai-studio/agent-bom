"""Untrusted scan code never runs with PR reporting privileges."""

import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_mcp_workflow_keeps_writes_out_of_pr_checkout():
    workflow = yaml.safe_load((ROOT / ".github/workflows/mcp-change-scan.yml").read_text())
    assert "pull_request_target" not in workflow[True]
    scan = workflow["jobs"]["scan"]
    assert scan["permissions"] == {"contents": "read"}
    assert scan["steps"][0]["with"]["persist-credentials"] is False
    assert scan["steps"][0]["with"]["fetch-depth"] == 0
    assert "ci_mcp_config_scan.py" in str(scan)
    assert "|| true" not in str(scan)
    report = workflow["jobs"]["report"]
    assert report["permissions"] == {"pull-requests": "write"}
    assert "head.repo.full_name == github.repository" in report["if"]
    assert report["needs"] == "scan"
    assert "needs.scan.result" in str(report)
    assert "outputs" not in str(report)
    assert all("uses" not in step for step in report["steps"])


def test_mcp_diff_is_nul_delimited_and_deduplicates_dirs(tmp_path, monkeypatch):
    from scripts.ci_mcp_config_scan import projects

    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "my\nproject space"
    folder.mkdir()
    for name in ("mcp.json", ".mcp.json"):
        (folder / name).write_text("{}")
    raw = b"M\0my\nproject space/mcp.json\0A\0my\nproject space/.mcp.json\0D\0gone/mcp.json\0M\0unrelated-mcp.json\0"
    assert projects(raw) == ([folder], 1)
    assert projects(b"D\0compose.yaml\0") == ([], 1)


@pytest.mark.parametrize("raw", [b"M\0mcp.json", b"M\0../mcp.json\0", b"A\0/mcp.json\0", b"M\0absent/mcp.json\0"])
def test_mcp_incomplete_or_unsafe_diff_fails(raw):
    from scripts.ci_mcp_config_scan import projects

    with pytest.raises(ValueError):
        projects(raw)


def test_mcp_symlink_not_scanned(tmp_path, monkeypatch):
    from scripts.ci_mcp_config_scan import projects

    monkeypatch.chdir(tmp_path)
    (tmp_path / "file").touch()
    (tmp_path / "mcp.json").symlink_to("file")
    with pytest.raises(ValueError):
        projects(b"A\0mcp.json\0")


def test_mcp_nonzero_exit_survives_and_output_stays_private(tmp_path, monkeypatch, capsys):
    from scripts.ci_mcp_config_scan import scan

    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary"))

    def run(cmd, **kwargs):
        assert cmd[-1] == str(tmp_path)
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert kwargs["stdout"] == subprocess.DEVNULL
        return subprocess.CompletedProcess(cmd, 1)

    monkeypatch.setattr(subprocess, "run", run)
    assert scan([tmp_path], 0) == 1
    text = capsys.readouterr().out
    assert str(tmp_path) not in text
    assert (tmp_path / "summary").read_text() == text


def test_diff_failure_is_not_an_empty_scan(monkeypatch, capsys):
    from scripts.ci_mcp_config_scan import main

    monkeypatch.setenv("BASE_SHA", "base")
    monkeypatch.setenv("GITHUB_SHA", "merge")

    def fail(cmd, **kwargs):
        assert cmd[-3:] == ["base", "merge", "--"]
        assert "--no-renames" in cmd and "-z" in cmd
        raise subprocess.CalledProcessError(128, cmd, stderr="untrusted detail")

    monkeypatch.setattr(subprocess, "check_output", fail)
    assert main() == 1
    result = capsys.readouterr().out
    assert "::error::" in result and "untrusted detail" not in result


@pytest.mark.parametrize("existing,method,path", [("", "POST", "issues/42/comments"), ("73", "PATCH", "issues/comments/73")])
def test_status_comment_only_contains_trusted_metadata(existing, method, path):
    workflow = yaml.safe_load((ROOT / ".github/workflows/mcp-change-scan.yml").read_text())
    report = workflow["jobs"]["report"]["steps"][0]["run"]
    stub = """
    gh() {
      if [[ "$2" == "--paginate" ]]; then
        printf '%s' "$EXISTING"
      else
        printf '%s\\n' "$@"
      fi
    }
    """
    env = {
        "PR_NUMBER": "42",
        "GITHUB_SERVER_URL": "https://example.test",
        "GITHUB_REPOSITORY": "org/repo",
        "GITHUB_RUN_ID": "85",
        "EXISTING": existing,
        "RESULT": "failure",
    }
    result = subprocess.run(["bash", "-c", stub + report], env=env, text=True, capture_output=True, check=True, timeout=5)
    assert method in result.stdout.splitlines()
    assert f"repos/org/repo/{path}" in result.stdout.splitlines()
    assert "[View scan summary](https://example.test/org/repo/actions/runs/85)" in result.stdout
    assert "**failure**" in result.stdout
