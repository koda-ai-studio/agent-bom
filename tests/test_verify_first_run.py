"""First-use qualification must reject incomplete or unrelated evidence."""

from __future__ import annotations

import pytest

from scripts import verify_first_run
from scripts.verify_first_run import validate_graph, validate_report


def report(**updates):
    return {"scan_id": "sample-1", "scan_run": {"outcome": "complete"}, "agents": [{"name": "sample"}], **updates}


def test_first_run_rejects_partial_report_even_when_inventory_exists():
    with pytest.raises(ValueError, match="complete"):
        validate_report(report(scan_run={"outcome": "partial"}))


@pytest.mark.parametrize("field", ["scan_id", "agents"])
def test_first_run_requires_inventory_and_snapshot_identity(field):
    with pytest.raises(ValueError):
        validate_report(report(**{field: None}))


def test_first_run_does_not_require_cves_from_offline_inventory():
    assert validate_report(report()) == "sample-1"


@pytest.mark.parametrize(
    "graph",
    [
        {"scan_id": "other", "nodes": [{"id": "a"}], "edges": [{"source": "a", "target": "a"}]},
        {"scan_id": "sample-1", "nodes": [], "edges": []},
        {"scan_id": "sample-1", "nodes": [{"id": "a"}], "edges": []},
        {"scan_id": "sample-1", "nodes": [{"id": "a"}], "edges": [{"source": "a", "target": "missing"}]},
    ],
)
def test_first_run_rejects_wrong_empty_or_dangling_graph(graph):
    with pytest.raises(ValueError):
        validate_graph(graph, "sample-1")


def test_first_run_accepts_connected_snapshot():
    graph = {"scan_id": "sample-1", "nodes": [{"id": "a"}, {"id": "b"}], "edges": [{"source": "a", "target": "b"}]}
    assert validate_graph(graph, "sample-1") == {"nodes": 2, "edges": 1}


def test_failed_run_keeps_receipt_and_cannot_overwrite_evidence(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace

    monkeypatch.setattr(verify_first_run.importlib.metadata, "distribution", lambda _: SimpleNamespace(version="0.0.1"))
    output = tmp_path / "run"
    with pytest.raises(ValueError, match="version"):
        verify_first_run.run(output, "0.0.2")
    original = (output / "receipt.json").read_bytes()
    assert json.loads(original)["status"] == "failed"
    with pytest.raises(FileExistsError):
        verify_first_run.run(output, "0.0.2")
    assert (output / "receipt.json").read_bytes() == original


def _release_selection():
    from pathlib import Path

    import yaml

    workflow = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/first-run.yml").read_text())
    return next(step for step in workflow["jobs"]["journey"]["steps"] if step.get("name", "").startswith("Select published release"))


@pytest.mark.parametrize("requested,tag,expected", [("", "", "0.108.4"), ("0.108.3", "", "0.108.3"), ("", "v0.108.2", "0.108.2")])
def test_release_selection_authenticates_only_the_fixed_github_lookup(monkeypatch, tmp_path, requested, tag, expected):
    import io
    import urllib.request

    step = _release_selection()
    monkeypatch.setenv("REQUESTED_VERSION", requested)
    monkeypatch.setenv("RELEASE_TAG", tag)
    monkeypatch.setenv("GH_TOKEN", "fixture-read-token")
    monkeypatch.setenv("GITHUB_ENV", str(tmp_path / "env"))
    calls = []

    def urlopen(request, *, timeout):
        assert isinstance(request, urllib.request.Request), "latest-release lookup must authenticate its GitHub request"
        assert request.full_url == "https://api.github.com/repos/koda-ai-studio/agent-bom/releases/latest"
        assert request.get_header("Authorization") == "Bearer fixture-read-token"
        assert timeout == 30
        calls.append(request)
        return io.BytesIO(b'{"tag_name":"v0.108.4"}')

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    script = step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    # On the old combined step, stop before installation; selection itself is executable.
    script = script.split('root = pathlib.Path(os.environ["RUNNER_TEMP"])', 1)[0]
    namespace = {}
    exec(compile(script, "first-run-release-selection", "exec"), namespace)
    assert namespace["version"] == expected
    assert len(calls) == (0 if requested or tag else 1)


def test_first_run_setup_uses_selected_python_and_scopes_the_lookup_token():
    from pathlib import Path

    import yaml

    workflow = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/first-run.yml").read_text())
    steps = workflow["jobs"]["journey"]["steps"]
    selection = _release_selection()
    assert selection["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert selection["run"].startswith("uv run --no-project --python 3.13 python")
    install = next(step for step in steps if step.get("name") == "Install published package into a clean environment")
    assert install["run"].startswith("uv run --no-project --python 3.13 python")
    assert "GH_TOKEN" not in install.get("env", {})
    assert "GH_TOKEN" not in workflow["jobs"]["journey"].get("env", {})


def test_first_command_exercises_isolated_base_uvx_install(tmp_path, monkeypatch):
    from types import SimpleNamespace

    python = tmp_path / "bin" / "python"
    python.parent.mkdir()
    python.with_name("agent-bom").touch()
    monkeypatch.setattr(verify_first_run.sys, "executable", str(python))
    monkeypatch.setattr(
        verify_first_run.importlib.metadata, "distribution", lambda _: SimpleNamespace(version="0.110.0", read_text=lambda _: None)
    )
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "fixture-ambient-credential")
    monkeypatch.setenv("GH_TOKEN", "fixture-ambient-token")
    calls = []

    def command(args, **kwargs):
        calls.append((args, kwargs))
        raise RuntimeError("stop after capturing the first child")

    monkeypatch.setattr(verify_first_run.subprocess, "run", command)
    with pytest.raises(RuntimeError, match="first child"):
        verify_first_run.run(tmp_path / "evidence", "0.110.0")
    args, options = calls[0]
    assert args[0] == "uvx"
    assert "agent-bom==0.110.0" in args and not any("[ui]" in arg for arg in args)
    assert args[args.index("scan") + 1] == "."
    assert "AWS_ACCESS_KEY_ID" not in options["env"]
    assert "GH_TOKEN" not in options["env"]
    assert options["env"]["HOME"] == str(tmp_path / "evidence" / "home")
    # Match an activated installation so quickstart finds its own console script,
    # including agent-bom.exe on Windows, instead of an ambient/global executable.
    assert options["env"]["PATH"].split(verify_first_run.os.pathsep)[0] == str(python.parent)
    assert options["cwd"] != tmp_path / "evidence"


def test_first_run_matrix_covers_windows_and_preserves_failure_artifacts():
    from pathlib import Path

    import yaml

    workflow = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/first-run.yml").read_text())
    job = workflow["jobs"]["journey"]
    assert set(job["strategy"]["matrix"]["os"]) == {"ubuntu-latest", "macos-latest", "windows-latest"}
    upload = next(step for step in job["steps"] if step.get("if") == "always()")
    assert "repository" in upload["with"]["path"]
    assert "offline" in upload["with"]["path"]
    assert "server*.log" in upload["with"]["path"]


def test_repository_qualification_checks_locked_inventory_not_just_exit_code():
    complete = report(agents=[{"mcp_servers": [{"packages": [{"name": "rich", "version": "14.1.0"}]}]}])
    verify_first_run.validate_repository(complete, {("rich", "14.1.0")})
    with pytest.raises(ValueError, match="locked packages"):
        verify_first_run.validate_repository(complete, {("rich", "14.2.0")})
    with pytest.raises(ValueError, match="complete"):
        verify_first_run.validate_repository({**complete, "scan_run": {"outcome": "partial"}}, {("rich", "14.1.0")})


@pytest.mark.parametrize(
    "outcome,affects,code",
    [
        ("complete", True, "required_scanner_unavailable"),
        ("partial", False, "required_scanner_unavailable"),
        ("partial", True, "scope_exclusion"),
    ],
)
def test_offline_qualification_cannot_accept_clean_or_unrelated_warnings(outcome, affects, code):
    with pytest.raises(ValueError, match="incomplete vulnerability coverage"):
        verify_first_run.validate_missing_database(
            {"scan_run": {"outcome": outcome, "issues": [{"code": code, "source": "vulnerability-data", "affects_coverage": affects}]}}
        )


def test_offline_qualification_accepts_explicit_unavailable_advisory_evidence():
    verify_first_run.validate_missing_database(
        {
            "scan_run": {
                "outcome": "partial",
                "issues": [{"code": "required_scanner_unavailable", "source": "vulnerability-data", "affects_coverage": True}],
            }
        }
    )


def test_repeat_scan_requires_distinct_complete_snapshot():
    with pytest.raises(ValueError, match="distinct"):
        verify_first_run.validate_repeat(report(), "sample-1")
    with pytest.raises(ValueError, match="complete"):
        verify_first_run.validate_repeat(report(scan_id="sample-2", scan_run={"outcome": "partial"}), "sample-1")
    assert verify_first_run.validate_repeat(report(scan_id="sample-2"), "sample-1") == "sample-2"


def test_restart_must_preserve_graph_identity_not_just_counts():
    graph = {"scan_id": "sample-1", "nodes": [{"id": "a"}, {"id": "b"}], "edges": [{"source": "a", "target": "b", "relationship": "uses"}]}
    verify_first_run.validate_retained(graph, graph, "sample-1")
    replacement = {**graph, "nodes": [{"id": "c"}, {"id": "b"}], "edges": [{"source": "c", "target": "b", "relationship": "uses"}]}
    with pytest.raises(ValueError, match="retained"):
        verify_first_run.validate_retained(graph, replacement, "sample-1")


def test_loopback_session_requires_unauthenticated_rejection(monkeypatch):
    import io
    from types import SimpleNamespace

    monkeypatch.setattr(verify_first_run, "urlopen", lambda *args, **kwargs: io.BytesIO(b"{}"))
    monkeypatch.setattr(verify_first_run, "build_opener", lambda *args: SimpleNamespace(open=lambda *args, **kwargs: io.BytesIO(b"")))
    with pytest.raises(ValueError, match="anonymous"):
        verify_first_run._local_session("http://127.0.0.1:3139")


def test_server_wait_retries_a_connection_reset_while_the_port_binds(monkeypatch):
    """Windows can reset the first probe of a server that is still starting; that is not a failure."""
    from types import SimpleNamespace

    calls = []

    def probe(url):
        calls.append(url)
        if len(calls) < 3:
            raise ConnectionResetError(10054, "connection reset")
        return {"status": "ok"}

    monkeypatch.setattr(verify_first_run, "_get_json", probe)
    monkeypatch.setattr(verify_first_run.time, "sleep", lambda _seconds: None)
    verify_first_run._wait_for_server("http://127.0.0.1:1", SimpleNamespace(poll=lambda: None), timeout=5)
    assert len(calls) == 3


def test_server_lifecycle_owns_python_instead_of_a_console_launcher(tmp_path, monkeypatch):
    """Terminating a Windows console launcher need not terminate its server child."""
    from types import SimpleNamespace

    calls = []
    stopped = []
    process = SimpleNamespace(poll=lambda: None, terminate=lambda: stopped.append("terminate"), wait=lambda **kw: stopped.append("wait"))
    monkeypatch.setattr(verify_first_run.subprocess, "Popen", lambda argv, **kw: calls.append((argv, kw)) or process)
    monkeypatch.setattr(verify_first_run, "_wait_for_server", lambda base, child: None)
    env = {"AGENT_BOM_DB": str(tmp_path / "state.db")}
    child = verify_first_run._start_server(tmp_path, env, 8422, "server")
    assert calls[0][0][:4] == [verify_first_run.sys.executable, "-m", "agent_bom", "serve"]
    assert calls[0][1]["cwd"] == tmp_path
    assert calls[0][1]["env"] == env
    verify_first_run._stop_server(child)
    assert stopped == ["terminate", "wait"]


@pytest.mark.parametrize(("failures", "probes", "success"), [(0, 1, True), (1, 2, True), (2, 2, False)])
def test_browser_setup_repairs_missing_libraries_once_and_requires_launch(failures, probes, success):
    import subprocess
    from pathlib import Path

    import yaml

    workflow = yaml.safe_load((Path(__file__).parents[1] / ".github/workflows/first-run.yml").read_text())
    steps = workflow["jobs"]["journey"]["steps"]
    install = next(step for step in steps if step.get("name") == "Install browser test driver")
    assert "chromium.launch()" in install["run"]
    stub = """
    FIRST_RUN_PYTHON=driver
    attempts=0
    driver() {
        if [[ "$1" == "-m" ]]; then echo "$*"; return; fi
        attempts=$((attempts + 1))
        echo launch
        (( attempts > failures ))
    }
    """
    result = subprocess.run(["bash", "-euc", f"failures={failures}\n" + stub + install["run"]], capture_output=True, text=True)
    expected = ["-m playwright install chromium --only-shell", "launch"]
    if probes == 2:
        expected.extend(["-m playwright install --with-deps chromium --only-shell", "launch"])
    assert result.stdout.splitlines() == expected
    assert (result.returncode == 0) == success
