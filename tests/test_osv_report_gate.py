"""OSV failures and unreadable output must never become a green CVE gate."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/check_osv_report.py"
spec = importlib.util.spec_from_file_location("osv_report_gate", SCRIPT)
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def report(*, fixed=False):
    events = [{"introduced": "0"}]
    if fixed:
        events.append({"fixed": "2.0"})
    return {
        "results": [
            {
                "packages": [
                    {
                        "vulnerabilities": [
                            {
                                "id": "TEST-1",
                                "affected": [
                                    {
                                        "package": {"name": "example", "ecosystem": "PyPI"},
                                        "ranges": [{"type": "ECOSYSTEM", "events": events}],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            }
        ]
    }


@pytest.mark.parametrize("status", [2, 126, 127, 128, 129, 255])
def test_scanner_failure_is_never_an_unfixable_exemption(status):
    assert not gate.evaluate(report(), status)


def test_preserves_clean_and_unfixable_policy():
    assert gate.evaluate({"results": []}, 0)
    assert gate.evaluate(report(), 1)
    assert not gate.evaluate(report(fixed=True), 1)


@pytest.mark.parametrize("value", [None, {}, [], {"results": None}, {"results": [None]}, {"results": [{"packages": [None]}]}])
def test_malformed_report_fails_closed(value):
    assert not gate.evaluate(value, 1)


def test_status_and_report_must_agree():
    assert not gate.evaluate({"results": []}, 1)
    assert not gate.evaluate(report(), 0)


def test_missing_advisory_data_is_not_an_unfixable_advisory():
    data = report()
    del data["results"][0]["packages"][0]["vulnerabilities"][0]["affected"]
    assert not gate.evaluate(data, 1)


@pytest.mark.parametrize(
    "status,payload,passes",
    [
        (127, "network error", False),
        (128, "no packages found", False),
        (1, "unrecognized table output", False),
        (1, report(fixed=True), False),
        (1, report(), True),
        (0, {"results": []}, True),
    ],
)
def test_actual_workflow_wrapper(tmp_path, monkeypatch, status, payload, passes):
    import json
    import os
    import subprocess

    import yaml

    root = SCRIPT.parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text())
    step = next(s for s in workflow["jobs"]["security"]["steps"] if s.get("name") == "OSV Scanner (all lockfiles)")
    body = step["run"]
    function = body[body.index("osv_gate() {") : body.index("\nosv_gate uv.lock")]
    scanner = tmp_path / "osv-scanner"
    scanner.write_text('#!/bin/sh\nprintf \'%s\' "$OSV_TEST_OUTPUT"\nexit "$OSV_TEST_STATUS"\n')
    scanner.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("OSV_TEST_OUTPUT", json.dumps(payload) if isinstance(payload, dict) else payload)
    monkeypatch.setenv("OSV_TEST_STATUS", str(status))
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", function + '\nosv_gate uv.lock "$1"', "test", str(tmp_path / "report.json")],
        cwd=root,
        capture_output=True,
    )
    assert (result.returncode == 0) is passes


def test_failed_gate_names_package_advisory_and_fix(tmp_path, monkeypatch, capsys):
    import json

    data = report(fixed=True)
    data["results"][0]["packages"][0]["package"] = {"name": "example", "version": "1.0", "ecosystem": "PyPI"}
    path = tmp_path / "report.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(gate.sys, "argv", [str(SCRIPT), str(path), "1"])
    assert gate.main() == 1
    output = capsys.readouterr().out
    assert '"package": "example"' in output
    assert '"version": "1.0"' in output
    assert '"advisory": "TEST-1"' in output
    assert '"fixed": ["2.0"]' in output


@pytest.mark.parametrize("payload,status", [({"results": []}, 129), ({"results": [None]}, 1)])
def test_failed_gate_reports_exit_status_without_crashing(tmp_path, monkeypatch, capsys, payload, status):
    import json

    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload))
    monkeypatch.setattr(gate.sys, "argv", [str(SCRIPT), str(path), str(status)])
    assert gate.main() == 1
    assert f"OSV scanner exit status: {status}" in capsys.readouterr().out


def identified(*, fixed=True, advisory="TEST-1", version="1.0"):
    data = report(fixed=fixed)
    package = data["results"][0]["packages"][0]
    package["package"] = {"name": "example", "version": version, "ecosystem": "npm"}
    package["vulnerabilities"][0]["id"] = advisory
    return data


def test_baseline_exempts_only_fixable_findings_the_base_branch_already_has():
    base = gate.fixable_findings(identified(), 1)
    assert base == {("npm", "example", "1.0", "TEST-1")}
    assert gate.evaluate(identified(), 1, base)
    assert not gate.evaluate(identified(advisory="TEST-2"), 1, base)
    assert not gate.evaluate(identified(version="1.1"), 1, base)
    assert not gate.evaluate(identified(), 1, set())


@pytest.mark.parametrize("status", [2, 127])
def test_baseline_never_excuses_a_failed_or_malformed_head_scan(status):
    base = gate.fixable_findings(identified(), 1)
    assert not gate.evaluate(identified(), status, base)
    assert not gate.evaluate({"results": [None]}, 1, base)


def _run_main(tmp_path, monkeypatch, *args):
    import json

    argv = [str(SCRIPT)]
    for index, value in enumerate(args):
        if isinstance(value, dict):
            path = tmp_path / f"report-{index}.json"
            path.write_text(json.dumps(value))
            value = str(path)
        argv.append(str(value))
    monkeypatch.setattr(gate.sys, "argv", argv)
    return gate.main()


def test_cli_warns_on_base_findings_and_fails_on_new_ones(tmp_path, monkeypatch, capsys):
    assert _run_main(tmp_path, monkeypatch, identified(), 1, "--baseline", identified(), 1) == 0
    output = capsys.readouterr().out
    assert "::warning::Fixable advisory already on the base branch" in output and '"advisory": "TEST-1"' in output
    assert _run_main(tmp_path, monkeypatch, identified(advisory="TEST-2"), 1, "--baseline", identified(), 1) == 1
    output = capsys.readouterr().out
    assert '"advisory": "TEST-2"' in output and '"advisory": "TEST-1"' not in output


@pytest.mark.parametrize(
    "args",
    [
        ("--baseline", {"results": [None]}, 1),
        ("--baseline", {"results": []}, 2),
        ("--baseline", {"results": []}),
        ("--base", {"results": []}, 0),
    ],
)
def test_cli_fails_closed_on_a_bad_baseline_or_arguments(tmp_path, monkeypatch, args):
    assert _run_main(tmp_path, monkeypatch, {"results": []}, 0, *args) == 1


@pytest.mark.parametrize(
    "base,head,passes,base_sha",
    [
        ("fixable", "fixable", True, "HEAD"),
        ("clean", "fixable", False, "HEAD"),
        ("fixable", "clean", True, "HEAD"),
        ("broken", "clean", False, "HEAD"),
        # A base commit git cannot read is an error, not a base without the lockfile.
        ("clean", "clean", False, "0" * 40),
    ],
)
def test_workflow_wrapper_compares_against_the_base_commit(tmp_path, monkeypatch, base, head, passes, base_sha):
    import json
    import os
    import subprocess

    import yaml

    root = SCRIPT.parents[1]
    workflow = yaml.safe_load((root / ".github/workflows/ci.yml").read_text())
    step = next(s for s in workflow["jobs"]["security"]["steps"] if s.get("name") == "OSV Scanner (all lockfiles)")
    assert "OSV_BASE_SHA" in step["env"]
    body = step["run"]
    function = body[body.index("osv_gate() {") : body.index("\nosv_gate uv.lock")]
    outputs = {"fixable": (identified(), 1), "clean": ({"results": []}, 0), "broken": ("network error", 127)}
    for side, name in (("BASE", base), ("HEAD", head)):
        payload, status = outputs[name]
        monkeypatch.setenv(f"OSV_TEST_{side}_OUTPUT", json.dumps(payload) if isinstance(payload, dict) else payload)
        monkeypatch.setenv(f"OSV_TEST_{side}_STATUS", str(status))
    scanner = tmp_path / "osv-scanner"
    scanner.write_text(
        '#!/bin/sh\ncase "$*" in *--lockfile=uv.lock*) side=HEAD ;; *) side=BASE ;; esac\n'
        'eval "printf \'%s\' \\"\\$OSV_TEST_${side}_OUTPUT\\""\neval "exit \\$OSV_TEST_${side}_STATUS"\n'
    )
    scanner.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setenv("OSV_BASE_SHA", base_sha)
    # Container runners check the repository out as another user; git refuses to read it
    # unless the checkout is a safe directory.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.directory")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", str(root))
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", function + '\nosv_gate uv.lock "$1"', "test", str(tmp_path / "report.json")],
        cwd=root,
        capture_output=True,
    )
    assert (result.returncode == 0) is passes, result.stdout + result.stderr
