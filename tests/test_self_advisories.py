"""The running agent-bom warns, and can refuse to run, when its own version is affected."""

from __future__ import annotations

import sys

import pytest

from agent_bom.cli import _entry
from agent_bom.cli import _self_advisories as mod


def repository_advisory(ghsa, version_range, patched, *, name="agent-bom", withdrawn=None):
    return {
        "ghsa_id": ghsa,
        "withdrawn_at": withdrawn,
        "vulnerabilities": [
            {"package": {"ecosystem": "pip", "name": name}, "vulnerable_version_range": version_range, "patched_versions": patched}
        ],
    }


REPOSITORY = [
    repository_advisory("GHSA-aaaa-aaaa-aaaa", ">= 0.82.0, < 0.112.1", "0.112.1"),
    repository_advisory("GHSA-bbbb-bbbb-bbbb", "< 0.103.2", "0.103.2"),
    repository_advisory("GHSA-cccc-cccc-cccc", "< 9.0.0", "9.0.0", name="other-package"),
    repository_advisory("GHSA-dddd-dddd-dddd", "< 9.0.0", "9.0.0", withdrawn="2026-11-01T00:00:00Z"),
    repository_advisory("GHSA-eeee-eeee-eeee", "not a range", "9.0.0"),
]


def pypi_release(*, yanked=False, vulns=()):
    return {"info": {"version": "x", "yanked": yanked}, "vulnerabilities": list(vulns)}


@pytest.mark.parametrize(
    "version,expected",
    [
        ("0.100.0", ["GHSA-aaaa-aaaa-aaaa", "GHSA-bbbb-bbbb-bbbb"]),
        ("0.110.0", ["GHSA-aaaa-aaaa-aaaa"]),
        ("0.112.1", []),
        ("0.81.9", ["GHSA-bbbb-bbbb-bbbb"]),
    ],
)
def test_repository_advisories_match_only_ranges_containing_the_version(version, expected):
    assert [advisory.id for advisory in mod.advisories_from_repository(REPOSITORY, version)] == expected


def test_unexpected_responses_raise_instead_of_reading_as_clean():
    with pytest.raises(ValueError):
        mod.advisories_from_repository({"message": "API rate limit exceeded"}, "0.100.0")
    with pytest.raises(ValueError):
        mod.advisories_from_pypi({"message": "not found"})


def test_pypi_reports_yanks_and_skips_withdrawn_advisories():
    data = pypi_release(
        yanked=True,
        vulns=[
            {"id": "PYSEC-1", "aliases": ["GHSA-aaaa-aaaa-aaaa"], "fixed_in": ["0.112.1"]},
            {"id": "PYSEC-2", "withdrawn": "2026-11-01", "fixed_in": []},
        ],
    )
    advisories, yanked, names = mod.advisories_from_pypi(data)
    assert yanked
    assert [(advisory.id, advisory.fixed_in) for advisory in advisories] == [("PYSEC-1", "0.112.1")]
    assert names == {"PYSEC-1", "GHSA-aaaa-aaaa-aaaa"}


@pytest.fixture
def sources(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENT_BOM_STATE_DIR", str(tmp_path))
    calls: list[str] = []
    responses: dict[str, object] = {"github": REPOSITORY, "pypi": pypi_release()}

    def fetch_json(url, **_kwargs):
        calls.append(url)
        source = "github" if url.startswith("https://api.github.com/") else "pypi"
        value = responses[source]
        if isinstance(value, Exception):
            raise value
        return value

    monkeypatch.setattr("agent_bom.http_client.fetch_json", fetch_json)
    return calls, responses


def test_lookup_merges_both_sources_without_repeating_an_aliased_advisory(sources):
    _calls, responses = sources
    responses["pypi"] = pypi_release(vulns=[{"id": "PYSEC-1", "aliases": ["GHSA-aaaa-aaaa-aaaa"], "fixed_in": ["0.112.1"]}])
    status = mod.lookup("0.100.0")
    assert [advisory.id for advisory in status.advisories] == ["GHSA-bbbb-bbbb-bbbb", "PYSEC-1"]
    assert status.vulnerable


def test_status_is_cached_for_a_day_per_version(sources):
    calls, _responses = sources
    assert mod.status_for("0.100.0").vulnerable
    assert len(calls) == 2
    assert mod.status_for("0.100.0").vulnerable
    assert len(calls) == 2
    assert not mod.status_for("0.115.7").vulnerable
    assert len(calls) == 4


def test_enforcement_names_the_advisory_and_the_upgrade(sources):
    message = mod.enforcement_failure("0.100.0", "pip install --upgrade agent-bom")
    assert message is not None
    assert "GHSA-aaaa-aaaa-aaaa (fixed in 0.112.1)" in message
    assert "pip install --upgrade agent-bom" in message
    assert mod.enforcement_failure("0.115.7", "pip install --upgrade agent-bom") is None


def test_enforcement_stops_a_yanked_release(sources):
    _calls, responses = sources
    responses["pypi"] = pypi_release(yanked=True)
    assert "was yanked" in mod.enforcement_failure("0.115.7", "upgrade")


@pytest.mark.parametrize("source", ["github", "pypi"])
def test_enforcement_fails_closed_when_either_source_is_unreadable(sources, source):
    _calls, responses = sources
    responses[source] = ConnectionError("offline")
    assert "lookup for agent-bom 0.115.7 failed" in mod.enforcement_failure("0.115.7", "upgrade")
    assert mod.vulnerable_notice("0.115.7", "upgrade") is None


def test_enforcement_fails_closed_for_an_unpublished_version(sources):
    assert "not a published release" in mod.enforcement_failure("0.0.0+local", "upgrade")


def test_notice_escapes_upgrade_text_as_markup(sources):
    notice = mod.vulnerable_notice("0.100.0", "[red]pip install --upgrade agent-bom[/red]")
    assert notice is not None
    assert notice.startswith("[bold red]Security:[/bold red]")
    assert "\\[red]pip install" in notice


@pytest.mark.parametrize(
    "argv,exits",
    [
        (["agent-bom", "agents", "--demo"], True),
        (["agent-bom", "upgrade", "--check"], False),
        (["agent-bom", "--version"], False),
        (["agent-bom", "agents", "--help"], False),
    ],
)
def test_entry_point_refuses_to_run_an_affected_version(monkeypatch, capsys, argv, exits):
    monkeypatch.setenv(mod.FAIL_ENV, "1")
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(mod, "enforcement_failure", lambda version, command: "agent-bom 0.100.0 is affected")
    if exits:
        with pytest.raises(SystemExit) as stopped:
            _entry._enforce_patched_self(json_errors=False)
        assert stopped.value.code == 1
        assert "agent-bom 0.100.0 is affected" in capsys.readouterr().err
    else:
        _entry._enforce_patched_self(json_errors=False)


def test_entry_point_makes_no_request_unless_enforcement_is_requested(monkeypatch):
    monkeypatch.delenv(mod.FAIL_ENV, raising=False)
    monkeypatch.setattr(sys, "argv", ["agent-bom", "agents"])

    def fail(*_args):
        raise AssertionError("no lookup without the opt-in")

    monkeypatch.setattr(mod, "enforcement_failure", fail)
    _entry._enforce_patched_self(json_errors=False)
