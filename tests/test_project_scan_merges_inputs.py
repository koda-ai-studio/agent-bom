"""An explicit --project is scanned even when other explicit inputs are given."""

from __future__ import annotations

from types import SimpleNamespace

from agent_bom.cli.agents import _discovery_project


def _run(**overrides: object) -> SimpleNamespace:
    base = {"skill_only": False, "project": "/proj", "all_projects": ["/proj"], "images": (), "code_paths": (), "sbom_file": None}
    base.update(overrides)
    return SimpleNamespace(**base)


def test_project_is_scanned_alongside_images_and_code_paths(monkeypatch) -> None:
    scanned: list[str] = []
    monkeypatch.setattr(_discovery_project, "_scan_one_project", lambda run, project, primary: scanned.append(project))

    _discovery_project.scan_project(_run(images=("nginx:1.27",), code_paths=("/proj",)))

    assert scanned == ["/proj"]


def test_skill_only_still_skips_the_project(monkeypatch) -> None:
    scanned: list[str] = []
    monkeypatch.setattr(_discovery_project, "_scan_one_project", lambda run, project, primary: scanned.append(project))

    _discovery_project.scan_project(_run(skill_only=True))

    assert scanned == []


def test_project_identity_ignores_spelling_but_keeps_distinct_checkouts(tmp_path, monkeypatch):
    from agent_bom.canonical_ids import canonical_finding_id

    def identity(path):
        run = _run(ctx=SimpleNamespace(agents=[]), con=SimpleNamespace(print=lambda *args: None), follow_symlinks=False)
        _discovery_project._scan_one_project(run, path, primary=True)
        agent = run.ctx.agents[0]
        return agent.canonical_id, canonical_finding_id(agent.canonical_id, "same-finding")

    checkout = tmp_path / "proj"
    separate = tmp_path / "other" / "proj"
    for directory in (checkout, separate):
        directory.mkdir(parents=True)
        (directory / "requirements.txt").write_text("requests==2.32.5\n")
    monkeypatch.chdir(tmp_path)
    absolute = identity(checkout)
    assert identity("proj") == absolute
    assert identity(separate) != absolute
    monkeypatch.chdir(checkout)
    assert identity(".") == absolute
