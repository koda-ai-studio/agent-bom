from agent_bom.discovery.carriers import build_filesystem_carrier


def test_filesystem_aliases_share_identity_but_distinct_roots_do_not(tmp_path, monkeypatch):
    repo = tmp_path / "project"
    repo.mkdir()
    other = tmp_path / "other" / "project"
    other.mkdir(parents=True)
    monkeypatch.chdir(repo)

    def identity(path):
        agent = build_filesystem_carrier(str(path), [])
        return agent.stable_id, agent.mcp_servers[0].name

    assert identity(".") == identity(repo) == identity("../project")
    assert identity(repo)[0] != identity(other)[0]


def test_project_dot_and_directory_have_same_findings_and_servers(tmp_path):
    import json

    from agent_bom.history import diff_reports
    from tests.test_scan_root_identity import _MCP, _scan, _seed_db

    home = tmp_path / "home"
    home.mkdir()
    _seed_db(home)
    repo = tmp_path / "sample"
    repo.mkdir()
    (repo / "requirements.txt").write_text("requests==2.5.0\n")
    # Combining manifest and MCP discovery must keep the resolved identity.
    (repo / ".cursor").mkdir()
    (repo / ".cursor" / "mcp.json").write_text(json.dumps(_MCP))
    _scan(tmp_path, home, "sample", "named.json", "--exit-zero")
    _scan(repo, home, ".", "../dot.json", "--exit-zero")
    named, dot = (json.loads((tmp_path / name).read_text()) for name in ("named.json", "dot.json"))
    assert named["findings"] and {r["id"] for r in named["findings"]} == {r["id"] for r in dot["findings"]}
    inventory = diff_reports(named, dot)["inventory_diff"]
    assert not inventory["new_relationships"] and not inventory["removed_relationships"]
    assert not inventory["new_servers"] and not inventory["removed_servers"] and not inventory["changed_servers"]
