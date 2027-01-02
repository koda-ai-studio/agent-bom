"""Offline graph repacking preserves identities, snapshot data and operator files."""

import hashlib
import sqlite3
from contextlib import closing

import pytest

from agent_bom.db import graph_store
from agent_bom.graph import EntityType, RelationshipType, UnifiedEdge, UnifiedNode


def _keys(conn):
    def ordered(table):
        return tuple(name for _, name in sorted((r[5], r[1]) for r in conn.execute("SELECT * FROM pragma_table_info(?)", (table,)) if r[5]))

    return ordered("graph_nodes"), ordered("graph_edges")


def _legacy(path):
    with closing(sqlite3.connect(path)) as conn:
        ddl = graph_store._CREATE_TABLES.replace("PRIMARY KEY (tenant_id, scan_id, id)", "PRIMARY KEY (id, scan_id, tenant_id)").replace(
            "PRIMARY KEY (tenant_id, scan_id, relationship, source_id, target_id)",
            "PRIMARY KEY (source_id, target_id, relationship, scan_id, tenant_id)",
        )
        conn.executescript(ddl)
        conn.row_factory = sqlite3.Row
        graph_store._init_db(conn)
        for tenant in ("one", "two"):
            for scan in ("old", "new"):
                nodes = [UnifiedNode(id=k, label=tenant + scan + k, entity_type=EntityType.AGENT) for k in ("a", "b")]
                edge = UnifiedEdge(source="a", target="b", relationship=RelationshipType.USES)
                graph_store.save_graph_streaming(conn, scan_id=scan, tenant_id=tenant, nodes=nodes, edges=[edge])
        conn.execute("CREATE INDEX IF NOT EXISTS idx_ge_source ON graph_edges(source_id)")
        conn.commit()


def _assert_scoped(conn):
    assert _keys(conn) == (("tenant_id", "scan_id", "id"), ("tenant_id", "scan_id", "relationship", "source_id", "target_id"))


def test_new_graph_writes_group_keys_by_snapshot(tmp_path):
    with graph_store.open_graph_db(tmp_path / "new.db") as conn:
        _assert_scoped(conn)


def test_repack_keeps_scoped_rows_and_does_not_replace_files(tmp_path):
    from agent_bom.db.graph_repack import repack

    old, new = tmp_path / "old.db", tmp_path / "new.db"
    _legacy(old)
    before = hashlib.sha256(old.read_bytes()).digest()
    repack(old, new)
    assert hashlib.sha256(old.read_bytes()).digest() == before
    with closing(sqlite3.connect(old)) as source, closing(sqlite3.connect(new)) as output:
        _assert_scoped(output)
        assert _keys(source)[0][0] == "id"
        for query in (
            "SELECT rowid,* FROM graph_nodes ORDER BY rowid",
            "SELECT rowid,* FROM graph_edges ORDER BY rowid",
            "SELECT rowid,* FROM graph_snapshots ORDER BY rowid",
        ):
            assert list(source.execute(query)) == list(output.execute(query))
        assert output.execute("pragma integrity_check").fetchone()[0] == "ok"
    assert new.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        repack(old, old)
    with pytest.raises(FileExistsError):
        repack(old, new)
    with graph_store.open_graph_db(new) as conn:
        for tenant in ("one", "two"):
            for scan in ("old", "new"):
                graph = graph_store.load_graph(conn, scan_id=scan, tenant_id=tenant)
                assert graph.nodes["a"].label == tenant + scan + "a"
                assert len(graph.edges) == 1


def test_repack_refuses_custom_schema_without_publishing(tmp_path):
    from agent_bom.db.graph_repack import repack

    old, new = tmp_path / "old.db", tmp_path / "new.db"
    _legacy(old)
    with closing(sqlite3.connect(old)) as db:
        db.execute("CREATE INDEX custom ON graph_nodes(label)")
    with pytest.raises(ValueError, match="schema"):
        repack(old, new)
    assert not new.exists()
    assert old.exists()
