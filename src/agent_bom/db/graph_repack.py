"""Copy a stopped SQLite store to a new snapshot-local graph layout."""

from __future__ import annotations

import argparse
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from agent_bom.db import graph_store

# Only accept known table definitions. Never replay DDL from the input file.
_KEYS = {
    "graph_nodes": ("tenant_id, scan_id, id", "id, scan_id, tenant_id"),
    "graph_edges": ("tenant_id, scan_id, relationship, source_id, target_id", "source_id, target_id, relationship, scan_id, tenant_id"),
}
_RETIRED = {
    "idx_ge_source": "CREATE INDEX idx_ge_source ON graph_edges(source_id)",
    "idx_ge_target": "CREATE INDEX idx_ge_target ON graph_edges(target_id)",
}


def _schema(conn: sqlite3.Connection, table: str) -> dict[str, str]:
    return dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE tbl_name=? AND sql IS NOT NULL", (table,)))


def _rewrite(db: sqlite3.Connection, reference: sqlite3.Connection) -> None:
    db.execute("BEGIN IMMEDIATE")
    for table, (new, old) in _KEYS.items():
        expected = _schema(reference, table)
        ddl = expected.pop(table)
        actual = _schema(db, table)
        existing = actual.pop(table, None)
        legacy = ddl.replace("PRIMARY KEY (" + new + ")", "PRIMARY KEY (" + old + ")")
        allowed = expected | (_RETIRED if table == "graph_edges" else {})
        if existing not in (ddl, legacy) or not actual.items() <= allowed.items():
            raise ValueError("Unsupported graph schema. Keep the original store.")
        if table == "graph_nodes":
            db.execute("ALTER TABLE graph_nodes RENAME TO repack_nodes")
            db.execute(ddl)
            db.execute(
                "INSERT INTO graph_nodes(rowid,id,entity_type,label,category_uid,class_uid,type_uid,status,risk_score,severity,"
                "severity_id,first_seen,last_seen,attributes,compliance_tags,data_sources,dimensions,scan_id,tenant_id) "
                "SELECT rowid,* FROM repack_nodes ORDER BY rowid"
            )
            db.execute("DROP TABLE repack_nodes")
        else:
            db.execute("ALTER TABLE graph_edges RENAME TO repack_edges")
            db.execute(ddl)
            db.execute(
                "INSERT INTO graph_edges(rowid,source_id,target_id,relationship,direction,weight,traversable,first_seen,last_seen,"
                "valid_from,valid_to,confidence,provenance,source_scan_id,source_run_id,evidence,activity_id,scan_id,tenant_id) "
                "SELECT rowid,* FROM repack_edges ORDER BY rowid"
            )
            db.execute("DROP TABLE repack_edges")
        for statement in expected.values():
            db.execute(statement)
    if db.execute("PRAGMA foreign_key_check").fetchone() or db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise ValueError("SQLite integrity check failed. Keep the original store.")
    db.commit()


def _unused(path: Path) -> None:
    if any(os.path.lexists(str(path) + suffix) for suffix in ("", "-wal", "-shm", "-journal")):
        raise FileExistsError("Choose an unused destination without SQLite sidecars.")


def repack(source: Path, destination: Path) -> None:
    """Publish a verified, private copy without ever replacing a database."""
    _unused(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent) as scratch:
        output = Path(scratch) / "repacked.db"
        output.touch(mode=0o600)
        with closing(sqlite3.connect(output)) as db, closing(sqlite3.connect(Path(scratch) / "schema.db")) as reference:
            reference.row_factory = sqlite3.Row
            graph_store._init_db(reference)
            with closing(sqlite3.connect(source.resolve(strict=True).as_uri() + "?mode=ro", uri=True)) as reader:
                reader.backup(db)
            # Keep other tables' references pointed at the original names.
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("PRAGMA legacy_alter_table=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA journal_mode=DELETE")
            _rewrite(db, reference)
        _unused(destination)
        os.link(output, destination)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    repack(args.source, args.destination)


if __name__ == "__main__":
    main()
