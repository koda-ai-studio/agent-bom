"""Stable identity of a SQLite graph store across normal writes and restarts."""

STORE_IDENTITY_DDL = """
-- Created once per backing database. A new file at the same location must
-- never inherit the previous file's promoted graph during a cold rebuild.
CREATE TABLE IF NOT EXISTS graph_store_identity (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    instance_id TEXT NOT NULL
);
INSERT INTO graph_store_identity (id, instance_id)
SELECT 1, lower(hex(randomblob(16)))
WHERE NOT EXISTS (SELECT 1 FROM graph_store_identity);
"""
