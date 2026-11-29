"""Store large-scope drill roll-ups, the top level and scope-finding rows beside each graph snapshot.

A drill into a scope larger than the drill budget, the top-level roll-up and
scope findings loaded the whole snapshot. The snapshot write now stores each
large scope's per-entry roll-ups and packed member positions, the top level as
a virtual scope (parent ''), every node's finding ids by position, and each
finding's issue keys by holder, so those reads are indexed reads. Rows are
tenant- and snapshot-keyed under the same row-level security as every graph
table. ``child_id`` is collated ``"C"`` so the page order matches the byte
order the roll-up sorts ids by. Snapshots written before this revision have no
rows and keep the load path.

Revision ID: 20261129_01
Revises: 20261114_01
"""

from alembic import op

revision = "20261129_01"
down_revision = "20261114_01"
branch_labels = None
depends_on = None

_TABLES = ("graph_drill_children", "graph_drill_scopes", "graph_drill_finding_ids", "graph_drill_findings", "graph_drill_contributions")


def _graph_tables_present() -> bool:
    # The runtime graph bootstrap creates these tables (with every column and index below) when the graph schema is first
    # used; a database that has not reached that point has nothing for this revision to alter.
    present = "SELECT to_regclass('public.graph_snapshots') IS NOT NULL AND to_regclass('public.graph_attack_paths') IS NOT NULL"
    return bool(op.get_bind().exec_driver_sql(present).scalar())


def upgrade() -> None:
    if not _graph_tables_present():
        return
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_scopes (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            parent_id TEXT NOT NULL,
            parent_index INTEGER NOT NULL DEFAULT -1,
            child_count INTEGER NOT NULL,
            edges TEXT NOT NULL DEFAULT '[]',
            overlap INTEGER NOT NULL DEFAULT 0,
            edge_blob BYTEA,
            extra TEXT NOT NULL DEFAULT '{}',
            PRIMARY KEY (tenant_id, scan_id, parent_id)
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_children (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            parent_id TEXT NOT NULL,
            child_id TEXT COLLATE "C" NOT NULL,
            worst_severity_rank INTEGER NOT NULL,
            descendant_count INTEGER NOT NULL,
            direct_child_count INTEGER NOT NULL,
            is_container INTEGER NOT NULL,
            aggregate TEXT NOT NULL,
            disclosure TEXT NOT NULL DEFAULT '{}',
            node_index INTEGER NOT NULL DEFAULT -1,
            members BYTEA,
            occurrences BYTEA,
            PRIMARY KEY (tenant_id, scan_id, parent_id, child_id)
        )
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_rank
        ON graph_drill_children(tenant_id, scan_id, parent_id, worst_severity_rank DESC, descendant_count DESC, child_id)
    """)
    op.execute("""
        CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_child ON graph_drill_children(tenant_id, scan_id, child_id)
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_finding_ids (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            finding_id TEXT NOT NULL,
            position INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, scan_id, finding_id, position)
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_findings (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            position INTEGER NOT NULL,
            node_id TEXT NOT NULL,
            label TEXT,
            severity TEXT,
            PRIMARY KEY (tenant_id, scan_id, position)
        )
    """)
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_contributions (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            finding_position INTEGER NOT NULL,
            holder_position INTEGER NOT NULL,
            issue_key TEXT NOT NULL,
            PRIMARY KEY (tenant_id, scan_id, finding_position, holder_position, issue_key)
        )
    """)
    # snapshot_stats reads the unfiltered relationship breakdown from here instead of grouping every edge.
    op.execute("ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS relationship_counts TEXT")
    # The filtered attack-path queue: per-facet totals stamped with the path rows, the KEV facet and an index
    # that walks queue order over the facets alone.
    op.execute("ALTER TABLE graph_snapshots ADD COLUMN IF NOT EXISTS path_facet_counts TEXT")
    op.execute("ALTER TABLE graph_attack_paths ADD COLUMN IF NOT EXISTS is_kev INTEGER NOT NULL DEFAULT 0")
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_pg_graph_attack_paths_facets "
        "ON graph_attack_paths(tenant_id, scan_id, queue_rank, severity_rank, has_credential, is_kev, source_type)"
    )
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_pg_graph_attack_paths_kev "
        "ON graph_attack_paths(tenant_id, scan_id, is_kev, queue_rank, severity_rank, has_credential, source_type)"
    )
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            DO $$
            BEGIN
                IF NOT EXISTS (
                    SELECT 1 FROM pg_policy p
                    WHERE p.polrelid = to_regclass('{table}') AND p.polname = '{table}_tenant_isolation'
                ) THEN
                    CREATE POLICY {table}_tenant_isolation ON {table}
                        USING (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant())
                        WITH CHECK (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant());
                END IF;
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO agent_bom_app;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_rls_maintenance') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO agent_bom_rls_maintenance;
                END IF;
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_readonly') THEN
                    GRANT SELECT ON {table} TO agent_bom_readonly;
                END IF;
            END
            $$
        """)
    op.execute("""
        UPDATE control_plane_schema_versions SET version=12,updated_at=now()
        WHERE component='graph' AND version=11
    """)


def downgrade() -> None:
    # Older runtimes never read these tables or the column; dropping them only discards recomputable indexes.
    op.execute("ALTER TABLE IF EXISTS graph_snapshots DROP COLUMN IF EXISTS relationship_counts")
    op.execute("DROP INDEX IF EXISTS idx_pg_graph_attack_paths_facets")
    op.execute("DROP INDEX IF EXISTS idx_pg_graph_attack_paths_kev")
    op.execute("ALTER TABLE IF EXISTS graph_attack_paths DROP COLUMN IF EXISTS is_kev")
    op.execute("ALTER TABLE IF EXISTS graph_snapshots DROP COLUMN IF EXISTS path_facet_counts")
    for table in _TABLES:
        op.execute(f"DROP TABLE IF EXISTS {table}")
    op.execute("UPDATE control_plane_schema_versions SET version=11,updated_at=now() WHERE component='graph' AND version=12")
