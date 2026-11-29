"""Store large-scope drill-down roll-ups beside each graph snapshot.

A drill into a scope larger than the drill budget loaded the whole snapshot.
The snapshot write now stores each such scope's per-child roll-up and its
cross-child relationship rows, so the drill is one indexed page read. Rows
are tenant- and snapshot-keyed under the same row-level security as every
graph table. ``child_id`` is collated ``"C"`` so the page order matches the
byte order the roll-up sorts ids by. Snapshots written before this revision
have no rows and keep the load path.

Revision ID: 20261129_01
Revises: 20261114_01
"""

from alembic import op

revision = "20261129_01"
down_revision = "20261114_01"
branch_labels = None
depends_on = None

_TABLES = ("graph_drill_scopes", "graph_drill_children")


def upgrade() -> None:
    op.execute("""
        CREATE TABLE IF NOT EXISTS graph_drill_scopes (
            tenant_id TEXT NOT NULL DEFAULT 'default',
            scan_id TEXT NOT NULL,
            parent_id TEXT NOT NULL,
            child_count INTEGER NOT NULL,
            edges TEXT NOT NULL DEFAULT '[]',
            finding_ids TEXT NOT NULL DEFAULT '[]',
            overlap INTEGER NOT NULL DEFAULT 0,
            edge_blob BYTEA,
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
    op.execute(
        "CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_rank "
        "ON graph_drill_children(tenant_id, scan_id, parent_id, worst_severity_rank DESC, descendant_count DESC, child_id)"
    )
    op.execute("CREATE INDEX IF NOT EXISTS idx_pg_graph_drill_children_child ON graph_drill_children(tenant_id, scan_id, child_id)")
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    op.execute("""
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_policy p
                WHERE p.polrelid = to_regclass('graph_drill_scopes') AND p.polname = 'graph_drill_scopes_tenant_isolation'
            ) THEN
                CREATE POLICY graph_drill_scopes_tenant_isolation ON graph_drill_scopes
                    USING (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant())
                    WITH CHECK (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant());
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM pg_policy p
                WHERE p.polrelid = to_regclass('graph_drill_children') AND p.polname = 'graph_drill_children_tenant_isolation'
            ) THEN
                CREATE POLICY graph_drill_children_tenant_isolation ON graph_drill_children
                    USING (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant())
                    WITH CHECK (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant());
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_app') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON graph_drill_scopes, graph_drill_children TO agent_bom_app;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_rls_maintenance') THEN
                GRANT SELECT, INSERT, UPDATE, DELETE ON graph_drill_scopes, graph_drill_children TO agent_bom_rls_maintenance;
            END IF;
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_readonly') THEN
                GRANT SELECT ON graph_drill_scopes, graph_drill_children TO agent_bom_readonly;
            END IF;
        END
        $$
    """)
    op.execute("""
        UPDATE control_plane_schema_versions SET version=12,updated_at=now()
        WHERE component='graph' AND version=11
    """)


def downgrade() -> None:
    # Older runtimes never read these tables; dropping them only discards a recomputable index.
    op.execute("DROP TABLE IF EXISTS graph_drill_children")
    op.execute("DROP TABLE IF EXISTS graph_drill_scopes")
    op.execute("UPDATE control_plane_schema_versions SET version=11,updated_at=now() WHERE component='graph' AND version=12")
