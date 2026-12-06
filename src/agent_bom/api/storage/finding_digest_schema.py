"""Stored findings digests: one completed scan's slim job and packed projected rows.

The ingest writes a scan's digest once its job row is committed, so a reader
that has not built the digest itself loads it instead of decoding the full
report. A digest belongs to exactly one committed job row: any write to or
delete of that row deletes the digest in the same statement (triggers below),
so a deleted or rewritten scan never leaves one behind.

SQLite has no row version to tell one committed write of a job from the next;
``job_row_versions`` keeps one, from a counter that never goes back.
"""

DIGEST_TABLE = """CREATE TABLE IF NOT EXISTS scan_finding_digests (
        tenant_id TEXT NOT NULL,
        job_id TEXT NOT NULL,
        job_version TEXT NOT NULL,
        row_schema TEXT NOT NULL,
        inputs TEXT NOT NULL,
        horizon {real},
        row_count INTEGER NOT NULL,
        history_rows INTEGER NOT NULL,
        slim_job TEXT NOT NULL,
        packed_rows {blob} NOT NULL,
        PRIMARY KEY (tenant_id, job_id))"""

_SQLITE_VERSION_DDL = (
    """CREATE TABLE IF NOT EXISTS job_row_versions (
        tenant_id TEXT NOT NULL, job_id TEXT NOT NULL, version INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, job_id))""",
    """CREATE TABLE IF NOT EXISTS job_row_version_counter (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), value INTEGER NOT NULL)""",
    "INSERT OR IGNORE INTO job_row_version_counter VALUES (1, 0)",
)

# One literal statement per job event: nothing in this DDL is assembled at runtime.
# Each trigger drops the job's digest; insert and update stamp a new row version, delete drops it.
_SQLITE_DIGEST_TRIGGERS = (
    (
        "CREATE TRIGGER IF NOT EXISTS finding_digest_insert AFTER INSERT ON jobs BEGIN DELETE FROM "
        "scan_finding_digests WHERE tenant_id=NEW.tenant_id AND job_id=NEW.job_id; UPDATE "
        "job_row_version_counter SET value = value + 1 WHERE singleton = 1; INSERT INTO job_row_versions "
        "SELECT NEW.tenant_id, NEW.job_id, value FROM job_row_version_counter WHERE singleton = 1 ON "
        "CONFLICT(tenant_id, job_id) DO UPDATE SET version = excluded.version; END"
    ),
    (
        "CREATE TRIGGER IF NOT EXISTS finding_digest_update AFTER UPDATE ON jobs BEGIN DELETE FROM "
        "scan_finding_digests WHERE tenant_id=OLD.tenant_id AND job_id=OLD.job_id; DELETE FROM "
        "scan_finding_digests WHERE tenant_id=NEW.tenant_id AND job_id=NEW.job_id; DELETE FROM "
        "job_row_versions WHERE (tenant_id, job_id) = (OLD.tenant_id, OLD.job_id) AND (OLD.tenant_id, "
        "OLD.job_id) <> (NEW.tenant_id, NEW.job_id); UPDATE job_row_version_counter SET value = value + 1 "
        "WHERE singleton = 1; INSERT INTO job_row_versions SELECT NEW.tenant_id, NEW.job_id, value FROM "
        "job_row_version_counter WHERE singleton = 1 ON CONFLICT(tenant_id, job_id) DO UPDATE SET version = "
        "excluded.version; END"
    ),
    (
        "CREATE TRIGGER IF NOT EXISTS finding_digest_delete AFTER DELETE ON jobs BEGIN DELETE FROM "
        "scan_finding_digests WHERE tenant_id=OLD.tenant_id AND job_id=OLD.job_id; DELETE FROM "
        "job_row_versions WHERE tenant_id=OLD.tenant_id AND job_id=OLD.job_id; END"
    ),
)


def initialize_sqlite_finding_digests(conn) -> None:  # type: ignore[no-untyped-def]
    """Create the digest and row-version tables and the job triggers that keep them exact."""
    conn.execute(DIGEST_TABLE.format(real="REAL", blob="BLOB"))
    for statement in _SQLITE_VERSION_DDL:
        conn.execute(statement)
    for statement in _SQLITE_DIGEST_TRIGGERS:
        conn.execute(statement)


POSTGRES_FINDING_DIGESTS_V1 = (
    DIGEST_TABLE.format(real="DOUBLE PRECISION", blob="BYTEA")  # nosec B608 - immutable DDL literals
    + """;
ALTER TABLE scan_finding_digests ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_finding_digests FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS scan_finding_digests_tenant_isolation ON scan_finding_digests;
CREATE POLICY scan_finding_digests_tenant_isolation ON scan_finding_digests
    USING (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant())
    WITH CHECK (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant());
CREATE OR REPLACE FUNCTION public.abom_forget_finding_digest() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        DELETE FROM public.scan_finding_digests WHERE tenant_id=OLD.team_id AND job_id=OLD.job_id;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        DELETE FROM public.scan_finding_digests WHERE tenant_id=NEW.team_id AND job_id=NEW.job_id;
    END IF;
    RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS scan_jobs_finding_digest ON public.scan_jobs;
CREATE TRIGGER scan_jobs_finding_digest AFTER INSERT OR UPDATE OR DELETE ON public.scan_jobs
    FOR EACH ROW EXECUTE FUNCTION public.abom_forget_finding_digest();
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON scan_finding_digests TO agent_bom_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_rls_maintenance') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON scan_finding_digests TO agent_bom_rls_maintenance;
    END IF;
END $$;
INSERT INTO control_plane_schema_versions(component,version,updated_at) VALUES ('scan_jobs',6,now())
ON CONFLICT(component) DO UPDATE SET version=GREATEST(control_plane_schema_versions.version,6);
"""
)

POSTGRES_FINDING_DIGESTS_V1_DOWNGRADE = """
DROP TRIGGER IF EXISTS scan_jobs_finding_digest ON public.scan_jobs;
DROP FUNCTION IF EXISTS public.abom_forget_finding_digest();
DROP TABLE IF EXISTS scan_finding_digests;
UPDATE control_plane_schema_versions SET version = 5, updated_at = now() WHERE component = 'scan_jobs' AND version = 6;
"""

__all__ = [
    "POSTGRES_FINDING_DIGESTS_V1",
    "POSTGRES_FINDING_DIGESTS_V1_DOWNGRADE",
    "initialize_sqlite_finding_digests",
]
