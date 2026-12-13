"""Shared bootstrap and migration DDL for scoped behaviour evidence."""

BEHAVIOUR_PROFILE_DDL = """CREATE TABLE IF NOT EXISTS runtime_behaviour_profiles (
    tenant_id TEXT NOT NULL, identity_id TEXT NOT NULL, issuer TEXT NOT NULL,
    data TEXT NOT NULL, PRIMARY KEY (tenant_id, identity_id, issuer))"""

POSTGRES_BEHAVIOUR_PROFILES_V1 = (
    BEHAVIOUR_PROFILE_DDL,
    """
ALTER TABLE runtime_behaviour_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE runtime_behaviour_profiles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS runtime_behaviour_profiles_tenant_isolation ON runtime_behaviour_profiles;
CREATE POLICY runtime_behaviour_profiles_tenant_isolation ON runtime_behaviour_profiles
 USING (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant())
 WITH CHECK (public.abom_rls_bypass() OR tenant_id = public.abom_current_tenant());
DO $$ BEGIN
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_app') THEN
  GRANT SELECT, INSERT, UPDATE, DELETE ON runtime_behaviour_profiles TO agent_bom_app;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_rls_maintenance') THEN
  GRANT SELECT, INSERT, UPDATE, DELETE ON runtime_behaviour_profiles TO agent_bom_rls_maintenance;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agent_bom_readonly') THEN
  GRANT SELECT ON runtime_behaviour_profiles TO agent_bom_readonly;
 END IF;
END $$;
INSERT INTO control_plane_schema_versions(component, version, updated_at)
 VALUES ('runtime_behaviour_profiles', 1, now())
 ON CONFLICT(component) DO UPDATE SET version=GREATEST(control_plane_schema_versions.version,1);
""",
)
