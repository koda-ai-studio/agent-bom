"""Control-plane storage schema manifest and version helpers."""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

CONTROL_PLANE_SCHEMA_VERSION = 1
CONTROL_PLANE_SCHEMA_TABLE = "control_plane_schema_versions"


def postgres_deployment_configured() -> bool:
    """Return whether Postgres is selected: ``AGENT_BOM_POSTGRES_URL``, or its alias, a Postgres URL in ``AGENT_BOM_DB``."""

    if os.environ.get("AGENT_BOM_POSTGRES_URL", "").strip():
        return True
    return os.environ.get("AGENT_BOM_DB", "").strip().lower().startswith(("postgres://", "postgresql://"))


@dataclass(frozen=True)
class StorageSchemaComponent:
    """Operator-visible storage contract for one control-plane component."""

    component: str
    backend: str
    tables: tuple[str, ...]
    tenant_scoped: bool = True
    version: int = CONTROL_PLANE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "backend": self.backend,
            "tables": list(self.tables),
            "tenant_scoped": self.tenant_scoped,
            "version": self.version,
        }


CONTROL_PLANE_SCHEMA_COMPONENTS: tuple[StorageSchemaComponent, ...] = (
    StorageSchemaComponent("auth_failure_limits", "sqlite/postgres", ("api_auth_failure_limits",), tenant_scoped=False),
    StorageSchemaComponent("agent_lifecycle", "sqlite/postgres", ("agent_lifecycle_records", "agent_bom_snapshots")),
    StorageSchemaComponent(
        "scan_jobs",
        "sqlite/postgres",
        (
            "jobs",
            "scan_jobs",
            "cis_benchmark_checks",
            "scan_dispatch_queue",
            "job_overview_revisions",
            "finding_history_jobs",
            "finding_history_rows",
            "finding_lifecycle",
            "finding_lifecycle_scans",
            "finding_lifecycle_backfill",
        ),
        version=5,
    ),
    StorageSchemaComponent("report_jobs", "sqlite/postgres", ("report_jobs",)),
    StorageSchemaComponent("api_keys", "sqlite/postgres", ("api_keys",)),
    StorageSchemaComponent("managed_trial_invitations", "postgres", ("managed_trial_invitations",)),
    StorageSchemaComponent("managed_trial_tenants", "postgres", ("managed_trial_tenants",)),
    StorageSchemaComponent("audit_log", "sqlite/postgres", ("audit_log",)),
    StorageSchemaComponent("trend_history", "sqlite/postgres", ("trend_history",), version=3),
    StorageSchemaComponent("gateway_policies", "sqlite/postgres", ("gateway_policies", "policy_audit_log")),
    StorageSchemaComponent("llm_costs", "sqlite/postgres", ("llm_costs", "llm_cost_budgets")),
    StorageSchemaComponent("cloud_connections", "sqlite/postgres", ("cloud_connections",)),
    StorageSchemaComponent(
        "endpoint_connectors",
        "sqlite/postgres",
        ("endpoint_connections", "endpoint_syncs", "endpoint_devices", "endpoint_sync_events", "endpoint_agent_bindings"),
    ),
    StorageSchemaComponent("ticketing_connections", "sqlite/postgres", ("ticketing_connections", "ticket_links")),
    StorageSchemaComponent(
        "compliance_hub",
        "sqlite/postgres",
        ("compliance_hub_findings", "hub_overview_revisions", "hub_findings_current", "hub_ledger_ingest_state"),
        version=3,
    ),
    StorageSchemaComponent("access_review_campaigns", "sqlite/postgres", ("access_review_campaigns", "access_review_items")),
    StorageSchemaComponent("campaign_evidence_state", "sqlite/postgres", ("campaign_evidence_state",)),
    StorageSchemaComponent("risk_campaign_workflows", "sqlite/postgres", ("risk_campaign_workflows",)),
    StorageSchemaComponent("fleet", "sqlite/postgres/snowflake", ("fleet_agents", "fleet_endpoints")),
    StorageSchemaComponent(
        "graph",
        "sqlite/postgres",
        (
            "graph_nodes",
            "graph_edges",
            "graph_node_search",
            "graph_snapshots",
            "graph_correlation_runs",
            "graph_attack_paths",
            "graph_node_aliases",
            "graph_drill_scopes",
            "graph_drill_finding_ids",
            "graph_drill_findings",
            "graph_drill_contributions",
            "graph_drill_children",
        ),
        version=14,
    ),
    StorageSchemaComponent("webhook_subscriptions", "sqlite/postgres", ("webhook_subscriptions",)),
    StorageSchemaComponent("gateway_audit_outbox", "postgres", ("gateway_audit_outbox",)),
    StorageSchemaComponent("kspm_cluster_posture", "sqlite/postgres", ("kspm_cluster_posture",)),
    StorageSchemaComponent("skills_scan_run", "sqlite/postgres", ("skills_scan_run",)),
    StorageSchemaComponent("scan_snapshots", "sqlite/postgres", ("scan_snapshot_jobs", "scan_snapshot_rows")),
    StorageSchemaComponent("issue_mappings", "sqlite/postgres", ("issue_mappings",)),
    StorageSchemaComponent("dataset_versions", "sqlite/postgres", ("dataset_versions",)),
    StorageSchemaComponent("evaluation_runs", "sqlite/postgres", ("evaluation_runs",)),
    StorageSchemaComponent("ai_triage", "sqlite/postgres", ("ai_finding_assessments", "ai_triage_runs")),
    StorageSchemaComponent("runtime_behaviour_profiles", "sqlite/postgres", ("runtime_behaviour_profiles",)),
    StorageSchemaComponent("drift_incidents", "sqlite/postgres", ("drift_incidents",), version=2),
    StorageSchemaComponent("export_schedules", "sqlite/postgres", ("export_schedules",)),
    StorageSchemaComponent("export_destinations", "sqlite/postgres", ("export_destinations",)),
    StorageSchemaComponent("graph_scenarios", "sqlite/postgres", ("graph_scenarios",)),
    StorageSchemaComponent("identity_scim", "sqlite/postgres", ("scim_users", "scim_groups")),
    # Agent-identity lifecycle is durable by default (SQLite single-node) and
    # upgrades to shared Postgres (tenant RLS) for multi-replica deployments;
    # in-memory is an explicit AGENT_BOM_EPHEMERAL_STORE opt-out.
    StorageSchemaComponent(
        "agent_identities",
        "sqlite/postgres",
        ("agent_identities", "agent_identity_jit_grants", "agent_conditional_access_policies"),
        version=3,
    ),
    # Runtime session/observation timeline and typed gateway ledger are durable
    # by default (same tiering). Gateway activity adds server-owned ordinals and
    # tombstones in v2 without changing the legacy observation contract.
    StorageSchemaComponent(
        "runtime_events",
        "sqlite/postgres",
        (
            "runtime_observations",
            "runtime_sessions",
            "runtime_trace_imports",
            "runtime_observation_revisions",
            "gateway_activity_events",
            "gateway_activity_sequences",
            "gateway_activity_tombstones",
        ),
        version=4,
    ),
    StorageSchemaComponent(
        "runtime_workload_evidence",
        "sqlite/postgres",
        ("runtime_workload_evidence",),
        version=2,
    ),
    StorageSchemaComponent("trace_collection", "sqlite/postgres", ("trace_collection_checkpoints", "trace_collection_receipts")),
    StorageSchemaComponent("side_scan_lifecycle", "postgres", ("side_scan_execution_state",)),
    StorageSchemaComponent("tenant_quotas", "sqlite/postgres", ("tenant_quota_overrides",)),
    StorageSchemaComponent("tenant_graph_retention", "sqlite/postgres", ("tenant_graph_retention_overrides",)),
    StorageSchemaComponent("sources", "sqlite/postgres", ("sources", "control_plane_sources")),
    StorageSchemaComponent("schedules", "sqlite/postgres", ("scan_schedules",)),
    StorageSchemaComponent("exceptions", "sqlite/postgres", ("vuln_exceptions",), version=4),
    StorageSchemaComponent("idempotency", "sqlite/postgres", ("idempotency_keys",), version=2),
    StorageSchemaComponent("mcp_scan_results", "sqlite/postgres", ("mcp_scan_results",)),
    StorageSchemaComponent("mcp_observations", "sqlite/postgres", ("mcp_observations",)),
    StorageSchemaComponent("proxy_replay_log", "sqlite/postgres", ("proxy_replay_log",)),
    StorageSchemaComponent("scan_cache", "sqlite/postgres", ("osv_cache",), tenant_scoped=False),
    StorageSchemaComponent("rate_limits", "postgres", ("api_rate_limit_hits",), tenant_scoped=False),
    StorageSchemaComponent("shared_auth_state", "postgres", ("auth_session_attempts", "revoked_session_nonces"), tenant_scoped=False),
    StorageSchemaComponent("governance_audit_log", "sqlite/postgres", ("governance_audit_log",)),
    StorageSchemaComponent("credential_refs", "sqlite/postgres", ("credential_refs",)),
    StorageSchemaComponent("ai_system_blueprints", "sqlite/postgres", ("ai_system_blueprints", "ai_system_blueprint_versions")),
    StorageSchemaComponent("mcp_client_configs", "sqlite/postgres", ("mcp_client_configs",), version=2),
    StorageSchemaComponent("model_provider_keys", "sqlite/postgres", ("model_provider_keys", "model_virtual_keys")),
    StorageSchemaComponent("tenant_score_config", "sqlite/postgres", ("tenant_score_config_overrides",)),
    StorageSchemaComponent("operator_advisories", "sqlite/postgres", ("operator_advisories", "operator_advisory_rematch_state")),
    StorageSchemaComponent(
        "analytics",
        "clickhouse",
        ("vulnerability_scans", "runtime_events", "posture_scores", "scan_metadata", "cis_benchmark_checks"),
    ),
    StorageSchemaComponent("warehouse", "snowflake", ("snowflake_posture_snapshots", "snowflake_control_plane_events")),
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_sqlite_schema_version(conn: Any, component: str, version: int = CONTROL_PLANE_SCHEMA_VERSION) -> None:
    """Record the current schema version for a SQLite control-plane component."""

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS control_plane_schema_versions (
            component TEXT PRIMARY KEY,
            version INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO control_plane_schema_versions (component, version, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(component) DO UPDATE SET
            version = MAX(control_plane_schema_versions.version, excluded.version),
            updated_at = excluded.updated_at
        """,
        (component, int(version), _now_iso()),
    )


_MIGRATION_HINT = (
    "Run the Alembic migrations as the migration-owner role first "
    "(Docker Compose: the one-shot `migrate` service, deploy/supabase/postgres/compose_migrate.py; "
    "Helm: controlPlane.migrations.enabled), then start agent-bom with AGENT_BOM_POSTGRES_URL "
    "pointing at the DML-only runtime role."
)


# SQLSTATE codes, matched without importing psycopg: the check also runs with
# test doubles and in installs without the postgres extra.
_UNDEFINED_TABLE = "42P01"
_INSUFFICIENT_PRIVILEGE = "42501"


def _read_schema_version_row(conn: Any, component: str) -> Any:
    try:
        return conn.execute(
            "SELECT version FROM control_plane_schema_versions WHERE component = %s",
            (component,),
        ).fetchone()
    except Exception as exc:
        sqlstate = getattr(exc, "sqlstate", None)
        if sqlstate == _UNDEFINED_TABLE:
            raise RuntimeError(
                f"The Postgres database at AGENT_BOM_POSTGRES_URL has not been migrated "
                f"(control_plane_schema_versions is missing; needed by {component!r}). {_MIGRATION_HINT}"
            ) from exc
        if sqlstate == _INSUFFICIENT_PRIVILEGE:
            raise RuntimeError(
                "The runtime role in AGENT_BOM_POSTGRES_URL cannot read control_plane_schema_versions. "
                "Connect as the provisioned runtime role (agent_bom_app), whose grants the migrations "
                f"create, not a hand-made role. {_MIGRATION_HINT}"
            ) from exc
        raise


def ensure_postgres_schema_version(conn: Any, component: str, version: int = CONTROL_PLANE_SCHEMA_VERSION) -> bool:
    """Bootstrap an isolated store or validate a migrated Postgres deployment.

    A configured deployment URL means Alembic owns every schema mutation and
    runtime stores are limited to a read-only version check.  Unit tests and
    explicitly constructed development pools without a deployment URL retain
    the historical idempotent bootstrap path.

    Returns ``True`` only when the caller should continue its bootstrap DDL.
    """

    if postgres_deployment_configured():
        row = _read_schema_version_row(conn, component)
        if row is None:
            raise RuntimeError(f"Postgres schema component {component!r} is not migrated; run Alembic before starting agent-bom.")
        current = int(row[0])
        if current < int(version):
            raise RuntimeError(f"Postgres schema component {component!r} is version {current}; version {int(version)} is required.")
        return False

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS control_plane_schema_versions (
            component TEXT PRIMARY KEY,
            version INTEGER NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
        """
    )
    conn.execute(
        """
        INSERT INTO control_plane_schema_versions (component, version, updated_at)
        VALUES (%s, %s, now())
        ON CONFLICT (component) DO UPDATE SET
            version = GREATEST(control_plane_schema_versions.version, EXCLUDED.version),
            updated_at = EXCLUDED.updated_at
        """,
        (component, int(version)),
    )
    return True


def describe_control_plane_storage_schema() -> dict[str, Any]:
    """Return a non-secret schema contract for operator and release checks."""

    components = [component.to_dict() for component in CONTROL_PLANE_SCHEMA_COMPONENTS]
    return {
        "schema_version": CONTROL_PLANE_SCHEMA_VERSION,
        "schema_table": CONTROL_PLANE_SCHEMA_TABLE,
        "components": components,
        "component_count": len(components),
        "upgrade_policy": "alembic_authoritative_with_read_only_runtime_validation",
        "operator_message": (
            "Each persistent control-plane backend should expose this schema table or an equivalent native "
            "version marker before rolling upgrades. Graph keeps its legacy graph_schema_version table and is "
            "also listed here for release-readiness checks."
        ),
    }
