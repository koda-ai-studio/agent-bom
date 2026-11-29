"""Graph HTTP request/response contracts and OpenAPI evidence schemas."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from agent_bom.graph.hop_evidence import hop_evidence_schema
from agent_bom.graph.scope import GraphScopeKind

__all__ = [
    "GraphCompletenessResponse",
    "GraphDeployDecisionRequest",
    "GraphIdentifier",
    "GraphScopeDescriptor",
    "IncidentEdgePageCompleteness",
    "IncidentEdgePageResponse",
    "PresetCreate",
    "ScopedGraphCompleteness",
    "ScopedGraphResponse",
    "_ATTACK_PATHS_OPENAPI_RESPONSE",
    "_FIX_FIRST_VIEW_OPENAPI_RESPONSE",
]

GraphIdentifier = Annotated[str, StringConstraints(pattern=r"^[^\x00]*$")]


class GraphScopeDescriptor(BaseModel):
    kind: GraphScopeKind
    id: str | None
    observed: bool
    basis: Literal["persisted_graph_snapshot", "persisted_node_attributes", "persisted_graph_traversal"]


class GraphCompletenessResponse(BaseModel):
    status: Literal["complete", "sampled", "truncated"]
    complete: bool
    sampled: bool
    truncated: bool
    returned: int
    total: int | None = None
    reason: str | None = None


class IncidentEdgePageCompleteness(GraphCompletenessResponse):
    scope: Literal["incident_edge_page"] = "incident_edge_page"
    missing_endpoint_count: int = 0


class IncidentEdgePageResponse(BaseModel):
    """Recorded relationship page, not a permission or collection-coverage verdict."""

    evidence_scope: Literal["current_estate", "historical_scan"] | None = None

    snapshot_generation: str | None
    scan_id: str
    node_id: str
    resolved_from: str | None = None
    found: bool
    direction: Literal["in", "out", "both"]
    limit: int
    node: dict[str, Any] | None
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    next_cursor: str | None
    completeness: IncidentEdgePageCompleteness
    collection_coverage: dict[str, Any] | None = Field(
        default=None,
        description="Current-estate reads only; freshness=previous_generation with as_of while a newer generation is prepared.",
    )


class ScopedGraphCompleteness(BaseModel):
    source: GraphCompletenessResponse
    result: GraphCompletenessResponse
    edges: GraphCompletenessResponse


class ScopedGraphResponse(BaseModel):
    scan_id: str
    tenant_id: str
    created_at: str
    scope: GraphScopeDescriptor
    nodes: list[dict[str, Any]]
    edges: list[dict[str, Any]]
    stats: dict[str, Any]
    completeness: ScopedGraphCompleteness


_TECHNIQUE_MAPPING_OPENAPI_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": (
        "A typed MITRE ATT&CK / ATLAS technique mapped to one hop of the attack path, "
        "derived from the path's observed graph evidence (edge relationship + node type). "
        "These are potential/mapped techniques for the kill-chain sequence, NOT a claim of "
        "detected attacker activity. Technique and tactic IDs resolve against the bundled catalog."
    ),
    "required": ["hop_index", "technique_id", "catalog", "tactics", "provenance", "confidence"],
    "properties": {
        "hop_index": {"type": "integer", "minimum": 0, "description": "0-based position in the kill-chain edge sequence."},
        "technique_id": {"type": "string", "description": "ATT&CK (e.g. T1078) or ATLAS (e.g. AML.T0053) technique ID."},
        "technique_name": {"type": "string"},
        "catalog": {"type": "string", "enum": ["attack", "atlas"]},
        "tactics": {"type": "array", "items": {"type": "string"}, "description": "Catalog-resolved tactic phase names / IDs."},
        "provenance": {"type": "string", "description": "The observed edge evidence that produced the mapping."},
        "confidence": {"anyOf": [{"type": "number", "minimum": 0.0, "maximum": 1.0}, {"type": "null"}]},
        "evidence_basis": {"type": ["string", "null"], "enum": ["observed", "runtime_observed", "inferred", "modeled", None]},
    },
    "additionalProperties": False,
}

_ATTACK_PATH_ITEM_OPENAPI_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "exposure_path": None,  # filled after _EXPOSURE_PATH_OPENAPI_SCHEMA is defined
        "reachability": {
            "type": "string",
            "enum": ["confirmed", "likely", "unlikely", "unknown"],
            "description": "Evidence strength for whether the path is executable; structural topology alone is unknown.",
        },
        "reachability_basis": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Machine-readable evidence that produced the reachability verdict.",
        },
        "hop_evidence": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "relationship_provenance": {"type": "string", "enum": ["recorded", "unavailable"]},
                    "correlation_identity_status": {"type": "string", "enum": ["current", "recomputation_required", "unavailable"]},
                    "authority": hop_evidence_schema()["properties"]["authority"],
                },
                "additionalProperties": True,
            },
        },
        "technique_mappings": {"type": "array", "items": _TECHNIQUE_MAPPING_OPENAPI_SCHEMA},
        "mitre_technique_ids": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Deduped technique IDs mapped across the path's hops (convenience projection).",
        },
    },
    "additionalProperties": True,
}

_EXPOSURE_PATH_OPENAPI_SCHEMA: dict[str, Any] = {
    "type": "object",
    "description": "Investigation-first exposure path shared by graph views and report exports.",
    "required": ["id", "label", "summary", "riskScore", "severity", "source", "target", "hops", "relationships"],
    "properties": {
        "id": {"type": "string"},
        "rank": {"type": "integer", "minimum": 1},
        "label": {"type": "string"},
        "summary": {"type": "string"},
        "riskScore": {"type": "number"},
        "severity": {"type": "string"},
        "source": {"type": "object", "additionalProperties": True},
        "target": {"type": "object", "additionalProperties": True},
        "hops": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
        "hopEvidence": {"type": "array", "items": hop_evidence_schema()},
        "relationships": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
        "nodeIds": {"type": "array", "items": {"type": "string"}},
        "edgeIds": {"type": "array", "items": {"type": "string"}},
        "findings": {"type": "array", "items": {"type": "string"}},
        "affectedAgents": {"type": "array", "items": {"type": "string"}},
        "affectedServers": {"type": "array", "items": {"type": "string"}},
        "reachableTools": {"type": "array", "items": {"type": "string"}},
        "exposedCredentials": {"type": "array", "items": {"type": "string"}},
        "dependencyContext": {"type": "object", "additionalProperties": True},
        "evidence": {"type": "object", "additionalProperties": True},
        "provenance": {"type": "object", "additionalProperties": True},
        "reachability": {"type": "string", "enum": ["confirmed", "likely", "unlikely", "unknown"]},
        "reachabilityBasis": {"type": "array", "items": {"type": "string"}},
    },
}

_ATTACK_PATH_ITEM_OPENAPI_SCHEMA["properties"]["exposure_path"] = _EXPOSURE_PATH_OPENAPI_SCHEMA

_REMEDIATION_PRIORITY_PROPERTIES: dict[str, Any] = {
    **{
        name: {"type": "string"}
        for name in (
            "id",
            "asset_node_id",
            "asset_label",
            "finding_node_id",
            "finding_label",
            "finding_id",
            "guidance",
        )
    },
    **{
        name: {"type": "integer", "minimum": 0}
        for name in (
            "rank",
            "covered_paths",
            "newly_covered_paths",
            "critical_paths",
            "high_paths",
            "unknown_reachability_paths",
            "remaining_paths_after_selection",
        )
    },
    "fixed_version": {"type": ["string", "null"]},
    "path_ids": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
    "path_sample_complete": {"type": "boolean"},
}
_REMEDIATION_PRIORITIES_PROPERTIES: dict[str, Any] = {
    "schema_version": {"type": "string", "enum": ["graph-remediation-priorities.v1"]},
    "coverage_basis": {"type": "string", "enum": ["recorded_paths_touching_selected_findings"]},
    "source_coverage": {"type": "string", "enum": ["not_assessed"]},
    "method": {"type": "string"},
    **{
        name: {"type": "integer", "minimum": 0}
        for name in (
            "total_paths",
            "assessed_paths",
            "candidate_count",
            "covered_paths",
            "remaining_paths",
            "path_budget",
            "recommendation_limit",
        )
    },
    "complete": {"type": "boolean", "description": "Recorded path assessment stayed within its bounds; not collection completeness."},
    "limitations": {"type": "array", "items": {"type": "string"}},
    "remediation_verified": {"type": "boolean", "enum": [False]},
    "recommendations": {
        "type": "array",
        "maxItems": 5,
        "items": {
            "type": "object",
            "properties": _REMEDIATION_PRIORITY_PROPERTIES,
            "required": list(_REMEDIATION_PRIORITY_PROPERTIES),
            "additionalProperties": False,
        },
    },
}
_REMEDIATION_PRIORITIES_SCHEMA = {
    "type": "object",
    "properties": _REMEDIATION_PRIORITIES_PROPERTIES,
    "required": list(_REMEDIATION_PRIORITIES_PROPERTIES),
    "additionalProperties": False,
    "description": "Recorded guidance ranked by marginal path coverage; not a path-removal simulation or verified fix.",
}


_FIX_FIRST_VIEW_OPENAPI_RESPONSE: dict[str, Any] = {
    "description": "Fix-first graph view with ranked cards and embedded ExposurePath payloads.",
    "content": {
        "application/json": {
            "schema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string"},
                    "snapshot_generation": {"type": ["string", "null"]},
                    "tenant_id": {"type": "string"},
                    "created_at": {"type": "string"},
                    "attack_campaigns": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "priority_score": {"type": ["number", "null"]},
                                "priority_method": {
                                    "type": ["string", "null"],
                                    "description": "Versioned structural ranking method; not an exploitability assessment.",
                                },
                                "exploitability": {"type": ["number", "null"]},
                                "expected_risk_reduction": {"type": ["number", "null"]},
                                "exploitability_evidence": {"type": "object", "additionalProperties": True},
                                "expected_risk_reduction_evidence": {"type": "object", "additionalProperties": True},
                            },
                            "additionalProperties": True,
                        },
                    },
                    "campaign_completeness": {
                        "type": "object",
                        "description": (
                            "Coverage of the crown-jewel paths the campaigns were clustered from. "
                            "Truncated with reason crown_jewel_path_budget when only the first paths were read."
                        ),
                        "properties": {
                            "status": {"type": "string", "enum": ["complete", "sampled", "truncated"]},
                            "complete": {"type": "boolean"},
                            "sampled": {"type": "boolean"},
                            "truncated": {"type": "boolean"},
                            "returned": {"type": "integer", "minimum": 0},
                            "total": {"type": "integer", "minimum": 0},
                            "reason": {"type": "string"},
                        },
                        "required": ["status", "complete", "sampled", "truncated", "returned"],
                        "additionalProperties": False,
                    },
                    "remediation_priorities": _REMEDIATION_PRIORITIES_SCHEMA,
                    "cards": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": {"type": "string"},
                                "semantic_key": {"type": "string"},
                                "occurrence_count": {"type": "integer", "minimum": 1},
                                "occurrence_path_ids": {"type": "array", "items": {"type": "string"}},
                                "rank": {"type": "integer", "minimum": 1},
                                "title": {"type": "string"},
                                "attack_path": _ATTACK_PATH_ITEM_OPENAPI_SCHEMA,
                                "exposure_path": _EXPOSURE_PATH_OPENAPI_SCHEMA,
                                "rank_meta": {
                                    "type": "object",
                                    "properties": {
                                        "reachability": {
                                            "type": "string",
                                            "enum": ["confirmed", "likely", "unknown", "unlikely"],
                                        },
                                        "raw_severity": {"type": "string"},
                                    },
                                    "additionalProperties": True,
                                },
                                "affected": {
                                    "type": "object",
                                    "properties": {
                                        "findings": {"type": "array", "items": {"type": "string"}},
                                        "finding_labels": {"type": "array", "items": {"type": "string"}},
                                    },
                                    "additionalProperties": True,
                                },
                            },
                            "additionalProperties": True,
                        },
                    },
                    "summary": {"type": "object", "additionalProperties": True},
                    "focus": {"type": "object", "additionalProperties": True},
                },
            }
        }
    },
}

_INDEX_LIST: dict[str, Any] = {"type": "array", "items": {"type": "integer", "minimum": 0}}
# ``view=compact`` replaces hop_evidence and exposure_path with indexes into the page's ``interned`` tables.
_QUEUE_ATTACK_PATH_ITEM_OPENAPI_SCHEMA: dict[str, Any] = {
    **_ATTACK_PATH_ITEM_OPENAPI_SCHEMA,
    "properties": {
        **_ATTACK_PATH_ITEM_OPENAPI_SCHEMA["properties"],
        "hop_evidence_refs": {**_INDEX_LIST, "description": "view=compact: hop_evidence as indexes into interned.hop_evidence."},
        "object_refs": {
            "type": "object",
            "description": "view=compact: whole path fields (ranking_factors) as indexes into interned.objects.",
            "additionalProperties": {"type": "integer", "minimum": 0},
        },
        "exposure_path_compact": {
            "type": "object",
            "description": (
                "view=compact: the exposure_path with sourceRef, targetRef and hopRefs indexing interned.entities, "
                "relationshipRefs indexing interned.relationships, and either hopEvidenceRefs indexing interned.hop_evidence "
                "or hopEvidenceExtraRefs (receipt i is the path's hop_evidence[i] plus the keys of interned.objects[ref]). "
                "objectRefs maps whole fields (evidenceDimensions, evidence, provenance) to interned.objects. Each field "
                "named in derived equals the path's own field: nodeIds=hops, summary=summary, "
                "reachabilityBasis=reachability_basis, findings=finding_ids, edgeIds[i]={edges[i]}:{hops[i]}:{hops[i+1]}."
            ),
            "properties": {
                "sourceRef": {"type": "integer", "minimum": 0},
                "targetRef": {"type": "integer", "minimum": 0},
                "hopRefs": _INDEX_LIST,
                "relationshipRefs": _INDEX_LIST,
                "hopEvidenceRefs": _INDEX_LIST,
                "hopEvidenceExtraRefs": _INDEX_LIST,
                "objectRefs": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
                "derived": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["nodeIds", "summary", "reachabilityBasis", "findings", "edgeIds"]},
                },
            },
            "additionalProperties": True,
        },
    },
}

_ATTACK_PATHS_OPENAPI_RESPONSE: dict[str, Any] = {
    "description": "Ranked attack-path queue with embedded ExposurePath payloads (interned once per page with view=compact).",
    "content": {
        "application/json": {
            "schema": {
                "type": "object",
                "properties": {
                    "scan_id": {"type": "string"},
                    "tenant_id": {"type": "string"},
                    "created_at": {"type": "string"},
                    "nodes": {
                        "type": "array",
                        "description": (
                            "view=compact: the graph page's canvas projection (interned.node_projection), without "
                            "evidence_provenance, canonical_id, the OCSF uid fields and bulky attributes such as "
                            "finding_ids_by_asset and tags; GET /v1/graph/node/{node_id} returns the whole record."
                        ),
                        "items": {"type": "object", "additionalProperties": True},
                    },
                    "edges": {
                        "type": "array",
                        "description": (
                            "view=compact: each edge omits the fields named in interned.edge_derived (id is "
                            "{relationship}:{source}:{target}, source_id is source, target_id is target) and carries "
                            "evidence and provenance as object_refs into interned.objects."
                        ),
                        "items": {
                            "type": "object",
                            "properties": {"object_refs": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}}},
                            "additionalProperties": True,
                        },
                    },
                    "attack_paths": {
                        "type": "array",
                        "items": _QUEUE_ATTACK_PATH_ITEM_OPENAPI_SCHEMA,
                    },
                    "view": {"type": "string", "enum": ["compact"], "description": "Present only with view=compact."},
                    "interned": {
                        "type": "object",
                        "description": (
                            "view=compact: each distinct hop entity, hop receipt, relationship and repeated evidence object "
                            "on the page, once."
                        ),
                        "properties": {
                            "entities": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
                            "hop_evidence": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
                            "relationships": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
                            "objects": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
                            "node_projection": {"type": "string", "enum": ["canvas"]},
                            "edge_derived": {
                                "type": "array",
                                "items": {"type": "string", "enum": ["id", "source_id", "target_id"]},
                            },
                        },
                    },
                    "stats": {
                        "type": "object",
                        "properties": {
                            "analysis_status": {
                                "type": "object",
                                "additionalProperties": {
                                    "type": "object",
                                    "required": ["status", "reason_codes", "limits", "observed"],
                                    "properties": {
                                        "status": {
                                            "type": "string",
                                            "enum": ["complete", "limited", "skipped", "failed", "not_recorded"],
                                        },
                                        "reason_codes": {"type": "array", "items": {"type": "string"}},
                                        "limits": {
                                            "type": "object",
                                            "additionalProperties": {"type": "integer", "minimum": 0},
                                        },
                                        "observed": {
                                            "type": "object",
                                            "additionalProperties": {"type": "integer", "minimum": 0},
                                        },
                                    },
                                },
                            }
                        },
                        "additionalProperties": True,
                    },
                    "pagination": {"type": "object", "additionalProperties": True},
                    "count_metadata": {"type": "object", "additionalProperties": True},
                },
            }
        }
    },
}


class PresetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    description: str = ""
    filters: dict


class GraphDeployDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    candidate: str | dict[str, Any] = Field(..., description="Package, image, service, or structured candidate descriptor")
    tenant_id: str | None = Field(default=None, description="Accepted for SDK compatibility; request tenant scope is authoritative")
    scan_id: str | None = Field(default=None, description="Scan snapshot ID; latest if omitted")
    limit: int = Field(5, ge=1, le=25, description="Maximum matched exposure paths")
    warn_risk: float = Field(40.0, ge=0, le=100, alias="warnRisk", description="Risk threshold for warning")
    block_risk: float = Field(80.0, ge=0, le=100, alias="blockRisk", description="Risk threshold for blocking")
    context: dict[str, Any] = Field(default_factory=dict, description="Optional caller context for future policy extensions")
