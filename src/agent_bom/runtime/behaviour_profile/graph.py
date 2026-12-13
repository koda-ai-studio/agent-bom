"""Observed request relationships; neither execution nor reachability claims."""

from .models import stable_id


def profile_graph(profile: dict) -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    scope = [profile[key] for key in ("tenant_id", "identity_id", "issuer")]
    source = "identity:" + stable_id(scope)
    if profile["observations"]:
        nodes[source] = {"id": source, "type": "managed_identity", "label": profile["identity_id"]}
    for record in profile["observations"]:
        target = "upstream:" + stable_id([*scope, record["upstream_id"]])
        nodes[target] = {"id": target, "type": "upstream", "label": record["upstream_name"], "destination": record["destination"]}
        edge_id = "observation:" + stable_id([*scope, record["id"]])
        edges[edge_id] = {
            "id": edge_id,
            "source": source,
            "target": target,
            "type": "observed_request",
            "evidence_type": "observed",
            "source_kind": "gateway_policy_decision",
            "tool": record["tool"],
            "decision": record["decision"],
            "execution_status": "not_verified",
            "first_seen": record["first_seen"],
            "last_seen": record["last_seen"],
            "observation_id": record["id"],
        }
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "truncated": profile["truncated"]}
