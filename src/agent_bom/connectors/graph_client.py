"""Graph investigation transport methods for the control-plane client."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from urllib.parse import quote

from agent_bom.core.json_types import JsonObject, JsonValue, QueryValue
from agent_bom.core.path_page_compact import PathPageView


class GraphClientMixin:
    """Reuse the parent client authentication, request transport and errors."""

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, QueryValue] | None = None,
        json: Mapping[str, JsonValue] | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> JsonObject:
        raise NotImplementedError

    def attack_paths(
        self,
        *,
        scan_id: str | None = None,
        offset: int | None = None,
        limit: int | None = None,
        view: PathPageView | None = None,
    ) -> JsonObject:
        """List ranked graph attack paths for the request tenant.

        ``view="compact"`` sends repeated hop records once per page;
        ``agent_bom.client.expand_compact_attack_path_page`` rebuilds the full path records.
        """
        query = {"scan_id": scan_id, "offset": offset, "limit": limit, "view": view}
        return self._request("GET", "/v1/graph/attack-paths", params={key: value for key, value in query.items() if value is not None})

    def affected(self, query: str) -> JsonObject:
        """Am I affected? Findings, exposure window, assets and reach for one advisory id or package (``name[@version]``)."""
        if not query.strip():
            raise ValueError("query is required")
        return self._request("GET", "/v1/affected", params={"q": query.strip()})

    def graph_fix_priorities(self, *, scan_id: str) -> JsonObject:
        """Read server-ranked guidance for one exact snapshot; never apply changes."""
        if not scan_id.strip():
            raise ValueError("scan_id is required")
        return self._request("GET", "/v1/graph/views/fix-first", params={"scan_id": scan_id, "limit": 1})

    def consequence_assessment(
        self, *, request: Mapping[str, JsonValue], scan_id: str, snapshot_generation: str | None = None
    ) -> JsonObject:
        """Export one server-computed consequence revision without local inference."""
        return self._request(
            "POST", "/v1/graph/consequences", json={**request, "scan_id": scan_id, "snapshot_generation": snapshot_generation}
        )

    def explain_graph_selection(self, *, node_ids: list[str], ordered: bool = False, scan_id: str | None = None) -> JsonObject:
        """Ask for AI advice on recorded graph evidence: on demand, cited, and never written to the graph."""
        body: dict[str, JsonValue] = {"node_ids": list(node_ids), "ordered": ordered}
        if scan_id:
            body["scan_id"] = scan_id
        return self._request("POST", "/v1/graph/explain", json=body)

    def ai_status(self) -> JsonObject:
        """Whether AI advice is on for this tenant and how its last scan run went. Calls no model."""
        return self._request("GET", "/v1/ai/status")

    def compromise_assessment(
        self,
        *,
        root_node_id: str,
        scan_id: str,
        assume_control: bool,
        snapshot_generation: str | None = None,
        affected_node_id: str | None = None,
        assume_exploitation: bool = False,
        max_relationships: int = 128,
        max_evidence_age_seconds: int = 3600,
    ) -> JsonObject:
        """Assess an explicit assumption against a tenant-authorized graph revision."""
        return self._request(
            "POST",
            "/v1/graph/compromise",
            json={
                "root_node_id": root_node_id,
                "scan_id": scan_id,
                "assume_control": assume_control,
                "snapshot_generation": snapshot_generation,
                "affected_node_id": affected_node_id,
                "assume_exploitation": assume_exploitation,
                "max_relationships": max_relationships,
                "max_evidence_age_seconds": max_evidence_age_seconds,
            },
        )

    def create_graph_correlation(
        self,
        *,
        name: str,
        scan_ids: Sequence[str],
        max_age_hours: int,
        allow_stale: bool = False,
        idempotency_key: str,
    ) -> JsonObject:
        """Start a bounded correlation over immutable graph snapshots."""

        return self._request(
            "POST",
            "/v1/graph/correlations",
            json={
                "name": name,
                "scan_ids": list(scan_ids),
                "max_age_hours": max_age_hours,
                "allow_stale": allow_stale,
            },
            extra_headers={"Idempotency-Key": idempotency_key},
        )

    def graph_correlation(self, correlation_id: str) -> JsonObject:
        """Read one tenant-scoped graph correlation run."""

        return self._request("GET", f"/v1/graph/correlations/{quote(correlation_id, safe='')}")

    def list_graph_correlations(self, *, limit: int = 50) -> JsonObject:
        """List recent tenant-scoped graph correlation runs."""

        return self._request("GET", "/v1/graph/correlations", params={"limit": limit})
