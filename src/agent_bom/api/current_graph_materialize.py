"""Assemble a tenant's current-estate projection from its source snapshots.

Loading every source graph, deriving the merged view's attack paths and agent
context and writing it back is CPU-bound Python. In the API process it ran
beside request threads after every push commit, and readers waited on the
interpreter behind it. Where pushes ingest in child processes
(:mod:`agent_bom.api.push_ingest_process`) the same function runs in a child:
it needs only the two SQLite file paths, and the projection file keeps one
writer across processes. Either way the projection is the same function of the
same evidence; promotion, retirement and freshness stay in the API process.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import nullcontext
from typing import Any

from agent_bom.api import current_graph_copy
from agent_bom.api.graph_store import SQLiteGraphStore
from agent_bom.api.graph_write_indexes import snapshot_index_kwargs
from agent_bom.core.background_yield import in_background, yielding
from agent_bom.db.graph_projection_rows import ProjectionRows
from agent_bom.db.graph_revision import source_revisions
from agent_bom.db.graph_write_admission import graph_writer_patience
from agent_bom.graph import UnifiedGraph
from agent_bom.graph.agent_context import annotate_agent_context
from agent_bom.graph.analysis import GraphAnalysisStatus, merge_analysis_statuses

# A background rebuild pauses inside its write, so a sibling rebuild may wait past the 10 s request bound.
BACKGROUND_WRITE_WAIT_SECONDS = 600.0
_MOVED = "evidence_moved"


# Registered by the push-ingest process module (a registry, so this module never imports it):
# runs an entry in the rebuild child and returns its result, or None where children are not used.
_child_runner: Callable[..., Any] | None = None


def register_child_runner(runner: Callable[..., Any]) -> None:
    global _child_runner  # noqa: PLW0603
    _child_runner = runner


# Registered beside the runner: starts an ingest child (and the rebuild child when asked) where they are used.
_child_warmer: Callable[..., bool] | None = None


def register_child_warmer(warmer: Callable[..., bool]) -> None:
    global _child_warmer  # noqa: PLW0603
    _child_warmer = warmer


def warm_children(*, with_rebuild: bool = False) -> bool:
    """Start an ingest child, and the rebuild child when asked, without waiting; True where children are used."""
    return bool(_child_warmer is not None and _child_warmer(with_rebuild=with_rebuild))


class EvidenceMovedError(Exception):
    """A source snapshot was replaced while the projection was assembled; rebuild from fresh evidence."""


def _revisions(graph_store: Any, tenant: str, revisions: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
    return source_revisions(graph_store, tenant, (scan for scan, _ in revisions))


def materialize_projection(
    graph_store: Any,
    projection_store: Any,
    cache_path: str,
    *,
    tenant: str,
    identity: str,
    created_at: str,
    revisions: tuple[tuple[str, str], ...],
    manifest_digest: str,
    generation: str,
) -> None:
    """Write the merged projection ``identity`` of ``revisions`` into ``projection_store``."""
    graph = UnifiedGraph(scan_id=identity, tenant_id=tenant, created_at=created_at)
    source_statuses: list[dict[str, GraphAnalysisStatus]] = []
    fold = ProjectionRows(graph) if type(graph_store) is SQLiteGraphStore and len(revisions) > 1 else None
    with graph_store.projection_reader(fold) if fold is not None else nullcontext():
        for scan, source_generation in revisions:
            if not source_generation:
                continue
            if fold is not None:
                source = graph_store.load_graph(tenant_id=tenant, scan_id=scan, _projection=fold)
            else:
                source = graph_store.load_graph(tenant_id=tenant, scan_id=scan)
            if source.tenant_id != tenant:
                raise ValueError("Current estate source tenant mismatch")
            for node in source.nodes.values():
                graph.add_node(node)
            for edge in source.edges:
                graph.add_edge(edge)
            graph.attack_paths.extend(source.attack_paths)
            graph.interaction_risks.extend(source.interaction_risks)
            # Source index receipts describe their own rows. Build a new index
            # for the combined projection rather than inheriting those receipts.
            source_statuses.append({name: entry for name, entry in source.analysis_status.items() if name != "paths"})
    # End the lifetime of the input comparisons before building the output indexes.
    del fold
    if _revisions(graph_store, tenant, revisions) != revisions:
        raise EvidenceMovedError
    annotate_agent_context(graph)
    graph.analysis_status = merge_analysis_statuses(source_statuses)
    indexes = snapshot_index_kwargs(projection_store, graph)
    with graph_writer_patience(BACKGROUND_WRITE_WAIT_SECONDS if in_background() else 0.0):
        try:
            projection_store.save_graph_streaming(
                tenant_id=tenant,
                scan_id=identity,
                # A background rebuild steps aside for requests while it writes, as it does while it loads.
                nodes=yielding(graph.nodes.values()),
                edges=yielding(graph.edges),
                attack_paths=graph.attack_paths,
                interaction_risks=graph.interaction_risks,
                # A bound hit while analysing any source still bounds the view.
                analysis_status=graph.analysis_status,
                **indexes,
                created_at=graph.created_at,
                snapshot_kind="correlation",
                correlation_id=identity,
                evidence_manifest_sha256="sha256:" + manifest_digest,
                write_generation=generation,
            )
            current_graph_copy.stamp_read_revision(cache_path, tenant, identity)
        except ValueError:
            # Concurrent workers may commit this identical immutable projection.
            if not projection_store.snapshot_identity(tenant_id=tenant, scan_id=identity)[1]:
                raise


def materialize_in_child(
    graph_db: str, cache_path: str, tenant: str, identity: str, created_at: str, revisions: Any, digest: str, generation: str
) -> str:
    """The child's entry point: the same assembly over the files the API process names."""
    try:
        with graph_writer_patience(BACKGROUND_WRITE_WAIT_SECONDS):
            materialize_projection(
                SQLiteGraphStore(graph_db),
                SQLiteGraphStore(cache_path, apply_retention=False),
                cache_path,
                tenant=tenant,
                identity=identity,
                created_at=created_at,
                revisions=tuple(tuple(pair) for pair in revisions),
                manifest_digest=digest,
                generation=generation,
            )
    except EvidenceMovedError:
        return _MOVED
    return "written"


def materialize(
    store: Any,
    *,
    tenant: str,
    identity: str,
    created_at: str,
    revisions: tuple[tuple[str, str], ...],
    digest: str,
    generation: str,
) -> None:
    """Assemble ``identity`` for ``store`` (a current-estate wrapper), in the rebuild child where pushes ingest in children."""
    graph_store = store._graph_store
    runner = _child_runner
    # With no source snapshot there is nothing to load or derive; the first child build after start spawns an interpreter.
    has_sources = any(source_generation for _scan, source_generation in revisions)
    if runner is not None and has_sources and type(graph_store) is SQLiteGraphStore:
        status = runner(
            materialize_in_child,
            str(graph_store._db_path),
            str(store._cache_path),
            tenant,
            identity,
            created_at,
            revisions,
            digest,
            generation,
        )
        if status == _MOVED:
            raise EvidenceMovedError
        if status is not None:
            return
    materialize_projection(
        graph_store,
        store._projection_store,
        store._cache_path,
        tenant=tenant,
        identity=identity,
        created_at=created_at,
        revisions=revisions,
        manifest_digest=digest,
        generation=generation,
    )


__all__ = [
    "EvidenceMovedError",
    "materialize",
    "materialize_in_child",
    "materialize_projection",
    "register_child_runner",
    "register_child_warmer",
    "warm_children",
]
