"""Count materializations for one estate, including replacement wrappers."""

from agent_bom.api.current_graph import CurrentGraphStore


def record_builds(monkeypatch, jobs, backing, *, tenant_id: str) -> list[str]:
    builds: list[str] = []
    materialize = CurrentGraphStore._materialize

    def counted(self, tenant, identity, *args, **kwargs):
        if tenant == tenant_id and self._job_store is jobs and self._graph_store is backing:
            builds.append(identity)
        return materialize(self, tenant, identity, *args, **kwargs)

    monkeypatch.setattr(CurrentGraphStore, "_materialize", counted)
    return builds
