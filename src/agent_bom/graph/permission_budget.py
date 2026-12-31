"""Bound expansion costs independently of the number of inventory identities."""

from dataclasses import dataclass, field


class IncompleteExpansionError(Exception):
    """Discard this principal's entire expansion before publishing any of its results."""


@dataclass
class PermissionBudget:
    max_edge_visits: int
    max_principal_visits: int
    max_derived_edges: int
    visits: int = 0
    principal_visits: int = 0
    incomplete: int = 0
    comparisons: int = 0
    reasons: set[str] = field(default_factory=set)

    def _stop(self, reason: str) -> None:
        self.reasons.add(reason)
        self.incomplete += 1
        raise IncompleteExpansionError

    def visit(self, count: int) -> None:
        """Reserve a whole adjacency list before allocating or sorting its members."""
        if self.principal_visits + count > self.max_principal_visits:
            self._stop("permission_principal_work_limit")
        if self.visits + count > self.max_edge_visits:
            self._stop("permission_work_limit")
        self.visits += count
        self.principal_visits += count

    def compare(self, count: int) -> bool:
        """Reserve set comparisons used to confirm an escalation without listing it."""
        if self.comparisons + count > self.max_edge_visits:
            return False
        self.comparisons += count
        return True

    def check_output(self, emitted: int, requested: int) -> None:
        if emitted + requested > self.max_derived_edges:
            self._stop("permission_output_limit")
