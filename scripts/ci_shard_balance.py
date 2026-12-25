"""Deterministic shard balancing using the same worker caps as CI."""

from pathlib import Path

if __package__:
    from .ci_pytest_workers import PARALLEL_REBUILDS, SEEDED_READS, worker_count
else:
    from ci_pytest_workers import PARALLEL_REBUILDS, SEEDED_READS, worker_count


ROOT = Path(__file__).resolve().parents[1]


def balance_shards(
    weights: dict[Path, float], *, total: int, capacity_aware: bool = False, first_runner_seconds: float = 0.0
) -> list[list[Path]]:
    """Balance projected runtime, retaining the memory-heavy worker limit."""
    shards: list[list[Path]] = [[] for _ in range(total)]
    loads = [0.0] * total
    capacities = [4] * total
    has_rebuild = [False] * total
    has_shared = [False] * total
    # Serial work runs outside xdist, so reserve wall time *after* dividing
    # by worker capacity. Never reserve so much that a small plan is empty.
    reserve = min(first_runner_seconds, sum(weights.values()) / (8 * total))
    for placed, path in enumerate(sorted(weights, key=lambda item: (-weights[item], item.as_posix()))):
        name = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else path.as_posix()
        cap = worker_count([name], cpus=4) if capacity_aware else 4

        shared = capacity_aware and name in SEEDED_READS
        rebuild = capacity_aware and name in PARALLEL_REBUILDS

        def cost(candidate: int) -> tuple[float, int]:
            seconds = (loads[candidate] + weights[path]) / min(capacities[candidate], cap)
            # One repeated module setup cost 49 seconds in run 51815569421.
            # A bounded penalty keeps small selections from piling up when
            # there are too few runners for separate fixture lifetimes.
            if (shared and has_rebuild[candidate]) or (rebuild and has_shared[candidate]):
                seconds += 49
            return seconds + (reserve if candidate == 0 else 0), candidate

        if reserve and len(weights) - placed == shards.count([]):
            index = shards.index([])
        else:
            index = min(range(total), key=cost)
        has_rebuild[index] |= rebuild
        has_shared[index] |= shared
        capacities[index] = min(capacities[index], cap)
        shards[index].append(path)
        loads[index] += weights[path]
    return [sorted(shard) for shard in shards]
