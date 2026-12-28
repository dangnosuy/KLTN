"""NSGA-II core (Deb et al. 2002) — pure, generic over individual-like objects.

These functions are the exact port of the friend repo's
``pipeline/proposed/algorithm.py`` NSGA-II block, genericized so the same core
drives the Proposed coordinator (Phase 4.3) and every baseline that needs
Pareto selection, without coupling to the friend repo's ``ProposedIndividual``
or its ``Gene``/``TigressPool`` genome layer.

An *individual* is any object exposing three attributes:

- ``objectives`` — a sequence of floats, **all maximized** (higher = better);
  the first two are ``(evasion, cost-normalized)`` per ``current_direction.md``
  §12, but the routines are N-dimensional.
- ``rank`` — int Pareto rank (1-based), assigned by
  :func:`fast_non_dominated_sort`.
- ``crowding_distance`` — float, assigned by :func:`assign_crowding_distance`.

Hypervolume is delegated to :mod:`metrics.pareto` (single source of truth);
this module only adds the individual-front-to-points adapter.
"""

from __future__ import annotations

from typing import List, Protocol, Sequence

from metrics.pareto import calculate_2d_hypervolume as _hv_points

Point = Sequence[float]


class NSGA2Individual(Protocol):
    """Structural type of any object the NSGA-II core can rank."""

    objectives: Sequence[float]
    rank: int
    crowding_distance: float


def dominates(ind1: NSGA2Individual, ind2: NSGA2Individual) -> bool:
    """Return ``True`` if ``ind1`` constrained-dominates ``ind2``.

    Feasibility-first (constrained NSGA-II, Deb et al.): an individual without
    a ``feasible`` attribute counts as feasible (backward compatible). When
    feasibility differs, the feasible one dominates regardless of objectives —
    a ``BUILD_FAIL``/``UNDETERMINED``/budget-exhausted candidate must never
    survive selection over a genuinely evaluated one. When both share the same
    feasibility, ordinary Pareto domination applies: all objectives are
    maximized, so ``ind1`` must be ``>=`` on every objective and strictly
    ``>`` on at least one.
    """
    f1 = getattr(ind1, "feasible", True)
    f2 = getattr(ind2, "feasible", True)
    if bool(f1) != bool(f2):
        return bool(f1)
    o1, o2 = ind1.objectives, ind2.objectives
    greater_or_equal = all(a >= b for a, b in zip(o1, o2))
    strictly_better = any(a > b for a, b in zip(o1, o2))
    return greater_or_equal and strictly_better


def fast_non_dominated_sort(
    population: List[NSGA2Individual],
) -> List[List[NSGA2Individual]]:
    """Partition ``population`` into Pareto fronts (rank 1, 2, ...).

    Mutates each individual's ``rank`` in place and returns the fronts as a
    list of lists of individuals in ascending rank order.  An empty population
    yields an empty list.
    """
    n = len(population)
    dominated_solutions: List[List[int]] = [[] for _ in range(n)]
    domination_counts: List[int] = [0] * n
    fronts: List[List[int]] = [[]]

    for p in range(n):
        for q in range(n):
            if p == q:
                continue
            if dominates(population[p], population[q]):
                dominated_solutions[p].append(q)
            elif dominates(population[q], population[p]):
                domination_counts[p] += 1
        if domination_counts[p] == 0:
            population[p].rank = 1
            fronts[0].append(p)

    current_front_idx = 0
    while current_front_idx < len(fronts) and fronts[current_front_idx]:
        next_front: List[int] = []
        for p in fronts[current_front_idx]:
            for q in dominated_solutions[p]:
                domination_counts[q] -= 1
                if domination_counts[q] == 0:
                    population[q].rank = current_front_idx + 2
                    next_front.append(q)
        current_front_idx += 1
        if next_front:
            fronts.append(next_front)

    return [[population[idx] for idx in front] for front in fronts if front]


def assign_crowding_distance(front: List[NSGA2Individual]) -> None:
    """Assign crowding distance to every individual in a single Pareto front.

    Mutates ``crowding_distance`` in place.  Fronts of size <= 2 get infinite
    crowding (every member is kept by the boundary rule); otherwise extreme
    points per objective are infinite and interior points accumulate the
    normalized neighbor distance per objective.
    """
    size = len(front)
    if size == 0:
        return
    for ind in front:
        ind.crowding_distance = 0.0

    if size <= 2:
        for ind in front:
            ind.crowding_distance = float("inf")
        return

    num_objectives = len(front[0].objectives)
    for m in range(num_objectives):
        front.sort(key=lambda ind: ind.objectives[m])
        front[0].crowding_distance = float("inf")
        front[-1].crowding_distance = float("inf")
        obj_range = front[-1].objectives[m] - front[0].objectives[m]
        if obj_range > 1e-9:
            for i in range(1, size - 1):
                front[i].crowding_distance += (
                    front[i + 1].objectives[m] - front[i - 1].objectives[m]
                ) / obj_range


def crowded_comparison(ind1: NSGA2Individual, ind2: NSGA2Individual) -> bool:
    """Return ``True`` if ``ind1`` is strictly preferred over ``ind2``.

    Lower rank wins; on equal rank the larger crowding distance wins.
    """
    if ind1.rank < ind2.rank:
        return True
    if ind1.rank == ind2.rank:
        return ind1.crowding_distance > ind2.crowding_distance
    return False


def environmental_selection(
    combined: List[NSGA2Individual], target_size: int
) -> List[NSGA2Individual]:
    """Select the best ``target_size`` individuals from ``combined``.

    Fills whole fronts in rank order; the last retained front is truncated by
    descending crowding distance.
    """
    fronts = fast_non_dominated_sort(combined)
    survivors: List[NSGA2Individual] = []

    for front in fronts:
        assign_crowding_distance(front)
        if len(survivors) + len(front) <= target_size:
            survivors.extend(front)
        else:
            needed = target_size - len(survivors)
            front.sort(key=lambda ind: ind.crowding_distance, reverse=True)
            survivors.extend(front[:needed])
            break

    return survivors


def calculate_2d_hypervolume(
    front: List[NSGA2Individual], ref: Point = (0.0, 0.0)
) -> float:
    """Exact 2D hypervolume of an individual front against ``ref``.

    Uses the first two objectives ``(x, y)`` of each individual.  Delegates to
    :func:`metrics.pareto.calculate_2d_hypervolume` (single source of truth);
    only the front-to-points adaptation lives here.
    """
    pts = [(ind.objectives[0], ind.objectives[1]) for ind in front]
    return _hv_points(pts, ref)
