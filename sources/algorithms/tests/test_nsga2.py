"""Unit tests for the NSGA-II core (`algorithms._nsga2`) — hermetic."""

import math
import unittest
from dataclasses import dataclass, field
from typing import List, Tuple

from algorithms._nsga2 import (
    assign_crowding_distance,
    calculate_2d_hypervolume,
    crowded_comparison,
    dominates,
    environmental_selection,
    fast_non_dominated_sort,
)


@dataclass(eq=False)
class Individual:
    objectives: Tuple[float, float] = (0.0, 0.0)
    rank: int = 0
    crowding_distance: float = 0.0


def make(*objectives: Tuple[float, float]) -> List[Individual]:
    return [Individual(o) for o in objectives]


class DominatesTest(unittest.TestCase):
    def test_strict_dominance(self):
        self.assertTrue(dominates(Individual((1.0, 1.0)), Individual((0.5, 0.5))))

    def test_weak_dominance_requires_strict(self):
        # Equal on both -> no domination.
        self.assertFalse(dominates(Individual((1.0, 1.0)), Individual((1.0, 1.0))))
        # >= on one, == on other -> no domination.
        self.assertFalse(dominates(Individual((1.0, 0.5)), Individual((1.0, 0.5))))

    def test_non_comparable(self):
        self.assertFalse(dominates(Individual((1.0, 0.0)), Individual((0.0, 1.0))))
        self.assertFalse(dominates(Individual((0.0, 1.0)), Individual((1.0, 0.0))))


class ConstrainedDominatesTest(unittest.TestCase):
    """Feasibility-first (cluster #1): feasible candidates beat infeasible."""

    @staticmethod
    def _ind(objectives, feasible):
        ind = Individual(objectives)
        ind.feasible = feasible
        return ind

    def test_feasible_beats_infeasible_regardless_of_objectives(self):
        good = self._ind((0.0, 0.0), True)
        bad = self._ind((1.0, 1.0), False)
        self.assertTrue(dominates(good, bad))
        self.assertFalse(dominates(bad, good))

    def test_both_infeasible_falls_back_to_objectives(self):
        a = self._ind((1.0, 1.0), False)
        b = self._ind((0.5, 0.5), False)
        self.assertTrue(dominates(a, b))
        self.assertFalse(dominates(b, a))

    def test_missing_attribute_defaults_feasible(self):
        # Backward compatible: plain individuals behave as before.
        self.assertTrue(dominates(Individual((1.0, 1.0)), Individual((0.5, 0.5))))

    def test_front_sort_separates_feasible(self):
        good = self._ind((0.0, 0.0), True)
        bad1 = self._ind((1.0, 1.0), False)
        bad2 = self._ind((0.9, 0.9), False)
        fronts = fast_non_dominated_sort([good, bad1, bad2])
        self.assertEqual(fronts[0], [good])
        self.assertEqual(fronts[1], [bad1])
        self.assertEqual(fronts[2], [bad2])


class FastNonDominatedSortTest(unittest.TestCase):
    def test_known_fronts(self):
        # A dominates all; B/C/D are mutually non-comparable, all dominated only by A.
        A, B, C, D = make((1.0, 1.0), (0.8, 0.2), (0.2, 0.8), (0.5, 0.5))
        fronts = fast_non_dominated_sort([A, B, C, D])
        self.assertEqual(len(fronts), 2)
        self.assertEqual(fronts[0], [A])
        self.assertCountEqual(fronts[1], [B, C, D])
        self.assertEqual(A.rank, 1)
        self.assertEqual(B.rank, 2)
        self.assertEqual(C.rank, 2)
        self.assertEqual(D.rank, 2)

    def test_empty(self):
        self.assertEqual(fast_non_dominated_sort([]), [])

    def test_all_mutually_nondominated(self):
        a, b = make((1.0, 0.0), (0.0, 1.0))
        fronts = fast_non_dominated_sort([a, b])
        self.assertEqual(len(fronts), 1)
        self.assertEqual(a.rank, 1)
        self.assertEqual(b.rank, 1)


class CrowdingDistanceTest(unittest.TestCase):
    def test_empty(self):
        assign_crowding_distance([])

    def test_singleton_infinite(self):
        ind = Individual((1.0, 1.0))
        assign_crowding_distance([ind])
        self.assertEqual(ind.crowding_distance, float("inf"))

    def test_diagonal_front(self):
        # (0,1), (0.5,0.5), (1,0): interior point accumulates 1.0 on each axis -> 2.0.
        a, mid, c = make((0.0, 1.0), (0.5, 0.5), (1.0, 0.0))
        assign_crowding_distance([a, mid, c])
        self.assertEqual(a.crowding_distance, float("inf"))
        self.assertEqual(c.crowding_distance, float("inf"))
        self.assertAlmostEqual(mid.crowding_distance, 2.0)

    def test_interior_finite(self):
        # (0,0), (0.5,0.5), (1,1): the middle point is interior on BOTH axes,
        # so it stays finite (1.0 on each axis -> 2.0) while extremes go to inf.
        a, mid, c = make((0.0, 0.0), (0.5, 0.5), (1.0, 1.0))
        assign_crowding_distance([a, mid, c])
        self.assertTrue(math.isfinite(mid.crowding_distance))
        self.assertAlmostEqual(mid.crowding_distance, 2.0)
        self.assertEqual(a.crowding_distance, float("inf"))
        self.assertEqual(c.crowding_distance, float("inf"))


class CrowdedComparisonTest(unittest.TestCase):
    def test_lower_rank_wins(self):
        self.assertTrue(crowded_comparison(Individual(rank=1), Individual(rank=2)))
        self.assertFalse(crowded_comparison(Individual(rank=2), Individual(rank=1)))

    def test_equal_rank_higher_crowding_wins(self):
        lo = Individual(rank=1, crowding_distance=0.5)
        hi = Individual(rank=1, crowding_distance=1.5)
        self.assertTrue(crowded_comparison(hi, lo))
        self.assertFalse(crowded_comparison(lo, hi))


class EnvironmentalSelectionTest(unittest.TestCase):
    def test_target_size_respected(self):
        pop = make(
            (1.0, 1.0), (0.8, 0.2), (0.2, 0.8), (0.5, 0.5), (0.4, 0.4), (0.1, 0.1)
        )
        survivors = environmental_selection(pop, target_size=3)
        self.assertEqual(len(survivors), 3)
        # The best (1,1) must always survive.
        self.assertIn(pop[0], survivors)

    def test_keeps_all_when_under_target(self):
        pop = make((1.0, 0.0), (0.0, 1.0))
        survivors = environmental_selection(pop, target_size=5)
        self.assertEqual(len(survivors), 2)


class HypervolumeAdapterTest(unittest.TestCase):
    def test_delegates_to_metrics(self):
        # (0.5,1) and (1,0.5) -> 0.5*1 + 0.5*0.5 = 0.75.
        front = make((1.0, 0.5), (0.5, 1.0))
        self.assertAlmostEqual(calculate_2d_hypervolume(front), 0.75)

    def test_empty(self):
        self.assertEqual(calculate_2d_hypervolume([]), 0.0)


if __name__ == "__main__":
    unittest.main()
