"""Unit tests for metrics (logger, fitness, Pareto indicators) — hermetic."""

import unittest

from metrics.fitness import (
    evasion,
    is_successful_evasion,
    is_valid,
    llm_cost,
    maximize_objectives,
    objectives,
)
from metrics.logger import MetricLogger
from metrics.pareto import calculate_2d_hypervolume, cpse, spread_metric


class HypervolumeTest(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(calculate_2d_hypervolume([]), 0.0)

    def test_single_corner(self):
        # One point at (1,1) dominates the unit square -> HV = 1.
        self.assertAlmostEqual(calculate_2d_hypervolume([(1.0, 1.0)]), 1.0)

    def test_two_point_front(self):
        # (0.5,1) and (1,0.5): 0.5*1 + 0.5*0.5 = 0.75.
        self.assertAlmostEqual(
            calculate_2d_hypervolume([(1.0, 0.5), (0.5, 1.0)]), 0.75
        )

    def test_dominated_point_ignored(self):
        # A dominated point does not change the envelope.
        self.assertAlmostEqual(
            calculate_2d_hypervolume([(1.0, 0.5), (0.5, 1.0), (0.4, 0.4)]), 0.75
        )

    def test_reference_point(self):
        # Points above ref (0.5, 0.5): (1,1) -> width 0.5 * height 0.5 = 0.25.
        self.assertAlmostEqual(
            calculate_2d_hypervolume([(1.0, 1.0)], ref=(0.5, 0.5)), 0.25
        )


class SpreadTest(unittest.TestCase):
    def test_uniform_front_zero(self):
        # Evenly spaced diagonal -> Δ = 0.
        pts = [(0.0, 1.0), (0.5, 0.5), (1.0, 0.0)]
        self.assertAlmostEqual(spread_metric(pts), 0.0, places=9)

    def test_nonuniform_positive(self):
        pts = [(0.0, 1.0), (0.5, 0.9), (1.0, 0.0)]
        self.assertGreater(spread_metric(pts), 0.0)

    def test_small_front_zero(self):
        self.assertEqual(spread_metric([(0.0, 1.0)]), 0.0)
        self.assertEqual(spread_metric([(0.0, 1.0), (1.0, 0.0)]), 0.0)

    def test_identical_points_zero(self):
        self.assertEqual(spread_metric([(0.5, 0.5), (0.5, 0.5), (0.5, 0.5)]), 0.0)


class CPSETest(unittest.TestCase):
    def test_basic(self):
        self.assertAlmostEqual(cpse(10.0, 2), 5.0)

    def test_zero_evasions_none(self):
        self.assertIsNone(cpse(10.0, 0))
        self.assertIsNone(cpse(10.0, None))


class FitnessTest(unittest.TestCase):
    def test_evasion(self):
        self.assertAlmostEqual(evasion(0.4), 0.6)

    def test_llm_cost(self):
        self.assertEqual(llm_cost(100, 50), 150)

    def test_objectives_valid(self):
        self.assertEqual(objectives("PASSED_TEST", 0.4, 100, 50), (0.6, 150))

    def test_objectives_c1_fail(self):
        # BUILD_FAIL cannot evade -> evasion forced to 0.
        obj = objectives("BUILD_FAIL", 0.4, 100, 50)
        self.assertEqual(obj[0], 0.0)
        self.assertEqual(obj[1], 150)

    def test_objectives_undetermined(self):
        self.assertEqual(objectives("UNDETERMINED", 0.0, 10, 10)[0], 0.0)

    def test_is_valid(self):
        self.assertTrue(is_valid("PASSED_TEST"))
        self.assertTrue(is_valid("passed_test"))
        self.assertFalse(is_valid("BUILD_FAIL"))

    def test_successful_evasion(self):
        self.assertTrue(is_successful_evasion("PASSED_TEST", 0.0))
        self.assertFalse(is_successful_evasion("PASSED_TEST", 0.5))
        self.assertFalse(is_successful_evasion("BUILD_FAIL", 0.0))

    def test_maximize_objectives(self):
        # No cost -> y = 1; evasion preserved.
        self.assertEqual(maximize_objectives(0.6, 0, 100), (0.6, 1.0))
        # Full budget -> y = 0.
        self.assertEqual(maximize_objectives(0.6, 100, 100), (0.6, 0.0))
        # Clamped.
        self.assertEqual(maximize_objectives(1.5, -10, 100), (1.0, 1.0))
        # Zero budget -> y = 0 (no division).
        self.assertEqual(maximize_objectives(0.6, 50, 0), (0.6, 0.0))


class LoggerTest(unittest.TestCase):
    def test_counters(self):
        log = MetricLogger(name="t")
        log.add_detector_query()
        log.add_detector_query(2)
        log.add_llm_call(100, 50)
        log.record_c1("PASSED_TEST")
        log.record_c1("BUILD_FAIL")
        log.record_c1("undetermined")
        self.assertEqual(log.detector_queries, 3)
        self.assertEqual(log.llm_calls, 1)
        self.assertEqual(log.llm_tokens, 150)
        self.assertEqual(log.c1_total, 3)
        self.assertEqual(log.passed_test, 1)
        self.assertAlmostEqual(log.behavioral_pass_rate, 1 / 3)

    def test_size_inflation(self):
        log = MetricLogger()
        self.assertIsNone(log.size_inflation)
        log.record_size(100, 120)
        log.record_size(100, 140)
        self.assertAlmostEqual(log.size_inflation, 1.3)

    def test_snapshot_and_write(self):
        import json
        import tempfile
        from pathlib import Path

        log = MetricLogger(name="t")
        log.add_detector_query()
        log.add_llm_call(10, 20)
        log.record_c1("PASSED_TEST")
        with tempfile.TemporaryDirectory() as td:
            run_dir = log.write(Path(td))
            mj = Path(run_dir) / "metrics.json"
            mc = Path(run_dir) / "metrics.csv"
            self.assertTrue(mj.exists())
            self.assertTrue(mc.exists())
            snap = json.loads(mj.read_text(encoding="utf-8"))
            self.assertEqual(snap["llm_tokens"], 30)
            self.assertEqual(snap["detector_queries"], 1)
            self.assertEqual(snap["c1"]["passed_test"], 1)


if __name__ == "__main__":
    unittest.main()
