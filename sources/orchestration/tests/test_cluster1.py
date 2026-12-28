"""Cluster #1 hermetic tests: token attribution, feasibility flag, manifest.

No VM / no models / no network — everything is faked at the runner boundary.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from algorithms.genome import Individual
from metrics import logger as metrics_logger
from orchestration import manifest
from orchestration.run import BUILD_FAIL, PASSED_TEST, RunConfig, SearchRunner
from operators.core.genome import Genome


def _runner(max_llm_tokens: int = 100_000) -> SearchRunner:
    cfg = RunConfig()
    cfg.max_llm_tokens = max_llm_tokens
    return SearchRunner(cfg)


class SetObjectivesTest(unittest.TestCase):
    """Token-aware objective computation (cluster #1)."""

    def test_preserves_llm_tokens(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        ind.llm_tokens = 7000
        runner._set_objectives(ind, BUILD_FAIL, 1.0)
        # BUILD_FAIL -> evasion 0 regardless of rate.
        self.assertEqual(ind.evasion, 0.0)
        self.assertEqual(ind.llm_tokens, 7000)
        x, y = ind.objectives
        self.assertEqual(x, 0.0)
        # max_llm_tokens comes from experiment.json budget (pilot bound 100000).
        max_tokens = runner.config.max_llm_tokens
        self.assertEqual(y, 1.0 - 7000 / max_tokens)

    def test_failed_verdict_zero_evasion(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        runner._set_objectives(ind, BUILD_FAIL, None)
        self.assertEqual(ind.evasion, 0.0)

    def test_passed_rate_maps_to_evasion(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        runner._set_objectives(ind, PASSED_TEST, 0.25)
        self.assertAlmostEqual(ind.evasion, 0.75)


class FinalizeFeasibleTest(unittest.TestCase):
    """Feasibility-first flag for constrained NSGA-II."""

    def test_build_fail_is_infeasible(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        runner._set_objectives(ind, BUILD_FAIL, 1.0)
        ev = runner._finalize(ind, {"verdict": BUILD_FAIL, "detection_rate": None})
        self.assertFalse(ind.feasible)

    def test_passed_is_feasible(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        runner._set_objectives(ind, PASSED_TEST, 0.5)
        ev = runner._finalize(
            ind, {"verdict": PASSED_TEST, "detection_rate": 0.5, "detectors": {}}
        )
        self.assertTrue(ind.feasible)

    def test_budget_exhausted_is_infeasible(self):
        runner = _runner()
        ind = Individual(genome=Genome(edits=()))
        runner._set_objectives(ind, PASSED_TEST, 1.0)
        ev = runner._finalize(
            ind,
            {
                "verdict": PASSED_TEST,
                "detection_rate": None,
                "budget_exhausted": True,
            },
        )
        self.assertFalse(ind.feasible)


class NoteLLMCallTest(unittest.TestCase):
    def test_records_usage_from_last_call(self):
        runner = _runner()
        before = runner.logger.llm_calls
        client = mock.Mock()
        client.last_call = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        runner.note_llm_call(client)
        self.assertEqual(runner.logger.llm_calls, before + 1)

    def test_no_usage_is_noop(self):
        runner = _runner()
        before = runner.logger.llm_calls
        client = mock.Mock()
        client.last_call = {}
        runner.note_llm_call(client)
        self.assertEqual(runner.logger.llm_calls, before)


class ManifestWriteTest(unittest.TestCase):
    def test_metriclogger_persists_manifest_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Redirect RUNS_DIR into tmp via patch (logger resolves lazily).
            with mock.patch.object(metrics_logger, "RUNS_DIR", Path(tmp)):
                lg = metrics_logger.MetricLogger(name="cluster1_test")
                lg.manifest = {"method": "test", "seed": 0}
                out = lg.write()
                self.assertTrue((Path(out) / "metrics.json").exists())
                mf = Path(out) / "manifest.json"
                self.assertTrue(mf.exists())
                self.assertEqual(json.loads(mf.read_text())["method"], "test")

    def test_manifest_json_serializable(self):
        from orchestration.run import RunConfig

        cfg = RunConfig()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(metrics_logger, "RUNS_DIR", Path(tmp)):
                m = manifest.build_manifest(cfg, method="test", sample_path=None)
                # No model/config files may be required for serializability.
                json.dumps(m)
                self.assertIn("created_at", m)
                self.assertEqual(m["method"], "test")


if __name__ == "__main__":
    unittest.main()
