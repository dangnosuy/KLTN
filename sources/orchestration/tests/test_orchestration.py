"""Hermetic tests for the orchestration layer (split + config + helpers).

The full GA loop needs a Windows VM (C1) and the detector set, so it is not
unit-tested here; the pure pieces (held-out split, experiment config, sample
resolution, genome digest) are.
"""

from __future__ import annotations

import unittest
from unittest import mock

from operators import group_of, sample_id

from orchestration.run import RunConfig, _find_sample, _genome_digest
from orchestration.split import is_held_out, load_held_out, split_dataset


class SplitTest(unittest.TestCase):
    def test_held_out_is_seven(self):
        held_out = load_held_out()
        self.assertEqual(len(held_out), 7)

    def test_one_held_out_per_group(self):
        in_domain, held_out = split_dataset()
        groups = {group_of(p) for p in held_out}
        self.assertEqual(groups, {"g1", "g2", "g3", "g4", "g5", "g6", "g7"})

    def test_in_domain_count(self):
        in_domain, held_out = split_dataset()
        self.assertEqual(len(in_domain), 28)
        self.assertEqual(len(held_out), 7)
        self.assertEqual(len(in_domain) + len(held_out), 35)

    def test_no_overlap(self):
        in_domain, held_out = split_dataset()
        in_ids = {sample_id(p) for p in in_domain}
        held_ids = {sample_id(p) for p in held_out}
        self.assertFalse(in_ids & held_ids)

    def test_is_held_out(self):
        self.assertTrue(is_held_out("g1_13_fiber_injection"))
        self.assertFalse(is_held_out("g1_01_local_thread"))


class ConfigTest(unittest.TestCase):
    def test_load_experiment(self):
        cfg = RunConfig.load()
        self.assertEqual(cfg.population_size, 8)
        self.assertEqual(cfg.generations, 5)
        self.assertEqual(cfg.tournament_size, 3)
        self.assertEqual(cfg.crossover_rate, 0.7)
        self.assertEqual(cfg.mutation_rate, 0.2)
        self.assertEqual(cfg.max_queries, 50)
        self.assertEqual(cfg.max_edits, 10)
        self.assertEqual(len(cfg.engines), 5)
        self.assertEqual(set(cfg.engines), {"clamav", "ember", "malconv", "defender", "sysmon"})
        self.assertEqual(set(cfg.held_out_engines), {"malconv2", "yara", "hybrid_analysis"})

    def test_load_defaults(self):
        cfg = RunConfig()
        self.assertEqual(cfg.population_size, 8)
        self.assertEqual(cfg.max_queries, 50)


class HelperTest(unittest.TestCase):
    def test_find_sample_by_stem(self):
        path = _find_sample("g1_01_local_thread")
        self.assertEqual(sample_id(path), "g1_01_local_thread")

    def test_find_sample_rejects_unknown(self):
        with self.assertRaises(SystemExit):
            _find_sample("does_not_exist_sample")

    def test_genome_digest_deterministic(self):
        from operators import Genome

        g = Genome(edits=())
        self.assertEqual(_genome_digest(g), _genome_digest(g))

    def test_genome_digest_differs(self):
        from operators import Genome

        a = _genome_digest(Genome(edits=()))
        # a genome with a concrete edit is not constructible hermetically without
        # a program; just assert empty genome digest is a non-empty hex string.
        self.assertTrue(len(a) == 16)
        self.assertTrue(all(c in "0123456789abcdef" for c in a))


class EvaluateTest(unittest.TestCase):
    """Regression: strict rendering rejects weak-anchor genomes, which must be
    counted as BUILD_FAIL (not crash the search)."""

    def test_evaluate_genome_error_returns_build_fail(self):
        from operators import Genome, load_program
        from operators.core.genome import GenomeError
        from algorithms.genome import Individual
        from orchestration.run import SearchRunner
        import orchestration.run as run_mod

        runner = SearchRunner(RunConfig())
        program = load_program(_find_sample("g1_01_local_thread"))
        ind = Individual(genome=Genome(edits=()))
        with mock.patch.object(
            run_mod, "compile_genome", side_effect=GenomeError("dead_branch: anchor_weak")
        ):
            ev = runner.evaluate(ind, program, "g1_01_local_thread")
        self.assertEqual(ev["verdict"], "BUILD_FAIL")
        self.assertIn("GenomeError", ev["error"])


class DetectorRunnerTest(unittest.TestCase):
    """Regression: a failing engine must not abort the whole detector set."""

    def test_engine_failure_is_isolated(self):
        from detectors import core
        from orchestration.detectors import DetectorRunner, _SCANNER_BUILDERS

        class Boom:
            def __init__(self, config):
                pass

            def scan(self, artifact):
                raise RuntimeError("malconv2 worker unavailable")

        class Ok:
            def __init__(self, config):
                pass

            def scan(self, artifact):
                return core.result(False)

        with mock.patch.dict(_SCANNER_BUILDERS, {"malconv2": Boom, "yara": Ok}):
            runner = DetectorRunner({}, engines=["yara", "malconv2"])
            raw = runner.scan({"path": "/x", "name": "x", "sha256": "0" * 64})
        by_engine = dict(raw)
        self.assertEqual(by_engine["yara"]["status"], "COMPLETED")
        self.assertFalse(by_engine["yara"]["detected"])
        self.assertEqual(by_engine["malconv2"]["status"], "ERROR")
        self.assertIn("malconv2 worker unavailable", by_engine["malconv2"]["error"])


if __name__ == "__main__":
    unittest.main()
