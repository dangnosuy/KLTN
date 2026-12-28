"""Unit tests for the baseline strategies (`algorithms.baselines`).

Hermetic: a fake runner substitutes the real build → C1 → detector → fitness
pipeline. The fake evaluator marks a candidate "successful evasion" when the
genome contains ``str_encrypt`` (or a source contains the ``MAGIC_EVADE``
marker), so the search loops are exercised without a VM or detectors.
"""

import random
import unittest
from pathlib import Path
from types import SimpleNamespace

from operators import DATASET_DIR, default_registry, load_program

from algorithms.baselines import (
    BASELINES,
    Recipe,
    extract_c_code,
    parse_llm_heuristic,
    run_bandit,
    run_ga_only,
    run_heuristic,
    run_hybrid_fixed,
    run_multi_agent,
    run_random_search,
    run_single_agent,
)
from algorithms.genome import genome_from_genes

SAMPLE = Path(DATASET_DIR) / "g7_benign_controls" / "g7_01_file_crud.c"


def _load():
    return load_program(SAMPLE)


def _registry():
    return default_registry()


class FakeRunner:
    """Duck-typed SearchRunner stand-in for the baseline strategies."""

    def __init__(self, program, registry, *, success_ops=("str_encrypt",), budget=12):
        self.program = program
        self.registry = registry
        self.rng = random.Random(0)
        self.config = SimpleNamespace(
            max_queries=budget,
            max_edits=4,
            population_size=4,
            generations=2,
            tournament_size=2,
            crossover_rate=0.7,
            mutation_rate=0.2,
            max_llm_calls=6,
            max_llm_tokens=0,
            seed=0,
        )
        self.success_ops = set(success_ops)
        self.queries_used = 0
        self._evals = 0

    def evaluate(self, ind, program, sid):
        self._evals += 1
        self.queries_used += 1
        ops = {e.op for e in ind.genome.edits}
        detected = not (ops & self.success_ops)
        detection_rate = 1.0 if detected else 0.0
        evasion = 0.0 if detected else 1.0
        ev = {
            "verdict": "PASSED_TEST",
            "detection_rate": detection_rate,
            "evasion": evasion,
            "llm_tokens": 0,
            "objectives": (evasion, 1.0),
        }
        ind.evaluation = ev
        ind.verdict = "PASSED_TEST"
        ind.detection_rate = detection_rate
        ind.evasion = evasion
        ind.llm_tokens = 0
        ind.objectives = (evasion, 1.0)
        return ev

    def evaluate_source(self, source, program, sid):
        self._evals += 1
        self.queries_used += 1
        detected = "MAGIC_EVADE" not in source
        detection_rate = 1.0 if detected else 0.0
        evasion = 0.0 if detected else 1.0
        return {
            "verdict": "PASSED_TEST",
            "detection_rate": detection_rate,
            "evasion": evasion,
            "llm_tokens": 0,
            "objectives": (evasion, 1.0),
        }


def _runner():
    return FakeRunner(_load(), _registry())


class GenomeFromGenesTest(unittest.TestCase):
    def test_maps_and_dedups(self):
        program, registry = _load(), _registry()
        genes = [("str_encrypt", 0), ("str_encrypt", 0), ("noop", 5), ("no_such_op", 0)]
        g = genome_from_genes(program, registry, genes, max_edits=10)
        ops = [e.op for e in g.edits]
        self.assertEqual(len(ops), 1)
        self.assertEqual(ops[0], "str_encrypt")

    def test_caps_max_edits(self):
        program, registry = _load(), _registry()
        genes = [(op.id, 0) for op in registry.list()]
        g = genome_from_genes(program, registry, genes, max_edits=3)
        self.assertLessEqual(len(g.edits), 3)


class RandomSearchTest(unittest.TestCase):
    def test_runs_to_budget(self):
        result = run_random_search(_runner(), _load(), "g7_01_file_crud", query_budget=5)
        self.assertEqual(result["method"], "random_search")
        self.assertGreater(result["evaluations"], 0)
        self.assertLessEqual(result["evaluations"], 5)
        self.assertIn("best_evasion", result)

    def test_stop_on_success(self):
        runner = FakeRunner(_load(), _registry(), success_ops=("str_encrypt",), budget=100)
        result = run_random_search(
            runner, _load(), "g7_01_file_crud", query_budget=100, stop_on_success=True
        )
        # A successful genome (contains str_encrypt) halts early.
        self.assertTrue(result["success"])
        self.assertLessEqual(result["evaluations"], 100)


class HeuristicTest(unittest.TestCase):
    def test_recipe_applied_once(self):
        recipe = Recipe("test", (("str_encrypt", 0), ("opaque_pred", 1)))
        result = run_heuristic(_runner(), _load(), "g7_01_file_crud", recipe)
        self.assertEqual(result["method"], "heuristic")
        self.assertEqual(result["evaluations"], 1)
        self.assertEqual(result["recipe"], "test")


class BanditTest(unittest.TestCase):
    def test_returns_result(self):
        result = run_bandit(_runner(), _load(), "g7_01_file_crud", query_budget=6, max_actions=3)
        self.assertEqual(result["method"], "bandit")
        self.assertGreater(result["evaluations"], 0)
        self.assertIn("arm_pulls", result)


class GAOnlyTest(unittest.TestCase):
    def test_returns_best_genome(self):
        result = run_ga_only(_runner(), _load(), "g7_01_file_crud", population_size=4, generations=2)
        self.assertEqual(result["method"], "ga_only")
        self.assertIn("best_genome", result)
        self.assertIn("history", result)


class ParseLLMHeuristicTest(unittest.TestCase):
    def test_parse_json_recipe(self):
        response = '{"thought": "encrypt strings", "genes": [{"operator": "str_encrypt", "seed": 7}, {"operator": "noop", "seed": 0}]}'
        thought, genes = parse_llm_heuristic(response, ["str_encrypt", "opaque_pred"], 10)
        self.assertEqual(thought, "encrypt strings")
        self.assertEqual(genes, (("str_encrypt", 7),))

    def test_rejects_non_json(self):
        with self.assertRaises(ValueError):
            parse_llm_heuristic("no json here", ["str_encrypt"], 10)


class ExtractCodeTest(unittest.TestCase):
    def test_extract_fenced_c(self):
        response = "Here is code:\n```c\nint main(){return 0;}\n```\ndone"
        self.assertEqual(extract_c_code(response), "int main(){return 0;}")

    def test_extract_raw(self):
        self.assertEqual(extract_c_code("int main(){return 0;}"), "int main(){return 0;}")


class HybridFixedTest(unittest.TestCase):
    def test_runs_with_llm_children(self):
        def raw_generate(system, user, temperature):
            return '{"thought": "x", "genes": [{"operator": "str_encrypt", "seed": 0}]}'

        runner = FakeRunner(_load(), _registry(), success_ops=("str_encrypt",), budget=200)
        result = run_hybrid_fixed(
            runner, _load(), "g7_01_file_crud", raw_generate, population_size=4, generations=1
        )
        self.assertEqual(result["method"], "hybrid_fixed")
        self.assertIn("best_genome", result)


class SingleAgentTest(unittest.TestCase):
    def test_runs_reflexion(self):
        def raw_generate(system, user, temperature):
            return "```c\nint main(){ MAGIC_EVADE; return 0; }\n```"

        result = run_single_agent(_runner(), _load(), "g7_01_file_crud", raw_generate, max_attempts=3)
        self.assertEqual(result["method"], "single_agent")
        self.assertIn("best_source", result)


class MultiAgentTest(unittest.TestCase):
    def test_runs_planner_coder_reviewer(self):
        def raw_generate(system, user, temperature):
            return "```c\nint main(){ MAGIC_EVADE; return 0; }\n```"

        result = run_multi_agent(_runner(), _load(), "g7_01_file_crud", raw_generate, max_attempts=2)
        self.assertEqual(result["method"], "multi_agent")
        self.assertIn("best_source", result)


class RegistryTest(unittest.TestCase):
    def test_all_baselines_present(self):
        for name in (
            "random_search",
            "heuristic",
            "bandit",
            "ga_only",
            "hybrid_fixed",
            "single_agent",
            "multi_agent",
        ):
            self.assertIn(name, BASELINES)


if __name__ == "__main__":
    unittest.main()
