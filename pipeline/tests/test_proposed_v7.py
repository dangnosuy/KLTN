import tempfile
import unittest
from pathlib import Path

from pipeline.ga_only.operators import Gene
from pipeline.proposed_v7.algorithm import ProposedConfig, ProposedIndividual, ProposedRunner


class _Registry:
    def __init__(self):
        self.ops = {}

    def register(self, op):
        self.ops[op.id] = op


class _Pool:
    def __init__(self):
        self.operators = {}
        self.registry = _Registry()
        self.binary = "vast"


class ProposedVer3OperatorSynthesisTests(unittest.TestCase):
    def _runner(self):
        return ProposedRunner(_Pool(), lambda _p: (0.0, {}), None, ProposedConfig(max_llm_calls=4))

    def test_synthesized_operator_registers_when_template_is_valid(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "sample.c"
            source.write_text("int main(void) {\n    int x = 1;\n    return x;\n}\n", encoding="utf-8")
            runner = self._runner()
            spec = {
                "op_id": "wrap_stmt",
                "anchor_kind": "Stmt",
                "description": "wrap statement in a do-while(0)",
                "template": "do { {node} } while (0);",
            }
            new_id = runner._materialize_operator(spec, source.read_text(), source)
            self.assertEqual(new_id, "llm_wrap_stmt")
            self.assertIn("llm_wrap_stmt", runner.pool.operators)

    def test_template_without_node_placeholder_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "sample.c"
            source.write_text("int main(void) {\n    return 0;\n}\n", encoding="utf-8")
            runner = self._runner()
            spec = {
                "op_id": "drop_stmt",
                "anchor_kind": "Stmt",
                "description": "missing placeholder",
                "template": "int _unused = 0;",
            }
            self.assertIsNone(runner._materialize_operator(spec, source.read_text(), source))
            self.assertEqual(runner.pool.operators, {})

    def test_validation_tries_other_anchors_when_first_anchor_is_invalid(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "sample.c"
            source.write_text(
                "static int helper(void) {\n    return 1;\n}\n"
                "int main(void) {\n    return helper();\n}\n",
                encoding="utf-8",
            )
            runner = self._runner()
            spec = {
                "op_id": "prefix_static",
                "anchor_kind": "Function",
                "description": "prefix static",
                "template": "static {node}",
            }
            new_id = runner._materialize_operator(spec, source.read_text(), source)
            self.assertEqual(new_id, "llm_prefix_static")
            self.assertIn("llm_prefix_static", runner.pool.operators)


class _SimplePool:
    def __init__(self):
        self.operators = {"alpha": object(), "beta": object()}
        self.binary = "vast"

    def transform(self, source, genes, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        active = [gene for gene in genes if gene.operator != "noop"]
        destination.write_text(
            source.read_text(encoding="utf-8")
            + "\n/* "
            + ",".join(f"{gene.operator}:{gene.seed}" for gene in active)
            + " */\n",
            encoding="utf-8",
        )
        return [{"operator": gene.operator, "seed": gene.seed} for gene in active]


class ProposedV7BudgetTests(unittest.TestCase):
    def _source(self, root):
        source = root / "sample.c"
        source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
        return source

    @staticmethod
    def _details():
        return {
            "build": "PASSED",
            "detectors": {"ember": {"status": "COMPLETED", "detected": True}},
        }

    def test_no_llm_configuration_accepts_zero_calls(self):
        config = ProposedConfig(max_llm_calls=0, max_llm_tokens=0)
        self.assertEqual(config.max_llm_calls, 0)

    def test_run_until_budget_reaches_evaluation_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sample.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            details = {
                "build": "PASSED",
                "detectors": {
                    "ember": {"status": "COMPLETED", "detected": True},
                    "cape": {"status": "COMPLETED", "detected": True, "score": 5.0},
                },
            }
            config = ProposedConfig(
                population_size=2,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=4,
                max_llm_calls=1,
                enable_coevolution=False,
                enable_repair=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                run_until_budget=True,
                seed=3,
            )
            runner = ProposedRunner(_SimplePool(), lambda _candidate: (0.5, details), None, config)
            result = runner.run(source, root / "output")
            self.assertEqual(result["completed_evaluations"], 4)
            self.assertTrue(result["budget_met"])
            self.assertEqual(result["stop_reason"], "evaluation_budget_reached")
            self.assertEqual(result["protocol_version"], "b20-strict-v1")

    def test_generation_one_does_not_trigger_premature_stagnation_llm(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def generate(_system, _prompt, _temperature):
                calls.append("called")
                return '{"thought":"x","genes":[{"operator":"alpha","seed":1}]}'

            config = ProposedConfig(
                population_size=2,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=6,
                max_llm_calls=2,
                stagnation_patience=1,
                min_generations_before_llm=1,
                min_ea_offspring=1,
                llm_candidate_slots=1,
                max_probe_evaluations=0,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=4,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), generate, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(result["c2_decisions"][0]["action"], "STANDARD_EA")
            self.assertTrue(calls)  # later generations may legitimately use the LLM

    def test_probe_and_llm_candidates_do_not_expand_population(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = ProposedConfig(
                population_size=5,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=10,
                max_llm_calls=0,
                min_ea_offspring=3,
                max_probes_per_generation=1,
                max_probe_evaluations=1,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=5,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), None, config)
            result = runner.run(self._source(root), root / "output")
            ledger = (root / "output" / "evaluations.jsonl").read_text(encoding="utf-8").splitlines()
            generation_one = [line for line in ledger if '"generation": 1' in line]
            self.assertLessEqual(len(generation_one), config.population_size)
            self.assertLessEqual(result["probe_evaluations"], 1)
            ea_total = sum(
                count for origin, count in result["origin_records"].items()
                if origin.startswith("ea")
            )
            self.assertGreaterEqual(ea_total, 3)

    def test_fitness_primary_selection_keeps_highest_fitness(self):
        config = ProposedConfig(population_size=2, tournament_size=2, selection_mode="fitness_primary")
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        high = ProposedIndividual(genes=(Gene("alpha", 1),), fitness=0.9, objectives=(0.9, 0.1))
        compact = ProposedIndividual(genes=(Gene("beta", 2),), fitness=0.5, objectives=(0.5, 1.0))
        middle = ProposedIndividual(genes=(Gene("alpha", 3),), fitness=0.7, objectives=(0.7, 0.8))
        selected = runner._select_population([compact, middle, high])
        self.assertEqual([item.fitness for item in selected], [0.9, 0.7])

    def test_budget_boundary_never_exports_unevaluated_offspring(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = ProposedConfig(
                population_size=2,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=3,
                max_llm_calls=0,
                max_probe_evaluations=0,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=6,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), None, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(result["completed_evaluations"], 3)
            self.assertTrue(all(item["source"] for item in result["pareto_front"]))

    def test_initial_population_stops_cleanly_when_budget_is_undersized(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = ProposedConfig(
                population_size=3,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=1,
                max_llm_calls=0,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=7,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), None, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(result["completed_evaluations"], 1)
            self.assertTrue(all(item["source"] for item in result["pareto_front"]))
            self.assertTrue(result["budget_met"])

    def test_no_llm_run_never_invokes_generator(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def generate(*_args):
                raise AssertionError("LLM must not be called with --no-llm")

            config = ProposedConfig(
                population_size=2,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=4,
                max_llm_calls=0,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=8,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), generate, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(result["llm_calls"], 0)
            self.assertEqual(result["llm_events"], [])
            self.assertFalse(any(origin.startswith("llm_") for origin in result["origin_records"]))

    def test_deduplication_excludes_duplicate_phenotype_when_unique_pool_is_large_enough(self):
        config = ProposedConfig(population_size=2, tournament_size=2, selection_mode="fitness_primary")
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        duplicate_a = ProposedIndividual(
            genes=(Gene("alpha", 1),), fitness=0.4, objectives=(0.4, 0.9),
            evaluation={"source_sha256": "same"},
        )
        duplicate_b = ProposedIndividual(
            genes=(Gene("alpha", 2),), fitness=0.9, objectives=(0.9, 0.8),
            evaluation={"source_sha256": "same"},
        )
        unique = ProposedIndividual(
            genes=(Gene("beta", 3),), fitness=0.7, objectives=(0.7, 0.7),
            evaluation={"source_sha256": "other"},
        )
        selected = runner._select_population([duplicate_a, duplicate_b, unique])
        self.assertEqual(len(selected), 2)
        self.assertEqual(sorted(item.fitness for item in selected), [0.7, 0.9])

    def test_probe_evaluation_count_matches_emitted_probe_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = ProposedConfig(
                population_size=4,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=5,
                max_llm_calls=0,
                max_probe_evaluations=2,
                max_probes_per_generation=1,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=9,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), None, config)
            result = runner.run(self._source(root), root / "output")
            rows = [
                __import__("json").loads(line)
                for line in (root / "output" / "evaluations.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            emitted = sum(1 for row in rows if row["origin"] == "c2_probe")
            self.assertEqual(result["probe_evaluations"], emitted)

    def test_ea_offspring_are_evaluated_before_llm_and_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def generate(_system, _prompt, _temperature):
                return '{"thought":"x","genes":[{"operator":"alpha","seed":11}]}'

            config = ProposedConfig(
                population_size=5,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=10,
                max_llm_calls=1,
                min_ea_offspring=3,
                llm_candidate_slots=1,
                max_probes_per_generation=1,
                max_probe_evaluations=1,
                max_non_ea_evaluations=5,
                max_llm_candidate_evaluations=1,
                min_generations_before_llm=0,
                llm_on_stagnation_only=False,
                enable_coevolution=True,
                enable_seed_reroll=False,
                max_initial_llm_seeds=0,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=11,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), generate, config)
            runner.run(self._source(root), root / "output")
            rows = [
                __import__("json").loads(line)
                for line in (root / "output" / "evaluations.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            gen_one = [row for row in rows if row["generation"] == 1]
            self.assertEqual(len(gen_one), 5)
            self.assertTrue(all(row["origin"].startswith("ea") for row in gen_one[:4]))
            self.assertEqual(gen_one[-1]["origin"], "llm_semantic_crossover")

    def test_non_ea_evaluation_budget_caps_llm_and_probe(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def generate(_system, _prompt, _temperature):
                return '{"thought":"x","genes":[{"operator":"alpha","seed":12}]}'

            config = ProposedConfig(
                population_size=5,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=12,
                max_llm_calls=3,
                min_ea_offspring=3,
                llm_candidate_slots=1,
                max_probes_per_generation=1,
                max_probe_evaluations=2,
                max_non_ea_evaluations=1,
                max_llm_candidate_evaluations=1,
                min_generations_before_llm=0,
                llm_on_stagnation_only=False,
                enable_coevolution=True,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=12,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.5, self._details()), generate, config)
            result = runner.run(self._source(root), root / "output")
            self.assertLessEqual(result["non_ea_evaluations"], 1)
            self.assertLessEqual(result["llm_candidate_evaluations"], 1)
            self.assertEqual(result["completed_evaluations"], 12)

    def test_elite_multiplicity_allows_two_copies_but_not_all_duplicates(self):
        config = ProposedConfig(population_size=3, tournament_size=2, elite_max_copies=2)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        elite_a = ProposedIndividual(
            genes=(Gene("alpha", 1),), fitness=0.9, objectives=(0.9, 0.8),
            evaluation={"source_sha256": "elite"},
        )
        elite_b = ProposedIndividual(
            genes=(Gene("alpha", 2),), fitness=0.9, objectives=(0.9, 0.7),
            evaluation={"source_sha256": "elite"},
        )
        unique = ProposedIndividual(
            genes=(Gene("beta", 3),), fitness=0.7, objectives=(0.7, 0.7),
            evaluation={"source_sha256": "other"},
        )
        selected = runner._select_population([elite_a, elite_b, unique])
        self.assertEqual(sum(1 for item in selected if item.evaluation["source_sha256"] == "elite"), 2)
        self.assertEqual(sum(1 for item in selected if item.evaluation["source_sha256"] == "other"), 1)

    def test_llm_utility_gate_stops_after_non_improving_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def generate(_system, _prompt, _temperature):
                calls.append("called")
                return '{"thought":"x","genes":[{"operator":"alpha","seed":99}]}'

            def evaluate(_candidate):
                return 0.5, self._details()

            config = ProposedConfig(
                population_size=4,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=12,
                max_llm_calls=4,
                min_ea_offspring=2,
                llm_candidate_slots=1,
                max_probes_per_generation=0,
                max_probe_evaluations=0,
                max_non_ea_evaluations=4,
                max_llm_candidate_evaluations=4,
                llm_max_non_improving=1,
                min_generations_before_llm=0,
                llm_on_stagnation_only=False,
                enable_coevolution=True,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=13,
            )
            runner = ProposedRunner(_SimplePool(), evaluate, generate, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(result["llm_calls"], 1)
            self.assertGreaterEqual(result["llm_non_improving"], 1)

    def test_infra_failure_retry_does_not_count_as_extra_evaluation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            calls = []

            def evaluate(_candidate):
                calls.append("called")
                if len(calls) == 1:
                    return 0.0, {"build": "UNDETERMINED", "error": "hybrid_analysis: connection failed"}
                return 0.5, self._details()

            config = ProposedConfig(
                population_size=1,
                generations=1,
                chromosome_length=1,
                tournament_size=1,
                max_evaluations=1,
                max_llm_calls=0,
                max_infra_retries=1,
                enable_coevolution=False,
                enable_operator_synthesis=False,
                enable_operator_refine=False,
                enable_repair=False,
                run_until_budget=True,
                seed=14,
            )
            runner = ProposedRunner(_SimplePool(), evaluate, None, config)
            result = runner.run(self._source(root), root / "output")
            self.assertEqual(len(calls), 2)
            self.assertEqual(result["completed_evaluations"], 1)
            rows = [
                __import__("json").loads(line)
                for line in (root / "output" / "evaluations.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(rows[0]["evaluation"]["evaluator_attempts"], 2)

    def test_c2_rng_is_separate_from_ea_rng(self):
        config = ProposedConfig(seed=42)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        self.assertIsNot(runner.random, runner.c2_random)
        self.assertNotEqual(runner.random.getstate(), runner.c2_random.getstate())

    def test_v5_forced_novelty_rejects_duplicate_gene_key(self):
        config = ProposedConfig(seed=21, max_gene_novelty_retries=3)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        original = ProposedIndividual(genes=(Gene("alpha", 5),), origin="ea")
        forbidden = {runner._gene_key(original)}
        novel = runner._force_gene_novelty(original, forbidden)
        self.assertNotEqual(runner._gene_key(novel), runner._gene_key(original))
        self.assertGreaterEqual(runner._duplicate_gene_rejections, 1)
        self.assertGreaterEqual(runner._novelty_rerolls, 1)

    def test_v5_elite_copy_cap_is_not_violated_by_backfill(self):
        config = ProposedConfig(population_size=5, tournament_size=2, elite_max_copies=2)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        elites = [
            ProposedIndividual(
                genes=(Gene("alpha", i),), fitness=0.9, objectives=(0.9, 0.5),
                evaluation={"source_sha256": "elite"},
            )
            for i in range(6)
        ]
        selected = runner._select_population(elites)
        self.assertLessEqual(len(selected), config.elite_max_copies)
        self.assertTrue(all(item.evaluation["source_sha256"] == "elite" for item in selected))

    def test_v5_infrastructure_failure_is_not_cached(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._source(root)
            calls = []

            def evaluate(_candidate):
                calls.append(len(calls) + 1)
                if len(calls) == 1:
                    return 0.0, {"build": "UNDETERMINED", "error": "hybrid_analysis: timed out"}
                return 0.5, self._details()

            config = ProposedConfig(
                population_size=1, chromosome_length=1, tournament_size=1,
                max_evaluations=5, max_llm_calls=0, max_infra_retries=0,
                enable_coevolution=False, enable_operator_synthesis=False,
                enable_operator_refine=False, enable_repair=False, seed=22,
            )
            runner = ProposedRunner(_SimplePool(), evaluate, None, config)
            individual = ProposedIndividual(genes=(Gene("alpha", 1),))
            candidate = root / "out" / "cand.c"
            runner._evaluate_individual(individual, source, candidate)
            self.assertEqual(runner._source_cache, {})
            runner._evaluate_individual(individual, source, candidate)
            self.assertEqual(len(calls), 2)
            self.assertEqual(runner.evaluations, 2)

    def test_v5_evaluator_rejects_nonfinite_fitness(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._source(root)
            config = ProposedConfig(
                population_size=1, chromosome_length=1, tournament_size=1,
                max_evaluations=5, max_llm_calls=0,
                enable_coevolution=False, enable_operator_synthesis=False,
                enable_operator_refine=False, enable_repair=False, seed=23,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (float("nan"), self._details()), None, config)
            individual = ProposedIndividual(genes=(Gene("alpha", 1),))
            with self.assertRaises(ValueError):
                runner._evaluate_individual(individual, source, root / "out" / "cand.c")

    def test_v5_probe_waits_for_qualified_stagnation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            config = ProposedConfig(
                population_size=4, generations=1, chromosome_length=1,
                tournament_size=2, max_evaluations=16, max_llm_calls=0,
                min_ea_offspring=2, max_probes_per_generation=1,
                max_probe_evaluations=2, max_non_ea_evaluations=5,
                stagnation_patience=2, probe_on_stagnation_only=True,
                enable_coevolution=False, enable_operator_synthesis=False,
                enable_operator_refine=False, enable_repair=False,
                run_until_budget=True, seed=24,
            )
            pool = _SimplePool()
            for index in range(12):
                pool.operators[f"op{index}"] = object()
            runner = ProposedRunner(pool, lambda _p: (0.5, self._details()), None, config)
            result = runner.run(self._source(root), root / "output")
            rows = [
                __import__("json").loads(line)
                for line in (root / "output" / "evaluations.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            gen1_origins = {row["origin"] for row in rows if row["generation"] == 1}
            self.assertNotIn("c2_probe", gen1_origins)
            self.assertGreaterEqual(result["probe_evaluations"], 1)

    def test_v6_default_selection_is_nsga2(self):
        config = ProposedConfig()
        self.assertEqual(config.selection_mode, "nsga2")

    def test_v6_exploration_mode_cycles_recipe_semantic_eoh(self):
        config = ProposedConfig(
            exploration_mode_order=("recipe", "semantic_c", "operator_eoh"),
            enable_coevolution=True,
            enable_semantic_synthesis=True,
            enable_operator_synthesis=True,
            max_synthesized_ops=2,
        )
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        self.assertEqual(
            [runner._next_exploration_mode() for _ in range(3)],
            ["recipe", "semantic_c", "operator_eoh"],
        )

    def test_v6_semantic_c_mode_forces_full_code_branch(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._source(root)
            prompts = []

            def generate(_system, prompt, _temperature):
                prompts.append(prompt)
                return "```c\n#include <stdio.h>\nint main(void){return 0;}\n```"

            config = ProposedConfig(
                population_size=2, chromosome_length=1, tournament_size=2,
                max_llm_calls=2, prefer_gene_recipes=True,
                enable_coevolution=False, enable_operator_synthesis=False,
                enable_operator_refine=False, enable_repair=False, seed=31,
            )
            runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), generate, config)
            p1 = ProposedIndividual(genes=(Gene("alpha", 1),), thought="parent", origin="ea")
            p2 = ProposedIndividual(genes=(Gene("beta", 2),), thought="parent", origin="ea")
            child = runner._semantic_crossover(p1, p2, source.read_text(), source, mode="semantic_c")
            self.assertIsNotNone(child)
            self.assertTrue(any("Semantic Crossover" in prompt for prompt in prompts))
            self.assertIsNotNone(child.custom_code)

    def test_v6_token_budget_gate_stops_llm(self):
        class FakeClient:
            model = "fake"
            total_tokens_used = 120

            def generate(self, _system, _prompt, _temperature):
                return "{}"

        client = FakeClient()
        config = ProposedConfig(max_llm_calls=3, max_llm_tokens=100)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), client.generate, config)
        self.assertTrue(runner._llm_budget_exhausted())

    def test_v7_reseed_llm_candidate_keeps_operators_changes_seeds(self):
        config = ProposedConfig(seed=41, llm_operator_only=True)
        runner = ProposedRunner(_SimplePool(), lambda _p: (0.0, {}), None, config)
        original = ProposedIndividual(
            genes=(Gene("alpha", 123), Gene("noop", 0), Gene("beta", 456)),
            thought="llm recipe",
            origin="llm_stagnation_genes",
        )
        reseeded = runner._reseed_llm_candidate(original)
        self.assertEqual([g.operator for g in reseeded.genes], ["alpha", "noop", "beta"])
        self.assertNotEqual(reseeded.genes[0].seed, 123)
        self.assertNotEqual(reseeded.genes[2].seed, 456)
        self.assertEqual(reseeded.genes[1].seed, 0)
        self.assertIn("EA-seed", reseeded.thought)

    def test_v7_reflexion_prompt_includes_catalog_and_proposal_memory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = self._source(root)
            captured = []

            def generate(_system, prompt, _temperature):
                captured.append(prompt)
                return '{"thought":"combine","genes":[{"operator":"alpha","seed":0}]}'

            config = ProposedConfig(
                population_size=2, chromosome_length=1, tournament_size=2,
                max_llm_calls=2, enable_coevolution=False,
                enable_operator_synthesis=False, enable_operator_refine=False,
                enable_repair=False, seed=42,
            )
            pool = _SimplePool()
            pool.operators["gamma"] = object()
            runner = ProposedRunner(pool, lambda _p: (0.0, {}), generate, config)
            parent = ProposedIndividual(
                genes=(Gene("alpha", 1),), fitness=0.5, objectives=(0.5, 0.8),
                origin="ea", evaluation={"build": "PASSED", "source_sha256": "sha-alpha"},
            )
            runner._llm_proposals = [{"origin": "llm_stagnation_genes", "fitness": 0.4, "fitness_delta": -0.1}]
            runner._call_c2_reflexion(
                source.read_text(), "STAGNATION", [parent], [],
                source_path=source, candidate_pool=[parent],
            )
            self.assertTrue(captured)
            self.assertIn("Operator Catalog", captured[0])
            self.assertIn("Recent LLM Proposals", captured[0])
            self.assertIn("Seeds will be assigned by the evolutionary search", captured[0])


if __name__ == "__main__":
    unittest.main()
