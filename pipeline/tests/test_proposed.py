import json
import tempfile
import unittest
from pathlib import Path

from pipeline.ga_only.operators import Gene
from pipeline.proposed.algorithm import (
    ProposedConfig,
    ProposedIndividual,
    ProposedRunner,
    assign_crowding_distance,
    calculate_2d_hypervolume,
    crowded_comparison,
    dominates,
    environmental_selection,
    fast_non_dominated_sort,
    parse_llm_genes,
)


class FakePool:
    operators = {"flatten": object(), "split": object(), "encode_arithmetic": object()}

    def transform(self, source, genes, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        active = [g for g in genes if g.operator != "noop"]
        destination.write_text(source.read_text(encoding="utf-8") + "\n// " + ",".join(g.operator for g in active), encoding="utf-8")
        return [{"operator": g.operator, "seed": g.seed} for g in active]


class ProposedAlgorithmTests(unittest.TestCase):
    def test_pareto_dominance(self):
        # Higher is better for both objectives
        ind_a = ProposedIndividual(genes=(), objectives=(0.9, 0.8))
        ind_b = ProposedIndividual(genes=(), objectives=(0.8, 0.7))
        ind_c = ProposedIndividual(genes=(), objectives=(0.7, 0.95))

        self.assertTrue(dominates(ind_a, ind_b))
        self.assertFalse(dominates(ind_b, ind_a))
        self.assertFalse(dominates(ind_a, ind_c))
        self.assertFalse(dominates(ind_c, ind_a))

    def test_fast_non_dominated_sort(self):
        ind1 = ProposedIndividual(genes=(), objectives=(0.9, 0.8))  # Front 1
        ind2 = ProposedIndividual(genes=(), objectives=(0.7, 0.95)) # Front 1
        ind3 = ProposedIndividual(genes=(), objectives=(0.8, 0.7))  # Front 2 (dominated by ind1)
        ind4 = ProposedIndividual(genes=(), objectives=(0.5, 0.5))  # Front 3

        pop = [ind1, ind2, ind3, ind4]
        fronts = fast_non_dominated_sort(pop)

        self.assertEqual(len(fronts), 3)
        self.assertEqual(set(fronts[0]), {ind1, ind2})
        self.assertEqual(fronts[1], [ind3])
        self.assertEqual(fronts[2], [ind4])
        self.assertEqual(ind1.rank, 1)
        self.assertEqual(ind3.rank, 2)
        self.assertEqual(ind4.rank, 3)

    def test_crowding_distance_and_comparison(self):
        ind1 = ProposedIndividual(genes=(), objectives=(0.1, 0.9), rank=1)
        ind2 = ProposedIndividual(genes=(), objectives=(0.5, 0.5), rank=1)
        ind3 = ProposedIndividual(genes=(), objectives=(0.9, 0.1), rank=1)

        front = [ind1, ind2, ind3]
        assign_crowding_distance(front)

        # Extreme solutions must receive infinite crowding distance
        self.assertEqual(ind1.crowding_distance, float("inf"))
        self.assertEqual(ind3.crowding_distance, float("inf"))
        self.assertTrue(math_finite := (0 < ind2.crowding_distance < float("inf")))

        # Boundary point preferred over interior point of same rank
        self.assertTrue(crowded_comparison(ind1, ind2))

    def test_environmental_selection(self):
        ind1 = ProposedIndividual(genes=(), objectives=(0.9, 0.8))  # Front 1
        ind2 = ProposedIndividual(genes=(), objectives=(0.7, 0.95)) # Front 1
        ind3 = ProposedIndividual(genes=(), objectives=(0.8, 0.7))  # Front 2
        ind4 = ProposedIndividual(genes=(), objectives=(0.2, 0.2))  # Front 3

        pop = [ind1, ind2, ind3, ind4]
        survivors = environmental_selection(pop, target_size=2)
        self.assertEqual(set(survivors), {ind1, ind2})

    def test_hypervolume_calculation(self):
        # Front with single point (0.8, 0.5) against (0,0) -> 0.8 * 0.5 = 0.4
        ind1 = ProposedIndividual(genes=(), objectives=(0.8, 0.5))
        self.assertAlmostEqual(calculate_2d_hypervolume([ind1]), 0.4)

        # Two non-dominated points: (0.4, 0.8) and (0.8, 0.4)
        # HV = 0.4 * 0.8 + (0.8 - 0.4) * 0.4 = 0.32 + 0.16 = 0.48
        ind2 = ProposedIndividual(genes=(), objectives=(0.4, 0.8))
        ind3 = ProposedIndividual(genes=(), objectives=(0.8, 0.4))
        self.assertAlmostEqual(calculate_2d_hypervolume([ind2, ind3]), 0.48)

    def test_parse_llm_genes(self):
        raw = '{"thought": "Disrupt CFG", "genes": [{"operator": "flatten", "seed": 100}, {"operator": "split", "seed": 200}]}'
        thought, genes = parse_llm_genes(raw, {"flatten", "split"}, chromosome_length=3)
        self.assertEqual(thought, "Disrupt CFG")
        self.assertEqual(len(genes), 3)
        self.assertEqual(genes[0].operator, "flatten")
        self.assertEqual(genes[1].operator, "split")
        self.assertEqual(genes[2].operator, "noop")

        # Robustness test: raw string gene list and dict without seed
        raw_robust = '{"thought": "Try operators", "genes": ["flatten", {"operator": "split"}]}'
        thought_r, genes_r = parse_llm_genes(raw_robust, {"flatten", "split"}, chromosome_length=2)
        self.assertEqual(thought_r, "Try operators")
        self.assertEqual(genes_r[0].operator, "flatten")
        self.assertEqual(genes_r[1].operator, "split")

    def test_proposed_runner_end_to_end_with_c2_stagnation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            output = root / "output"

            llm_called = 0
            def fake_generate(system, prompt, temp):
                nonlocal llm_called
                llm_called += 1
                return '{"thought": "Escape stagnation", "genes": [{"operator": "flatten", "seed": 1234}]}'

            # Evaluator returns constant fitness, causing deliberate stagnation
            def evaluate(path):
                return 0.55, {"build": "PASSED", "detectors": {"ember": {"status": "COMPLETED", "score": 0.45}}}

            config = ProposedConfig(
                population_size=4,
                generations=3,
                chromosome_length=2,
                stagnation_patience=1,  # Trigger quickly
                max_llm_calls=2,
                max_evaluations=20,
                seed=42,
            )

            runner = ProposedRunner(FakePool(), evaluate, fake_generate, config)
            result = runner.run(source, output)

            self.assertTrue(result["best_fitness"] > 0)
            self.assertTrue((output / "best.c").is_file())
            self.assertTrue((output / "result.json").is_file())
            self.assertTrue((output / "c2_decisions.jsonl").is_file())
            self.assertTrue((output / "evaluations.jsonl").is_file())

            # Verify C2 logged stagnation and triggered LLM
            c2_logs = [json.loads(line) for line in (output / "c2_decisions.jsonl").read_text().splitlines()]
            triggers = [log for log in c2_logs if "TRIGGER_LLM_STAGNATION" in log["action"]]
            self.assertTrue(len(triggers) >= 1)
            self.assertTrue(llm_called >= 1)
            self.assertTrue(result["llm_calls"] >= 1)

    def test_proposed_runner_custom_code_synthesis(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            output = root / "output"

            # LLM returns C code block instead of JSON genes
            def fake_generate(system, prompt, temp):
                return "Here is evasive code:\n```c\nint main(void) { /* evasive rewrite */ return 0; }\n```"

            def evaluate(path):
                content = Path(path).read_text(encoding="utf-8")
                if "/* evasive rewrite */" in content:
                    return 0.85, {"build": "PASSED", "detectors": {"ember": {"status": "COMPLETED", "score": 0.15}}}
                return 0.50, {"build": "PASSED", "detectors": {"ember": {"status": "COMPLETED", "score": 0.50}}}

            config = ProposedConfig(
                population_size=4,
                generations=2,
                chromosome_length=2,
                stagnation_patience=1,
                max_llm_calls=2,
                seed=42,
            )

            runner = ProposedRunner(FakePool(), evaluate, fake_generate, config)
            result = runner.run(source, output)

            self.assertEqual(result["best_fitness"], 0.85)
            self.assertIn("/* evasive rewrite */", (output / "best.c").read_text())
            self.assertEqual(result["best_origin"], "llm_stagnation_code")

    def test_hybrid_ga_llm_crossover_mutate_and_stub_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "sample.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")

            config = ProposedConfig(population_size=4, generations=2, chromosome_length=2, crossover_rate=1.0, mutation_rate=1.0, noop_rate=0.0, seed=7)
            runner = ProposedRunner(FakePool(), lambda p: (0.5, {"build": "PASSED"}), None, config)

            # Stub Guard checks
            self.assertFalse(runner._is_valid_c_candidate("int main(void) {\n // ...\n}", source.read_text()))
            self.assertTrue(runner._is_valid_c_candidate("int main(void) { int x = 1; return x - 1; }\n", source.read_text()))

            # Hybrid GA x LLM crossover + mutate + evaluate
            llm_ind = ProposedIndividual(
                genes=(Gene("noop", 0), Gene("noop", 0)),
                thought="LLM base",
                origin="llm_stagnation_code",
                custom_code="int main(void) { /* llm base */ return 0; }\n",
            )
            ga_ind = ProposedIndividual(genes=(Gene("flatten", 1), Gene("split", 2)))

            c1, _ = runner._crossover(llm_ind, ga_ind)
            mutated = runner._mutate(c1)
            self.assertIsNotNone(mutated.custom_code)
            self.assertEqual(len(mutated.genes), 2)

            # Force active gene on custom_code and verify pool.transform runs on top of custom_code
            hybrid = ProposedIndividual(
                genes=(Gene("flatten", 1), Gene("noop", 0)),
                custom_code="int main(void) { /* llm base */ return 0; }\n",
            )
            dest = root / "hybrid.c"
            runner._evaluate_individual(hybrid, source, dest)
            rendered = dest.read_text(encoding="utf-8")
            self.assertIn("/* llm base */", rendered)
            self.assertIn("// flatten", rendered)
            self.assertEqual([step["operator"] for step in hybrid.evaluation["trace"]], ["semantic_c_rewrite", "flatten"])

    def test_select_reflexion_targets_deduplicates_and_picks_top_unique_from_pool(self):
        ind_best_a = ProposedIndividual(genes=(Gene("flatten", 1),), fitness=0.823, objectives=(0.823, 0.97), evaluation={"source_sha256": "aaa"})
        ind_best_dup = ProposedIndividual(genes=(Gene("flatten", 1),), fitness=0.823, objectives=(0.823, 0.97), evaluation={"source_sha256": "aaa"})
        ind_high_b = ProposedIndividual(genes=(Gene("split", 2),), fitness=0.814, objectives=(0.814, 0.95), evaluation={"source_sha256": "bbb"})
        ind_low_pareto = ProposedIndividual(genes=(Gene("noop", 0),), fitness=0.797, objectives=(0.797, 0.99), evaluation={"source_sha256": "ccc"})

        picked = ProposedRunner._select_reflexion_targets(
            pareto_front=[ind_best_a, ind_best_dup, ind_low_pareto],
            candidate_pool=[ind_best_a, ind_best_dup, ind_high_b, ind_low_pareto],
        )
        self.assertEqual([ind.fitness for ind in picked], [0.823, 0.814, 0.797])

    def test_coevolution_seeding_semantic_crossover_and_cape_diagnostics(self):
        # 1. Verify CAPE signatures & dimensions are extracted by _detector_breakdown
        diag = ProposedRunner._detector_breakdown({
            "detectors": {
                "cape": {
                    "verdict": "DETECTED",
                    "score": 4.2,
                    "behavior": {
                        "evidence": ["injection_createremotethread", "allocates_rwx"],
                        "dimensions": [{"name": "process_injection"}, {"name": "memory_protection"}],
                    },
                }
            }
        })
        self.assertEqual(diag["cape"]["signatures"], ["injection_createremotethread", "allocates_rwx"])
        self.assertEqual(diag["cape"]["dimensions"], ["process_injection", "memory_protection"])

        # 2. Verify Gen-0 seeding + COEVOLVE_LLM_ACTIVE + semantic crossover & adaptive quota
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "input.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            output = root / "output"

            call_idx = 0
            def fake_generate(system, prompt, temp):
                nonlocal call_idx
                call_idx += 1
                if "Semantic Crossover" in prompt:
                    return "```c\nint main(void) { /* fused crossover */ return 0; }\n```"
                if "Semantic Mutation" in prompt:
                    return "```c\nint main(void) { /* mutated */ return 0; }\n```"
                return f"```c\nint main(void) {{ /* seed {call_idx} */ return 0; }}\n```"

            def evaluate(path):
                text = Path(path).read_text(encoding="utf-8")
                if "/* fused crossover */" in text:
                    return 0.92, {"build": "PASSED", "detectors": {"cape": {"verdict": "CLEAN", "score": 0.1}}}
                if "/* seed" in text:
                    return 0.75, {"build": "PASSED", "detectors": {"cape": {"verdict": "CLEAN", "score": 0.5}}}
                return 0.45, {"build": "PASSED", "detectors": {"cape": {"verdict": "DETECTED", "score": 5.0}}}

            config = ProposedConfig(
                population_size=4,
                generations=2,
                chromosome_length=2,
                stagnation_patience=2,
                max_llm_calls=8,
                max_evaluations=30,
                seed=7,
            )
            runner = ProposedRunner(FakePool(), evaluate, fake_generate, config)
            result = runner.run(source, output)

            self.assertEqual(result["best_fitness"], 0.92)
            self.assertEqual(result["best_origin"], "llm_semantic_crossover")
            evals = [json.loads(line) for line in (output / "evaluations.jsonl").read_text().splitlines()]
            gen0_origins = {rec["origin"] for rec in evals if rec["generation"] == 0}
            self.assertIn("llm_seed", gen0_origins)
            c2_logs = [json.loads(line) for line in (output / "c2_decisions.jsonl").read_text().splitlines()]
            self.assertTrue(any(log["action"] == "COEVOLVE_LLM_ACTIVE" for log in c2_logs))
            self.assertTrue(all("llm_quota" in log and "p1_origins" in log for log in c2_logs))


class _UniquePool:
    operators = {"flatten": object(), "split": object(), "encode_arithmetic": object()}

    def transform(self, source, genes, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        active = [g for g in genes if g.operator != "noop"]
        destination.write_text(
            source.read_text(encoding="utf-8")
            + "\n// "
            + ",".join(f"{g.operator}:{g.seed}" for g in active)
            + "\n",
            encoding="utf-8",
        )
        return [{"operator": g.operator, "seed": g.seed} for g in active]


class ProposedBudgetTests(unittest.TestCase):
    def test_run_until_budget_reaches_evaluation_budget(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.c"
            source.write_text("int main(void) { return 0; }\n", encoding="utf-8")
            details = {
                "build": "PASSED",
                "detectors": {"ember": {"status": "COMPLETED", "detected": True}},
            }
            config = ProposedConfig(
                population_size=2,
                generations=1,
                chromosome_length=1,
                tournament_size=2,
                max_evaluations=4,
                max_llm_calls=1,
                enable_coevolution=False,
                run_until_budget=True,
                seed=3,
            )
            runner = ProposedRunner(_UniquePool(), lambda _path: (0.5, details), None, config)
            result = runner.run(source, root / "output")
            self.assertEqual(result["completed_evaluations"], 4)
            self.assertTrue(result["budget_met"])
            self.assertEqual(result["stop_reason"], "evaluation_budget_reached")
            self.assertEqual(result["protocol_version"], "b20-strict-v1")


if __name__ == "__main__":
    unittest.main()
