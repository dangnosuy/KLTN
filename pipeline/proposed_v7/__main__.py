from __future__ import annotations

import argparse
import json
from pathlib import Path

from pipeline.ga_only.__main__ import command_evaluator
from pipeline.mutators.vast_pool import load_operator_pool
from pipeline.single_agent.__main__ import DEFAULT_BASE_URL, DEFAULT_MODEL
from pipeline.single_agent.openai_compatible import OpenAICompatibleClient

from .algorithm import ProposedConfig, ProposedRunner


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Proposed V7 (NSGA-II + C2 operator-guided LLM + EA seed search + reserved C2 budget)"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    doctor = commands.add_parser("doctor")
    doctor.add_argument("--pool", type=str, required=True)
    doctor.add_argument("--model", default=DEFAULT_MODEL)
    doctor.add_argument("--base-url", default=DEFAULT_BASE_URL)

    run = commands.add_parser("run")
    run.add_argument("source", type=Path)
    run.add_argument("--pool", type=str, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--score-command", required=True, help="Command printing JSON with fitness; use {source} placeholder")
    run.add_argument("--population-size", type=int, default=8)
    run.add_argument("--generations", type=int, default=5)
    run.add_argument("--chromosome-length", type=int, default=4)
    run.add_argument("--stagnation-patience", type=int, default=2)
    run.add_argument("--failure-rate-threshold", type=float, default=0.50)
    run.add_argument("--max-llm-calls", type=int, default=6)
    run.add_argument("--max-llm-tokens", type=int, default=0)
    run.add_argument("--max-evaluations", type=int, default=48)
    run.add_argument("--model", default=DEFAULT_MODEL)
    run.add_argument("--base-url", default=DEFAULT_BASE_URL)
    run.add_argument("--seed", type=int, default=0)
    run.add_argument("--target", choices=("clamav", "ember"), default="ember")
    run.add_argument("--run-until-budget", action="store_true")
    run.add_argument("--no-llm", action="store_true", help="Run pure NSGA-II without LLM Reflexion")
    run.add_argument("--min-ea-offspring", type=int, default=3)
    run.add_argument("--llm-candidate-slots", type=int, default=1)
    run.add_argument("--max-probes-per-generation", type=int, default=1)
    run.add_argument("--max-probe-evaluations", type=int, default=2)
    run.add_argument("--max-initial-llm-seeds", type=int, default=0)
    run.add_argument("--min-generations-before-llm", type=int, default=2)
    run.add_argument("--selection-mode", choices=("fitness_primary", "nsga2"), default="nsga2")
    run.add_argument("--enable-seed-reroll", action="store_true")
    run.add_argument("--allow-duplicate-population", action="store_true")
    run.add_argument("--elite-max-copies", type=int, default=2)
    run.add_argument("--max-non-ea-evaluations", type=int, default=5)
    run.add_argument("--max-llm-candidate-evaluations", type=int, default=2)
    run.add_argument("--llm-max-non-improving", type=int, default=2)
    run.add_argument("--llm-on-stagnation-only", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--allow-full-code-rewrites", action="store_true")
    run.add_argument("--max-infra-retries", type=int, default=0)
    run.add_argument("--disable-operator-synthesis", action="store_true")
    run.add_argument("--disable-operator-refine", action="store_true")
    run.add_argument("--disable-repair", action="store_true")
    run.add_argument("--max-diversity-injections", type=int, default=1)
    run.add_argument("--max-gene-novelty-retries", type=int, default=3)
    run.add_argument("--probe-around-elite", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--probe-on-stagnation-only", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--exploration-mode-order", type=str, default="recipe,semantic_c,operator_eoh")
    run.add_argument("--disable-semantic-synthesis", action="store_true")
    run.add_argument("--llm-operator-only", action=argparse.BooleanOptionalAction, default=True)
    run.add_argument("--c2-eval-reserve", type=int, default=2)
    run.add_argument("--novelty-policy", choices=("hard", "soft", "none"), default="soft")

    args = parser.parse_args(argv)

    try:
        pool = load_operator_pool(args.pool)
        pool_status = pool.doctor()

        client = None
        if not getattr(args, "no_llm", False):
            client = OpenAICompatibleClient(args.model, args.base_url)

        if args.command == "doctor":
            llm_status = client.doctor() if client else {"ready": True, "note": "LLM disabled"}
            report = {
                "pool": pool_status,
                "llm": llm_status,
                "ready": pool_status["ready"] and llm_status.get("ready", False),
            }
            print(json.dumps(report, indent=2, ensure_ascii=False), flush=True)
            return 0 if report["ready"] else 2

        if not pool_status["ready"]:
            raise RuntimeError(f"Tigress binary unavailable: {pool.binary}")

        config = ProposedConfig(
            population_size=args.population_size,
            generations=args.generations,
            chromosome_length=args.chromosome_length,
            stagnation_patience=args.stagnation_patience,
            failure_rate_threshold=args.failure_rate_threshold,
            max_llm_calls=0 if args.no_llm else args.max_llm_calls,
            max_llm_tokens=0 if args.no_llm else args.max_llm_tokens,
            max_evaluations=args.max_evaluations,
            min_ea_offspring=args.min_ea_offspring,
            llm_candidate_slots=args.llm_candidate_slots,
            max_probes_per_generation=args.max_probes_per_generation,
            max_probe_evaluations=args.max_probe_evaluations,
            max_initial_llm_seeds=args.max_initial_llm_seeds,
            min_generations_before_llm=args.min_generations_before_llm,
            selection_mode=args.selection_mode,
            enable_seed_reroll=args.enable_seed_reroll,
            deduplicate_population=not args.allow_duplicate_population,
            elite_max_copies=args.elite_max_copies,
            max_non_ea_evaluations=args.max_non_ea_evaluations,
            max_llm_candidate_evaluations=args.max_llm_candidate_evaluations,
            llm_max_non_improving=args.llm_max_non_improving,
            llm_on_stagnation_only=args.llm_on_stagnation_only,
            prefer_gene_recipes=not args.allow_full_code_rewrites,
            max_infra_retries=args.max_infra_retries,
            enable_operator_synthesis=not args.disable_operator_synthesis,
            enable_operator_refine=not args.disable_operator_refine,
            enable_repair=not args.disable_repair,
            max_diversity_injections=args.max_diversity_injections,
            max_gene_novelty_retries=args.max_gene_novelty_retries,
            probe_around_elite=args.probe_around_elite,
            probe_on_stagnation_only=args.probe_on_stagnation_only,
            enable_semantic_synthesis=not args.disable_semantic_synthesis,
            exploration_mode_order=tuple(part.strip() for part in args.exploration_mode_order.split(",") if part.strip()),
            llm_operator_only=args.llm_operator_only,
            c2_eval_reserve=args.c2_eval_reserve,
            novelty_policy=args.novelty_policy,
            seed=args.seed,
            target=args.target,
            run_until_budget=args.run_until_budget,
        )

        generate_fn = client.generate if client and not args.no_llm else None
        runner = ProposedRunner(
            pool=pool,
            evaluator=command_evaluator(args.score_command),
            generate=generate_fn,
            config=config,
        )

        result = runner.run(args.source, args.output)
        print(json.dumps(result, indent=2, ensure_ascii=False), flush=True)
        return 0

    except (Exception, KeyboardInterrupt) as error:
        print(f"ERROR: {error}", flush=True)
        return 130 if isinstance(error, KeyboardInterrupt) else 2


if __name__ == "__main__":
    raise SystemExit(main())
