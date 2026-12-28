# Proposed V3 + V4 hardening — C2 Coordinator + NSGA-II + LLM Reflexion

This module carries the **V3 method core** with the **V4 hardening fixes**
applied in place (there is no separate `proposed_v4/` package). It is the
version used for the strict-B20 V3/V4 5-sample comparisons.

## V3 core

- **NSGA-II:** evasion fitness + compactness ratio objectives, fast
  non-dominated sorting, crowding distance, hypervolume history.
- **C2 adaptive coordinator:** stagnation (hypervolume) and failure-rate
  triggers; LLM call and token budgets; `c2_decisions.jsonl` trace.
- **LLM Reflexion / co-evolution:**
  - Option B operator recipe (preferred) over the `vast` operator pool,
    constrained to the active `sources/operators` registry;
  - full-C semantic proposal/crossover/mutate (opt-in via
    `--allow-full-code-rewrites`);
  - **V-R repair** for failed candidates (`enable_repair`,
    `max_repairs_per_candidate=2`, `max_repairs_per_run=3`);
  - **V-O operator synthesis** on stagnation (`enable_operator_synthesis`,
    `max_synthesized_ops=2`, `synthesis_stagnation_depth=2`);
  - **V-L operator refine** of frequently used operators
    (`enable_operator_refine`, `max_op_refines_per_run=2`,
    `op_refine_min_uses=3`);
  - semantic crossover/mutation, optional seed reroll
    (`enable_seed_reroll=False` by default), optional initial LLM seeds
    (`max_initial_llm_seeds=0`), untried-operator probes.
- **Determinism & provenance:** `PROTOCOL_VERSION`, separate C2 RNG stream
  (`c2_rng_seed_offset`), origin-tagged individuals, full telemetry in
  `result.json` (`origin_records`, `origin_evaluations`, `probe_evaluations`,
  `non_ea_evaluations`, `llm_candidate_evaluations`, `llm_non_improving`,
  `cached_evaluations`, `attempted_operators`, `synthesized_operators`,
  `infra_failures`, etc.).

## V4 hardening applied in this module

- **EA-first** population evaluation and offspring ordering; non-EA evaluation
  caps (`max_non_ea_evaluations=5`, `llm_candidate_slots=1`,
  `max_llm_candidate_evaluations=2`, `min_ea_offspring=3`).
- **LLM utility gate:** `llm_max_non_improving=2` stops repeated unproductive
  calls; `llm_on_stagnation_only=True` gates C2 behind stagnation.
- **Elite duplication cap:** `elite_max_copies=2`; deduplicated population
  selection (`deduplicate_population=True`, `_selection_pool` / `_select_population`).
- **Selection modes:** `selection_mode` = `fitness_primary` (default here;
  kept for V4) or `nsga2`; `fitness_primary` is an ablation in V6+.
- **Seed reroll / LLM seed controls** off by default
  (`max_initial_llm_seeds=0`, `min_generations_before_llm=2`).
- **Infra retry:** `max_infra_retries` (default 0; V4 runs used 1).
- **Gene recipes preferred:** `prefer_gene_recipes=True` unless
  `--allow-full-code-rewrites`.
- **Evaluator schema validation:** finite numeric fitness, dict details;
  failures get `-inf` sentinel; UNDETERMINED results are not cached.
- **Fixed `--no-llm`:** sets `max_llm_calls=0` and `max_llm_tokens=0`
  explicitly.
- **Diversity injection cap:** `max_diversity_injections=1`.

## Results

Strict B20 on the 5 legacy samples (local run, `seed=42`, pop 5 / gen 4 /
chromosome 3 / max-evaluations 20, `--selection-mode fitness_primary`):
mean fitness **0.4793** vs GA-only **0.4821**; per-sample results in
`baseline_results/thesis_5files_proposed_v3_v4/` (local, not tracked).

## Tests

`pipeline/tests/test_proposed_ver3.py` (19 tests).

## Usage

```bash
python3 -m pipeline.proposed_ver3 run <sample.c> \
  --pool vast --output <out-dir> \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 1 --max-llm-calls 6 --target ember --run-until-budget --seed 42 \
  --selection-mode fitness_primary \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```

Notable switches: `--selection-mode {fitness_primary,nsga2}`,
`--no-llm`, `--llm-on-stagnation-only/--no-llm-on-stagnation-only`,
`--allow-full-code-rewrites`, `--disable-repair`,
`--disable-operator-synthesis`, `--disable-operator-refine`,
`--max-infra-retries`, `--max-diversity-injections`,
`--allow-duplicate-population`.
