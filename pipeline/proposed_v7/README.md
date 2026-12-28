# Proposed V7 — LLM Operator-Only + EA Seed Assignment + Reserved C2 Budget

V7 is the current proposed version. It keeps the V6 thesis core (NSGA-II by
default, C2 coordinator, hypervolume stagnation, dual call/token budget,
exploration modes) and changes **what the LLM is allowed to decide** so that
limited budget is not spent on random seed hill-climbing.

## Changes relative to V6

- **`llm_operator_only=True` + EA seed assignment:** the LLM proposes operator
  sequences only; the EA replaces seeds with fresh draws from the C2 RNG stream
  (`_reseed_llm_candidate()`, `c2_rng_seed_offset`, thought suffix
  `[EA-seed]`).
- **`c2_eval_reserve=2`:** when the remaining evaluation budget is at most the
  reserve, C2-triggered LLM candidates are scheduled/evaluated before the
  remaining EA work (`--c2-eval-reserve`).
- **`novelty_policy="soft"` (`hard` | `soft` | `none`):** `soft` forces gene
  novelty mutation only when the population has at most one unique individual;
  `hard` forces it every generation; `none` disables it.
- **Richer C2 prompt:**
  - `Operator Catalog` (operator id + description + stats),
  - `Recent LLM Proposals` proposal memory (origin, thought, genes, fitness,
    delta, compactness, detector breakdown; last 10 kept),
  - dynamic- vs static-evasion prompt variants selected from the detector
    breakdown of the current Pareto front,
  - explicit instruction: *"Seeds will be assigned by the evolutionary search,
    so focus on operator semantics, interactions, and untried pairings rather
    than random seed guessing."*
- **More telemetry in `result.json`:** `llm_proposals`, `llm_events`,
  `c2_decisions`, `exploration_index`, `selection_mode`,
  `exploration_mode_order`, `attempted_operators`, `synthesized_operators`,
  `novelty_rerolls`, `duplicate_gene_rejections`, `infra_failures`,
  `llm_non_improving`, `cached_evaluations`, `budget_met`.

## Defaults (`ProposedConfig`)

Same as `proposed_v6` plus:

| Field | Default |
|---|---:|
| `llm_operator_only` | true |
| `c2_eval_reserve` | 2 |
| `novelty_policy` | `soft` |
| `c2_rng_seed_offset` | 1597334677 |
| `selection_mode` | `nsga2` |
| `exploration_mode_order` | `recipe,semantic_c,operator_eoh` |

`stagnation_patience` module default is 2; the legacy core runner uses 1
(`--stagnation-patience 1`) to match the strict B20 comparison setup.

## Runner / benchmark status

- Runner: `baseline_results/run_thesis_v7_core.py` →
  `baseline_results/thesis_5files_proposed_v3_v7/` (local; not yet executed at
  time of this commit; dry-run audited).
- Unit tests: `pipeline/tests/test_proposed_v7.py` (30 tests) — pass.
- Prior V6 comparison on the 5 legacy samples (strict B20): V6 mean 0.4805 vs
  GA-only 0.4821 (`proposed_v6/README.md`).

## Usage

```bash
python3 -m pipeline.proposed_v7 run <sample.c> \
  --pool vast --output <out-dir> \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 1 --max-llm-calls 4 --max-llm-tokens 120000 \
  --selection-mode nsga2 --llm-operator-only --c2-eval-reserve 2 \
  --novelty-policy soft \
  --target ember --run-until-budget --seed 42 \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```
