# Proposed V5 — Scheduler Hardening / Reproducibility Release

V5 builds on `pipeline/proposed_ver3` (V3 core + V4 hardening) and fixes the
scheduler/bookkeeping flaws found while auditing V4. It is primarily a
**scheduler-correctness release**; the accompanying methodology note in
`baseline_results/v5_safe_methodology_proposal.md` describes the hermetic
verification protocol (budget invariants, cache semantics, determinism,
telemetry). It was not run as the official 5-sample benchmark; V6 restored
NSGA-II as the default selection mode.

## Changes relative to V3/V4

- **Hard elite cap:** `_selection_pool` never backfills the population with
  duplicate overflow copies; a smaller survivor pool is accepted and fresh
  offspring refill the next generation (`elite_max_copies=2` invariant).
- **Forced gene novelty:** `_sample_gene(exclude_ops=...)` +
  `_force_gene_novelty()` with `max_gene_novelty_retries=3`; counters
  `novelty_rerolls` and `duplicate_gene_rejections` in `result.json`.
- **Stricter evaluation handling:**
  - `_validate_evaluator_result()` rejects non-finite / non-numeric fitness and
    non-dict details;
  - failed evaluations use a `-inf` sentinel and are not cached;
  - UNDETERMINED / infra-failed results are never cached as valid fitness.
- **Qualified stagnation gating:** C2 only counts/triggers stagnation after
  `stagnation_patience` qualified generations; probes respect the same gate.
- **Probe around elite:** `probe_around_elite=True`,
  `probe_on_stagnation_only=True`; probe children carry `probe_operator` and
  are counted in `probe_evaluations` / `probe_evaluations_recorded`.
- **Expanded infra error detection** (timeouts, connection refused/reset,
  HTTP 5xx, service unavailable) for `--max-infra-retries`.
- Deduplicated population selection (`deduplicate_population=True`) and
  `fitness_primary` default selection (same as V4; pass `--selection-mode
  nsga2` to enable NSGA-II selection).

## Defaults (`ProposedConfig`)

Same as `proposed_ver3` plus:

| Field | Default |
|---|---:|
| `max_gene_novelty_retries` | 3 |
| `probe_around_elite` / `probe_on_stagnation_only` | true / true |
| `selection_mode` | `fitness_primary` |
| `elite_max_copies` | 2 |
| `max_diversity_injections` | 1 |

## Tests

`pipeline/tests/test_proposed_ver5.py` (24 tests).

## Usage

```bash
python3 -m pipeline.proposed_ver5 run <sample.c> \
  --pool vast --output <out-dir> \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 1 --max-llm-calls 6 --target ember --run-until-budget --seed 42 \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```

Additional switches: `--max-diversity-injections`,
`--max-gene-novelty-retries`, `--probe-around-elite/--no-probe-around-elite`,
`--probe-on-stagnation-only/--no-probe-on-stagnation-only`.
