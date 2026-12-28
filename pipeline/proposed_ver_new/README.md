# Proposed `ver_new` — Experimental Intermediate (V-R Repair + V-O Synthesis)

Experimental snapshot between V1 (`pipeline/proposed`) and V3
(`pipeline/proposed_ver3`). It extends V1 with two LLM co-evolution paths for
error recovery and operator expansion:

- **V-R failure repair:** failed candidates (build/C1/detector errors) are
  eligible for LLM repair (`enable_repair`, `max_repairs_per_candidate=2`,
  `max_repairs_per_run=3`; repaired children have origin `llm_repair`).
- **V-O operator synthesis:** on deep stagnation the LLM can synthesize a new
  source-level operator specification from a template, materialized as a
  `SourceOperator` (`enable_operator_synthesis`, `max_synthesized_ops=2`,
  `synthesis_stagnation_depth=2`).

It keeps the V1 core: NSGA-II (evasion + compactness objectives), C2
coordinator (hypervolume stagnation / failure triggers, LLM call/token
budgets), LLM Reflexion operator recipes and full-C semantic proposals,
semantic crossover/mutation, seed reroll, and untried-operator probes.

This directory has no dedicated test module or official benchmark result; it
was superseded by `pipeline/proposed_ver3/`, which reorganizes the same ideas
with additional budget/provenance guards. Use it only for historical or
ablation comparisons.

## Defaults (`ProposedConfig`)

Same defaults as V1 (`population_size=8`, `generations=5`,
`chromosome_length=4`, `stagnation_patience=2`, `max_llm_calls=6`,
`max_evaluations=48`, `semantic_crossover_rate=0.25`, `target=ember`) plus:

| Field | Default |
|---|---:|
| `enable_repair` / `max_repairs_per_candidate` / `max_repairs_per_run` | true / 2 / 3 |
| `enable_operator_synthesis` / `max_synthesized_ops` | true / 2 |
| `synthesis_stagnation_depth` | 2 |

## Usage

```bash
python3 -m pipeline.proposed_ver_new run <sample.c> \
  --pool vast --output <out-dir> \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 1 --max-llm-calls 6 --target ember --run-until-budget --seed 42 \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```

`--no-llm` disables every LLM path; `--disable-repair` and
`--disable-operator-synthesis` disable the two additions above.
