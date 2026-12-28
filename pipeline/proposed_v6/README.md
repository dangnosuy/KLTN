# Proposed V6 — Thesis-Core NSGA-II + C2 + Exploration Modes

V6 restores the thesis-faithful multi-objective core on top of the V5
scheduler invariants: **NSGA-II is the default selection mode**, C2 uses a
hypervolume-based stagnation signal, and LLM exploration cycles through three
explicit modes.

## Changes relative to V5

- **NSGA-II by default:** `selection_mode="nsga2"` (thesis-core) with
  fast non-dominated sorting, crowding distance, and 2D hypervolume;
  `fitness_primary` is retained only as an ablation
  (`--selection-mode fitness_primary`).
- **Exploration mode order:**
  `exploration_mode_order = ("recipe", "semantic_c", "operator_eoh")`
  (`--exploration-mode-order recipe,semantic_c,operator_eoh`):
  - `recipe` — Option B operator recipe JSON;
  - `semantic_c` — full-C semantic synthesis (forces the code-rewrite branch,
    even when `prefer_gene_recipes=True`);
  - `operator_eoh` — LLM operator synthesis (Evolution of Heuristics) when
    `enable_operator_synthesis=True`.
- **Semantic synthesis toggle:** `enable_semantic_synthesis=True`
  (`--disable-semantic-synthesis`).
- **Dual budget enforced:** both `max_llm_calls` and `max_llm_tokens`
  (0 = unlimited) gate LLM calls; token usage is recorded in `result.json`.
- Carries V5 invariants: hard elite cap, forced gene novelty, probe around
  elite, qualified stagnation, evaluator validation, no caching of
  UNDETERMINED/infra failures, `-inf` failure sentinel, infra retries.

## Defaults (`ProposedConfig`)

Same as `proposed_ver5` plus:

| Field | Default |
|---|---:|
| `selection_mode` | `nsga2` |
| `exploration_mode_order` | `recipe,semantic_c,operator_eoh` |
| `enable_semantic_synthesis` | true |
| `min_ea_offspring` / `llm_candidate_slots` | 3 / 1 |
| `max_non_ea_evaluations` / `max_llm_candidate_evaluations` | 5 / 2 |
| `llm_max_non_improving` / `llm_on_stagnation_only` | 2 / true |
| `elite_max_copies` / `max_diversity_injections` | 2 / 1 |

## Results (local strict B20, 5 legacy samples)

From `baseline_results/run_thesis_v6_core.py` (pop 5, gen 4, chromosome 3,
max-evaluations 20, `seed=42`, `stagnation_patience=1`, `max_llm_calls=4`,
`max_llm_tokens=120000`, `--selection-mode nsga2`):

| Sample | GA-only | V6 |
|---|---:|---:|
| g1_01_local_thread | 0.3309 | 0.3309 |
| g2_01_thread_context_hijack | 0.5257 | 0.5228 |
| g3_14_custom_getprocaddress | 0.5476 | 0.5367 |
| g4_01_peb_debugger | 0.5459 | **0.5610** |
| g5_01_proc_enum_th32 | 0.4604 | 0.4512 |
| **Mean** | **0.4821** | 0.4805 |

LLM calls across samples: 1 / 1 / 0 / 0 / 1; all best candidates were
`ea_novelty`; one LLM candidate (`g2`, fitness 0.517276) was evaluated but
dominated by the EA incumbent (0.522809). Artifacts are local
(`baseline_results/thesis_5files_proposed_v3_v6/`).

## Tests

`pipeline/tests/test_proposed_v6.py` (28 tests).

## Usage

```bash
python3 -m pipeline.proposed_v6 run <sample.c> \
  --pool vast --output <out-dir> \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 2 --max-llm-calls 4 --max-llm-tokens 120000 \
  --selection-mode nsga2 --target ember --run-until-budget --seed 42 \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```
