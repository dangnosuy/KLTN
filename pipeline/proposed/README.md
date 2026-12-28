# Proposed V1 — C2 Adaptive Coordinator + NSGA-II + LLM Reflexion

Original implementation of the proposed model (Baseline 9) for thesis research.
It is kept for historical comparison; later fixes and ablations live in
`pipeline/proposed_ver3/`, `proposed_ver5/`, `proposed_v6/` and `proposed_v7/`.

## Architecture

1. **NSGA-II multi-objective engine**
   - Maximizes two objectives at the same time:
     - **Objective 1 — Evasion fitness:** detector clean score $f_1 \in [0, 1]$.
     - **Objective 2 — Compactness / anti-bloat:** size efficiency ratio
       $\min(1.0, \text{size}(original) / \text{size}(candidate)) \in (0, 1]$.
   - Maintains an explicit Pareto front using fast non-dominated sorting and
     crowding-distance assignment.

2. **C2 adaptive cost-aware coordinator**
   - **Stagnation trigger:** 2D hypervolume improvement below `0.005` for
     `stagnation_patience` consecutive generations.
   - **Failure-rate trigger:** at least `failure_rate_threshold` (default 50%)
     of candidates fail compilation/runtime verification.
   - **Budget gate:** caps LLM usage with `max_llm_calls` and
     `max_llm_tokens` (`0` = unlimited).
   - When triggered and budget remains, C2 invokes the LLM Reflexion agent;
     otherwise the run stays pure NSGA-II with zero token expenditure.

3. **LLM co-evolution**
   - **Option B (preferred):** operator recipe JSON (`{"thought": ..., "genes":
     [{"operator": ..., "seed": ...}, ...]}`) over the active operator pool.
   - **Option A:** full-C semantic synthesis / semantic crossover / semantic
     mutation when the co-evolution quota (`semantic_crossover_rate`, default
     0.25) is active.
   - **Seed reroll** when stagnating (re-samples seeds of existing genes,
     tagged `*_reroll`).
   - **C2 probes** of never-tried operators to keep operator stats informative.

## Defaults (`ProposedConfig`)

| Field | Default |
|---|---:|
| `population_size` / `generations` / `chromosome_length` | 8 / 5 / 4 |
| `tournament_size` / `crossover_rate` / `mutation_rate` / `noop_rate` | 3 / 0.70 / 0.20 / 0.25 |
| `stagnation_patience` / `failure_rate_threshold` | 2 / 0.50 |
| `max_llm_calls` / `max_llm_tokens` | 6 / 0 (unlimited) |
| `max_evaluations` | 48 |
| `semantic_crossover_rate` / `enable_coevolution` | 0.25 / true |
| `target` / `seed` | `ember` / 0 |

## Usage

```bash
# Doctor check
python3 -m pipeline.proposed doctor \
  --pool vast \
  --model fpt/DeepSeek-V4.1-Flash-1214 \
  --base-url http://localhost:20128/v1

# Run
python3 -m pipeline.proposed run dataset/legacy_pre_markers/g1_process_injection/g1_01_local_thread.c \
  --pool vast \
  --output /tmp/proposed-v1-g1 \
  --population-size 5 --generations 4 --chromosome-length 3 --max-evaluations 20 \
  --stagnation-patience 1 --max-llm-calls 6 --target ember --run-until-budget --seed 42 \
  --score-command '~/Documents/venv/bin/python3 pipeline/ga_only/full_score_client.py {source}' \
  --model fpt/DeepSeek-V4.1-Flash-1214 --base-url http://localhost:20128/v1
```

`--no-llm` runs pure NSGA-II. `--allow-full-code-rewrites` enables full-C
discovery. `--enable-seed-reroll` and `--max-initial-llm-seeds` control the
optional seed-reroll / initial-LLM-seed modes.

## Outputs

`candidates/`, `evaluations.jsonl`, `c2_decisions.jsonl`, `best.c`, and
`result.json` (Pareto front, hypervolume history, C2 decisions, LLM/EA origin
records).
