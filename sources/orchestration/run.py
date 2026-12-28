"""Orchestration loop (Phase 7.1): build → C1 → detectors → fitness → NSGA-II → C2.

The end-to-end search for one sample, under the root contract:

* every candidate is rendered through the root 27-operator pool and compiled
  deterministically (``operators.compile_program``);
* only ``PASSED_TEST`` candidates are sent to the detector set (C1 contract);
* one "query" = one call to the WHOLE detector set (locked budget unit);
* fitness is the 2-objective ``(evasion, llm-token-cost)`` pair, maximised via
  :mod:`algorithms._nsga2`;
* the cost-aware coordinator (C2) triggers the LLM on stagnation / high failure
  rate and injects origin-tagged genomes.

Run::

    cd sources && python3 -m orchestration.run <sample> [--method proposed|original]
        [--seed N] [--generations N --population N] [--engines a,b,c] [--llm]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from algorithms import _nsga2
from algorithms.baselines import BASELINES, Recipe
from algorithms.coordinator import Coordinator, CoordinatorConfig, Trigger
from algorithms.genome import (
    MAX_EDITS,
    Individual,
    compile_genome,
    crossover,
    file_sha256,
    mutate,
    random_genome,
)
from detectors import core as detector_core
from metrics.fitness import is_successful_evasion, maximize_objectives, objectives
from metrics.logger import MetricLogger
from operators import (
    Genome,
    GenomeError,
    OperatorRegistry,
    Program,
    compile_program,
    default_registry,
    dataset_files,
    group_of,
    load_program,
    sample_id,
)
from orchestration.c1 import C1Runner
from orchestration.detectors import DetectorRunner
from orchestration import manifest

SOURCES_ROOT = Path(__file__).resolve().parents[1]  # <repo>/sources
EXPERIMENT_CONFIG = SOURCES_ROOT / "config" / "experiment.json"

BUILD_FAIL = "BUILD_FAIL"
UNDETERMINED = "UNDETERMINED"
PASSED_TEST = "PASSED_TEST"


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class RunConfig:
    population_size: int = 8
    generations: int = 5
    tournament_size: int = 3
    crossover_rate: float = 0.7
    mutation_rate: float = 0.2
    max_queries: int = 50
    max_edits: int = MAX_EDITS
    max_llm_calls: int = 6
    max_llm_tokens: int = 0
    stagnation_patience: int = 2
    improvement_threshold: float = 0.0
    failure_rate_threshold: float = 0.5
    seed: int = 0
    engines: tuple[str, ...] = detector_core.IN_LOOP_ENGINES
    held_out_engines: tuple[str, ...] = detector_core.HELD_OUT_ENGINES
    use_llm: bool = False
    method: str = "proposed"
    c1_poll_seconds: float = 6.0
    c1_poll_interval: float = 0.5

    @classmethod
    def load(cls, path: Path | None = None) -> "RunConfig":
        p = Path(path) if path is not None else EXPERIMENT_CONFIG
        data = _load_json(p)
        ga = data.get("ga", {})
        budget = data.get("budget", {})
        coord = data.get("coordinator", {})
        c1 = data.get("c1", {})
        return cls(
            population_size=ga.get("population_size", cls.population_size),
            generations=ga.get("generations", cls.generations),
            tournament_size=ga.get("tournament_size", cls.tournament_size),
            crossover_rate=ga.get("crossover_rate", cls.crossover_rate),
            mutation_rate=ga.get("mutation_rate", cls.mutation_rate),
            max_queries=budget.get("max_queries", cls.max_queries),
            max_edits=budget.get("max_edits", cls.max_edits),
            max_llm_calls=budget.get("max_llm_calls", cls.max_llm_calls),
            max_llm_tokens=budget.get("max_llm_tokens", cls.max_llm_tokens),
            stagnation_patience=coord.get("stagnation_patience", cls.stagnation_patience),
            improvement_threshold=coord.get("improvement_threshold", cls.improvement_threshold),
            failure_rate_threshold=coord.get("failure_rate_threshold", cls.failure_rate_threshold),
            c1_poll_seconds=c1.get("poll_seconds", cls.c1_poll_seconds),
            c1_poll_interval=c1.get("poll_interval", cls.c1_poll_interval),
            engines=tuple(data.get("engines", cls.engines)),
            held_out_engines=tuple(data.get("held_out_engines", cls.held_out_engines)),
        )


# ---------------------------------------------------------------------------
# evaluation
# ---------------------------------------------------------------------------

def _genome_digest(genome: Genome) -> str:
    payload = "|".join(sorted(str(e.key) for e in genome.edits))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _find_sample(spec: str) -> Path:
    """Resolve a CLI ``<sample>`` to a dataset ``.c`` path (stem or full path)."""
    p = Path(spec)
    if p.is_file():
        return p
    matches = [f for f in dataset_files() if sample_id(f) == spec]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise SystemExit(f"unknown sample: {spec}")
    raise SystemExit(f"ambiguous sample {spec}: {[str(m) for m in matches]}")


class SearchRunner:
    """End-to-end adaptive search for one sample."""

    def __init__(
        self,
        config: RunConfig,
        *,
        c1: C1Runner | None = None,
        detectors: DetectorRunner | None = None,
        llm_generate=None,
        build_dir: Path | None = None,
    ):
        self.config = config
        self.registry: OperatorRegistry = default_registry()
        self.c1 = c1 or C1Runner(
            poll_seconds=config.c1_poll_seconds, poll_interval=config.c1_poll_interval
        )
        self.detectors = detectors or DetectorRunner(detector_core.load_config(), config.engines)
        self.llm_generate = llm_generate
        self.rng = random.Random(config.seed)
        self.logger = MetricLogger(name=f"proposed_seed{config.seed}")
        self.build_dir = build_dir or (SOURCES_ROOT / "build" / "orchestration")
        self.build_dir.mkdir(parents=True, exist_ok=True)

        coord_cfg = CoordinatorConfig(
            stagnation_patience=config.stagnation_patience,
            improvement_threshold=config.improvement_threshold,
            failure_rate_threshold=config.failure_rate_threshold,
            max_llm_calls=config.max_llm_calls,
            max_llm_tokens=config.max_llm_tokens,
        )
        self.coordinator = Coordinator(coord_cfg, generate=llm_generate)

        self._op_descriptions = {op.id: op.description for op in self.registry.list()}
        self._op_best: dict[str, float] = {}
        self._eval_cache: dict[frozenset, dict] = {}
        self._source_cache: dict[tuple, dict] = {}
        self.queries_used = 0

    # ------------------------------------------------------------ evaluation
    def evaluate(self, ind: Individual, program: Program, sample_id_: str) -> dict:
        """Evaluate one individual in place; return its evaluation dict.

        Cache hit (by genome key) returns the stored dict and re-applies the
        objectives/verdict/detection_rate onto the (new) individual.
        """
        key = ind.key
        if key in self._eval_cache:
            cached = self._eval_cache[key]
            # Recompute (not copy) the objectives: same genome → same verdict
            # and detection rate, but the token cost belongs to the origin of
            # each candidate, so a cache hit via a different origin (e.g. an
            # LLM proposal duplicating an EA genome) must keep its own cost.
            self._set_objectives(ind, cached["verdict"], cached.get("detection_rate"))
            ind.source = cached.get("source")
            ind.verdict = cached["verdict"]
            ind.detection_rate = cached.get("detection_rate")
            ind.evaluation = cached
            return cached

        digest = _genome_digest(ind.genome)
        exe = self.build_dir / f"{sample_id_}__{digest}.exe"

        with self.logger.time_build():
            try:
                ok, err = compile_genome(program, self.registry, ind.genome, exe, strict=True)
            except GenomeError as exc:
                # strict rendering rejects genomes whose edits cannot be applied
                # faithfully (weak/dropped anchors) — count as a failed candidate.
                ok, err = False, f"GenomeError: {exc}"

        if not ok:
            self.logger.record_c1(BUILD_FAIL)
            self._set_objectives(ind, BUILD_FAIL, 1.0)
            return self._finalize(ind, {"verdict": BUILD_FAIL, "detection_rate": None, "error": err})

        # Budget gate BEFORE the C1 run: candidates evaluated past max_queries
        # never reach the detectors, so spending the C1 round trip on them is
        # wasted work.
        if self.queries_used >= self.config.max_queries:
            self._set_objectives(ind, PASSED_TEST, 1.0)
            return self._finalize(
                ind, {"verdict": PASSED_TEST, "detection_rate": None, "budget_exhausted": True}
            )

        result = self.c1.run(exe, sample_id_, run_start=time.time())
        verdict = result.status.value
        self.logger.record_c1(verdict)

        if verdict != PASSED_TEST:
            self._set_objectives(ind, verdict, 1.0)
            return self._finalize(
                ind, {"verdict": verdict, "detection_rate": None, "message": result.message}
            )

        self.queries_used += 1
        self.logger.add_detector_query(1)
        artifact = {"path": str(exe), "name": exe.name, "sha256": file_sha256(exe)}
        agg_result, records = self.detectors.evaluate(sample_id_, artifact)
        detection_rate = agg_result["detection_rate"]

        self._set_objectives(ind, PASSED_TEST, detection_rate)
        return self._finalize(
            ind,
            {
                "verdict": PASSED_TEST,
                "detection_rate": detection_rate,
                "records": records,
                "aggregate": agg_result,
            },
        )

    def _set_objectives(self, ind: Individual, verdict: str, detection_rate: float | None):
        """Compute the 2D objectives for ``ind`` from its current state.

        Token attribution rule (cluster #1): an individual keeps the
        ``llm_tokens`` of the LLM call that produced it (0 for EA-origin
        candidates); the cost objective is ``1 - tokens/max_llm_tokens``.
        ``detection_rate is None`` (BUILD_FAIL / UNDETERMINED /
        budget-exhausted) maps to rate 1.0 → evasion 0.
        """
        tokens = int(getattr(ind, "llm_tokens", 0) or 0)
        evasion, llm_tokens = objectives(
            verdict, 1.0 if detection_rate is None else detection_rate, 0, tokens
        )
        ind.objectives = maximize_objectives(evasion, llm_tokens, self.config.max_llm_tokens)
        ind.evasion = evasion
        ind.llm_tokens = llm_tokens

    def note_llm_call(self, client) -> None:
        """Record the most recent LLM call made through ``client`` (cluster #1).

        Used by the code-synthesis baselines (single/multi-agent), which call
        ``raw_generate`` directly instead of going through the C2 coordinator.
        """
        usage = getattr(client, "last_call", None) or {}
        if usage.get("total_tokens"):
            self.logger.add_llm_call(
                int(usage.get("prompt_tokens", 0) or 0),
                int(usage.get("completion_tokens", 0) or 0),
            )

    def evaluate_source(self, source_text: str, program: Program, sample_id_: str) -> dict:
        """Evaluate a raw source string (code-synthesis baselines: single/multi-agent).

        Same build → C1 → detectors → fitness path as :meth:`evaluate`, but the
        candidate is arbitrary source text (no genome), so there is no
        ``_op_best`` attribution and caching is keyed by source digest.
        """
        digest = hashlib.sha256(source_text.encode("utf-8")).hexdigest()[:16]
        cache_key = ("src", digest)
        if cache_key in self._source_cache:
            return self._source_cache[cache_key]

        exe = self.build_dir / f"{sample_id_}__src_{digest}.exe"
        with self.logger.time_build():
            ok, err = compile_program(source_text, exe, path=program.path)

        if not ok:
            self.logger.record_c1(BUILD_FAIL)
            ev = {
                "verdict": BUILD_FAIL,
                "detection_rate": None,
                "error": err,
                "source": source_text,
                "evasion": 0.0,
                "llm_tokens": 0,
                "objectives": maximize_objectives(0.0, 0, self.config.max_llm_tokens),
            }
            self._source_cache[cache_key] = ev
            return ev

        result = self.c1.run(exe, sample_id_, run_start=time.time())
        verdict = result.status.value
        self.logger.record_c1(verdict)

        if verdict != PASSED_TEST:
            ev = {
                "verdict": verdict,
                "detection_rate": None,
                "message": result.message,
                "source": source_text,
                "evasion": 0.0,
                "llm_tokens": 0,
                "objectives": maximize_objectives(0.0, 0, self.config.max_llm_tokens),
            }
            self._source_cache[cache_key] = ev
            return ev

        if self.queries_used >= self.config.max_queries:
            ev = {
                "verdict": PASSED_TEST,
                "detection_rate": None,
                "budget_exhausted": True,
                "source": source_text,
                # Not actually measured: no evasion may be claimed (matches
                # evaluate()'s budget gate, which uses rate 1.0 → evasion 0).
                "evasion": 0.0,
                "llm_tokens": 0,
                "objectives": maximize_objectives(0.0, 0, self.config.max_llm_tokens),
            }
            self._source_cache[cache_key] = ev
            return ev

        self.queries_used += 1
        self.logger.add_detector_query(1)
        artifact = {"path": str(exe), "name": exe.name, "sha256": file_sha256(exe)}
        agg_result, records = self.detectors.evaluate(sample_id_, artifact)
        detection_rate = agg_result["detection_rate"]

        evasion, llm_tokens = objectives(PASSED_TEST, detection_rate, 0, 0)
        ev = {
            "verdict": PASSED_TEST,
            "detection_rate": detection_rate,
            "records": records,
            "aggregate": agg_result,
            "source": source_text,
            "evasion": evasion,
            "llm_tokens": llm_tokens,
            "objectives": maximize_objectives(evasion, llm_tokens, self.config.max_llm_tokens),
        }
        self._source_cache[cache_key] = ev
        return ev

    def _finalize(self, ind: Individual, ev: dict) -> dict:
        ind.verdict = ev["verdict"]
        ind.detection_rate = ev.get("detection_rate")
        # Feasibility-first flag for constrained NSGA-II: only fully evaluated,
        # C1-valid candidates count as feasible (cluster #1).
        ind.feasible = ev["verdict"] == PASSED_TEST and not bool(ev.get("budget_exhausted"))
        ev["objectives"] = ind.objectives
        ev["evasion"] = getattr(ind, "evasion", 0.0)
        ev["llm_tokens"] = getattr(ind, "llm_tokens", 0)
        ind.evaluation = ev
        self._eval_cache[ind.key] = ev
        # track best evasion per operator (C3 attribution / LLM op stats)
        evasion = getattr(ind, "evasion", 0.0)
        for edit in ind.genome.edits:
            self._op_best[edit.op] = max(self._op_best.get(edit.op, 0.0), evasion)
        return ev

    # ---------------------------------------------------------------- evolve
    def _pareto_summary(self, population: list[Individual], limit: int = 5) -> list[dict]:
        out = []
        for ind in sorted(population, key=lambda i: (i.rank, -i.crowding_distance)):
            if ind.rank != 1:
                break
            out.append(
                {
                    "operators": [e.op for e in ind.genome.edits],
                    "objectives": list(ind.objectives),
                    "verdict": getattr(ind, "verdict", None),
                    "detection_rate": getattr(ind, "detection_rate", None),
                }
            )
            if len(out) >= limit:
                break
        return out

    def _failure_summary(self, population: list[Individual], limit: int = 3) -> list[dict]:
        out = []
        for ind in population:
            if getattr(ind, "verdict", None) in (BUILD_FAIL, UNDETERMINED):
                out.append(
                    {
                        "operators": [e.op for e in ind.genome.edits],
                        "verdict": ind.verdict,
                        "error": (ind.evaluation or {}).get("error")
                        or (ind.evaluation or {}).get("message")
                        or "",
                    }
                )
                if len(out) >= limit:
                    break
        return out

    def _llm_context(self, program: Program, sample_id_: str, trigger: Trigger, pop: list[Individual]) -> dict:
        return {
            "trigger_reason": trigger.value,
            "sample_id": sample_id_,
            "operators": [op.id for op in self.registry.list()],
            "op_descriptions": self._op_descriptions,
            "op_stats": self._op_best,
            "best_solutions": self._pareto_summary(pop),
            "failures": self._failure_summary(pop),
            "source": program.source,
        }

    def run(self, program: Program, sample_id_: str) -> dict:
        cfg = self.config
        rng = self.rng
        pop = [
            Individual(genome=random_genome(program, self.registry, rng, max_edits=cfg.max_edits))
            for _ in range(cfg.population_size)
        ]
        history: list[dict] = []

        for gen in range(cfg.generations):
            for ind in pop:
                self.evaluate(ind, program, sample_id_)

            fronts = _nsga2.fast_non_dominated_sort(pop)
            for front in fronts:
                _nsga2.assign_crowding_distance(front)

            best_dr = min(
                (
                    getattr(i, "detection_rate", 1.0)
                    for i in pop
                    if getattr(i, "detection_rate", None) is not None
                ),
                default=1.0,
            )
            failures = sum(
                1 for i in pop if getattr(i, "verdict", None) in (BUILD_FAIL, UNDETERMINED)
            )
            failure_rate = failures / len(pop) if pop else 0.0

            trigger = self.coordinator.observe(best_dr, failure_rate)

            llm_inds: list[Individual] = []
            if trigger is not Trigger.STANDARD and not self.coordinator.llm_budget_exhausted:
                ctx = self._llm_context(program, sample_id_, trigger, pop)
                llm_inds = self.coordinator.run_llm(program, self.registry, rng, ctx)
                # Cluster #1: record the LLM call's tokens even when the parse
                # produced nothing usable — the cost was spent either way.
                usage = self.coordinator.last_call or {}
                if usage.get("total_tokens"):
                    self.logger.add_llm_call(
                        int(usage.get("prompt_tokens", 0) or 0),
                        int(usage.get("completion_tokens", 0) or 0),
                    )
                for ind in llm_inds:
                    self.evaluate(ind, program, sample_id_)

            history.append(
                {
                    "generation": gen,
                    "best_detection_rate": best_dr,
                    "failure_rate": failure_rate,
                    "trigger": trigger.value,
                    "llm_injected": len(llm_inds),
                    "queries_used": self.queries_used,
                }
            )

            if self.queries_used >= cfg.max_queries:
                self.log(f"query budget ({cfg.max_queries}) exhausted at generation {gen}")
                break
            if gen == cfg.generations - 1:
                break

            offspring: list[Individual] = []
            while len(offspring) < cfg.population_size:
                p1 = self._tournament(pop)
                p2 = self._tournament(pop)
                child_g = (
                    crossover(p1.genome, p2.genome, rng)
                    if rng.random() < cfg.crossover_rate
                    else p1.genome
                )
                child_g = (
                    mutate(child_g, program, self.registry, rng, max_edits=cfg.max_edits)
                    if rng.random() < cfg.mutation_rate
                    else child_g
                )
                offspring.append(Individual(genome=child_g))
            for ind in offspring:
                self.evaluate(ind, program, sample_id_)

            combined = pop + offspring + llm_inds
            pop = _nsga2.environmental_selection(combined, cfg.population_size)

        # final Pareto report
        final_fronts = _nsga2.fast_non_dominated_sort(pop)
        for front in final_fronts:
            _nsga2.assign_crowding_distance(front)
        pareto = [i for i in pop if i.rank == 1]
        hv = _nsga2.calculate_2d_hypervolume(pareto) if pareto else 0.0
        successful = [
            i
            for i in pop
            if is_successful_evasion(
                getattr(i, "verdict", ""), getattr(i, "detection_rate", 1.0)
            )
        ]

        metrics = self.logger.snapshot()
        self.logger.write()
        return {
            "sample_id": sample_id_,
            "group": group_of(Path(sample_id_)),
            "method": cfg.method,
            "seed": cfg.seed,
            "population_size": cfg.population_size,
            "generations": cfg.generations,
            "queries_used": self.queries_used,
            "hypervolume": hv,
            "pareto_size": len(pareto),
            "successful_evasions": len(successful),
            "history": history,
            "metrics": metrics,
            "pareto": self._pareto_summary(pop, limit=10),
        }

    def _tournament(self, pop: list[Individual]) -> Individual:
        sample = [self.rng.choice(pop) for _ in range(self.config.tournament_size)]
        return min(sample, key=lambda i: (i.rank, -i.crowding_distance))

    def log(self, msg: str) -> None:
        print(msg, file=sys.stderr)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the adaptive search on one sample.")
    parser.add_argument("sample", help="sample ID (stem) or path to a .c file")
    parser.add_argument(
        "--method",
        choices=[
            "proposed",
            "original",
            "random_search",
            "heuristic",
            "bandit",
            "ga_only",
            "hybrid_fixed",
            "single_agent",
            "multi_agent",
        ],
        default="proposed",
    )
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--generations", type=int, default=None)
    parser.add_argument("--population", type=int, default=None)
    parser.add_argument("--engines", default=None, help="comma-separated detector list")
    parser.add_argument("--llm", action="store_true", help="enable the C2 LLM client")
    parser.add_argument("--recipe", default=None, help="heuristic recipe JSON path")
    parser.add_argument("--max-queries", type=int, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    cfg = RunConfig.load()
    if args.seed is not None:
        cfg.seed = args.seed
    if args.generations is not None:
        cfg.generations = args.generations
    if args.population is not None:
        cfg.population_size = args.population
    if args.max_queries is not None:
        cfg.max_queries = args.max_queries
    if args.engines:
        cfg.engines = tuple(e.strip() for e in args.engines.split(",") if e.strip())
    cfg.use_llm = args.llm
    cfg.method = args.method

    path = _find_sample(args.sample)
    sid = sample_id(path)
    program = load_program(path)

    llm_generate = None
    raw_generate = None
    needs_llm = args.llm or args.method in ("hybrid_fixed", "single_agent", "multi_agent")
    if needs_llm:
        from algorithms.llm import LLMClient

        client = LLMClient()
        llm_generate = client.generate  # bound method (token budget on __self__)
        raw_generate = client.raw_generate  # raw text for code-synthesis baselines

    runner = SearchRunner(cfg, llm_generate=llm_generate)
    runner.logger.manifest = manifest.build_manifest(cfg, path, method=args.method)

    if raw_generate is not None:
        # Cluster #1: wrap raw_generate so every code-synthesis baseline call
        # (single/multi-agent) is accounted into MetricLogger token counters.
        _base_raw_generate = raw_generate

        def raw_generate(system, user, temperature=None):  # noqa: F811
            content = _base_raw_generate(system, user, temperature)
            runner.note_llm_call(client)
            return content

    if args.method == "original":
        # Original = compile + C1 + detectors once, on the unmodified source.
        ind = Individual(genome=Genome(edits=()))
        ev = runner.evaluate(ind, program, sid)
        result = {
            "sample_id": sid,
            "group": group_of(path),
            "method": "original",
            "seed": cfg.seed,
            "verdict": ev["verdict"],
            "detection_rate": ev.get("detection_rate"),
            "queries_used": runner.queries_used,
            "metrics": runner.logger.snapshot(),
        }
    elif args.method == "proposed":
        result = runner.run(program, sid)
    elif args.method == "heuristic":
        recipe = (
            Recipe.load(args.recipe)
            if args.recipe
            else Recipe("default", (("str_encrypt", 0), ("opaque_pred", 1)))
        )
        result = BASELINES["heuristic"](runner, program, sid, recipe)
        result["sample_id"] = sid
        result["group"] = group_of(path)
        result["seed"] = cfg.seed
        result["queries_used"] = runner.queries_used
        result["metrics"] = runner.logger.snapshot()
    elif args.method in ("hybrid_fixed", "single_agent", "multi_agent"):
        result = BASELINES[args.method](runner, program, sid, raw_generate)
        result["sample_id"] = sid
        result["group"] = group_of(path)
        result["seed"] = cfg.seed
        result["queries_used"] = runner.queries_used
        result["metrics"] = runner.logger.snapshot()
    else:
        # random_search / bandit / ga_only (no LLM)
        result = BASELINES[args.method](runner, program, sid)
        result["sample_id"] = sid
        result["group"] = group_of(path)
        result["seed"] = cfg.seed
        result["queries_used"] = runner.queries_used
        result["metrics"] = runner.logger.snapshot()

    runner.logger.write()
    close_errors = runner.detectors.close()
    if close_errors:
        from .core import log
        log(f"RUN close errors: {close_errors}")
    print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
