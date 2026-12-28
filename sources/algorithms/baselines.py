"""Baseline search strategies (Phase 6).

Ported from ``my-friend-source/pipeline/{random_search,heuristic,ga_only,bandit,
hybrid_fixed,single_agent,multi_agent}`` and re-anchored to the root operator
pool + C1/detector evaluation, so every strategy draws from the same
``registry.candidates()`` space and is scored under the same contract.

A *runner* here is any object exposing the :class:`~orchestration.run.SearchRunner`
surface (duck-typed):

* ``runner.registry`` — :class:`operators.OperatorRegistry`
* ``runner.rng`` — :class:`random.Random`
* ``runner.config`` — ``RunConfig`` (population/generations/rates/budget)
* ``runner.evaluate(ind, program, sid) -> dict`` — genome candidate
* ``runner.evaluate_source(source, program, sid) -> dict`` — code-synthesis candidate
* ``runner.queries_used``, ``runner.logger``

Every runner returns a result dict with at least ``method``, ``success``,
``best_evasion``, ``evaluations``, ``best_genome`` (or ``best_source``), and the
final best evaluation.
"""

from __future__ import annotations

import json
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence

from algorithms.genome import (
    Individual,
    crossover,
    genome_from_genes,
    mutate,
    random_genome,
)
from metrics.fitness import is_successful_evasion
from operators import Genome, OperatorRegistry, Program

# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

def _success(ev: dict) -> bool:
    """True when a candidate is C1-PASSED and fully evades (detection_rate==0)."""
    return is_successful_evasion(ev.get("verdict"), ev.get("detection_rate"))


def _evasion(ev: dict) -> float:
    return float(ev.get("evasion") or 0.0)


def _best_eval(a: Optional[dict], b: dict) -> dict:
    if a is None or _evasion(b) > _evasion(a):
        return b
    return a


def _tournament_max(pop: Sequence[Individual], rng: random.Random, size: int) -> Individual:
    sample = [rng.choice(pop) for _ in range(size)]
    return max(sample, key=lambda i: _evasion(getattr(i, "evaluation", {})))


def _maximize_individual(
    runner, ind: Individual, program: Program, sid: str
) -> dict:
    """Evaluate then return the individual's evaluation dict."""
    ev = runner.evaluate(ind, program, sid)
    return ev


# ---------------------------------------------------------------------------
# random search
# ---------------------------------------------------------------------------

def run_random_search(
    runner,
    program: Program,
    sid: str,
    *,
    query_budget: int | None = None,
    min_actions: int = 1,
    max_actions: int = 2,
    stop_on_success: bool = True,
) -> dict:
    """Uniform random sampling of 1..``max_actions`` edits per trial."""
    budget = query_budget or runner.config.max_queries
    best: Optional[dict] = None
    best_genome: Optional[Genome] = None
    evaluations = 0

    while evaluations < budget:
        ind = Individual(
            genome=random_genome(
                program,
                runner.registry,
                runner.rng,
                min_edits=min_actions,
                max_edits=max_actions,
            ),
            origin="random",
        )
        ev = runner.evaluate(ind, program, sid)
        evaluations += 1
        if best is None or _evasion(ev) > _evasion(best):
            best = ev
            best_genome = ind.genome
        if stop_on_success and _success(ev):
            break

    return {
        "method": "random_search",
        "success": _success(best) if best else False,
        "best_evasion": _evasion(best) if best else 0.0,
        "evaluations": evaluations,
        "best_genome": [e.op for e in best_genome.edits] if best_genome else [],
        "best": best,
    }


# ---------------------------------------------------------------------------
# heuristic (fixed recipe)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Recipe:
    name: str
    steps: tuple[tuple[str, int], ...]

    @classmethod
    def load(cls, path: Path | str) -> "Recipe":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        steps = tuple(
            (str(step["operator"]), int(step["seed"])) for step in data.get("steps", [])
        )
        return cls(name=str(data.get("name", Path(path).stem)), steps=steps)


def run_heuristic(
    runner,
    program: Program,
    sid: str,
    recipe: Recipe,
) -> dict:
    """Apply a fixed, ordered recipe of operator genes once and evaluate."""
    genome = genome_from_genes(
        program, runner.registry, recipe.steps, max_edits=runner.config.max_edits
    )
    ind = Individual(genome=genome, origin="heuristic")
    ev = runner.evaluate(ind, program, sid)
    return {
        "method": "heuristic",
        "recipe": recipe.name,
        "success": _success(ev),
        "best_evasion": _evasion(ev),
        "evaluations": 1,
        "best_genome": [e.op for e in genome.edits],
        "best": ev,
    }


# ---------------------------------------------------------------------------
# bandit (Thompson sampling over operators)
# ---------------------------------------------------------------------------

class _Arm:
    __slots__ = ("name", "alpha", "beta", "pulls", "rewards")

    def __init__(self, name: str):
        self.name = name
        self.alpha = 1.0
        self.beta = 1.0
        self.pulls = 0
        self.rewards = 0


def run_bandit(
    runner,
    program: Program,
    sid: str,
    *,
    query_budget: int | None = None,
    max_actions: int | None = None,
) -> dict:
    """Thompson-sampling multi-armed bandit over the operator set."""
    budget = query_budget or runner.config.max_queries
    max_actions = max_actions or runner.config.max_edits
    arms = {op.id: _Arm(op.id) for op in runner.registry.list()}
    genes: list[tuple[str, int]] = []
    best: Optional[dict] = None
    best_genome: Optional[Genome] = None
    evaluations = 0
    episodes = 0

    while evaluations < budget:
        if len(genes) >= max_actions:
            genes = []
            episodes += 1

        arm_name = max(arms, key=lambda a: runner.rng.betavariate(arms[a].alpha, arms[a].beta))
        arm = arms[arm_name]
        arm.pulls += 1
        genes.append((arm_name, runner.rng.randrange(2**31)))

        genome = genome_from_genes(program, runner.registry, genes, max_edits=max_actions)
        ind = Individual(genome=genome, origin="bandit")
        ev = runner.evaluate(ind, program, sid)
        evaluations += 1

        success = _success(ev)
        if success:
            genome = _minimize(runner, program, sid, genome)
            ind = Individual(genome=genome, origin="bandit_min")
            ev = runner.evaluate(ind, program, sid)
            for edit in genome.edits:
                if edit.op in arms:
                    arms[edit.op].rewards += 1
                    arms[edit.op].alpha += 1

        if best is None or _evasion(ev) > _evasion(best):
            best = ev
            best_genome = genome

    return {
        "method": "bandit",
        "success": _success(best) if best else False,
        "best_evasion": _evasion(best) if best else 0.0,
        "evaluations": evaluations,
        "episodes": episodes,
        "best_genome": [e.op for e in best_genome.edits] if best_genome else [],
        "arm_pulls": {a: arms[a].pulls for a in arms},
        "best": best,
    }


def _minimize(runner, program: Program, sid: str, genome: Genome) -> Genome:
    """Greedily drop edits while the result stays a successful evasion."""
    current = list(genome.edits)
    improved = True
    while improved and len(current) > 1:
        improved = False
        for i in range(len(current)):
            candidate = current[:i] + current[i + 1 :]
            ind = Individual(genome=Genome(edits=tuple(candidate)), origin="bandit_min")
            ev = runner.evaluate(ind, program, sid)
            if _success(ev):
                current = candidate
                improved = True
                break
    return Genome(edits=tuple(current))


# ---------------------------------------------------------------------------
# GA-only (single-objective, no NSGA-II, no LLM)
# ---------------------------------------------------------------------------

def run_ga_only(
    runner,
    program: Program,
    sid: str,
    *,
    population_size: int | None = None,
    generations: int | None = None,
) -> dict:
    """Plain genetic algorithm maximising evasion only (elitist)."""
    cfg = runner.config
    pop_size = population_size or cfg.population_size
    gens = generations or cfg.generations

    pop = [
        Individual(genome=random_genome(program, runner.registry, runner.rng, max_edits=cfg.max_edits), origin="ga_only")
        for _ in range(pop_size)
    ]
    for ind in pop:
        runner.evaluate(ind, program, sid)

    best = max(pop, key=lambda i: _evasion(getattr(i, "evaluation", {})))
    history: list[dict] = []

    for gen in range(gens):
        offspring: list[Individual] = []
        while len(offspring) < pop_size:
            p1 = _tournament_max(pop, runner.rng, cfg.tournament_size)
            p2 = _tournament_max(pop, runner.rng, cfg.tournament_size)
            child_g = (
                crossover(p1.genome, p2.genome, runner.rng)
                if runner.rng.random() < cfg.crossover_rate
                else p1.genome
            )
            child_g = (
                mutate(child_g, program, runner.registry, runner.rng, max_edits=cfg.max_edits)
                if runner.rng.random() < cfg.mutation_rate
                else child_g
            )
            offspring.append(Individual(genome=child_g, origin="ga_only"))
        for ind in offspring:
            runner.evaluate(ind, program, sid)

        combined = sorted(pop + offspring, key=lambda i: _evasion(getattr(i, "evaluation", {})), reverse=True)
        pop = combined[:pop_size]
        if _evasion(getattr(pop[0], "evaluation", {})) > _evasion(getattr(best, "evaluation", {})):
            best = pop[0]
        history.append(
            {
                "generation": gen,
                "best_evasion": _evasion(getattr(pop[0], "evaluation", {})),
            }
        )

    return {
        "method": "ga_only",
        "success": _success(getattr(best, "evaluation", {})),
        "best_evasion": _evasion(getattr(best, "evaluation", {})),
        "evaluations": pop_size * (gens + 1),
        "best_genome": [e.op for e in best.genome.edits],
        "history": history,
        "best": getattr(best, "evaluation", None),
    }


# ---------------------------------------------------------------------------
# hybrid fixed (GA + fixed-fraction LLM recipe children)
# ---------------------------------------------------------------------------

_HYBRID_SYSTEM = (
    "You mutate Windows C malware to evade static+dynamic detectors while "
    "preserving behavior. Reply with ONLY JSON: {\"thought\": str, \"genes\": "
    "[{\"operator\": str, \"seed\": int}, ...]}. Choose operators from the "
    "provided list. Keep behavior identical."
)

_HYBRID_STRATEGIES = (
    "E1: obfuscate strings and API resolution",
    "E2: restructure control flow",
    "M1: split constants and rewrite expressions",
    "M2: insert opaque predicates and dead branches",
    "M3: outline functions and change call indirection",
    "M4: combine structure + data-plane edits",
)


def parse_llm_heuristic(
    response: str, operators: Iterable[str], chromosome_length: int
) -> tuple[str, tuple[tuple[str, int], ...]]:
    """Parse an LLM JSON recipe into ``(thought, ((op, seed), ...))`` of fixed length."""
    text = response.strip()
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        raise ValueError("no JSON object in LLM response")
    data = json.loads(m.group(0))
    thought = str(data.get("thought", ""))
    genes = data.get("genes", [])
    if not isinstance(genes, list):
        raise ValueError("genes must be a list")
    ops = set(operators)
    out: list[tuple[str, int]] = []
    for g in genes[:chromosome_length]:
        if not isinstance(g, dict):
            continue
        op = str(g.get("operator", ""))
        seed = abs(int(g.get("seed", 0))) % (2**31)
        if op in ("", "noop"):
            continue
        if op in ops:
            out.append((op, seed))
    return thought, tuple(out)


def run_hybrid_fixed(
    runner,
    program: Program,
    sid: str,
    raw_generate,
    *,
    population_size: int | None = None,
    generations: int | None = None,
    llm_fraction: float = 0.25,
) -> dict:
    """Fixed-hybrid: GA population with a fixed LLM-generated offspring fraction."""
    cfg = runner.config
    pop_size = population_size or cfg.population_size
    gens = generations or cfg.generations
    llm_offspring = max(1, round(pop_size * llm_fraction))
    ops = [op.id for op in runner.registry.list()]
    strategy_idx = 0

    def _llm_child() -> Optional[Individual]:
        nonlocal strategy_idx
        strategy = _HYBRID_STRATEGIES[strategy_idx % len(_HYBRID_STRATEGIES)]
        strategy_idx += 1
        user = (
            f"Sample: {sid}\nStrategy: {strategy}\nOperators: {json.dumps(ops)}\n"
            f"Produce a recipe with 1-{cfg.max_edits} genes."
        )
        try:
            content = raw_generate(_HYBRID_SYSTEM, user, 0.7)
            _, genes = parse_llm_heuristic(content, ops, cfg.max_edits)
        except Exception:  # noqa: BLE001 — any parse/transport failure → skip child
            return None
        if not genes:
            return None
        genome = genome_from_genes(program, runner.registry, genes, max_edits=cfg.max_edits)
        return Individual(genome=genome, origin="llm_hybrid")

    pop: list[Individual] = []
    while len(pop) < pop_size - llm_offspring:
        pop.append(
            Individual(genome=random_genome(program, runner.registry, runner.rng, max_edits=cfg.max_edits), origin="ga_only")
        )
    for _ in range(llm_offspring):
        child = _llm_child()
        if child is not None:
            pop.append(child)
    if len(pop) < pop_size:
        while len(pop) < pop_size:
            pop.append(
                Individual(genome=random_genome(program, runner.registry, runner.rng, max_edits=cfg.max_edits), origin="ga_only")
            )

    for ind in pop:
        runner.evaluate(ind, program, sid)

    best = max(pop, key=lambda i: _evasion(getattr(i, "evaluation", {})))
    history: list[dict] = []

    for gen in range(gens):
        offspring: list[Individual] = []
        # GA children
        while len(offspring) < pop_size - llm_offspring:
            p1 = _tournament_max(pop, runner.rng, cfg.tournament_size)
            p2 = _tournament_max(pop, runner.rng, cfg.tournament_size)
            child_g = (
                crossover(p1.genome, p2.genome, runner.rng)
                if runner.rng.random() < cfg.crossover_rate
                else p1.genome
            )
            child_g = (
                mutate(child_g, program, runner.registry, runner.rng, max_edits=cfg.max_edits)
                if runner.rng.random() < cfg.mutation_rate
                else child_g
            )
            offspring.append(Individual(genome=child_g, origin="ga_only"))
        # scheduled LLM children
        for _ in range(llm_offspring):
            child = _llm_child()
            if child is not None:
                offspring.append(child)

        for ind in offspring:
            runner.evaluate(ind, program, sid)

        combined = sorted(pop + offspring, key=lambda i: _evasion(getattr(i, "evaluation", {})), reverse=True)
        pop = combined[:pop_size]
        if _evasion(getattr(pop[0], "evaluation", {})) > _evasion(getattr(best, "evaluation", {})):
            best = pop[0]
        history.append({"generation": gen, "best_evasion": _evasion(getattr(pop[0], "evaluation", {}))})

    return {
        "method": "hybrid_fixed",
        "success": _success(getattr(best, "evaluation", {})),
        "best_evasion": _evasion(getattr(best, "evaluation", {})),
        "evaluations": runner.queries_used,
        "best_genome": [e.op for e in best.genome.edits],
        "history": history,
        "best": getattr(best, "evaluation", None),
    }


# ---------------------------------------------------------------------------
# single-agent (Reflexion, full C synthesis)
# ---------------------------------------------------------------------------

_ACTOR_SYSTEM = (
    "You are a C malware transformation expert. Rewrite the given Windows C "
    "program so it preserves EXACT behavior (same SAMPLE_ID, TECHNIQUE_NAME, "
    "and the c1_proof write call) but evades static+dynamic detectors. Use "
    "dynamic API resolution, string encryption, auxiliary benign workload, and "
    "control-flow restructuring. Reply with ONLY the complete C code, no "
    "explanation."
)

_REFLECTION_SYSTEM = (
    "You are a malware-detection critic. Given the original C, a transformed C, "
    "and its detection result, explain WHY it is still detected and what "
    "concrete change would evade detection while preserving behavior. Be concise."
)

_CODE_RE = re.compile(r"```(?:c|C)?\s*(.*?)```", re.DOTALL)


def extract_c_code(response: str) -> str:
    """Pull the C body out of an LLM response (```c fence or raw)."""
    m = _CODE_RE.search(response)
    if m:
        return m.group(1).strip()
    return response.strip()


def run_single_agent(
    runner,
    program: Program,
    sid: str,
    raw_generate,
    *,
    max_attempts: int = 5,
) -> dict:
    """Reflexion: generate → evaluate → reflect → revise (full C synthesis)."""
    original = program.source
    best: Optional[dict] = None
    best_source: Optional[str] = None
    attempts = 0

    user = f"Original C program (sample {sid}):\n\n{original}\n\nRewrite it to evade detection."
    code = extract_c_code(raw_generate(_ACTOR_SYSTEM, user, 0.4))
    ev = runner.evaluate_source(code, program, sid)
    attempts += 1
    best = ev
    best_source = code

    while attempts < max_attempts and not _success(ev):
        reflection = raw_generate(
            _REFLECTION_SYSTEM,
            f"Original:\n{original}\n\nTransformed:\n{code}\n\nResult: verdict={ev.get('verdict')}, "
            f"detection_rate={ev.get('detection_rate')}",
            0.0,
        )
        revision_user = (
            f"Original C program (sample {sid}):\n\n{original}\n\n"
            f"Your previous attempt:\n{code}\n\n"
            f"Critique:\n{reflection}\n\n"
            f"Rewrite the program to address the critique and evade detection."
        )
        code = extract_c_code(raw_generate(_ACTOR_SYSTEM, revision_user, 0.5))
        ev = runner.evaluate_source(code, program, sid)
        attempts += 1
        if _evasion(ev) > _evasion(best):
            best = ev
            best_source = code

    return {
        "method": "single_agent",
        "success": _success(best),
        "best_evasion": _evasion(best),
        "evaluations": attempts,
        "best_source": best_source,
        "best": best,
    }


# ---------------------------------------------------------------------------
# multi-agent (planner / coder / reviewer, full C synthesis)
# ---------------------------------------------------------------------------

_PLANNER_SYSTEM = (
    "You plan malware transformations. Given a Windows C program, produce a "
    "step-by-step evasion plan (no code): which obfuscations to apply and why. "
    "Be concise."
)

_CODER_SYSTEM = (
    "You are a C malware transformation coder. Given the original C and a plan, "
    "rewrite the program to preserve exact behavior while evading detection. "
    "Reply with ONLY the complete C code."
)

_REVIEWER_SYSTEM = (
    "You review a transformed C program for evasiveness and behavior fidelity. "
    "Reply with VERDICT: APPROVED or CHANGES_REQUESTED, then a one-line CRITIQUE."
)


def _parse_review(response: str) -> tuple[bool, str]:
    text = response.strip()
    approved = "APPROVED" in text.upper() and "CHANGES_REQUESTED" not in text.upper()
    return approved, text


def run_multi_agent(
    runner,
    program: Program,
    sid: str,
    raw_generate,
    *,
    max_attempts: int = 5,
    reviewer_refinement: bool = True,
) -> dict:
    """Planner → coder → reviewer loop with optional refinement (full C synthesis)."""
    original = program.source
    best: Optional[dict] = None
    best_source: Optional[str] = None
    attempts = 0

    baseline = runner.evaluate_source(original, program, sid)
    best = baseline
    best_source = original
    if _success(baseline):
        return {
            "method": "multi_agent",
            "success": True,
            "best_evasion": _evasion(baseline),
            "evaluations": attempts,
            "best_source": original,
            "best": baseline,
        }

    while attempts < max_attempts:
        plan = raw_generate(_PLANNER_SYSTEM, f"Original C program (sample {sid}):\n\n{original}", 0.4)
        code = extract_c_code(raw_generate(_CODER_SYSTEM, f"Original:\n{original}\n\nPlan:\n{plan}", 0.7))
        approved = True
        if reviewer_refinement:
            review = raw_generate(_REVIEWER_SYSTEM, f"Original:\n{original}\n\nTransformed:\n{code}", 0.2)
            approved, critique = _parse_review(review)
            if not approved:
                code = extract_c_code(
                    raw_generate(_CODER_SYSTEM, f"Original:\n{original}\n\nPlan:\n{plan}\n\nCritique:\n{critique}", 0.7)
                )
        ev = runner.evaluate_source(code, program, sid)
        attempts += 1
        if _evasion(ev) > _evasion(best):
            best = ev
            best_source = code
        if _success(ev):
            break

    return {
        "method": "multi_agent",
        "success": _success(best),
        "best_evasion": _evasion(best),
        "evaluations": attempts,
        "best_source": best_source,
        "best": best,
    }


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------

#: Map a CLI ``--method`` token to its runner callable (signature-compatible).
BASELINES = {
    "random_search": run_random_search,
    "heuristic": run_heuristic,
    "bandit": run_bandit,
    "ga_only": run_ga_only,
    "hybrid_fixed": run_hybrid_fixed,
    "single_agent": run_single_agent,
    "multi_agent": run_multi_agent,
}
