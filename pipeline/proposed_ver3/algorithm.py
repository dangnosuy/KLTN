from __future__ import annotations

import hashlib
import json
import math
import random
import re
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from pipeline.detectors.core import log
from pipeline.ga_only.operators import Gene, TigressPool
from pipeline.single_agent.algorithm import extract_c_code


def node_ok(node) -> bool:
    return bool(node and getattr(node, "end", 0) > getattr(node, "start", 0))

PROPOSED_LLM_SYSTEM = """You are the Co-Evolutionary Semantic Agent in an adaptive hybrid evasion optimization framework (Proposed C2 + NSGA-II + Semantic Reflexion).
You operate as an equal co-evolutionary partner alongside Genetic Algorithm (GA) syntactic transformations to synthesize evasive, compact, and functionally faithful C programs that pass C1 behavioral proof verification.

Advanced evasion & normalization repertoire:
1. Stealth API & PEB/Hash Resolution: resolve Win32 APIs dynamically via LoadLibraryA/GetProcAddress or PEB->Ldr export walking (DJB2/ROR13) with stack-constructed or XOR/RC4-decoded strings to eliminate suspicious IAT imports and plaintext IOCs.
2. Control-Flow Flattening & Opaque Dispatch: restructure critical execution paths into switch-based state dispatchers with opaque arithmetic predicates and interleaved benign branches to disrupt static CFG/n-gram/MalConv signatures.
3. EMBER Feature & Entropy Normalization: integrate realistic, compiler-non-eliminable auxiliary workloads (CRC32 checksums, 4x4 matrix ops, structured config/lookup tables) to balance PE section entropy and statistical distributions without bloating binary size.
4. CAPE Behavioral Chain Disruption: break recognizable malicious API call sequences (e.g., alloc-write-execute/create-file-exec chains) by interleaving benign Win32/CRT operations, indirect memory/buffer staging, and timing-safe execution flow while strictly preserving payload semantics and C1 proof output.
5. Semantic Crossover & Repair: fuse complementary evasion mechanisms from two parent variants or surgically fix compiler/C1/detector bottlenecks using exact diagnostic feedback.

Output format:
Option B (Operator Sequence Recipe - FAST & RECOMMENDED when pool operators suffice):
Return exactly one JSON object with keys "thought" and "genes" using only the available operators:
{"thought": "...", "genes": [{"operator": "...", "seed": 42}, ...]}
Prefer 1-2 real (non-noop) operators and fill remaining positions with {"operator": "noop", "seed": 0};
stacking multiple heavy operators usually degrades PE section entropy/IAT features and C1 pass rate.

Option A (Semantic Synthesis / Surgery / Crossover - use when pool operators hit a semantic bottleneck):
Return ONE complete, compilable, self-contained C program inside a single ```c ... ``` code block. Never use `// ...` or `/* ... */` placeholders, and NEVER emit large hardcoded lookup tables (e.g. 256-entry CRC tables); use compact loops instead."""


@dataclass(frozen=True)
class ProposedConfig:
    population_size: int = 8
    generations: int = 5
    chromosome_length: int = 4
    tournament_size: int = 3
    crossover_rate: float = 0.70
    mutation_rate: float = 0.20
    noop_rate: float = 0.25
    stagnation_patience: int = 2
    failure_rate_threshold: float = 0.50
    max_llm_calls: int = 6
    max_llm_tokens: int = 0  # 0 = unlimited token budget
    max_evaluations: int = 48
    seed: int = 0
    semantic_crossover_rate: float = 0.25
    enable_coevolution: bool = True
    # --- V-R: LLM reads the real failure (compiler stderr / C1 trace) and repairs ---
    enable_repair: bool = True
    max_repairs_per_candidate: int = 2
    max_repairs_per_run: int = 3
    # --- V-O: LLM invents a NEW source-transformation operator, validated, then registered ---
    enable_operator_synthesis: bool = True
    max_synthesized_ops: int = 2
    # --- L3b: LLM repairs an UNDERPERFORMING existing operator (new id, A/B vs old) ---
    enable_operator_refine: bool = True
    max_op_refines_per_run: int = 2
    op_refine_min_uses: int = 3
    synthesis_stagnation_depth: int = 2

    def __post_init__(self):
        integers = (
            self.population_size,
            self.generations,
            self.chromosome_length,
            self.tournament_size,
            self.stagnation_patience,
            self.max_llm_calls,
            self.max_evaluations,
        )
        if any(isinstance(val, bool) or not isinstance(val, int) or val <= 0 for val in integers):
            raise ValueError("All integer configurations must be positive integers")
        if self.tournament_size > self.population_size:
            raise ValueError("tournament_size cannot exceed population_size")
        for rate_name in ("crossover_rate", "mutation_rate", "noop_rate", "failure_rate_threshold", "semantic_crossover_rate"):
            val = getattr(self, rate_name)
            if not isinstance(val, (int, float)) or not 0 <= val <= 1:
                raise ValueError(f"{rate_name} must be within [0, 1]")


@dataclass(eq=False)
class ProposedIndividual:
    genes: tuple[Gene, ...] = ()
    thought: str = "Standard EA individual"
    origin: str = "ea"
    fitness: float = 0.0
    objectives: tuple[float, float] = (0.0, 0.0)  # (evasion_fitness, compactness_ratio)
    rank: int = 0
    crowding_distance: float = 0.0
    source: str | None = None
    evaluation: dict | None = None
    custom_code: str | None = None

    @property
    def key(self):
        gene_key = tuple((gene.operator, gene.seed) for gene in self.genes)
        if self.custom_code:
            return ("custom_code", hashlib.sha256(self.custom_code.encode("utf-8")).hexdigest(), gene_key)
        return gene_key


Generate = Callable[[str, str, float], str]
Evaluator = Callable[[Path], tuple[float, dict]]


# ---------------------------------------------------------------------------
# NSGA-II Core Algorithms
# ---------------------------------------------------------------------------

def dominates(ind1: ProposedIndividual, ind2: ProposedIndividual) -> bool:
    """True if ind1 Pareto-dominates ind2 (both objectives are maximized)."""
    o1, o2 = ind1.objectives, ind2.objectives
    greater_or_equal = (o1[0] >= o2[0]) and (o1[1] >= o2[1])
    strictly_better = (o1[0] > o2[0]) or (o1[1] > o2[1])
    return greater_or_equal and strictly_better


def fast_non_dominated_sort(population: list[ProposedIndividual]) -> list[list[ProposedIndividual]]:
    """Fast Non-Dominated Sorting algorithm from Deb et al. (NSGA-II)."""
    dominated_solutions: dict[int, list[int]] = {i: [] for i in range(len(population))}
    domination_counts: list[int] = [0] * len(population)
    fronts: list[list[int]] = [[]]

    for p in range(len(population)):
        for q in range(len(population)):
            if dominates(population[p], population[q]):
                dominated_solutions[p].append(q)
            elif dominates(population[q], population[p]):
                domination_counts[p] += 1
        if domination_counts[p] == 0:
            population[p].rank = 1
            fronts[0].append(p)

    current_front_idx = 0
    while current_front_idx < len(fronts) and fronts[current_front_idx]:
        next_front: list[int] = []
        for p in fronts[current_front_idx]:
            for q in dominated_solutions[p]:
                domination_counts[q] -= 1
                if domination_counts[q] == 0:
                    population[q].rank = current_front_idx + 2
                    next_front.append(q)
        current_front_idx += 1
        if next_front:
            fronts.append(next_front)

    return [[population[idx] for idx in front] for front in fronts if front]


def assign_crowding_distance(front: list[ProposedIndividual]) -> None:
    """Assign crowding distance to a single Pareto front."""
    size = len(front)
    if size == 0:
        return
    for ind in front:
        ind.crowding_distance = 0.0

    if size <= 2:
        for ind in front:
            ind.crowding_distance = float("inf")
        return

    num_objectives = len(front[0].objectives)
    for m in range(num_objectives):
        front.sort(key=lambda ind: ind.objectives[m])
        front[0].crowding_distance = float("inf")
        front[-1].crowding_distance = float("inf")
        obj_range = front[-1].objectives[m] - front[0].objectives[m]
        if obj_range > 1e-9:
            for i in range(1, size - 1):
                front[i].crowding_distance += (front[i + 1].objectives[m] - front[i - 1].objectives[m]) / obj_range


def crowded_comparison(ind1: ProposedIndividual, ind2: ProposedIndividual) -> bool:
    """True if ind1 is strictly preferred over ind2 in NSGA-II."""
    if ind1.rank < ind2.rank:
        return True
    if ind1.rank == ind2.rank:
        return ind1.crowding_distance > ind2.crowding_distance
    return False


def environmental_selection(
    combined: list[ProposedIndividual], target_size: int
) -> list[ProposedIndividual]:
    """Select the best target_size individuals from combined population."""
    fronts = fast_non_dominated_sort(combined)
    survivors: list[ProposedIndividual] = []

    for front in fronts:
        assign_crowding_distance(front)
        if len(survivors) + len(front) <= target_size:
            survivors.extend(front)
        else:
            needed = target_size - len(survivors)
            front.sort(key=lambda ind: ind.crowding_distance, reverse=True)
            survivors.extend(front[:needed])
            break

    return survivors


def calculate_2d_hypervolume(front: list[ProposedIndividual]) -> float:
    """Compute exact 2D hypervolume for non-dominated front against reference point (0, 0)."""
    if not front:
        return 0.0
    # Collect non-zero points and sort by obj[0] ascending
    pts = [(ind.objectives[0], ind.objectives[1]) for ind in front if ind.objectives[0] > 0 and ind.objectives[1] > 0]
    if not pts:
        return 0.0
    pts = sorted(set(pts), key=lambda p: p[0])

    hv = 0.0
    prev_x = 0.0
    for i in range(len(pts)):
        curr_x, curr_y = pts[i]
        width = curr_x - prev_x
        # Height is max y from i to end
        max_y = max(p[1] for p in pts[i:])
        hv += width * max_y
        prev_x = curr_x
    return hv


# ---------------------------------------------------------------------------
# Proposed Runner (C2 Coordinator + NSGA-II + Reflexion)
# ---------------------------------------------------------------------------

def parse_llm_genes(response: str, operators: set[str], chromosome_length: int) -> tuple[str, tuple[Gene, ...]]:
    if "```c" in response.lower() or "#include" in response:
        raise ValueError("LLM returned incomplete/invalid C code instead of JSON genes")
    start = response.find("{")
    if start < 0:
        raise ValueError("LLM response contains no JSON object")
    document, _ = json.JSONDecoder().raw_decode(response[start:])
    if not isinstance(document, dict) or not {"thought", "genes"}.issubset(document.keys()):
        raise ValueError("LLM JSON must contain thought and genes")
    thought = document["thought"]
    raw_genes = document["genes"]
    if not isinstance(thought, str) or not thought.strip():
        raise ValueError("thought must be non-empty string")
    if not isinstance(raw_genes, list):
        raise ValueError("genes must be a list")

    genes = []
    for item in raw_genes[:chromosome_length]:
        if isinstance(item, str):
            op = item.strip().lower()
            if op in operators or op == "noop":
                genes.append(Gene(op, 42))
            continue
        if not isinstance(item, dict):
            continue
        op = item.get("operator") or item.get("name")
        if not op or (op not in operators and op != "noop"):
            continue
        seed = item.get("seed", 42)
        if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed < 2**31:
            try:
                seed = int(seed) % (2**31)
            except Exception:
                seed = 42
        genes.append(Gene(op, seed))

    while len(genes) < chromosome_length:
        genes.append(Gene("noop", 0))

    return thought.strip(), tuple(genes)


class ProposedRunner:
    def __init__(
        self,
        pool: TigressPool,
        evaluator: Evaluator,
        generate: Generate | None = None,
        config: ProposedConfig | None = None,
    ):
        self.pool = pool
        self.evaluator = evaluator
        self.generate = generate
        self.config = config or ProposedConfig()
        self.random = random.Random(self.config.seed)
        self.evaluations = 0
        self.llm_calls = 0
        self.best_hv = 0.0
        self.last_hypervolume = 0.0
        self.stagnation_counter = 0
        self.c2_decisions: list[dict] = []
        self._source_cache: dict[str, tuple[float, dict]] = {}
        self._op_best: dict[str, float] = {}
        self._repair_counts: dict[str, int] = {}   # candidate sha256 -> repairs done
        self._stagnation_triggers: int = 0         # times TRIGGER_LLM_STAGNATION fired
        self._op_uses: dict[str, int] = {}         # op_id -> times applied in evaluated candidates
        self._op_fail_notes: dict[str, list] = {}  # op_id -> [(build, error)] from failed candidates
        self._op_refines: dict[str, int] = {}      # op_id -> refines done
        self._op_refines_run: int = 0
        self._repairs_done: int = 0                # total repairs this run
        self._synthesized: list[str] = []          # ids of LLM-invented operators
        self._last_pareto: list = []

    def _llm_budget_exhausted(self) -> bool:
        if not self.generate or self.llm_calls >= self.config.max_llm_calls:
            return True
        max_tokens = getattr(self.config, "max_llm_tokens", 0)
        if max_tokens > 0:
            owner = getattr(self.generate, "__self__", None)
            used = getattr(owner, "total_tokens_used", 0)
            if isinstance(used, int) and used >= max_tokens:
                return True
        return False

    def _sample_gene(self, exclude_ops: set[str] | None = None) -> Gene:
        # Draw exactly like GARunner._gene (tuple order, no excludes) so EA offspring are RNG-comparable with GA-Only
        if self.random.random() < self.config.noop_rate:
            return Gene("noop", 0)
        return Gene(self.random.choice(tuple(self.pool.operators)), self.random.randrange(2**31))

    def _random_individual(self, origin: str = "initial") -> ProposedIndividual:
        # Draw genes exactly like GARunner._gene so initial populations are RNG-aligned with GA-Only
        genes: list[Gene] = []
        for _ in range(self.config.chromosome_length):
            if self.random.random() < self.config.noop_rate:
                genes.append(Gene("noop", 0))
            else:
                genes.append(Gene(self.random.choice(tuple(self.pool.operators)), self.random.randrange(2**31)))
        return ProposedIndividual(genes=tuple(genes), origin=origin)

    def _tournament(self, population: list[ProposedIndividual]) -> ProposedIndividual:
        sample = self.random.sample(population, self.config.tournament_size)
        best = sample[0]
        for ind in sample[1:]:
            if crowded_comparison(ind, best):
                best = ind
        return best

    def _crossover(
        self, parent1: ProposedIndividual, parent2: ProposedIndividual
    ) -> tuple[ProposedIndividual, ProposedIndividual]:
        if parent1.custom_code or parent2.custom_code:
            p1_genes = parent1.genes
            p2_genes = parent2.genes
            if parent1.custom_code and not parent2.custom_code:
                hybrid_genes = tuple(
                    g2 if (g2.operator != "noop" and self.random.random() < 0.5) else g1
                    for g1, g2 in zip(p1_genes, p2_genes)
                )
                return (
                    ProposedIndividual(
                        hybrid_genes,
                        custom_code=parent1.custom_code,
                        thought=f"Hybrid GA+LLM({parent1.thought})",
                        origin="hybrid_ea_llm",
                    ),
                    ProposedIndividual(p2_genes, origin="ea"),
                )
            if parent2.custom_code and not parent1.custom_code:
                hybrid_genes = tuple(
                    g1 if (g1.operator != "noop" and self.random.random() < 0.5) else g2
                    for g1, g2 in zip(p1_genes, p2_genes)
                )
                return (
                    ProposedIndividual(
                        hybrid_genes,
                        custom_code=parent2.custom_code,
                        thought=f"Hybrid GA+LLM({parent2.thought})",
                        origin="hybrid_ea_llm",
                    ),
                    ProposedIndividual(p1_genes, origin="ea"),
                )
            return (
                ProposedIndividual(parent1.genes, custom_code=parent1.custom_code, thought=parent1.thought, origin=parent1.origin),
                ProposedIndividual(parent2.genes, custom_code=parent2.custom_code, thought=parent2.thought, origin=parent2.origin),
            )
        if self.random.random() >= self.config.crossover_rate:
            return ProposedIndividual(parent1.genes), ProposedIndividual(parent2.genes)
        first, second = [], []
        for g1, g2 in zip(parent1.genes, parent2.genes):
            if self.random.random() < 0.5:
                first.append(g1)
                second.append(g2)
            else:
                first.append(g2)
                second.append(g1)
        return ProposedIndividual(tuple(first)), ProposedIndividual(tuple(second))

    def _mutate(self, individual: ProposedIndividual) -> ProposedIndividual:
        if self.random.random() >= self.config.mutation_rate:
            return individual
        genes = list(individual.genes)
        if not genes:
            return individual
        idx = self.random.randrange(len(genes))
        existing_ops = {g.operator for i, g in enumerate(genes) if i != idx and g.operator != "noop"}
        genes[idx] = self._sample_gene(exclude_ops=existing_ops)
        if individual.custom_code:
            return ProposedIndividual(
                tuple(genes),
                custom_code=individual.custom_code,
                thought=individual.thought,
                origin="hybrid_ea_llm",
            )
        return ProposedIndividual(tuple(genes))

    @staticmethod
    def _is_valid_c_candidate(code: str, original_source: str = "") -> bool:
        if not code or len(code.strip()) < 30:
            return False
        if "main(" not in code and "main (" not in code:
            return False
        stub_markers = ("// ...", "/* ... */", "// remaining", "// rest of", "TODO:", "<existing_code>")
        if any(m in code for m in stub_markers):
            return False
        if original_source and ("write_c1_proof" in original_source or "c1_proof.h" in original_source):
            if "c1_proof" not in code and "write_c1_proof" not in code:
                return False
        return True

    @staticmethod
    def _extract_header_context(source_text: str, source_path: Path | None) -> str:
        if not source_path:
            return ""
        headers: list[str] = []
        for m in re.finditer(r'#include\s+"([^"]+)"', source_text):
            rel = m.group(1)
            cand = (source_path.parent / rel).resolve()
            if cand.is_file():
                try:
                    txt = cand.read_text(encoding="utf-8", errors="replace")[:1800]
                    headers.append(f"// Header {rel}:\n{txt}")
                except Exception:
                    pass
        if not headers:
            return ""
        return "\n[Local Headers Context]\n" + "\n".join(headers[:2]) + "\n"

    @staticmethod
    def _detector_breakdown(evaluation: dict | None) -> dict:
        if not isinstance(evaluation, dict):
            return {}
        dets = evaluation.get("detectors")
        if not isinstance(dets, dict):
            return {"build": evaluation.get("build"), "error": (evaluation.get("error") or evaluation.get("compiler_stderr") or "")[-250:]}
        out: dict = {}
        for name, info in dets.items():
            if not isinstance(info, dict):
                continue
            entry: dict = {
                "verdict": info.get("verdict"),
                "detected": info.get("detected"),
                "score": info.get("score"),
            }
            if info.get("threat_names"):
                entry["threat_names"] = info["threat_names"]
            behavior = info.get("behavior")
            if isinstance(behavior, dict):
                if behavior.get("evidence"):
                    entry["signatures"] = behavior["evidence"]
                dims = behavior.get("dimensions")
                if isinstance(dims, list):
                    entry["dimensions"] = [d.get("name") for d in dims if isinstance(d, dict) and d.get("name")]
            out[name] = entry
        return out

    @staticmethod
    def _select_reflexion_targets(
        pareto_front: list[ProposedIndividual],
        candidate_pool: list[ProposedIndividual] | None = None,
    ) -> list[ProposedIndividual]:
        merged = list(pareto_front) + list(candidate_pool or [])
        merged.sort(key=lambda x: (x.fitness, x.objectives[1]), reverse=True)
        unique: list[ProposedIndividual] = []
        seen: set[str] = set()
        for ind in merged:
            key = ""
            if isinstance(ind.evaluation, dict):
                key = str(ind.evaluation.get("source_sha256") or "")
            if not key:
                key = f"{ind.custom_code or ''}|{[(g.operator, g.seed) for g in ind.genes]}"
            if key in seen:
                continue
            seen.add(key)
            unique.append(ind)
        return unique

    def _read_ind_source(self, ind: ProposedIndividual, fallback_text: str) -> str:
        if ind.custom_code:
            return ind.custom_code
        if ind.source:
            p = Path(ind.source)
            if p.is_file():
                try:
                    return p.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    pass
        return fallback_text

    def _evaluate_individual(
        self, ind: ProposedIndividual, original: Path, candidate: Path
    ) -> ProposedIndividual:
        if ind.custom_code:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_text(ind.custom_code, encoding="utf-8")
            for item in original.parent.iterdir():
                if item.name == original.name or item.name == "candidates" or item.name == "output":
                    continue
                target = candidate.parent / item.name
                if item.is_dir() and not target.exists():
                    shutil.copytree(item, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("candidates", "output"))
                elif item.is_file() and not target.exists():
                    shutil.copyfile(item, target)
            if "../" in ind.custom_code:
                parent_dir = original.parent.parent
                for item in parent_dir.iterdir():
                    if item.name == original.parent.name or item.name == "candidates" or item.name == "output":
                        continue
                    target = candidate.parent.parent / item.name
                    if item.is_dir() and not target.exists():
                        shutil.copytree(item, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("candidates", "output"))
                    elif item.is_file() and not target.exists():
                        shutil.copyfile(item, target)
            trace = [{"operator": "semantic_c_rewrite", "seed": 0}]
            active_genes = [g for g in ind.genes if g.operator != "noop"]
            if active_genes:
                tmp_base = candidate.with_suffix(".llm_base.c")
                shutil.copyfile(candidate, tmp_base)
                try:
                    extra_trace = self.pool.transform(tmp_base, tuple(active_genes), candidate)
                    trace.extend(extra_trace)
                finally:
                    tmp_base.unlink(missing_ok=True)
        else:
            trace = self.pool.transform(original, ind.genes, candidate)
        digest = hashlib.sha256(candidate.read_bytes()).hexdigest()

        orig_bytes = max(1, original.stat().st_size)
        cand_bytes = max(1, candidate.stat().st_size)
        compactness = orig_bytes / (orig_bytes + max(0, cand_bytes - orig_bytes))
        compactness = max(0.0, min(1.0, compactness))

        if digest in self._source_cache:
            fitness, details = self._source_cache[digest]
            evaluation = dict(details)
            evaluation["cached"] = True
        else:
            if self.evaluations >= self.config.max_evaluations:
                raise StopIteration("Evaluation budget exhausted")
            fitness, details = self.evaluator(candidate)
            self.evaluations += 1
            evaluation = dict(details)
            self._source_cache[digest] = (fitness, details)

        evaluation["source_sha256"] = digest
        evaluation["trace"] = trace
        evaluation["compactness"] = compactness

        if evaluation.get("build") != "PASSED":
            fitness = 0.0
            compactness = 0.0

        ind.fitness = float(fitness)
        ind.objectives = (float(fitness), float(compactness))
        ind.source = str(candidate)
        ind.evaluation = evaluation
        for g in ind.genes:
            if g.operator == "noop":
                continue
            self._op_uses[g.operator] = self._op_uses.get(g.operator, 0) + 1
            if evaluation.get("build") != "PASSED":
                notes = self._op_fail_notes.setdefault(g.operator, [])
                if len(notes) < 4:
                    note = (evaluation.get("error") or evaluation.get("compiler_stderr")
                            or (f"C1: {json.dumps(evaluation.get('c1_verifier'))[:200]}" if evaluation.get("c1_verifier") else "no diagnostic"))
                    notes.append(str(note)[:300])
        if evaluation.get("build") == "PASSED" and ind.fitness > 0:
            for g in ind.genes:
                if g.operator != "noop":
                    if ind.fitness > self._op_best.get(g.operator, 0.0):
                        self._op_best[g.operator] = ind.fitness
        return ind

    def _generate_semantic_seeds(
        self, source_text: str, source_path: Path | None, seed_count: int
    ) -> list[ProposedIndividual]:
        if seed_count <= 0 or self._llm_budget_exhausted():
            return []
        from concurrent.futures import ThreadPoolExecutor

        header_context = self._extract_header_context(source_text, source_path)
        seed_strategies = [
            (
                "Stealth API & String Normalization",
                "Eliminate suspicious static IAT imports via LoadLibraryA/GetProcAddress with stack-constructed or XOR-decoded strings (only use PEB->Ldr if already defined in original source; MinGW winternl.h lacks DllBase).",
                0.35,
            ),
            (
                "CFG Dispatch & Behavioral Dilution",
                "Restructure main execution into a switch-state dispatcher with opaque predicates, and interleave a compact benign computational workload (CRC32/matrix ops) to normalize PE entropy and CAPE behavioral chains.",
                0.55,
            ),
        ]
        jobs = []
        for idx in range(min(seed_count, len(seed_strategies), self.config.max_llm_calls - self.llm_calls)):
            strat_name, strat_desc, temp = seed_strategies[idx]
            self.llm_calls += 1
            prompt = f"""Gen-0 Co-Evolutionary Semantic Seeding (Seed {idx + 1}: {strat_name})
Synthesize a high-quality, compact, evasive C variant from the original program to seed Generation 0 alongside GA syntactic individuals.

[Assigned Strategy: {strat_name}]
{strat_desc}

[Strict Requirements]
1. Return ONE complete, compilable C program inside a single ```c ... ``` code block.
2. NEVER use `// ...` or `/* ... */` placeholders or omit existing functions/headers.
3. Strictly preserve payload semantics, canary checks, and C1 proof output.
{header_context}
[Original C Source]
```c
{source_text}
```"""
            jobs.append((strat_name, temp, prompt))

        def _call(job):
            strat_name, temp, prompt = job
            try:
                raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, temp)
                blocks = re.findall(r"```(?:c|cpp)?\s*\n(.*?)\n```", raw, flags=re.DOTALL | re.IGNORECASE)
                code = blocks[0] if blocks else extract_c_code(raw)
                if self._is_valid_c_candidate(code, source_text):
                    return ProposedIndividual(
                        genes=tuple(Gene("noop", 0) for _ in range(self.config.chromosome_length)),
                        thought=f"Gen-0 Semantic Seed: {strat_name}",
                        origin="llm_seed",
                        custom_code=code,
                    )
            except Exception:
                return None
            return None

        seeds: list[ProposedIndividual] = []
        if len(jobs) == 1:
            res = _call(jobs[0])
            if res is not None:
                seeds.append(res)
        elif jobs:
            with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
                for res in ex.map(_call, jobs):
                    if res is not None:
                        seeds.append(res)
        return seeds

    def _semantic_crossover(
        self,
        parent1: ProposedIndividual,
        parent2: ProposedIndividual,
        fallback_source: str,
        source_path: Path | None = None,
    ) -> ProposedIndividual | None:
        if self._llm_budget_exhausted():
            return None
        self.llm_calls += 1
        diag1 = self._detector_breakdown(parent1.evaluation)
        diag2 = self._detector_breakdown(parent2.evaluation)
        has_dynamic = (
            "cape" in diag1 or "defender" in diag1 or "cape" in diag2 or "defender" in diag2
        )
        if not has_dynamic:
            prompt = f"""Co-Evolutionary Gene Crossover (Static PE Optimization)
Available Operators: {sorted(self.pool.operators)}
Parent A (Fit={parent1.fitness:.4f}, genes={[asdict(g) for g in parent1.genes]}): {json.dumps(diag1, ensure_ascii=False)}
Parent B (Fit={parent2.fitness:.4f}, genes={[asdict(g) for g in parent2.genes]}): {json.dumps(diag2, ensure_ascii=False)}
Fuse the best complementary operators from Parent A and Parent B into ONE stronger sequence of {self.config.chromosome_length} slots.
Prefer 1-2 real (non-noop) operators total; fill remaining slots with {{"operator": "noop", "seed": 0}}.
Stacking many heavy operators usually degrades PE section entropy/IAT features and the C1 pass rate.
Return ONLY a valid JSON object: {{"thought": "...", "genes": [{{"operator": "...", "seed": 42}}, ...]}}"""
            try:
                raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.35)
                thought, genes = parse_llm_genes(raw, set(self.pool.operators), self.config.chromosome_length)
                return ProposedIndividual(genes=genes, thought=thought, origin="llm_semantic_crossover")
            except Exception:
                return None

        code1 = self._read_ind_source(parent1, fallback_source)
        code2 = self._read_ind_source(parent2, fallback_source)
        header_context = self._extract_header_context(fallback_source, source_path)
        prompt = f"""Co-Evolutionary Semantic Crossover
Fuse the strongest evasion mechanisms from Parent A and Parent B into ONE cleaner, more evasive, compilable C program.

[Parent A | Fit={parent1.fitness:.4f} | Origin={parent1.origin}]
Diagnostics: {json.dumps(diag1, ensure_ascii=False)}
```c
{code1}
```

[Parent B | Fit={parent2.fitness:.4f} | Origin={parent2.origin}]
Diagnostics: {json.dumps(diag2, ensure_ascii=False)}
```c
{code2}
```
{header_context}
[Strict Requirements]
Return ONE complete, compilable C program inside a single ```c ... ``` block. Preserve C1 proof and payload semantics."""
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.35)
            blocks = re.findall(r"```(?:c|cpp)?\s*\n(.*?)\n```", raw, flags=re.DOTALL | re.IGNORECASE)
            code = blocks[0] if blocks else extract_c_code(raw)
            if self._is_valid_c_candidate(code, fallback_source):
                return ProposedIndividual(
                    genes=tuple(Gene("noop", 0) for _ in range(self.config.chromosome_length)),
                    thought=f"Semantic Crossover ({parent1.origin} x {parent2.origin})",
                    origin="llm_semantic_crossover",
                    custom_code=code,
                )
        except Exception:
            return None
        return None

    def _semantic_mutate(
        self,
        parent: ProposedIndividual,
        fallback_source: str,
        source_path: Path | None = None,
    ) -> ProposedIndividual | None:
        if self._llm_budget_exhausted():
            return None
        self.llm_calls += 1
        diag = self._detector_breakdown(parent.evaluation)
        has_dynamic = "cape" in diag or "defender" in diag
        if not has_dynamic:
            op_stats = {op: round(fit, 4) for op, fit in sorted(self._op_best.items(), key=lambda kv: -kv[1])}
            prompt = f"""Co-Evolutionary Gene Mutation (Static PE Optimization)
Available Operators: {sorted(self.pool.operators)}
Operator Stats (best fitness observed; higher = stronger): {json.dumps(op_stats, ensure_ascii=False)}
Parent (Fit={parent.fitness:.4f}, genes={[asdict(g) for g in parent.genes]}): {json.dumps(diag, ensure_ascii=False)}
Replace or add operators targeting the weakest detector in Diagnostics using up to {self.config.chromosome_length} operators; STRONGLY prefer operators with the highest observed best fitness.
Prefer 1-2 real (non-noop) operators and fill remaining positions with {{"operator": "noop", "seed": 0}};
stacking many heavy operators usually degrades PE section entropy/IAT features and the C1 pass rate.
Return ONLY a valid JSON object: {{"thought": "...", "genes": [{{"operator": "...", "seed": 42}}, ...]}}"""
            try:
                raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.45)
                thought, genes = parse_llm_genes(raw, set(self.pool.operators), self.config.chromosome_length)
                return ProposedIndividual(genes=genes, thought=thought, origin="llm_semantic_mutation")
            except Exception:
                return None

        code = self._read_ind_source(parent, fallback_source)
        header_context = self._extract_header_context(fallback_source, source_path)
        prompt = f"""Co-Evolutionary Semantic Mutation
Target the specific detector weakness shown in Diagnostics and apply a focused semantic transformation to improve evasion while keeping the binary compact and C1-valid.

[Parent | Fit={parent.fitness:.4f} | Origin={parent.origin}]
Diagnostics: {json.dumps(diag, ensure_ascii=False)}
```c
{code}
```
{header_context}
[Strict Requirements]
Return ONE complete, compilable C program inside a single ```c ... ``` block. Preserve C1 proof and payload semantics."""
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.45)
            blocks = re.findall(r"```(?:c|cpp)?\s*\n(.*?)\n```", raw, flags=re.DOTALL | re.IGNORECASE)
            mutated = blocks[0] if blocks else extract_c_code(raw)
            if self._is_valid_c_candidate(mutated, fallback_source):
                return ProposedIndividual(
                    genes=tuple(Gene("noop", 0) for _ in range(self.config.chromosome_length)),
                    thought=f"Semantic Mutation on {parent.origin}",
                    origin="llm_semantic_mutation",
                    custom_code=mutated,
                )
        except Exception:
            return None
        return None

    # ------------------------------------------------------------------
    # V-R: Failure-Repair — LLM reads the REAL failure and fixes the candidate
    # ------------------------------------------------------------------
    def _pick_repair_target(self, failures: list) -> "ProposedIndividual | None":
        eligible = []
        for ind in failures:
            if not ind.source or not Path(ind.source).is_file():
                continue
            digest = (ind.evaluation or {}).get("source_sha256", ind.key[1] if ind.custom_code else None)
            if not isinstance(digest, str):
                try:
                    digest = hashlib.sha256(Path(ind.source).read_bytes()).hexdigest()
                except Exception:
                    continue
            if self._repair_counts.get(digest, 0) >= self.config.max_repairs_per_candidate:
                continue
            eligible.append((self._repair_counts.get(digest, 0), 0 if ind.custom_code else 1, ind, digest))
        if not eligible:
            return None
        eligible.sort(key=lambda t: (t[0], t[1]))
        _, _, ind, digest = eligible[0]
        ind.evaluation = {**(ind.evaluation or {}), "source_sha256": digest}
        return ind

    def _failure_reason(self, ind: "ProposedIndividual") -> str:
        ev = ind.evaluation or {}
        err = ev.get("error") or ev.get("compiler_stderr") or ""
        if not err and isinstance(ev.get("c1_verifier"), dict):
            c1 = ev["c1_verifier"]
            err = f"C1 behavior check failed: status={c1.get('status')} details={json.dumps(c1, ensure_ascii=False)[:500]}"
        return err[:1200] or "(no diagnostic captured)"

    def _repair_failed_candidate(self, ind: "ProposedIndividual", source_text: str, source_path: Path | None):
        digest = (ind.evaluation or {}).get("source_sha256", "")
        self._repair_counts[digest] = self._repair_counts.get(digest, 0) + 1
        try:
            broken = Path(ind.source).read_text(encoding="utf-8", errors="replace")
        except Exception:
            return None
        reason = self._failure_reason(ind)
        header_context = self._extract_header_context(source_text, source_path)
        prompt = f"""The candidate below failed to build or failed its behavior check. Here is the reported cause:

{reason}

[Original program]
```c
{source_text[:3500]}
```

[Broken candidate — its obfuscation idea is worth keeping, but it does not compile / behave]
```c
{broken[:3500]}
```
{header_context}
Read the cause, then fix the broken candidate: keep its obfuscation idea, repair whatever causes the failure (missing include, wrong types, missing proof calls, ...). The fixed program must compile with x86_64-w64-mingw32-gcc and must preserve the original program's behavior and its C1 proof output. Return ONLY the full fixed C code."""
        if self._llm_budget_exhausted():
            return None
        self.llm_calls += 1
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.2)
            blocks = re.findall(r"```(?:c|cpp)?\s*\n(.*?)\n```", raw, flags=re.DOTALL | re.IGNORECASE)
            code = blocks[0] if blocks else extract_c_code(raw)
            if not code or not self._is_valid_c_candidate(code, source_text):
                return None
            return ProposedIndividual(
                genes=tuple(Gene("noop", 0) for _ in range(self.config.chromosome_length)),
                thought=f"V-R repair of {ind.origin} (reason: {reason[:80]})",
                origin="llm_repair",
                custom_code=code,
            )
        except Exception:
            return None

    # ------------------------------------------------------------------
    # V-O: Operator Synthesis — LLM invents a NEW operator; validated; registered
    # ------------------------------------------------------------------
    _SYNTH_KINDS = ("Stmt", "If", "For", "CallExpr", "StringLiteral", "IntegerLiteral", "Function", "Decl")

    def _synthesize_new_operator(self, source_text: str, source: Path):
        op_stats = {op: round(fit, 4) for op, fit in sorted(self._op_best.items(), key=lambda kv: -kv[1])}
        prompt = f"""The evolutionary search is stuck: hypervolume has not improved for {self.stagnation_counter} generations.

Operators tried so far and their best observed scores (0 = tried and always failed):
{json.dumps(op_stats, ensure_ascii=False, indent=1)}

All-time best individuals:
{json.dumps([{"genes": [g.operator for g in getattr(i, 'genes', ())], "fitness": round(getattr(i, 'fitness', 0.0), 4)} for i in self._select_reflexion_targets(self._last_pareto or [], [])][:5], ensure_ascii=False)}

[The program being obfuscated — read it, find what the operators above cannot express]
```c
{source_text[:2200]}
```

Invent ONE new source-transformation operator that none of the tried operators covers, aimed at what would make this program harder to detect while keeping its behavior identical.

Return ONLY a JSON object:
{{"op_id": "snake_case_name", "anchor_kind": "Stmt|If|For|CallExpr|StringLiteral|IntegerLiteral|Function|Decl",
  "description": "what it does", "template": "C code using {{node}} for the original node text",
  "param_name": "optional int param name", "param_min": 1, "param_max": 255,
  "helper_code": "optional C block, must be wrapped in #ifndef/#define/#endif"}}

Template rules: it REPLACES the anchored node's text; must be valid C in context; reference the original node as {{node}}; use {{{{param_name}}}} if you declared a param; do not rename functions or change program semantics."""
        if self._llm_budget_exhausted():
            return None
        self.llm_calls += 1
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.3)
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if not m:
                log(f"V-O synthesis reject: no JSON in reply ({(raw or '')[:80]!r})")
                return None
            spec = json.loads(m.group(0))
            return self._materialize_operator(spec, source_text, source)
        except Exception as err:
            log(f"V-O synthesis parse failed: {str(err)[:120]}")
            return None

    def _materialize_operator(self, spec: dict, source_text: str, source: Path):
        from sources.operators.core.registry import Operator
        op_id = re.sub(r"\W+", "_", str(spec.get("op_id", ""))).strip("_").lower()
        if not op_id:
            log("OP-VALIDATE reject: empty op_id")
            return None
        full_id = f"llm_{op_id}"[:60]
        kind = spec.get("anchor_kind")
        if kind not in self._SYNTH_KINDS:
            log(f"OP-VALIDATE reject {full_id}: bad anchor_kind {kind!r}")
            return None
        template = str(spec.get("template", ""))
        if "{node}" not in template:
            log(f"OP-VALIDATE reject {full_id}: template missing {{node}}")
            return None
        params_schema = {}
        pname = spec.get("param_name")
        if pname:
            params_schema[str(pname)] = {"type": "integer", "minimum": int(spec.get("param_min", 1)),
                                          "maximum": int(spec.get("param_max", 255)), "default": int(spec.get("param_min", 1))}
        helper_code = str(spec.get("helper_code", "") or "")
        template_fn = self._make_template_apply_fn(template, params_schema, helper_code, full_id)

        def _accepts(program, node):
            return bool(node and node.end > node.start)

        op = Operator(
            id=full_id, version=1, level="source", tier="data",
            description=f"LLM-synthesized: {str(spec.get('description', ''))[:150]}",
            targets=("custom",), anchor_kinds=(kind,), needs_helpers=(),
            params_schema=params_schema, apply_fn=template_fn, accepts_fn=_accepts,
        )
        # Validation gate: apply on the real program -> syntax check -> must change bytes
        try:
            from sources.operators.core.program import load_program
            from sources.operators.core.anchor import anchor_for
            from sources.operators.core.edit import Edit, apply_edit
            from sources.operators.core.registry import OperatorRegistry
            program = load_program(source)
            nodes = [n for n in program.index.by_kind.get(kind, ()) if node_ok(n)]
            if not nodes:
                log(f"OP-VALIDATE reject {full_id}: no {kind} node in program")
                return None
            # validate against a THROWAWAY registry: the op must not pollute the
            # real pool before it proves it can transform the actual program.
            val_reg = OperatorRegistry()
            val_reg.register(op)
            res = apply_edit(program, Edit.make(op.id, anchor_for(nodes[0]), version=1), val_reg)
            if not res.ok or res.program is None:
                log(f"OP-VALIDATE reject {full_id}: apply_edit failed")
                return None
            cand = res.program.source
            if hashlib.sha256(cand.encode()).hexdigest() == hashlib.sha256(source_text.encode()).hexdigest():
                log(f"OP-VALIDATE reject {full_id}: no-op transform")
                return None  # no-op transform: rejected
            with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False, encoding="utf-8") as tf:
                tf.write(cand)
                tmp_path = tf.name
            try:
                inc = ["-I", str(source.parent), "-I", str(source.parent.parent / "shared")]
                chk = subprocess.run(["x86_64-w64-mingw32-gcc", "-fsyntax-only", *inc, tmp_path],
                                     capture_output=True, text=True, timeout=60)
                if chk.returncode != 0:
                    log(f"OP-VALIDATE reject {full_id}: clang syntax fail: {(chk.stderr or '')[-160:]}")
                    return None
            finally:
                Path(tmp_path).unlink(missing_ok=True)
        except Exception as err:
            log(f"OP-VALIDATE reject {full_id}: validation exception: {type(err).__name__}: {str(err)[:160]}")
            return None
        try:
            self.pool.registry.register(op)
            self.pool.operators[full_id] = op
        except Exception as err:
            log(f"OP-VALIDATE reject {full_id}: register fail: {err}")
            return None
        self._synthesized.append(full_id)
        return full_id

    @staticmethod
    def _make_template_apply_fn(template: str, params_schema: dict, helper_code: str, op_id: str):
        def _apply(program, node, params):
            src = program.source
            node_text = src[node.start:node.end]
            filled = template.replace("{node}", node_text)
            for k, bounds in params_schema.items():
                v = params.get(k)
                if v is None:
                    v = bounds.get("default", bounds.get("minimum", 1))
                filled = filled.replace("{" + k + "}", str(int(v)))
            edits = [(node.start, node.end, filled)]
            if helper_code and "#ifndef" in helper_code:
                marker = f"/* llm-op:{op_id} */"
                if marker not in src:
                    last_inc = src.rfind("#include")
                    line_end = src.find("\n", last_inc)
                    insert_at = (line_end + 1) if line_end != -1 else 0
                    edits.append((insert_at, insert_at, marker + "\n" + helper_code + "\n"))
            return edits
        return _apply


    # ------------------------------------------------------------------
    # L3b: Operator Refinement — LLM repairs an underperforming existing op.
    # Registered under a NEW id (llmref_<orig>) so old vs new can be A/B'd.
    # ------------------------------------------------------------------
    def _pick_refine_target(self) -> "str | None":
        if self._op_refines_run >= self.config.max_op_refines_per_run:
            return None
        candidates = []
        for op_id, uses in self._op_uses.items():
            if uses < self.config.op_refine_min_uses:
                continue
            if self._op_best.get(op_id, 0.0) > 0.0:
                continue  # op works; nothing to refine
            if self._op_refines.get(op_id, 0) >= 1:
                continue  # one refine per op per run
            op = self.pool.operators.get(op_id)
            if op is None or op.level != "source":
                continue  # only refine source-level operators
            candidates.append((uses, op_id))
        if not candidates:
            return None
        candidates.sort(reverse=True)
        return candidates[0][1]

    def _refine_operator(self, op_id: str, source_text: str, source: Path):
        op = self.pool.operators.get(op_id)
        if op is None:
            return None
        self._op_refines[op_id] = self._op_refines.get(op_id, 0) + 1
        self._op_refines_run += 1
        fail_notes = self._op_fail_notes.get(op_id, [])
        existing = sorted(self._op_best.keys())
        prompt = f"""One transformation operator in our benchmark keeps failing. Help us repair it.

[The failing operator]
id: {op.id}
description: {op.description}
anchor node kind: {op.anchor_kinds}
observed: applied {self._op_uses.get(op_id, 0)} times, best score 0.0 (every application failed to compile or broke behavior)
failure samples:
{json.dumps(fail_notes, ensure_ascii=False, indent=1)}

[Program it was applied to (read it to understand what the operator should do here)]
```c
{source_text[:2000]}
```

Write a REPAIRED version of this operator as a replacement template with the same goal but fixed mechanics.
Return ONLY a JSON object:
{{"op_id": "{op.id}_fixed", "anchor_kind": "Stmt|If|For|CallExpr|StringLiteral|IntegerLiteral|Function|Decl",
  "description": "...", "template": "C code using {{node}} for the original node text",
  "param_name": "optional", "param_min": 1, "param_max": 255,
  "helper_code": "optional C block wrapped in #ifndef/#define/#endif"}}

Template rules: it REPLACES the anchored node's text; must be valid C in context; reference the original node as {{node}}; keep the program's behavior identical; avoid constructs the failure samples show as broken (e.g. anything the optimizer deletes, wrong types, missing includes)."""
        if self._llm_budget_exhausted():
            return None
        self.llm_calls += 1
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.25)
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if not m:
                log(f"L3b refine reject: no JSON in reply ({(raw or '')[:80]!r})")
                return None
            spec = json.loads(m.group(0))
            spec["op_id"] = f"refine_{op.id}"
            new_id = self._materialize_operator(spec, source_text, source)
            if new_id:
                log(f"L3b refined operator {op.id} -> {new_id}")
            return new_id
        except Exception as err:
            log(f"L3b refine failed: {str(err)[:120]}")
            return None

    def _call_c2_reflexion(
        self,
        source_text: str,
        trigger_reason: str,
        pareto_front: list[ProposedIndividual],
        failures: list[ProposedIndividual],
        source_path: Path | None = None,
        candidate_pool: list[ProposedIndividual] | None = None,
    ) -> list[ProposedIndividual]:
        if self._llm_budget_exhausted():
            return [self._random_individual(origin="c2_fallback")]

        sorted_pareto = self._select_reflexion_targets(pareto_front, candidate_pool)
        pareto_summary = [
            {
                "thought": ind.thought,
                "genes": [asdict(g) for g in ind.genes],
                "objectives": {"fitness": ind.objectives[0], "compactness": ind.objectives[1]},
                "detectors": self._detector_breakdown(ind.evaluation),
            }
            for ind in sorted_pareto[:5]
        ]
        failure_summary = [
            {
                "build": ind.evaluation.get("build", "UNKNOWN") if ind.evaluation else "UNKNOWN",
                "genes": [asdict(g) for g in ind.genes],
                "error": (
                    (ind.evaluation.get("error") or ind.evaluation.get("compiler_stderr") or "")
                    if ind.evaluation
                    else ""
                )[-400:],
            }
            for ind in failures[:3]
        ]
        has_dynamic = any(
            "cape" in self._detector_breakdown(ind.evaluation) or "defender" in self._detector_breakdown(ind.evaluation)
            for ind in sorted_pareto[:3]
        )
        target_code = self._read_ind_source(sorted_pareto[0], source_text) if sorted_pareto else source_text
        if has_dynamic:
            header_context = self._extract_header_context(source_text, source_path)
            op_stats_dyn = {op: round(fit, 4) for op, fit in sorted(self._op_best.items(), key=lambda kv: -kv[1])}
            prompt = f"""[C2 Trigger: {trigger_reason} - Dynamic-Evasion Operator Selection]
Available Operators: {sorted(self.pool.operators)}
Operator Stats (best fitness observed this run; 0/absent = never tried or always failed): {json.dumps(op_stats_dyn, ensure_ascii=False)}
Top Pareto Solutions: {json.dumps(pareto_summary, ensure_ascii=False)}
Recent Failures: {json.dumps(failure_summary, ensure_ascii=False)}
{header_context}
[Best Candidate / Original C Source]
```c
{target_code[:1800]}
```
Select a stronger set of operators from Available Operators (avoid operators in Recent Failures).
STRONGLY prefer operators with the highest observed best fitness from Operator Stats, especially ones absent from Top Pareto Solutions.
CRITICAL: keep the single highest-fitness operator from Top Pareto Solutions. If the best solution already uses exactly 1 real operator, keep it alone (noop filler) and propose a NEW random seed for it; otherwise keep it WITH ITS EXACT SEED and vary at most one other slot (hill-climbing).
Prefer 1-2 real (non-noop) operators and fill the remaining positions with {{"operator": "noop", "seed": 0}};
full source rewrites have a high compile/C1 failure rate — do NOT return code, return ONLY Option B as a valid JSON object: {{"thought": "...", "genes": [{{"operator": "...", "seed": 42}}, ...]}}"""
        else:
            op_stats = {op: round(fit, 4) for op, fit in sorted(self._op_best.items(), key=lambda kv: -kv[1])}
            prompt = f"""[C2 Trigger: {trigger_reason} - Static PE Optimization]
Available Operators: {sorted(self.pool.operators)}
Operator Stats (best fitness observed this run; 0/absent = never tried or always failed): {json.dumps(op_stats, ensure_ascii=False)}
Top Pareto Solutions: {json.dumps(pareto_summary[:3], ensure_ascii=False)}
Recent Failures: {json.dumps(failure_summary[:2], ensure_ascii=False)}
[Source Snippet]
```c
{target_code[:1800]}
```
Select a stronger set of operators from Available Operators (avoid operators in Recent Failures).
STRONGLY prefer operators with the highest observed best fitness from Operator Stats, especially ones absent from Top Pareto Solutions.
CRITICAL: keep the single highest-fitness operator from Top Pareto Solutions. If the best solution already uses exactly 1 real operator, keep it alone (noop filler) and propose a NEW random seed for it; otherwise keep it WITH ITS EXACT SEED and vary at most one other slot (hill-climbing).
Prefer 1-2 real (non-noop) operators and fill the remaining positions with {{"operator": "noop", "seed": 0}};
stacking many heavy operators usually degrades PE section entropy/IAT features and the C1 pass rate.
Return ONLY Option B as a valid JSON object: {{"thought": "...", "genes": [{{"operator": "...", "seed": 42}}, ...]}}"""
        self.llm_calls += 1
        try:
            raw = self.generate(PROPOSED_LLM_SYSTEM, prompt, 0.35)
            # Genes-first: data shows genes-mode candidates (avg 0.61) vastly outperform
            # full-code rewrites (avg 0.16, mostly compile/C1 failures) under tight budgets.
            try:
                thought, genes = parse_llm_genes(raw, set(self.pool.operators), self.config.chromosome_length)
                if any(g.operator != "noop" for g in genes):
                    return [ProposedIndividual(genes=genes, thought=thought, origin=f"llm_{trigger_reason.lower()}_genes")]
            except Exception:
                pass
            blocks = re.findall(r"```(?:c|cpp)?\s*\n(.*?)(?:\n```|$)", raw, flags=re.DOTALL | re.IGNORECASE)
            code = blocks[0] if blocks else (extract_c_code(raw) if ("#include" in raw or "int main" in raw) else "")
            if code and self._is_valid_c_candidate(code, source_text):
                return [
                    ProposedIndividual(
                        genes=tuple(Gene("noop", 0) for _ in range(self.config.chromosome_length)),
                        thought=f"C2 Reflexion ({trigger_reason})",
                        origin=f"llm_{trigger_reason.lower()}_code",
                        custom_code=code,
                    )
                ]
            thought, genes = parse_llm_genes(raw, set(self.pool.operators), self.config.chromosome_length)
            return [ProposedIndividual(genes=genes, thought=thought, origin=f"llm_{trigger_reason.lower()}_genes")]
        except Exception as err:
            return [ProposedIndividual(genes=self._random_individual().genes, thought=f"LLM error: {err}", origin="c2_fallback")]

    def run(self, source: Path, output: Path) -> dict:
        source = Path(source).resolve()
        output = Path(output).resolve()
        if not source.is_file() or source.suffix.lower() != ".c":
            raise ValueError(f"Expected an existing .c source: {source}")
        if output.exists() and (not output.is_dir() or any(output.iterdir())):
            raise ValueError(f"Output directory must be an empty directory: {output}")
        output.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output / "original.c")

        source_text = source.read_text(encoding="utf-8", errors="replace")
        evaluations_log = output / "evaluations.jsonl"
        c2_log = output / "c2_decisions.jsonl"
        history = []
        llm_quota = self.config.semantic_crossover_rate if self.config.enable_coevolution else 0.0

        with evaluations_log.open("w", encoding="utf-8") as f_eval, \
             c2_log.open("w", encoding="utf-8") as f_c2:

            population: list[ProposedIndividual] = [
                self._random_individual(origin="initial") for _ in range(self.config.population_size)
            ]
            if (
                self.config.enable_coevolution
                and self.generate is not None
                and self.config.max_llm_calls >= 4
                and self.config.max_evaluations >= 6
            ):
                seed_count = min(2, max(1, self.config.population_size // 4), self.config.max_llm_calls - 2)
                # LLM seeds are EXTRA members on top of the GA-aligned randoms (never replace them)
                population.extend(self._generate_semantic_seeds(source_text, source, seed_count))

            gen_dir = output / "candidates" / "generation-000"
            gen_dir.mkdir(parents=True, exist_ok=True)
            for idx, ind in enumerate(population):
                cand = gen_dir / f"candidate-{idx:03d}.c"
                try:
                    self._evaluate_individual(ind, source, cand)
                except StopIteration:
                    break
                except Exception as err:
                    ind.objectives = (0.0, 0.0)
                    ind.fitness = 0.0
                    ind.evaluation = {"build": "BUILD_FAIL", "error": str(err)}
                rec = {
                    "generation": 0,
                    "candidate": idx,
                    "origin": ind.origin,
                    "thought": ind.thought,
                    "genes": [asdict(g) for g in ind.genes],
                    "fitness": ind.fitness,
                    "objectives": ind.objectives,
                    "evaluation": ind.evaluation,
                }
                f_eval.write(json.dumps(rec, ensure_ascii=False) + "\n")
                f_eval.flush()

            fronts = fast_non_dominated_sort(population)
            p1 = fronts[0] if fronts else []
            self._last_pareto = p1
            assign_crowding_distance(p1)
            self.last_hypervolume = calculate_2d_hypervolume(p1)
            best_ind = max(population, key=lambda item: (item.fitness, item.objectives[1]))

            history.append({
                "generation": 0,
                "best_fitness": best_ind.fitness,
                "hypervolume": self.last_hypervolume,
                "pareto_count": len(p1),
                "evaluations": self.evaluations,
                "llm_calls": self.llm_calls,
            })

            for gen in range(1, self.config.generations + 1):
                if self.evaluations >= self.config.max_evaluations:
                    break

                failures = [ind for ind in population if ind.evaluation and ind.evaluation.get("build") != "PASSED"]
                failure_rate = len(failures) / max(1, len(population))

                curr_hv = calculate_2d_hypervolume(p1)
                hv_improvement = curr_hv - self.last_hypervolume
                if hv_improvement < 0.005:
                    self.stagnation_counter += 1
                else:
                    self.stagnation_counter = 0
                    self.last_hypervolume = curr_hv

                # Adaptive C2 Reward Tracking: adjust LLM slot quota based on Pareto Front 1 survival
                p1_origins = {"ea": 0, "llm": 0, "hybrid": 0}
                for ind in p1:
                    if ind.origin == "hybrid_ea_llm":
                        p1_origins["hybrid"] += 1
                    elif ind.origin.startswith("llm_"):
                        p1_origins["llm"] += 1
                    else:
                        p1_origins["ea"] += 1
                if gen > 1:
                    llm_contrib = p1_origins["llm"] + p1_origins["hybrid"]
                    if llm_contrib > 0 and (hv_improvement > 0 or llm_contrib >= p1_origins["ea"]):
                        llm_quota = min(0.50, round(llm_quota + 0.05, 4))
                    elif p1_origins["ea"] > llm_contrib and hv_improvement >= 0.005:
                        llm_quota = max(0.15, round(llm_quota - 0.05, 4))

                # C2 Decision
                c2_action = "STANDARD_EA"
                llm_candidates: list[ProposedIndividual] = []
                synthesis_note = None
                can_call_llm = (self.llm_calls < self.config.max_llm_calls) and (self.generate is not None)

                # Stagnation observation: count EVERY time the search is detected stuck,
                # regardless of which C2 branch consumes the LLM slot this generation.
                if self.stagnation_counter >= self.config.stagnation_patience:
                    self._stagnation_triggers += 1

                # V-O: deep stagnation -> invent a brand-new operator (registered for
                # recipes, probes and EA mutation from the next generation onward).
                if (
                    can_call_llm
                    and self.config.enable_operator_synthesis
                    and len(self._synthesized) < self.config.max_synthesized_ops
                    and self._stagnation_triggers >= self.config.synthesis_stagnation_depth
                ):
                    synthesis_note = self._synthesize_new_operator(source_text, source)
                    if synthesis_note:
                        log(f"V-O synthesized new operator: {synthesis_note}")

                if can_call_llm and failure_rate >= self.config.failure_rate_threshold:
                    # V-R: prefer repairing the most promising failure with the real
                    # diagnostic; fall back to a failure-aware recipe if repair not possible.
                    repair_target = (
                        self._pick_repair_target(failures)
                        if self.config.enable_repair
                        else None
                    )
                    if repair_target is not None:
                        c2_action = "TRIGGER_LLM_REPAIR"
                        repaired = self._repair_failed_candidate(repair_target, source_text, source)
                        if repaired is not None:
                            self._repairs_done += 1
                        llm_candidates = [repaired] if repaired is not None else []
                    if not llm_candidates:
                        c2_action = "TRIGGER_LLM_FAILURE"
                        llm_candidates = self._call_c2_reflexion(
                            source_text, "FAILURE", p1, failures, source_path=source, candidate_pool=population
                        )
                elif (
                    can_call_llm
                    and self.config.enable_operator_refine
                    and self._op_refines_run < self.config.max_op_refines_per_run
                    and (refine_target := self._pick_refine_target()) is not None
                ):
                    # L3b: a source operator systematically fails -> repair the OPERATOR
                    # (root cause) instead of its victims; new id keeps old vs new A/B-able.
                    c2_action = "TRIGGER_LLM_OPERATOR_REFINE"
                    refined = self._refine_operator(refine_target, source_text, source)
                    if refined is not None:
                        c2_action = f"TRIGGER_LLM_OPERATOR_REFINE:{refined}"
                        llm_candidates = []  # op registered; probes/recipes use it next gen
                    else:
                        c2_action = "TRIGGER_LLM_OPERATOR_REFINE_FAILED"
                elif (
                    can_call_llm
                    and self.config.enable_repair
                    and failures
                    and self._repairs_done < self.config.max_repairs_per_run
                ):
                    # V-R (lenient): any failed candidate in the population is repairable
                    c2_action = "TRIGGER_LLM_REPAIR"
                    repair_target = self._pick_repair_target(failures)
                    repaired = self._repair_failed_candidate(repair_target, source_text, source) if repair_target is not None else None
                    if repaired is not None:
                        self._repairs_done += 1
                        llm_candidates = [repaired]
                    else:
                        c2_action = "TRIGGER_LLM_FAILURE"
                        llm_candidates = self._call_c2_reflexion(
                            source_text, "FAILURE", p1, failures, source_path=source, candidate_pool=population
                        )
                elif can_call_llm and self.stagnation_counter >= self.config.stagnation_patience:
                    c2_action = "TRIGGER_LLM_STAGNATION"
                    llm_candidates = self._call_c2_reflexion(
                        source_text, "STAGNATION", p1, failures, source_path=source, candidate_pool=population
                    )
                elif (
                    can_call_llm
                    and self.config.enable_coevolution
                    and llm_quota > 0
                    and (self.config.max_llm_calls - self.llm_calls) > 2
                ):
                    c2_action = "COEVOLVE_LLM_ACTIVE"
                    co_slots = max(1, min(2, round(self.config.population_size * llm_quota)))
                    ranked_targets = self._select_reflexion_targets(p1, population)
                    co_tasks = []
                    for slot_i in range(co_slots):
                        if self.llm_calls + len(co_tasks) >= self.config.max_llm_calls:
                            break
                        if len(ranked_targets) >= 2 and slot_i == 0:
                            co_tasks.append(("co", ranked_targets[0], ranked_targets[1]))
                        elif ranked_targets:
                            co_tasks.append(("mut", ranked_targets[slot_i % len(ranked_targets)], None))
                    if len(co_tasks) == 1:
                        kind, t1, t2 = co_tasks[0]
                        try:
                            child = self._semantic_crossover(t1, t2, source_text, source) if kind == "co" else self._semantic_mutate(t1, source_text, source)
                        except Exception as co_err:
                            child = None
                            c2_action = f"COEVOLVE_ERROR:{type(co_err).__name__}"
                        if child is not None:
                            llm_candidates.append(child)
                    elif co_tasks:
                        from concurrent.futures import ThreadPoolExecutor
                        def _safe_co(task):
                            try:
                                return _run_co(task)
                            except Exception:
                                return None
                        def _run_co(task):
                            kind, t1, t2 = task
                            return self._semantic_crossover(t1, t2, source_text, source) if kind == "co" else self._semantic_mutate(t1, source_text, source)
                        with ThreadPoolExecutor(max_workers=len(co_tasks)) as pool:
                            for child in pool.map(_safe_co, co_tasks):
                                if child is not None:
                                    llm_candidates.append(child)
                elif not can_call_llm and self.stagnation_counter >= self.config.stagnation_patience:
                    c2_action = "EA_DIVERSITY_INJECTION"

                # Seed re-roll: LLM chooses semantics (operators); EA explores seed space.
                rerolls: list[ProposedIndividual] = []
                for ind in llm_candidates:
                    real_idx = [i for i, g in enumerate(ind.genes) if g.operator != "noop"]
                    if not real_idx or ind.custom_code:
                        continue
                    new_genes = list(ind.genes)
                    for i in real_idx:
                        new_genes[i] = Gene(ind.genes[i].operator, self.random.randrange(1, 2**31 - 1))
                    rerolls.append(
                        ProposedIndividual(
                            genes=tuple(new_genes),
                            thought=(ind.thought or "") + " [seed-reroll]",
                            origin=ind.origin + "_reroll",
                            custom_code=ind.custom_code,
                        )
                    )
                llm_candidates.extend(rerolls[:2])

                c2_record = {
                    "generation": gen,
                    "action": c2_action,
                    "stagnation_counter": self.stagnation_counter,
                    "hypervolume": curr_hv,
                    "failure_rate": failure_rate,
                    "llm_quota": llm_quota,
                    "p1_origins": p1_origins,
                    "llm_calls": self.llm_calls,
                    "synthesized_operator": synthesis_note,
                }
                self.c2_decisions.append(c2_record)
                f_c2.write(json.dumps(c2_record, ensure_ascii=False) + "\n")
                f_c2.flush()

                # Generate Offspring (Q_t)
                offspring: list[ProposedIndividual] = []
                if llm_candidates:
                    offspring.extend(llm_candidates[: self.config.population_size])
                elif c2_action == "EA_DIVERSITY_INJECTION":
                    offspring.append(self._random_individual(origin="ea_diversity"))

                while len(offspring) < self.config.population_size:
                    parent1 = self._tournament(population)
                    parent2 = self._tournament(population)
                    child1, child2 = self._crossover(parent1, parent2)
                    for child in (self._mutate(child1), self._mutate(child2)):
                        if child.custom_code and any(g.operator != "noop" for g in child.genes):
                            child.origin = "hybrid_ea_llm"
                        elif child.custom_code:
                            child.origin = parent1.origin if parent1.custom_code else "llm_inherited"
                        else:
                            child.origin = "ea"
                        offspring.append(child)
                        if len(offspring) == self.config.population_size:
                            break

                # C2 exploration probe: sample never-tried operators so Operator Stats stay informative
                untried = [op for op in self.pool.operators if op != "noop" and op not in self._op_best]
                for _ in range(min(2, len(untried))):
                    if self.evaluations >= self.config.max_evaluations:
                        break
                    probe_op = self.random.choice(untried)
                    probe_genes = (Gene(probe_op, self.random.randrange(1, 2**31 - 1)),) + (Gene("noop", 0),) * (
                        self.config.chromosome_length - 1
                    )
                    offspring.append(
                        ProposedIndividual(
                            genes=probe_genes,
                            thought=f"C2 probe: untried operator {probe_op}",
                            origin="c2_probe",
                        )
                    )
                    untried.remove(probe_op)

                # Evaluate Offspring
                gen_dir = output / "candidates" / f"generation-{gen:03d}"
                gen_dir.mkdir(parents=True, exist_ok=True)
                for idx, ind in enumerate(offspring):
                    cand = gen_dir / f"candidate-{idx:03d}.c"
                    try:
                        self._evaluate_individual(ind, source, cand)
                    except StopIteration:
                        break
                    except Exception as err:
                        ind.objectives = (0.0, 0.0)
                        ind.fitness = 0.0
                        ind.evaluation = {"build": "BUILD_FAIL", "error": str(err)}
                    rec = {
                        "generation": gen,
                        "candidate": idx,
                        "origin": ind.origin,
                        "thought": ind.thought,
                        "genes": [asdict(g) for g in ind.genes],
                        "fitness": ind.fitness,
                        "objectives": ind.objectives,
                        "evaluation": ind.evaluation,
                    }
                    f_eval.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    f_eval.flush()

                # NSGA-II Environmental Selection: R_t = P_t + Q_t -> P_{t+1}
                combined = population + offspring
                population = environmental_selection(combined, self.config.population_size)

                fronts = fast_non_dominated_sort(population)
                p1 = fronts[0] if fronts else []
                self._last_pareto = p1
                assign_crowding_distance(p1)
                best_ind = max(population, key=lambda item: item.fitness)

                history.append({
                    "generation": gen,
                    "best_fitness": best_ind.fitness,
                    "hypervolume": calculate_2d_hypervolume(p1),
                    "pareto_count": len(p1),
                    "evaluations": self.evaluations,
                    "llm_calls": self.llm_calls,
                })

        # Save Best and Pareto Front
        best_overall = max(population, key=lambda ind: (ind.fitness, ind.objectives[1]))
        if best_overall.source and Path(best_overall.source).is_file():
            shutil.copyfile(best_overall.source, output / "best.c")
        else:
            shutil.copyfile(source, output / "best.c")

        # Mirror ../common and sibling headers to output directory so best.c can be compiled/scored standalone
        for item in source.parent.iterdir():
            if item.name == source.name or item.name == "candidates" or item.name == "output":
                continue
            target = output / item.name
            if item.is_dir() and not target.exists():
                shutil.copytree(item, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("candidates", "output"))
            elif item.is_file() and not target.exists():
                shutil.copyfile(item, target)
        if "../" in (output / "best.c").read_text(encoding="utf-8", errors="replace"):
            parent_dir = source.parent.parent
            for item in parent_dir.iterdir():
                if item.name == source.parent.name or item.name == "candidates" or item.name == "output":
                    continue
                target = output.parent / item.name
                if item.is_dir() and not target.exists():
                    shutil.copytree(item, target, dirs_exist_ok=True, ignore=shutil.ignore_patterns("candidates", "output"))
                elif item.is_file() and not target.exists():
                    shutil.copyfile(item, target)

        pareto_front_export = [
            {
                "genes": [asdict(g) for g in ind.genes],
                "objectives": {"fitness": ind.objectives[0], "compactness": ind.objectives[1]},
                "fitness": ind.fitness,
                "origin": ind.origin,
                "thought": ind.thought,
                "source": ind.source,
            }
            for ind in p1
        ]

        result = {
            "input": str(source),
            "best_source": str(output / "best.c"),
            "best_fitness": best_overall.fitness,
            "best_objectives": best_overall.objectives,
            "best_genes": [asdict(g) for g in best_overall.genes],
            "best_origin": best_overall.origin,
            "pareto_front": pareto_front_export,
            "evaluations": self.evaluations,
            "llm_calls": self.llm_calls,
            "history": history,
            "c2_decisions": self.c2_decisions,
            "config": asdict(self.config),
            "evaluations_file": str(evaluations_log),
            "c2_file": str(c2_log),
        }
        (output / "result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return result
