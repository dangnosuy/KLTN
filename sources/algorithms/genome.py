"""Search genome layer: ties the NSGA-II core to the root operator pool.

The friend repo's ``Gene``/``TigressPool`` (an external Tigress binary) is
replaced by the root pool's concrete edit sets:

- a *genome* is :class:`operators.Genome` — an ordered set of concrete
  ``Edit`` objects (each anchor-resolved), rendered deterministically in
  canonical order;
- the *search space* is :class:`operators.OperatorRegistry.candidates`
  ``(program)`` — exactly the edits both the GA and the LLM are allowed to
  propose, so every strategy draws from the same space.

This module adds the search-facing ``Individual`` (NSGA-II compatible) and the
random-init / crossover / mutation helpers used by the GA and baselines,
enforcing the locked transformation budget ``MAX_EDITS = 10``
(``current_direction.md`` §11).  Rendering and deterministic compilation wrap
the operators package; no transformation code is reimplemented here.
"""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence

from operators import Genome, OperatorRegistry, Program, compile_program
from operators.core.genome import GenomeError

#: Locked transformation budget (``current_direction.md`` §11): max edits in a
#: single genome, shared by every search strategy.
MAX_EDITS = 10


@dataclass(eq=False)
class Individual:
    """A search individual: one genome plus NSGA-II bookkeeping.

    Mutable ``rank`` / ``crowding_distance`` are assigned by
    :mod:`algorithms._nsga2`.  ``origin`` tags the provenance of the genome
    (``"ea"`` or ``"llm:gen<N>"``) for C3 attribution.
    """

    genome: Genome
    objectives: tuple[float, float] = (0.0, 0.0)
    rank: int = 0
    crowding_distance: float = 0.0
    origin: str = "ea"
    source: str | None = None  # rendered source cache (filled by render_source)
    # Token cost of the LLM call that produced this individual (0 for EA-origin
    # candidates) — drives the second Pareto axis (cluster #1).
    llm_tokens: int = 0
    # Feasibility flag for constrained NSGA-II (feasibility-first selection):
    # True only for fully evaluated, C1-valid candidates. ``_nsga2.dominates``
    # lets any feasible individual dominate an infeasible one regardless of
    # objectives, so BUILD_FAIL/UNDETERMINED/budget-exhausted candidates can
    # never crowd out real solutions (cluster #1).
    feasible: bool = True

    @property
    def key(self) -> frozenset:
        """Hashable genome identity, order-independent (canonical render)."""
        return genome_key(self.genome)


def genome_key(genome: Genome) -> frozenset:
    """A hashable identity for a genome: the set of concrete edit keys."""
    return frozenset(e.key for e in genome.edits)


def random_genome(
    program: Program,
    registry: OperatorRegistry,
    rng: random.Random,
    *,
    min_edits: int = 1,
    max_edits: int = MAX_EDITS,
    op_ids: Sequence[str] | None = None,
) -> Genome:
    """Return a random genome of ``min_edits..max_edits`` distinct edits.

    Edits are drawn from ``registry.candidates(program)`` (optionally filtered
    to ``op_ids``), so the result is always renderable against ``program``.
    An empty candidate pool yields the empty genome (the original program).
    """
    candidates = registry.candidates(program, list(op_ids) if op_ids else None)
    if not candidates:
        return Genome()
    rng.shuffle(candidates)
    target = rng.randint(min_edits, min(max_edits, len(candidates)))
    chosen: list = []
    seen: set = set()
    for edit in candidates:
        if len(chosen) >= target:
            break
        if edit.identity not in seen:
            seen.add(edit.identity)
            chosen.append(edit)
    return Genome(edits=tuple(chosen))


def genome_from_genes(
    program: Program,
    registry: OperatorRegistry,
    genes: Iterable[tuple[str, int]],
    *,
    max_edits: int = MAX_EDITS,
) -> Genome:
    """Map friend-style ``(operator, seed)`` genes onto a concrete root genome.

    Each ``(op_id, seed)`` selects one deterministic candidate edit from
    ``registry.candidates(program, [op_id])`` via ``seed % len(candidates)``
    (mirroring the friend repo's ``Gene(operator, seed)`` parameterization).
    ``"noop"`` genes and unknown operators are skipped, identities are
    de-duplicated, and the result is capped at ``max_edits``.
    """
    edits: list = []
    seen: set = set()
    for op_id, seed in genes:
        if op_id in (None, "", "noop"):
            continue
        candidates = registry.candidates(program, [str(op_id)])
        if not candidates:
            continue
        edit = candidates[int(seed) % len(candidates)]
        if edit.identity not in seen:
            seen.add(edit.identity)
            edits.append(edit)
        if len(edits) >= max_edits:
            break
    return Genome(edits=tuple(edits))


def crossover(a: Genome, b: Genome, rng: random.Random) -> Genome:
    """Splice two edit sets (delegates to :meth:`Genome.crossover`)."""
    return a.crossover(b, rng)


def mutate(
    genome: Genome,
    program: Program,
    registry: OperatorRegistry,
    rng: random.Random,
    *,
    max_edits: int = MAX_EDITS,
) -> Genome:
    """One random mutation step, respecting ``max_edits`` (add/reparam/delete)."""
    return genome.mutate(registry, program, rng, max_edits=max_edits)


def render_source(
    program: Program,
    registry: OperatorRegistry,
    genome: Genome,
    *,
    validate: bool = True,
    strict: bool = True,
) -> str:
    """Render a genome to source text, deterministically, in canonical order.

    ``strict=True`` drops any edit whose identity rests on position alone
    (safer against editing the wrong node); ``validate=True`` syntax-checks
    each intermediate program with clang.
    """
    result = genome.render(program, registry, validate=validate, strict=strict)
    return result.program.source


def compile_genome(
    program: Program,
    registry: OperatorRegistry,
    genome: Genome,
    out_exe: Path,
    *,
    strict: bool = True,
) -> tuple[bool, str]:
    """Render + deterministically cross-compile a genome. Returns ``(ok, err)``.

    Uses :meth:`Genome.render_checked`, so a genome that silently dropped an
    edit (or references an unknown operator) raises :class:`GenomeError`
    instead of producing a mutant that is not what was scored.
    """
    result = genome.render_checked(program, registry, validate=True, strict=strict)
    ok, err = compile_program(result.program.source, out_exe, path=program.path)
    return ok, err


def file_sha256(path: Path) -> str:
    """Hex SHA-256 of a file's bytes (used for deterministic-build checks)."""
    return hashlib.sha256(path.read_bytes()).hexdigest()
