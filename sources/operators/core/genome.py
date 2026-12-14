"""Genomes: a build configuration plus an ordered set of edits.

The genotype is deliberately *not* ``(operator, seed)``.  It is a set of
concrete edits, each pointing at a resolved anchor, so that:

* **crossover** is a splice of two edit sets;
* **mutation** can add an edit, replace an edit's parameters, or *delete* an
  edit -- deletion is what makes action minimisation and C3 attribution
  possible;
* **rendering** is deterministic: the same genome always yields the same
  ``.c`` file, byte for byte, because it is re-applied from ``original.c`` in
  canonical order.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .edit import Edit, RenderResult, render
from .program import BuildConfig, Program
from .registry import OperatorRegistry


class GenomeError(Exception):
    """A genome cannot be rendered faithfully (unknown op, dropped edit, ...)."""


@dataclass(frozen=True)
class Genome:
    build: BuildConfig = field(default_factory=BuildConfig)
    edits: tuple[Edit, ...] = ()

    # ------------------------------------------------------------------ io
    def to_dict(self) -> dict:
        return {
            "build": list(self.build.flags),
            "edits": [e.to_dict() for e in self.edits],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Genome":
        return cls(
            build=BuildConfig(tuple(d.get("build") or ())),
            edits=tuple(Edit.from_dict(e) for e in d.get("edits") or ()),
        )

    # -------------------------------------------------------------- render
    def render(self, program: Program, registry: OperatorRegistry,
               validate: bool = True, strict: bool = False) -> RenderResult:
        base = program.with_build(self.build)
        return render(base, list(self.edits), registry, validate=validate,
                      strict=strict)

    def render_checked(self, program: Program, registry: OperatorRegistry,
                       validate: bool = True, strict: bool = False) -> RenderResult:
        """Render, but refuse a genome that did not apply in full.

        ``render`` is deliberately forgiving: dropping an edit that no longer
        resolves keeps the output valid.  That is what a *search* wants.  A
        *measurement* wants the opposite -- a genome that silently shrank from
        5 edits to 2 is not the genome that was scored.  Use this method
        whenever the render feeds a benchmark or a fitness value.
        """
        result = self.render(program, registry, validate=validate, strict=strict)
        problems = self.problems(registry) + [
            f"{row['edit']['op']}: {row['status']} ({row['detail']})"
            for row in result.dropped_rows()
        ]
        if problems:
            raise GenomeError("; ".join(problems))
        return result

    def problems(self, registry: OperatorRegistry) -> list[str]:
        """Static problems that make this genome unrenderable or ambiguous."""
        out: list[str] = []

        seen: dict[tuple, Edit] = {}
        for edit in self.edits:
            op = registry.get(edit.op, edit.op_version)
            if op is None:
                known = registry.get(edit.op)
                hint = (f" (pool has {edit.op}@{known.version})" if known else
                        " (unknown operator id)")
                out.append(f"{edit.op}@{edit.op_version}: not in pool{hint}")
                continue
            if edit.identity in seen:
                out.append(f"{edit.op}: duplicate identity {edit.identity}")
            seen[edit.identity] = edit
            if op.level == "source" and edit.anchor is None:
                out.append(f"{edit.op}: source operator without an anchor")
            if op.level == "build" and edit.anchor is not None:
                out.append(f"{edit.op}: build operator with a source anchor")
        return out

    # ------------------------------------------------------------- algebra
    #
    # All set operations below key on ``Edit.identity`` -- (operator, version,
    # anchor) -- *not* on ``Edit.key``, which also covers the parameters.
    # Two edits at the same anchor with different parameters are the same
    # transformation reparameterised, not two transformations.  Keying on
    # ``key`` let ``with_edit`` append a reparameterised copy next to the old
    # one, silently turning one edit into two (and, worse, into an order-
    # dependent render).  ``identity`` keeps the set a *set*.
    def with_edit(self, edit: Edit) -> "Genome":
        edits = [e for e in self.edits if e.identity != edit.identity]
        edits.append(edit)
        return Genome(self.build, tuple(edits))

    def without(self, edit: Edit) -> "Genome":
        return Genome(self.build,
                      tuple(e for e in self.edits if e.identity != edit.identity))

    def deduped(self) -> "Genome":
        # Keep the *last* occurrence: a later edit supersedes an earlier one at
        # the same identity (consistent with ``with_edit``).
        by_id: dict[tuple, Edit] = {}
        for e in self.edits:
            by_id.pop(e.identity, None)
            by_id[e.identity] = e
        return Genome(self.build, tuple(by_id.values()))

    def crossover(self, other: "Genome", rng: random.Random) -> "Genome":
        pool = list({e.identity: e for e in (*self.edits, *other.edits)}.values())
        rng.shuffle(pool)
        cut = rng.randint(0, len(pool))
        build = self.build if rng.random() < 0.5 else other.build
        return Genome(build, tuple(pool[:cut])).deduped()

    def mutate(self, registry: OperatorRegistry, program: Program,
               rng: random.Random, max_edits: int = 12) -> "Genome":
        """One random mutation step.

        Strategies are chosen uniformly: ``add`` (draw a candidate edit),
        ``reparam`` (perturb an integer parameter), ``delete`` (drop an edit).
        """
        roll = rng.random()
        genome = self.deduped()

        if roll < 0.55 or not genome.edits:
            candidates = registry.candidates(program)
            if not candidates:
                return genome
            taken = {e.identity for e in genome.edits}
            fresh = [c for c in candidates if c.identity not in taken]
            if not fresh or len(genome.edits) >= max_edits:
                return genome
            return genome.with_edit(rng.choice(fresh))

        if roll < 0.80:
            idx = rng.randrange(len(genome.edits))
            edit = genome.edits[idx]
            schema = registry.get(edit.op, edit.op_version)
            if schema is None or not schema.params_schema:
                return genome
            key, spec = rng.choice(list(schema.params_schema.items()))
            lo = int(spec.get("minimum", 1))
            hi = int(spec.get("maximum", lo + 1))
            new_edit = Edit.make(edit.op, edit.anchor, version=edit.op_version,
                                 **{**edit.params_dict, key: rng.randint(lo, hi)})
            return genome.with_edit(new_edit)

        idx = rng.randrange(len(genome.edits))
        return genome.without(genome.edits[idx])
