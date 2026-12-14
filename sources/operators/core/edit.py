"""Edits, the single application gate, and canonical genome rendering."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .anchor import Anchor, resolve
from .program import Program
from .registry import TIER_RANK, Operator, OperatorRegistry, TextEdit
from .validate import clang_syntax

STATUS_OK = "ok"
STATUS_UNKNOWN_OP = "unknown_op"
STATUS_NO_ANCHOR = "no_anchor"
STATUS_UNRESOLVED = "unresolved"
STATUS_SHAPE = "anchor_shape"
STATUS_SHIFTED = "anchor_shifted"
STATUS_WEAK = "anchor_weak"
STATUS_REJECTED = "rejected"
STATUS_OVERLAP = "overlap"
STATUS_SYNTAX = "syntax_error"

#: Statuses that mean "this edit was not applied"; they are counted as dropped.
DROP_STATUSES = frozenset({
    STATUS_UNKNOWN_OP, STATUS_NO_ANCHOR, STATUS_UNRESOLVED, STATUS_SHAPE,
    STATUS_SHIFTED, STATUS_WEAK, STATUS_REJECTED, STATUS_OVERLAP, STATUS_SYNTAX,
})


@dataclass(frozen=True)
class Edit:
    """One genome unit: an operator, an anchor, and structured parameters."""

    op: str
    op_version: int
    anchor: Anchor | None
    params: tuple[tuple[str, Any], ...] = ()

    # ---------------------------------------------------------------- build
    @classmethod
    def make(cls, op: str, anchor: Anchor | None, *, version: int,
             **params: Any) -> "Edit":
        """Construct an edit.  ``version`` is required and keyword-only.

        It has no default on purpose.  A default of ``1`` silently produced
        edits against a pool that had moved to version 2: the edit then failed
        with ``unknown_op`` and, because the renderer used to swallow that, the
        "mutant" was the original program.  Requiring the version makes the
        skew a ``TypeError`` at construction time.
        """
        return cls(op=op, op_version=version, anchor=anchor,
                   params=tuple(sorted((k, _freeze(v)) for k, v in params.items())))

    @classmethod
    def current(cls, registry: OperatorRegistry, op: str,
                anchor: Anchor | None = None, **params: Any) -> "Edit":
        """Construct an edit pinned to the pool's *current* version of ``op``."""
        found = registry.get(op)
        if found is None:
            raise KeyError(f"operator not in pool: {op}")
        return cls.make(op, anchor, version=found.version, **params)

    @property
    def params_dict(self) -> dict:
        return dict(self.params)

    @property
    def identity(self) -> tuple:
        """What edit this *is*, ignoring parameters.

        Two edits with the same identity are the same transformation at the
        same place -- one with different parameters is a *reparameterisation*,
        not a second edit.  The genome algebra is built on this, and the
        canonical render order is a total order over it.
        """
        return (self.op, self.op_version, self.anchor.key if self.anchor else "-")

    @property
    def key(self) -> str:
        anchor_key = self.anchor.key if self.anchor else "-"
        return f"{self.op}@{self.op_version}|{anchor_key}|{self.params}"

    def to_dict(self) -> dict:
        return {
            "op": self.op,
            "op_version": self.op_version,
            "anchor": self.anchor.to_dict() if self.anchor else None,
            "params": {k: v for k, v in self.params},
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Edit":
        if "op_version" not in d:
            raise ValueError(
                f"edit {d.get('op')!r} has no 'op_version'; every genome must "
                f"record which pool version produced it (see README 7.1)")
        return cls(
            op=d["op"],
            op_version=int(d["op_version"]),
            anchor=Anchor.from_dict(d["anchor"]) if d.get("anchor") else None,
            params=tuple(sorted((k, _freeze(v)) for k, v in (d.get("params") or {}).items())),
        )

    def __repr__(self) -> str:  # pragma: no cover
        return f"Edit({self.op}@{self.op_version}, {self.anchor and self.anchor.key})"


@dataclass
class ApplyResult:
    program: Program | None
    status: str
    detail: str = ""
    quality: str | None = None
    op: Operator | None = None

    @property
    def ok(self) -> bool:
        return self.program is not None


def _freeze(value: Any) -> Any:
    if isinstance(value, list):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, dict):
        return tuple(sorted((k, _freeze(v)) for k, v in value.items()))
    return value


# ---------------------------------------------------------------------------
# application
# ---------------------------------------------------------------------------

def apply_text_edits(source: str, edits: list[TextEdit]) -> str | None:
    """Apply non-overlapping edits; ``None`` if any two edits overlap."""
    ordered = sorted(edits, key=lambda e: (e[0], e[1]))
    for prev, cur in zip(ordered, ordered[1:]):
        if cur[0] < prev[1]:
            return None
        # Two insertions at the same offset are allowed; order by content.
    out = source
    for start, end, text in sorted(edits, key=lambda e: (e[0], e[1]), reverse=True):
        out = out[:start] + text + out[end:]
    return out


def apply_edit(program: Program, edit: Edit, registry: OperatorRegistry,
               validate: bool = True, strict: bool = False) -> ApplyResult:
    op = registry.get(edit.op, edit.op_version)
    if op is None:
        return ApplyResult(None, STATUS_UNKNOWN_OP, f"{edit.op}@{edit.op_version}")

    params = edit.params_dict

    # ---- build-level operators never touch source text ---------------------
    if op.level == "build":
        flags, err = op.apply(program, None, params)
        if flags is None:
            return ApplyResult(None, STATUS_REJECTED, err, op=op)
        new_build = program.build
        for flag in flags:
            new_build = new_build.with_flag(flag)
        return ApplyResult(program.with_build(new_build), STATUS_OK, op=op)

    # ---- source-level operators -------------------------------------------
    if edit.anchor is None:
        return ApplyResult(None, STATUS_NO_ANCHOR, op=op)
    resolution = resolve(program.index, edit.anchor)
    if not resolution:
        status = STATUS_SHAPE if resolution.reason == "shape" else STATUS_UNRESOLVED
        return ApplyResult(None, status, edit.anchor.key, op=op)
    if strict and resolution.quality == "ordinal":
        # ``ordinal`` means the text no longer matches, so identity rests on
        # position alone.  In strict mode we refuse rather than risk editing
        # the wrong node.
        return ApplyResult(None, STATUS_WEAK, edit.anchor.key, op=op)

    edits, err = op.apply(program, resolution.node, params)
    if edits is None:
        return ApplyResult(None, STATUS_REJECTED, err, op=op)

    new_source = apply_text_edits(program.source, list(edits))
    if new_source is None:
        return ApplyResult(None, STATUS_OVERLAP, op=op)
    if new_source == program.source:
        return ApplyResult(None, STATUS_REJECTED, "no textual change", op=op)

    new_program = program.with_source(new_source)
    # Helper injections must be recorded so that a second operator does not
    # insert the same block twice.
    for name in _helpers_added(op, params):
        new_program = new_program.with_helper(name)

    if validate:
        ok, stderr = clang_syntax(new_program.source, new_program.path)
        if not ok:
            return ApplyResult(None, STATUS_SYNTAX, stderr[:400], op=op)

    return ApplyResult(new_program, STATUS_OK, quality=resolution.quality, op=op)


def _helpers_added(op: Operator, params: dict) -> tuple[str, ...]:
    from ..ops.helpers import HELPER_BLOCKS

    return tuple(n for n in op.needs_helpers if n in HELPER_BLOCKS)


# ---------------------------------------------------------------------------
# canonical rendering
# ---------------------------------------------------------------------------

def canonical_order(edits: list[Edit], registry: OperatorRegistry) -> list[Edit]:
    """Deterministic application order: tier, operator, anchor, **parameters**.

    The parameters take part in the sort key on purpose.  Without them, two
    edits of the same operator at the same anchor (a floor that only a
    reparameterisation can produce) compare equal, Python's stable sort falls
    back to insertion order, and the same *set* of edits renders differently
    depending on how it was built.  Including them makes this a total order,
    so a genome renders byte-for-byte identically regardless of tuple order.
    """
    def rank(e: Edit) -> tuple:
        op = registry.get(e.op, e.op_version)
        tier = TIER_RANK[op.tier] if op else 99
        anchor_key = e.anchor.key if e.anchor else ""
        return (tier, e.op, e.op_version, anchor_key, repr(e.params))

    return sorted(edits, key=rank)


@dataclass
class RenderResult:
    """Outcome of applying a genome, including what was *not* applied.

    ``log`` is per-edit.  ``applied`` / ``dropped`` / ``weak`` are the reason
    this type exists: a genome whose edits silently shrank must not be scored
    as if every edit had taken effect.
    """

    program: Program
    log: list[dict]

    @property
    def applied(self) -> int:
        return sum(1 for row in self.log if row["status"] == STATUS_OK)

    @property
    def dropped(self) -> int:
        return sum(1 for row in self.log if row["status"] in DROP_STATUSES)

    @property
    def weak(self) -> int:
        """Applied edits whose identity rested on position alone."""
        return sum(1 for row in self.log
                   if row["status"] == STATUS_OK and row["quality"] == "ordinal")

    @property
    def complete(self) -> bool:
        return self.dropped == 0

    def dropped_rows(self) -> list[dict]:
        return [row for row in self.log if row["status"] in DROP_STATUSES]

    def summary(self) -> dict:
        return {"edits": len(self.log), "applied": self.applied,
                "dropped": self.dropped, "weak": self.weak,
                "complete": self.complete}

    def __iter__(self):
        # Backwards compatible with ``program, log = render(...)``.
        yield self.program
        yield self.log


def render(program: Program, edits: list[Edit], registry: OperatorRegistry,
           validate: bool = True, strict: bool = False) -> RenderResult:
    """Re-apply ``edits`` to ``program`` from scratch, in canonical order.

    Same genome -> same source text, byte for byte.  Edits that do not resolve
    are dropped and reported in ``.log``; they never corrupt the output.  With
    ``strict=True`` an edit whose identity rests on position alone
    (``quality == "ordinal"``) is dropped instead of being guessed at.

    Ordinal resolution is also refused after the node *population* changed.
    An ordinal is an index into the nodes of one kind; if an earlier edit
    inserted or removed a node of that kind, the index no longer identifies the
    anchor.  The text hash usually catches this, but after a structural rewrite
    the hash is gone too, and the ordinal can land on a different node of the
    same shape (measured: after ``loop_form`` rewrites a ``for`` loop,
    ``opaque_pred`` at the same anchor edited the *next* ``for`` loop in 10
    corpus sites).  Such an edit is dropped with ``anchor_shifted`` instead of
    being applied to the wrong statement.
    """
    log: list[dict] = []
    current = program
    population = _kind_population(program.index)
    for edit in canonical_order(edits, registry):
        if (not strict and edit.anchor is not None
                and population.get(edit.anchor.kind) !=
                _kind_population(current.index).get(edit.anchor.kind)):
            res = resolve(current.index, edit.anchor)
            if res and res.quality == "ordinal":
                log.append({
                    "edit": edit.to_dict(),
                    "status": STATUS_SHIFTED,
                    "detail": (f"{edit.anchor.kind} population changed from "
                               f"{population.get(edit.anchor.kind)} to "
                               f"{_kind_population(current.index).get(edit.anchor.kind)}"),
                    "quality": None,
                })
                continue
        result = apply_edit(current, edit, registry, validate=validate,
                            strict=strict)
        log.append({
            "edit": edit.to_dict(),
            "status": result.status,
            "detail": result.detail,
            "quality": result.quality,
        })
        if result.ok:
            current = result.program
    return RenderResult(current, log)


def _kind_population(index) -> dict[str, int]:
    return {kind: len(nodes) for kind, nodes in index.by_kind.items()}
