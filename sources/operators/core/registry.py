"""Operator declaration and registry.

Three layers, as specified:

``Operator``          -- a declarative contract (id, level, tier, anchors,
                         params schema, feature targets, ``apply``);
``OperatorRegistry``  -- the single source of truth: enumerable for the LLM,
                         extensible at runtime, snapshot-able for reproduction;
``apply_edit``        -- the only gate through which GA and LLM edits pass.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .anchor import Anchor, anchor_for
from .program import Program

#: A single textual replacement ``(start, end, replacement)`` in byte offsets.
TextEdit = tuple[int, int, str]

TIER_RANK = {"data": 0, "control": 1, "structure": 2, "metadata": 3}
LEVELS = ("source", "build")
TIERS = tuple(TIER_RANK)


class OperatorError(Exception):
    pass


@dataclass(frozen=True)
class Operator:
    id: str
    version: int
    level: str
    tier: str
    description: str
    targets: tuple[str, ...] = ()
    anchor_kinds: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    needs_helpers: tuple[str, ...] = ()
    params_schema: dict = field(default_factory=dict, compare=False)
    apply_fn: Callable = field(default=None, compare=False)
    accepts_fn: Callable | None = field(default=None, compare=False)

    # ------------------------------------------------------------------ API
    def accepts(self, program: Program, node) -> bool:
        if self.accepts_fn is None:
            return True
        try:
            return bool(self.accepts_fn(program, node))
        except Exception:
            return False

    def apply(self, program: Program, node, params: dict) -> tuple[Any, str]:
        """Run ``apply_fn``; never raises.  Returns ``(result, error)``."""
        try:
            return self.apply_fn(program, node, params), ""
        except Exception as exc:  # noqa: BLE001 - operators must never crash the run
            return None, f"{type(exc).__name__}: {exc}"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "version": self.version,
            "level": self.level,
            "tier": self.tier,
            "description": self.description,
            "targets": list(self.targets),
            "anchor_kinds": list(self.anchor_kinds),
            "preconditions": list(self.preconditions),
            "needs_helpers": list(self.needs_helpers),
            "params_schema": self.params_schema,
        }


class OperatorRegistry:
    """Enumerates, resolves and versions the operator pool."""

    def __init__(self) -> None:
        self._ops: dict[str, Operator] = {}

    # ------------------------------------------------------------ lifecycle
    def register(self, op: Operator) -> None:
        self.validate(op)
        if op.id in self._ops:
            raise OperatorError(f"duplicate operator id: {op.id}")
        self._ops[op.id] = op

    def validate(self, op: Operator) -> None:
        if not op.id or not op.id.isidentifier():
            raise OperatorError(f"invalid operator id: {op.id!r}")
        if op.level not in LEVELS:
            raise OperatorError(f"{op.id}: level must be one of {LEVELS}")
        if op.tier not in TIERS:
            raise OperatorError(f"{op.id}: tier must be one of {TIERS}")
        if op.apply_fn is None:
            raise OperatorError(f"{op.id}: apply_fn is required")
        if op.level == "source" and not op.anchor_kinds:
            raise OperatorError(f"{op.id}: source operators need anchor_kinds")

    # -------------------------------------------------------------- access
    def get(self, op_id: str, version: int | None = None) -> Operator | None:
        op = self._ops.get(op_id)
        if op is None:
            return None
        if version is not None and op.version != version:
            return None
        return op

    def list(self, level: str | None = None, tier: str | None = None) -> list[Operator]:
        ops = sorted(self._ops.values(), key=lambda o: (TIER_RANK[o.tier], o.id))
        if level:
            ops = [o for o in ops if o.level == level]
        if tier:
            ops = [o for o in ops if o.tier == tier]
        return ops

    def __len__(self) -> int:
        return len(self._ops)

    def __contains__(self, op_id: str) -> bool:
        return op_id in self._ops

    # ------------------------------------------------------------ snapshot
    def snapshot(self) -> dict:
        return {
            "operators": [o.to_dict() for o in self.list()],
            "count": len(self._ops),
        }

    # ---------------------------------------------------------- candidates
    def candidates(self, program: Program, op_ids: list[str] | None = None) -> list["object"]:
        """Enumerate every ``Edit`` currently applicable to ``program``.

        Used by GA mutation and by the LLM ``USE`` prompt: the model is shown
        exactly this list, so both policies draw from the same search space.
        """
        from .edit import Edit

        out: list[Edit] = []
        ops = [self._ops[i] for i in op_ids if i in self._ops] if op_ids else self.list()
        index = program.index
        for op in ops:
            if op.level == "build":
                out.append(Edit.make(op.id, None, version=op.version))
                continue
            for kind in op.anchor_kinds:
                nodes = index.by_kind.get(kind, []) if kind == "Stmt" else index.nodes_of(kind)
                for node in nodes:
                    if op.accepts(program, node):
                        out.append(Edit.make(op.id, anchor_for(node), version=op.version))
        return out


def default_registry() -> OperatorRegistry:
    """Build the pool from ``operators.ops``."""
    from ..ops import register_all

    registry = OperatorRegistry()
    register_all(registry)
    return registry
