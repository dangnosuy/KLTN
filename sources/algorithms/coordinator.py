"""Cost-aware coordinator (C2): decides *when* to invoke the LLM.

Ported from the friend repo's ``ProposedRunner`` C2 block and re-anchored to the
root pool.  The coordinator does **not** run the GA loop; it is the piece that
sits inside it (Phase 7) and turns per-generation signals into one of three
actions:

- ``STANDARD_EA`` — continue NSGA-II as usual;
- ``TRIGGER_LLM_STAGNATION`` — detection rate has not dropped by more than
  ``improvement_threshold`` for ``stagnation_patience`` consecutive
  generations (locked ``X=0``, ``N=2``: any two consecutive generations with no
  detection-rate improvement);
- ``TRIGGER_LLM_FAILURE`` — the ``BUILD_FAIL``/``UNDETERMINED`` rate in the
  current population reaches ``failure_rate_threshold`` (locked ``0.5``).

The LLM invocation itself is injected as a ``generate`` callable (Phase 4.4
client), hard-stopped by ``max_llm_calls`` (locked ``6``) and ``max_llm_tokens``
(``0`` = unlimited).  LLM-origin genomes are tagged ``origin="llm:gen<N>"`` for
C3 attribution.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass
from enum import Enum
from typing import Callable, Optional, Sequence

from operators import Genome, OperatorRegistry, Program

from .genome import MAX_EDITS, Individual


class Trigger(Enum):
    """C2 action decided for one generation."""

    STANDARD = "STANDARD_EA"
    STAGNATION = "TRIGGER_LLM_STAGNATION"
    FAILURE = "TRIGGER_LLM_FAILURE"


@dataclass(frozen=True)
class CoordinatorConfig:
    """Locked C2 parameters (``current_direction.md`` §11)."""

    stagnation_patience: int = 2          # N: consecutive no-improvement gens
    improvement_threshold: float = 0.0    # X: required detection-rate drop (> X)
    failure_rate_threshold: float = 0.5   # BUILD_FAIL/UNDETERMINED share
    max_llm_calls: int = 6
    max_llm_tokens: int = 0               # 0 = unlimited token budget

    def __post_init__(self):
        if self.stagnation_patience <= 0:
            raise ValueError("stagnation_patience must be positive")
        if not 0.0 <= self.failure_rate_threshold <= 1.0:
            raise ValueError("failure_rate_threshold must be in [0, 1]")
        if self.max_llm_calls < 0 or self.max_llm_tokens < 0:
            raise ValueError("llm budgets must be non-negative")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "CoordinatorConfig":
        return cls(**{k: d[k] for k in ("stagnation_patience", "improvement_threshold",
                                        "failure_rate_threshold", "max_llm_calls",
                                        "max_llm_tokens") if k in d})


@dataclass(frozen=True)
class Proposal:
    """A parsed LLM suggestion: a thought plus operator IDs (not concrete edits).

    The LLM proposes *operators*; the coordinator resolves each to a concrete
    anchor via ``registry.candidates(program, op_ids=...)``.
    """

    thought: str = ""
    operator_ids: tuple[str, ...] = ()


Generate = Callable[[dict], Optional[Proposal]]


def materialize_proposal(
    program: Program,
    registry: OperatorRegistry,
    rng: random.Random,
    operator_ids: Sequence[str],
    *,
    max_edits: int = MAX_EDITS,
) -> Genome:
    """Turn LLM-proposed operator IDs into a concrete, renderable genome.

    Each requested operator is resolved to one random candidate ``Edit`` from
    ``registry.candidates``; identities are de-duplicated and the result is
    capped at ``max_edits``.
    """
    candidates = registry.candidates(program, list(operator_ids))
    by_op: dict[str, list] = {}
    for edit in candidates:
        by_op.setdefault(edit.op, []).append(edit)

    chosen: list = []
    seen: set = set()
    for op_id in operator_ids:
        fresh = [c for c in by_op.get(op_id, []) if c.identity not in seen]
        if not fresh or len(chosen) >= max_edits:
            continue
        edit = rng.choice(fresh)
        seen.add(edit.identity)
        chosen.append(edit)
    return Genome(edits=tuple(chosen))


class Coordinator:
    """Tracks per-generation signals and decides C2 actions."""

    def __init__(
        self,
        config: CoordinatorConfig | None = None,
        generate: Generate | None = None,
    ):
        self.config = config or CoordinatorConfig()
        self.generate = generate
        self.llm_calls = 0
        self.generation = -1
        self.best_detection_rate = 1.0   # running best (lower = better)
        self.stagnation_counter = 0
        self.history: list[dict] = []
        self.decisions: list[dict] = []
        # Token usage of the most recent run_llm invocation ({} when none);
        # the runner logs this into MetricLogger.add_llm_call.
        self.last_call: dict = {}

    # ------------------------------------------------------------- budget
    @property
    def llm_budget_exhausted(self) -> bool:
        """True when no LLM call may be made (no client / calls / tokens left)."""
        if self.generate is None:
            return True
        if self.llm_calls >= self.config.max_llm_calls:
            return True
        if self.config.max_llm_tokens > 0:
            owner = getattr(self.generate, "__self__", None)
            used = getattr(owner, "total_tokens_used", 0)
            if isinstance(used, int) and used >= self.config.max_llm_tokens:
                return True
        return False

    # ------------------------------------------------------------ decision
    def observe(self, best_detection_rate: float, failure_rate: float) -> Trigger:
        """Record one generation's summary and return the C2 action.

        ``best_detection_rate`` is the best (lowest) detection rate in the
        generation; ``failure_rate`` is the share of the population whose C1
        verdict was ``BUILD_FAIL`` or ``UNDETERMINED``.
        """
        self.generation += 1
        improvement = self.best_detection_rate - best_detection_rate
        if improvement > self.config.improvement_threshold:
            self.stagnation_counter = 0
            self.best_detection_rate = best_detection_rate
        else:
            self.stagnation_counter += 1

        self.history.append({
            "generation": self.generation,
            "best_detection_rate": best_detection_rate,
            "failure_rate": failure_rate,
            "stagnation_counter": self.stagnation_counter,
        })

        trigger = self._decide(failure_rate)
        self.decisions.append({
            "generation": self.generation,
            "action": trigger.value,
        })
        return trigger

    def _decide(self, failure_rate: float) -> Trigger:
        # The trigger *decision* is independent of the LLM budget: the budget
        # only gates the actual invocation in :meth:`run_llm`.
        if self.stagnation_counter >= self.config.stagnation_patience:
            return Trigger.STAGNATION
        if failure_rate >= self.config.failure_rate_threshold:
            return Trigger.FAILURE
        return Trigger.STANDARD

    # ---------------------------------------------------------- invocation
    def run_llm(
        self,
        program: Program,
        registry: OperatorRegistry,
        rng: random.Random,
        context: dict,
    ) -> list[Individual]:
        """Invoke the LLM (budget-gated) and materialize its proposal.

        Returns a list of ``Individual`` objects tagged ``origin="llm:gen<N>"``
        (``N`` = the generation that triggered the call), or ``[]`` when the
        budget is exhausted or the LLM returns nothing usable.

        Token attribution rule (cluster #1): every returned individual carries
        ``llm_tokens`` = the total tokens of the LLM call that produced it, so
        the cost objective (``1 - tokens/max_llm_tokens``) penalises LLM-origin
        candidates until their evasion earns the cost back. The call usage is
        also stored in ``self.last_call`` so the runner can log it.
        """
        self.last_call = {}
        if self.llm_budget_exhausted:
            return []
        proposal = self.generate(context) if self.generate else None
        owner = getattr(self.generate, "__self__", None)
        usage = dict(getattr(owner, "last_call", {}) or {})
        self.last_call = usage
        if proposal is None:
            return []
        self.llm_calls += 1
        tokens = int(usage.get("total_tokens", 0) or 0)
        genome = materialize_proposal(program, registry, rng, proposal.operator_ids)
        return [
            Individual(genome=genome, origin=f"llm:gen{self.generation}", llm_tokens=tokens)
        ]
