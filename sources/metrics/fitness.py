"""Fitness objectives on top of detector aggregates + cost.

Pareto objectives are 2D and LOCKED (``current_direction.md`` §8):

- objective 0: **Evasion** = 1 − detection_rate   → MAXIMIZE.
- objective 1: **LLM-token-cost**                 → MINIMIZE.

C1-invalid candidates (``BUILD_FAIL`` / ``UNDETERMINED``) cannot claim evasion:
their evasion is forced to ``0.0`` so they are dominated by any valid candidate.
Detection rate is the sample-level ``aggregate()`` result from
``detectors.normalize`` (non-COMPLETED engines already excluded there).
"""

from __future__ import annotations


def evasion(detection_rate: float) -> float:
    """Evasion = 1 − detection_rate (detection_rate ∈ [0, 1])."""
    return 1.0 - float(detection_rate)


def llm_cost(prompt_tokens: int, completion_tokens: int) -> int:
    """Total LLM token cost = prompt + completion tokens."""
    return int(prompt_tokens) + int(completion_tokens)


def objectives(
    verdict: str,
    detection_rate: float,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
) -> tuple:
    """Return the 2 Pareto objectives ``(evasion, llm_tokens)``.

    ``evasion`` is maximized; ``llm_tokens`` is minimized.  A candidate whose
    C1 verdict is not ``PASSED_TEST`` gets evasion ``0.0`` (behaviorally
    invalid, cannot evade).
    """
    cost = llm_cost(prompt_tokens, completion_tokens)
    if (verdict or "").upper() != "PASSED_TEST":
        return (0.0, cost)
    return (evasion(detection_rate), cost)


def is_valid(verdict: str) -> bool:
    """True if the candidate passed behavioral verification (usable for evasion)."""
    return (verdict or "").upper() == "PASSED_TEST"


def is_successful_evasion(verdict: str, detection_rate: float) -> bool:
    """True if behaviorally valid AND fully evaded (detection_rate == 0)."""
    return is_valid(verdict) and float(detection_rate) == 0.0


def maximize_objectives(evasion: float, llm_tokens: int, max_llm_tokens: int) -> tuple:
    """Map Pareto objectives to a normalized, both-maximized 2D point.

    Returns ``(evasion, 1 − llm_tokens/max_llm_tokens)``, both clamped to
    ``[0, 1]``.  This is the point form consumed by ``metrics.pareto``
    (hypervolume / spread) and for plotting.
    """
    x = max(0.0, min(1.0, float(evasion)))
    y = 0.0
    if max_llm_tokens > 0:
        y = 1.0 - max(0.0, min(1.0, float(llm_tokens) / float(max_llm_tokens)))
    return (x, y)
