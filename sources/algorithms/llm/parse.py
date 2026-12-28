"""Parse the LLM's Option-B operator-recipe response.

Ported from ``my-friend-source/pipeline/proposed/algorithm.py::parse_llm_genes``
(lines 223–262) and re-anchored to the root operator pool: the root registry has
no ``noop`` operator and the coordinator materialises *operator IDs* (not
``Gene`` objects), so this returns a de-duplicated, capped tuple of operator IDs.
"""

from __future__ import annotations

import json
from typing import Collection

from ..genome import MAX_EDITS

# Sentinel operator the LLM is allowed to use as filler in the friend prompt;
# the root pool has no such operator, so it is dropped silently.
_NOOP = "noop"


def _coerce_seed(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 2**31:
        try:
            return int(value) % (2**31)
        except Exception:
            return 42
    return value


def parse_llm_genes(
    response: str,
    operators: Collection[str],
    max_genes: int = MAX_EDITS,
) -> tuple[str, tuple[str, ...]]:
    """Extract ``(thought, operator_ids)`` from an LLM response.

    ``operators`` is the set of valid operator IDs (from ``registry.list()``).
    Unknown IDs and ``noop`` are dropped; order is preserved and duplicates
    removed; the result is capped at ``max_genes``.
    """
    if "```c" in response.lower() or "#include" in response:
        raise ValueError("LLM returned C code instead of a JSON genes recipe")
    start = response.find("{")
    if start < 0:
        raise ValueError("LLM response contains no JSON object")
    document, _ = json.JSONDecoder().raw_decode(response[start:])
    if not isinstance(document, dict) or not {"thought", "genes"}.issubset(document.keys()):
        raise ValueError("LLM JSON must contain thought and genes")

    thought = document["thought"]
    raw_genes = document["genes"]
    if not isinstance(thought, str) or not thought.strip():
        raise ValueError("thought must be a non-empty string")
    if not isinstance(raw_genes, list):
        raise ValueError("genes must be a list")

    valid = {op for op in operators} - {_NOOP}
    chosen: list[str] = []
    seen: set[str] = set()
    for item in raw_genes:
        if isinstance(item, str):
            op = item.strip().lower()
            if op in valid and op not in seen:
                seen.add(op)
                chosen.append(op)
            continue
        if not isinstance(item, dict):
            continue
        op = item.get("operator") or item.get("name")
        if not isinstance(op, str):
            continue
        op = op.strip().lower()
        if op not in valid or op in seen:
            continue
        # Validate the seed even though the root coordinator picks its own
        # concrete candidate; an invalid seed signals a malformed recipe.
        _coerce_seed(item.get("seed", 42))
        seen.add(op)
        chosen.append(op)
        if len(chosen) >= max_genes:
            break

    return thought.strip(), tuple(chosen)
