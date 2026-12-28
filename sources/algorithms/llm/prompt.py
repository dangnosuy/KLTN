"""Prompt construction for the C2 coordinator LLM.

The root coordinator only supports **Option B** (operator recipes): the genome
layer renders operator edits through ``operators.core.edit.apply_edit`` and has
no semantic C-synthesis path, so the system prompt asks for a JSON recipe only.
"""

from __future__ import annotations

import json

SYSTEM_PROMPT = """You are the cost-aware coordinator (C2) of an adaptive program-transformation framework for robustness evaluation of malware detection systems.

Given a functionally-verified C program and a set of available source-level transforms, you propose an *operator recipe* — a small set of transforms — that maximises detector evasion while preserving functional equivalence (the transformed program must still pass the C1 behavioural verifier).

Rules:
- Use ONLY operators listed in "Available Operators".
- Prefer 1-3 real operators. Stacking many heavy transforms usually degrades PE section entropy / IAT features and the C1 pass rate.
- Keep the highest-fitness operator already present in the best solutions unless you have a clear reason to replace it.
- Every "seed" must be a non-negative integer < 2^31.
- Reply with EXACTLY ONE JSON object and nothing else:
{"thought": "<short rationale>", "genes": [{"operator": "<op_id>", "seed": <int>}, ...]}

Do NOT output C code, markdown fences, or any text outside the JSON object."""


def build_prompt(context: dict) -> tuple[str, str]:
    """Build ``(system, user)`` from a per-generation context dictionary.

    Expected keys (all optional except ``operators`` and ``source``):
    - ``trigger_reason`` (str) — why the LLM was invoked.
    - ``sample_id`` (str) — the sample being transformed.
    - ``operators`` (list[str]) — available operator IDs.
    - ``op_descriptions`` (dict[str, str]) — operator ID → one-line description.
    - ``op_stats`` (dict[str, float]) — best observed fitness per operator.
    - ``best_solutions`` (list[dict]) — summary of current Pareto individuals.
    - ``failures`` (list[dict]) — recent BUILD_FAIL/UNDETERMINED individuals.
    - ``source`` (str) — the (original) C source to transform.
    """
    trigger = str(context.get("trigger_reason", "STANDARD_EA"))
    sample_id = context.get("sample_id", "<unknown>")
    operators = list(context.get("operators") or [])
    descriptions = context.get("op_descriptions") or {}
    op_stats = context.get("op_stats") or {}
    best_solutions = context.get("best_solutions") or []
    failures = context.get("failures") or []
    source = context.get("source") or ""

    op_lines = []
    for op in operators:
        desc = descriptions.get(op, "")
        line = f"- {op}" + (f": {desc}" if desc else "")
        op_lines.append(line)
    available = "\n".join(op_lines) if op_lines else "(none)"

    stats = {op: round(float(fit), 4) for op, fit in op_stats.items() if op in operators}
    stats_txt = json.dumps(stats, ensure_ascii=False) if stats else "{}"

    parts = [
        f"[C2 Trigger: {trigger}]",
        f"Sample: {sample_id}",
        f"Available Operators:\n{available}",
        f"Operator Stats (best fitness observed this run; absent = never tried or always failed): {stats_txt}",
        f"Top Pareto Solutions: {json.dumps(best_solutions[:5], ensure_ascii=False)}",
        f"Recent Failures: {json.dumps(failures[:3], ensure_ascii=False)}",
        "[Source Snippet]",
        "```c",
        source[:1800],
        "```",
        (
            "Select a stronger set of operators from Available Operators "
            "(avoid operators in Recent Failures). Prefer 1-3 real operators. "
            "Return ONLY a valid JSON object: "
            '{"thought": "...", "genes": [{"operator": "...", "seed": 42}, ...]}.'
        ),
    ]
    return SYSTEM_PROMPT, "\n".join(parts)
