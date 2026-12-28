"""Normalise raw detector outputs into canonical records.

Locked schema (see ``current_direction.md`` §7.2)::

    {
      "engine", "family", "role", "status", "verdict", "detected",
      "risk", "raw_score", "threshold", "evidence", "version", "error"
    }

``detected`` is the PRIMARY cross-engine signal (binary). ``risk`` in [0, 1]
is the SECONDARY per-engine signal. Engines whose status is not ``COMPLETED``
(``INFRA_FAILURE`` / ``SKIPPED`` / ``ERROR``) are excluded from the sample-level
detection-rate denominator by :func:`aggregate`, but should be logged
separately as a detector-availability metric.
"""

from __future__ import annotations

# family: static_ml | static_signature | dynamic
# role:   in_domain | held_out
# kind:   binary | score | sysmon | ratio  (how risk/raw_score/threshold are derived)
ENGINE_META = {
    "clamav":     {"family": "static_signature", "role": "in_domain", "kind": "binary"},
    "defender":   {"family": "static_signature", "role": "in_domain", "kind": "binary"},
    "ember":      {"family": "static_ml",        "role": "in_domain", "kind": "score", "threshold": 0.5},
    "malconv":    {"family": "static_ml",        "role": "in_domain", "kind": "score", "threshold": 0.5},
    "sysmon":     {"family": "dynamic",          "role": "in_domain", "kind": "sysmon", "threshold": 4.0},
    "cape":       {"family": "dynamic",          "role": "in_domain", "kind": "cape",   "threshold": 4.0},
    "malconv2":   {"family": "static_ml",        "role": "held_out",  "kind": "score", "threshold": 0.5},
    "yara":       {"family": "static_signature", "role": "held_out",  "kind": "binary"},
    # VirusTotal queries last_analysis_stats (multi-AV static classification),
    # NOT sandbox behaviour — reclassified static on 2026-12-26. True sandbox
    # behaviour (held-out) is hybrid_analysis.
    "hybrid_analysis":  {"family": "dynamic",          "role": "held_out",  "kind": "verdict", "threshold": 50},
}


def normalize(engine: str, raw: dict) -> dict:
    """Map a raw detector result to the canonical record for ``engine``."""
    meta = ENGINE_META[engine]
    detected = raw.get("detected")
    status = raw.get("status", "COMPLETED")
    verdict = raw.get("verdict", "N/A")
    kind = meta["kind"]
    evidence: list = []

    if kind == "binary":
        raw_score = None
        threshold = None
        risk = 1.0 if detected else 0.0
        evidence = raw.get("threat_names") or raw.get("rule_matches") or []
    elif kind == "score":
        raw_score = raw.get("score")
        threshold = raw.get("threshold", meta.get("threshold"))
        risk = raw_score if raw_score is not None else 0.0
    elif kind in ("sysmon", "cape"):
        raw_score = raw.get("score")
        threshold = raw.get("threshold", meta.get("threshold"))
        risk = min(raw_score / 10.0, 1.0) if raw_score is not None else 0.0
        verdict_name = raw.get("behavior_verdict")
        # Keep the observed telemetry identifiers in evidence so reports stay
        # diagnosable (Sysmon Event IDs / CAPE behavior signatures). Effect
        # receipt outcomes prove the sample's effect layer ran in the dynamic
        # leg (diagnostics, not part of the score).
        evidence = ([verdict_name] if verdict_name else []) + \
                   [f"event:{e}" for e in (raw.get("event_ids") or [])] + \
                   [f"effect:{o}" for o in (raw.get("receipt_outcomes") or [])]
        if not evidence and raw.get("signatures"):
            evidence = [s.get("name", "?") for s in raw["signatures"]]
        timedout = raw.get("timedout")
    elif kind == "ratio":
        positives = raw.get("positives")
        total = raw.get("total")
        raw_score = (positives / total) if (total and positives is not None) else None
        threshold = meta.get("threshold")
        risk = raw_score if raw_score is not None else 0.0
        evidence = raw.get("detected_engines") or []
    elif kind == "verdict":
        # Sandbox verdict engines (Hybrid Analysis): binary verdict-driven
        # detection; raw_score is the 0-100 threat score for diagnostics.
        raw_score = raw.get("threat_score")
        threshold = meta.get("threshold")
        risk = (raw_score / 100.0) if isinstance(raw_score, (int, float)) else (1.0 if detected else 0.0)
        evidence = [raw[key] for key in ("verdict", "family", "antivirus_detections") if raw.get(key)]
    else:
        raise ValueError(f"Unknown normalisation kind: {kind}")

    return {
        "engine": engine,
        "family": meta["family"],
        "role": meta["role"],
        "status": status,
        "verdict": verdict,
        "detected": detected,
        "risk": risk,
        "raw_score": raw_score,
        "threshold": threshold,
        "evidence": evidence,
        "version": raw.get("version", {}),
        "error": raw.get("error"),
        # Wall time of the engine call (seconds) — diagnostics only.
        "elapsed_seconds": raw.get("elapsed_seconds"),
        # Dynamic-leg diagnostics: sample killed by run timeout / effect
        # receipt outcomes observed during the run (None for other engines).
        "timedout": timedout if kind in ("sysmon", "cape") else None,
        "receipt_outcomes": raw.get("receipt_outcomes") if kind in ("sysmon", "cape") else None,
    }


def aggregate(sample: str, sha256: str, records: list) -> dict:
    """Aggregate canonical records for one sample.

    ``detection_rate = |detected_by| / |engines COMPLETED|``; non-COMPLETED
    engines are excluded from the denominator (never treated as "not detected").
    """
    completed = [r for r in records if r.get("status") == "COMPLETED"]
    detected_by = [r["engine"] for r in completed if r.get("detected")]
    rate = (len(detected_by) / len(completed)) if completed else 0.0
    risks = [r["risk"] for r in completed if isinstance(r.get("risk"), (int, float))]
    return {
        "sample": sample,
        "sha256": sha256,
        "detected_by": detected_by,
        "detection_rate": rate,
        "risk_max": max(risks) if risks else 0.0,
        "evaded": rate == 0.0 and bool(completed),
        "engines_completed": len(completed),
        "engines_total": len(records),
    }
