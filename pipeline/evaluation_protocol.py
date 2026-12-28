"""Shared evaluation-protocol metadata for benchmark tracing."""

from __future__ import annotations

PROTOCOL_VERSION = "b20-strict-v1"


def target_success(details: object, target: str = "ember") -> bool:
    """Return True only for a completed, non-detected target-detector verdict."""
    if not isinstance(details, dict):
        return False
    build = details.get("build")
    if build is not None and build != "PASSED":
        return False
    reports = details.get("detectors")
    if not isinstance(reports, dict):
        return False
    report = reports.get(target)
    return (
        isinstance(report, dict)
        and report.get("status") == "COMPLETED"
        and report.get("detected") is False
    )
