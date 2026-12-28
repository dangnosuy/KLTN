"""Detector runner — dispatches one artifact to the registered engines.

The scanner classes live in :mod:`detectors`; this module provides a thin
uniform façade so the orchestration loop can treat every engine identically:

* static trio (``clamav``/``ember``/``malconv``) → :class:`detectors.static.StaticScanner`
* ``defender`` / ``sysmon`` / ``yara`` / ``hybrid_analysis`` / ``malconv2`` → their
  dedicated scanner classes.

Each raw result is normalised via :mod:`detectors.normalize` into the canonical
record, and :func:`aggregate` produces the cross-engine detection rate that feeds
the fitness objectives.
"""

from __future__ import annotations

import time
from typing import Sequence

from detectors import core
from detectors.normalize import aggregate, normalize
from detectors.static import StaticScanner
from detectors.defender import DefenderScanner
from detectors.sysmon import SysmonScanner
from detectors.cape import CapeScanner
from detectors.yara import YaraScanner
from detectors.hybrid_analysis import HybridAnalysisScanner
from detectors.malconv2 import MalConv2Scanner

_STATIC = ("clamav", "ember", "malconv")

_SCANNER_BUILDERS = {
    "defender": DefenderScanner,
    "sysmon": SysmonScanner,
    "cape": CapeScanner,
    "yara": YaraScanner,
    "hybrid_analysis": HybridAnalysisScanner,
    "malconv2": MalConv2Scanner,
}


class DetectorRunner:
    """Runs the detector set over artifacts and aggregates the verdicts."""

    def __init__(self, config: dict, engines: Sequence[str] | None = None):
        self.config = config
        self.engines = list(engines) if engines else list(core.ENGINES)
        unknown = [e for e in self.engines if e not in core.ENGINES]
        if unknown:
            raise ValueError(f"Unknown engines: {unknown}")
        self._scanners: dict[str, object] = {}
        # One shared StaticScanner (and thus one persistent ML worker daemon)
        # serves clamav/ember/malconv; start it eagerly so the model load cost
        # is paid once per runner instead of once per scan.
        static_engines = [engine for engine in self.engines if engine in _STATIC]
        if static_engines:
            self._scanner_for(static_engines[0]).ensure_worker(static_engines)

    def _scanner_for(self, engine: str):
        if engine in _STATIC:
            if "_static" not in self._scanners:
                self._scanners["_static"] = StaticScanner(self.config)
            return self._scanners["_static"]
        if engine not in self._scanners:
            self._scanners[engine] = _SCANNER_BUILDERS[engine](self.config)
        return self._scanners[engine]

    def scan(self, artifact: dict, engines: Sequence[str] | None = None) -> list[tuple[str, dict]]:
        """Return ``[(engine, raw_result), ...]`` for the requested engines."""
        selected = list(engines) if engines else self.engines
        out: list[tuple[str, dict]] = []
        for engine in selected:
            scanner = self._scanner_for(engine)
            started = time.monotonic()
            try:
                if engine in _STATIC:
                    raw = scanner.scan(engine, artifact)
                else:
                    raw = scanner.scan(artifact)
            except Exception as error:  # noqa: BLE001 - one engine failing must not abort the rest
                raw = core.failed(str(error))
            elapsed = round(time.monotonic() - started, 1)
            # Wall time per engine (diagnostics: which engine dominates a query)
            raw.setdefault("elapsed_seconds", elapsed)
            out.append((engine, raw))
        return out

    def evaluate(
        self,
        sample_id: str,
        artifact: dict,
        engines: Sequence[str] | None = None,
    ) -> tuple[dict, list[dict]]:
        """Scan and aggregate; returns ``(aggregate, canonical_records)``."""
        raw = self.scan(artifact, engines)
        records = [normalize(engine, result) for engine, result in raw]
        return aggregate(sample_id, artifact["sha256"], records), records

    def close(self):
        """Release scanner resources (ML worker daemons, VM sessions).

        Best-effort: collects errors instead of raising so a partially failed
        close never masks the scan results already produced.
        """
        errors: list[str] = []
        for scanner in self._scanners.values():
            close = getattr(scanner, "close", None)
            if close is None:
                continue
            try:
                close()
            except Exception as error:  # noqa: BLE001 - close is best-effort
                errors.append(str(error))
        self._scanners.clear()
        return errors or None

    def doctor(self, engines: Sequence[str] | None = None) -> dict:
        """Report readiness per engine without scanning (best-effort)."""
        selected = list(engines) if engines else self.engines
        report: dict[str, dict] = {}
        for engine in selected:
            scanner = self._scanner_for(engine)
            doctor = getattr(scanner, "doctor", None)
            if doctor is None:
                continue
            try:
                if engine in _STATIC:
                    report[engine] = doctor(engine)
                else:
                    report[engine] = doctor()
            except Exception as error:  # noqa: BLE001 - readiness is best-effort
                report[engine] = {"ready": False, "error": str(error)}
        return report
