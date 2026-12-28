"""Run metric logger.

Accumulates resource counters for one pipeline run and persists them as JSON
and CSV under ``sources/runs/<timestamp>-<name>/``.  Counters mirror the locked
cost model in ``current_direction.md`` §8/§12:

- ``detector_queries`` — one query == one evaluation of the WHOLE detector set.
- ``llm_calls`` / ``llm_prompt_tokens`` / ``llm_completion_tokens`` — LLM usage.
- ``build_time`` / ``elapsed_time`` — seconds (report-only, NOT in Pareto).
- ``size_inflation`` — mean ratio transformed_bytes / original_bytes.
- C1 verdict counters (``build_fail`` / ``passed_test`` / ``undetermined``).

Build/elapsed time and size inflation are report-only metrics: they depend on
hardware and VM state, so they are deliberately kept out of the Pareto
objectives (see ``current_direction.md`` §8 rationale).
"""

from __future__ import annotations

import csv
import json
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

# Default output root: sources/runs (gitignored, disposable).
RUNS_DIR: Path = Path(__file__).resolve().parents[1] / "runs"


@dataclass
class MetricLogger:
    """Accumulate + persist per-run counters.

    Usage::

        log = MetricLogger(name="e1-seed1")
        with log.time_build():
            ... compile ...
        log.record_c1("PASSED_TEST")
        log.add_detector_query()
        log.add_llm_call(prompt_tokens=120, completion_tokens=40)
        log.write()
    """

    name: str = "run"
    detector_queries: int = 0
    llm_calls: int = 0
    llm_prompt_tokens: int = 0
    llm_completion_tokens: int = 0
    build_time: float = 0.0
    build_fail: int = 0
    passed_test: int = 0
    undetermined: int = 0
    _size_ratios: list = field(default_factory=list, repr=False)
    _started_at: float = field(default_factory=time.monotonic, init=False, repr=False)
    # Optional run manifest (config fingerprints, engine/model versions, VM
    # snapshots). Set before write(); persisted as manifest.json (cluster #1).
    manifest: Optional[dict] = None

    # ---- accumulation -----------------------------------------------------
    def add_detector_query(self, n: int = 1) -> None:
        """Record ``n`` detector-set evaluations (1 query == whole set)."""
        self.detector_queries += n

    def add_llm_call(self, prompt_tokens: int, completion_tokens: int) -> None:
        """Record one LLM API call and its token usage."""
        self.llm_calls += 1
        self.llm_prompt_tokens += int(prompt_tokens)
        self.llm_completion_tokens += int(completion_tokens)

    def record_size(self, original_bytes: int, transformed_bytes: int) -> None:
        """Record one payload-size ratio (transformed / original)."""
        if original_bytes > 0:
            self._size_ratios.append(float(transformed_bytes) / float(original_bytes))

    def record_c1(self, verdict: str) -> None:
        """Increment the C1 verdict counter (PASSED_TEST/BUILD_FAIL/UNDETERMINED)."""
        v = (verdict or "").upper()
        if v == "PASSED_TEST":
            self.passed_test += 1
        elif v == "BUILD_FAIL":
            self.build_fail += 1
        elif v == "UNDETERMINED":
            self.undetermined += 1

    @contextmanager
    def time_build(self) -> Iterator[None]:
        """Time a build/compile step and add its duration to ``build_time``."""
        start = time.monotonic()
        try:
            yield
        finally:
            self.build_time += time.monotonic() - start

    # ---- derived ----------------------------------------------------------
    @property
    def elapsed_time(self) -> float:
        """Wall-clock seconds since the logger was constructed."""
        return time.monotonic() - self._started_at

    @property
    def llm_tokens(self) -> int:
        return self.llm_prompt_tokens + self.llm_completion_tokens

    @property
    def size_inflation(self) -> Optional[float]:
        if not self._size_ratios:
            return None
        return sum(self._size_ratios) / len(self._size_ratios)

    @property
    def c1_total(self) -> int:
        return self.build_fail + self.passed_test + self.undetermined

    @property
    def build_success_rate(self) -> Optional[float]:
        total = self.c1_total
        return (self.passed_test + self.undetermined) / total if total else None

    @property
    def behavioral_pass_rate(self) -> Optional[float]:
        total = self.c1_total
        return self.passed_test / total if total else None

    @property
    def undetermined_rate(self) -> Optional[float]:
        total = self.c1_total
        return self.undetermined / total if total else None

    # ---- serialization ----------------------------------------------------
    def snapshot(self) -> dict:
        """Return a JSON-serialisable summary of every counter."""
        size = self.size_inflation
        return {
            "name": self.name,
            "detector_queries": self.detector_queries,
            "llm_calls": self.llm_calls,
            "llm_prompt_tokens": self.llm_prompt_tokens,
            "llm_completion_tokens": self.llm_completion_tokens,
            "llm_tokens": self.llm_tokens,
            "build_time": round(self.build_time, 6),
            "elapsed_time": round(self.elapsed_time, 6),
            "size_inflation": None if size is None else round(size, 6),
            "c1": {
                "build_fail": self.build_fail,
                "passed_test": self.passed_test,
                "undetermined": self.undetermined,
                "build_success_rate": self.build_success_rate,
                "behavioral_pass_rate": self.behavioral_pass_rate,
                "undetermined_rate": self.undetermined_rate,
            },
        }

    def write(self, runs_dir: Optional[Path] = None) -> Path:
        """Persist metrics.json + metrics.csv; return the run directory."""
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        run_dir = (runs_dir or RUNS_DIR) / f"{ts}-{self.name}"
        run_dir.mkdir(parents=True, exist_ok=True)
        snap = self.snapshot()

        (run_dir / "metrics.json").write_text(
            json.dumps(snap, indent=2) + "\n", encoding="utf-8"
        )
        if self.manifest is not None:
            (run_dir / "manifest.json").write_text(
                json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8"
            )

        flat = dict(snap)
        flat.update(flat.pop("c1"))
        with (run_dir / "metrics.csv").open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(flat.keys()))
            writer.writeheader()
            writer.writerow(flat)

        return run_dir
