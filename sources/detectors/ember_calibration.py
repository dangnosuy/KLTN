"""EMBER benign calibration for the root MinGW-built corpus.

Ported from ``my-friend-source/pipeline/ember_calibration.py`` and adapted to
the root ``detectors`` layer.  EMBER2024_PE.model assigns high scores to most
unsigned MinGW-built executables because its benign corpus is dominated by
signed Microsoft binaries.  Raw EMBER scores are therefore only meaningful
*within* the MinGW-built benign band.  This tool:

1. compiles the ``g7`` benign controls with the canonical root build recipe,
2. fits a calibration distribution of raw EMBER scores, and
3. reports ``delta``/``z``/``in_benign_band`` for a single EXE.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .core import SOURCES_ROOT, load_config
from .static import StaticScanner
from operators.core.validate import compile_program


CALIBRATION_PATH = SOURCES_ROOT / "build" / "ember_mingw_calibration.json"


def compile_benign(source: Path, out_exe: Path):
    """Compile one benign source with the canonical root build recipe."""
    ok, diagnostics = compile_program(
        source.read_text(encoding="utf-8", errors="surrogateescape"),
        out_exe,
        path=source,
    )
    return ok and out_exe.is_file()


def ember_score(path: Path) -> float | None:
    config = load_config()
    scanner = StaticScanner(config)
    report = scanner.scan("ember", {"path": str(path), "name": path.name})
    if report["status"] != "COMPLETED":
        return None
    return report.get("score")


def build_calibration(output_path: Path = CALIBRATION_PATH) -> dict:
    """Compile g7 benign controls and record EMBER scores."""
    scores = {}
    with tempfile.TemporaryDirectory(prefix="ember-calib-") as temporary:
        temporary = Path(temporary)
        sources = sorted((SOURCES_ROOT / "dataset" / "g7_benign_controls").glob("*.c"))
        for source in sources:
            exe = temporary / f"{source.stem}.exe"
            if not compile_benign(source, exe):
                scores[source.stem] = {"error": "BUILD_FAIL"}
                continue
            scores[source.stem] = {
                "score": ember_score(exe),
                "bytes": exe.stat().st_size,
            }
    valid = [row["score"] for row in scores.values() if row.get("score") is not None]
    if len(valid) < 3:
        raise RuntimeError(f"Not enough benign samples to calibrate: {scores}")
    calibration = {
        "built_at": datetime.now(timezone.utc).isoformat(),
        "model": "sources/detectors/models/EMBER2024_PE.model",
        "n": len(valid),
        "mean": statistics.fmean(valid),
        "std": statistics.pstdev(valid),
        "min": min(valid),
        "max": max(valid),
        "samples": scores,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(calibration, indent=2) + "\n", encoding="utf-8")
    return calibration


def load_calibration(path: Path = CALIBRATION_PATH) -> dict:
    if not path.is_file():
        raise FileNotFoundError(
            f"Calibration file missing: {path}. Run `python3 -m detectors.ember_calibration build` first."
        )
    return json.loads(path.read_text(encoding="utf-8"))


def delta_score(raw_score: float, calibration: dict) -> dict:
    """Convert a raw EMBER score into benign-normalized metrics."""
    mean, std = calibration["mean"], calibration["std"]
    return {
        "raw": raw_score,
        "delta": round(raw_score - mean, 4),
        "z": round((raw_score - mean) / (std or 1e-9), 2),
        "band": [calibration["min"], calibration["max"]],
        "in_benign_band": calibration["min"] <= raw_score <= calibration["max"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="EMBER MinGW-benign calibration")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build", help="Compile benign corpus and fit calibration")
    build.add_argument("--output", type=Path, default=CALIBRATION_PATH)
    check = commands.add_parser("check", help="Score one EXE and print normalized metrics")
    check.add_argument("exe", type=Path)
    check.add_argument("--calibration", type=Path, default=CALIBRATION_PATH)
    args = parser.parse_args(argv)

    if args.command == "build":
        calibration = build_calibration(args.output)
        print(json.dumps(calibration, indent=2))
        return 0

    calibration = load_calibration(args.calibration)
    raw = ember_score(args.exe)
    if raw is None:
        print("ERROR: EMBER scan failed", file=sys.stderr)
        return 2
    print(json.dumps(delta_score(raw, calibration), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
