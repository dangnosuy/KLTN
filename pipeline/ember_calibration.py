"""EMBER benign calibration: corpus MinGW-built benign + z-score/percentile normalization.

Motivation (verified 2026-12-21): EMBER2024_PE.model assigns 0.93-0.99 to ANY
MinGW-built unsigned .exe (including hello-world), because the EMBER2024 benign
corpus is dominated by signed Microsoft binaries (DLL flag set, Rich header,
authenticode). Raw EMBER scores are therefore only meaningful *within* the
MinGW-built band, not against the model's global 0.5 threshold.

This module:
1. Compiles/collects a benign MinGW corpus (g7 controls + synthetic variants).
2. Fits a calibration distribution (mean/std + percentile) of raw EMBER scores.
3. Provides delta_score(): how far a sample sits above the benign band, which
   is the valid evasion signal for this engine.
"""
from __future__ import annotations

import json
import math
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

from pipeline.detectors.core import ROOT, load_config
from pipeline.detectors.static import StaticScanner

CALIBRATION_PATH = ROOT / "Signature-base/ML-based/EMBER2024/ember2024_models/ember_mingw_calibration.json"


def compile_benign(source: Path, out_exe: Path, extra_inc=None):
    inc = ["-I", str(source.parent)]
    for d in extra_inc or []:
        inc.extend(["-I", str(d)])
    shared = ROOT / "sources/dataset/shared"
    if shared.is_dir():
        inc.extend(["-I", str(shared)])
    built = subprocess.run(
        ["x86_64-w64-mingw32-gcc", "-O2", *inc, "-s", "-Wl,--strip-all",
         "-Wl,--no-insert-timestamp", str(source), "-lkernel32", "-o", str(out_exe)],
        capture_output=True, text=True, timeout=180,
    )
    return built.returncode == 0 and out_exe.is_file()


def ember_score(path: Path) -> float | None:
    config = load_config()
    scanner = StaticScanner(config)
    report = scanner.scan("ember", {"path": str(path)})
    if report["status"] != "COMPLETED":
        return None
    return report["score"]


def build_calibration(output_path: Path = CALIBRATION_PATH) -> dict:
    """Compile g7 benign controls (+ loaders dir if present) and record EMBER scores."""
    scores = {}
    with tempfile.TemporaryDirectory(prefix="ember-calib-") as tmp:
        tmp = Path(tmp)
        sources = sorted((ROOT / "sources/dataset/g7_benign_controls").glob("*.c"))
        # Optional extra benign sources (kept out of the malware corpus on purpose)
        extras = sorted((ROOT / "cape_score_audit").glob("loader_benign_*.c"))
        for src in sources + extras:
            exe = tmp / f"{src.stem}.exe"
            if not compile_benign(src, exe):
                scores[src.stem] = {"error": "BUILD_FAIL"}
                continue
            value = ember_score(exe)
            scores[src.stem] = {"score": value, "bytes": exe.stat().st_size}
    valid = [row["score"] for row in scores.values() if row.get("score") is not None]
    if len(valid) < 3:
        raise RuntimeError(f"Not enough benign samples to calibrate: {scores}")
    calibration = {
        "built_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "model": "Signature-base/ML-based/EMBER2024/ember2024_models/EMBER2024_PE.model",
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
            f"Calibration file missing: {path}. Run `python3 -m pipeline.ember_calibration build` first.")
    return json.loads(path.read_text(encoding="utf-8"))


def delta_score(raw_score: float, calibration: dict) -> dict:
    """Convert a raw EMBER score into benign-normalized metrics.

    Returns:
        delta: raw - mean(benign band). Positive = more malicious-looking than benign band.
        z: (raw - mean) / std of the benign band.
        band: [min, max] of the benign corpus at build time.
    """
    mean, std = calibration["mean"], calibration["std"]
    return {
        "raw": raw_score,
        "delta": round(raw_score - mean, 4),
        "z": round((raw_score - mean) / (std or 1e-9), 2),
        "band": [calibration["min"], calibration["max"]],
        "in_benign_band": calibration["min"] <= raw_score <= calibration["max"],
    }


def main(argv=None):
    import argparse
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
