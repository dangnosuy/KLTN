#!/usr/bin/env python3
"""Run benchmark comparison before and after Phase 1 & 2 improvements."""

import json
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
POOL = ROOT / "pipeline/mutators/native_pool.json"
BASE_URL = "http://127.0.0.1:20128/v1"
MODEL = "cf/@cf/qwen/qwen3.8-27b"
SCORE_CMD = f"{PYTHON} -m pipeline.ga_only.static_score {{source}} --engines clamav,ember,malconv"

SAMPLES = [
    ROOT / "sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c",
    ROOT / "sources/dataset/g7_benign_controls/g7_01_file_crud.c",
]

OUTPUT_DIR = ROOT / "baseline_results/phase1_2_benchmark"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def score_source(src_path: Path) -> dict:
    cmd = [str(PYTHON), "-m", "pipeline.ga_only.static_score", str(src_path), "--engines", "clamav,ember,malconv"]
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
    if p.returncode == 0:
        try:
            return json.loads(p.stdout)
        except Exception:
            pass
    return {"fitness": 0.0, "build": "FAIL", "detectors": {}}


def run_benchmark():
    summary = {}
    for src in SAMPLES:
        sid = src.stem
        print(f"\n=======================================================", flush=True)
        print(f"  Target: {sid}", flush=True)
        print(f"=======================================================", flush=True)

        orig_eval = score_source(src)
        orig_fit = orig_eval.get("fitness", 0.0)
        orig_ember = orig_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)
        orig_malconv = orig_eval.get("detectors", {}).get("malconv", {}).get("score", 1.0)
        orig_clamav = orig_eval.get("detectors", {}).get("clamav", {}).get("detected", False)
        print(f"  [Original] Fitness = {orig_fit:.4f} | EMBER = {orig_ember:.4f} | MalConv = {orig_malconv:.4f} | ClamAV = {orig_clamav}")

        out_run = OUTPUT_DIR / sid
        shutil.rmtree(out_run, ignore_errors=True)
        out_run.mkdir(parents=True, exist_ok=True)

        # Run with enhanced parameters: pop 12, gen 5, chromosome 4, max_evals 60
        cmd = [
            str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
            "--pool", str(POOL),
            "--output", str(out_run),
            "--score-command", SCORE_CMD,
            "--population-size", "12",
            "--generations", "5",
            "--chromosome-length", "4",
            "--stagnation-patience", "2",
            "--max-llm-calls", "4",
            "--max-evaluations", "60",
            "--model", MODEL,
            "--base-url", BASE_URL,
            "--seed", "42",
        ]

        t0 = time.time()
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=600)
        elapsed = time.time() - t0

        res_file = out_run / "result.json"
        best_c = out_run / "best.c"

        fit, ember, malconv, clamav, verifier = 0.0, 1.0, 1.0, False, "FAIL"
        if best_c.is_file():
            ev = score_source(best_c)
            fit = ev.get("fitness", 0.0)
            ember = ev.get("detectors", {}).get("ember", {}).get("score", 1.0)
            malconv = ev.get("detectors", {}).get("malconv", {}).get("score", 1.0)
            clamav = ev.get("detectors", {}).get("clamav", {}).get("detected", False)
            verifier = ev.get("build", "PASSED" if fit > 0 else "FAIL")

        print(f"  [Result]   Fitness = {fit:.4f} | EMBER = {ember:.4f} | MalConv = {malconv:.4f} | ClamAV = {clamav} | Verifier = {verifier} (Elapsed: {elapsed:.1f}s)")

        summary[sid] = {
            "original": {
                "fitness": round(orig_fit, 4),
                "ember": round(orig_ember, 4),
                "malconv": round(orig_malconv, 4),
                "clamav": orig_clamav,
            },
            "improved": {
                "fitness": round(fit, 4),
                "ember": round(ember, 4),
                "malconv": round(malconv, 4),
                "clamav": clamav,
                "verifier": verifier,
                "delta_fitness": round(fit - orig_fit, 4),
                "delta_ember": round(ember - orig_ember, 4),
                "elapsed_seconds": round(elapsed, 1),
            }
        }

    sum_file = OUTPUT_DIR / "comparison_summary.json"
    sum_file.write_text(json.dumps(summary, indent=2))
    print("\n" + "=" * 80)
    print(f"  Summary saved to {sum_file}")
    print("=" * 80)


if __name__ == "__main__":
    run_benchmark()
