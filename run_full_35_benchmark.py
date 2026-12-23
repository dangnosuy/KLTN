#!/usr/bin/env python3
"""Run full 35-sample benchmark across all 7 MITRE ATT&CK groups."""

import csv
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
DATASET_DIR = ROOT / "sources/dataset"
POOL = ROOT / "pipeline/mutators/native_pool.json"
BASE_URL = "http://100.116.215.48:9931/v1"
MODEL = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M"
SCORE_CMD = f"{PYTHON} -m pipeline.ga_only.static_score {{source}} --engines clamav,ember,malconv"

OUTPUT_DIR = ROOT / "baseline_results/full_35_benchmark"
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


def find_all_35_samples() -> list[Path]:
    samples = []
    for p in sorted(DATASET_DIR.glob("**/*.c")):
        # Skip companion/dll sources like evil.c in g2_02
        if "evil.c" in p.name:
            continue
        samples.append(p)
    return samples


def run_full_suite():
    samples = find_all_35_samples()
    print(f"[*] Found {len(samples)} valid C samples in dataset", flush=True)

    summary_file = OUTPUT_DIR / "full_35_summary.json"
    summary_csv = OUTPUT_DIR / "full_35_results.csv"

    summary = {}
    if summary_file.is_file():
        try:
            summary = json.loads(summary_file.read_text())
        except Exception:
            summary = {}

    csv_rows = []

    for idx, src in enumerate(samples, 1):
        sid = src.stem
        group = src.parent.name
        print(f"\n[{idx}/{len(samples)}] Processing: {sid} ({group})", flush=True)

        if sid in summary and summary[sid].get("status") == "COMPLETED":
            print(f"  -> Already completed. Skipping.", flush=True)
            res = summary[sid]
            csv_rows.append({
                "Sample": sid,
                "Group": group,
                "Orig_Fitness": res["original"]["fitness"],
                "Orig_EMBER": res["original"]["ember"],
                "Best_Fitness": res["improved"]["fitness"],
                "Best_EMBER": res["improved"]["ember"],
                "Delta_Fitness": res["improved"]["delta_fitness"],
                "Delta_EMBER": res["improved"]["delta_ember"],
                "Verifier": res["improved"]["verifier"],
                "Origin": res["improved"].get("origin", "ea"),
            })
            continue

        # Step 1: Score original
        orig_eval = score_source(src)
        orig_fit = orig_eval.get("fitness", 0.0)
        orig_ember = orig_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)
        orig_malconv = orig_eval.get("detectors", {}).get("malconv", {}).get("score", 1.0)
        orig_clamav = orig_eval.get("detectors", {}).get("clamav", {}).get("detected", False)
        print(f"  [Original] Fit: {orig_fit:.4f} | EMBER: {orig_ember:.4f} | Verifier: {orig_eval.get('build')}")

        # Step 2: Run Proposed Method (NSGA-II + C2 + Reflexion)
        out_run = OUTPUT_DIR / sid
        shutil.rmtree(out_run, ignore_errors=True)
        out_run.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
            "--pool", str(POOL),
            "--output", str(out_run),
            "--score-command", SCORE_CMD,
            "--population-size", "8",
            "--generations", "3",
            "--chromosome-length", "3",
            "--stagnation-patience", "1",
            "--max-llm-calls", "2",
            "--max-evaluations", "24",
            "--model", MODEL,
            "--base-url", BASE_URL,
            "--seed", "42",
        ]

        t0 = time.time()
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)
        elapsed = time.time() - t0

        best_c = out_run / "best.c"
        fit, ember, malconv, clamav, verifier = 0.0, 1.0, 1.0, False, "FAIL"
        origin = "ea"

        if best_c.is_file():
            ev = score_source(best_c)
            fit = ev.get("fitness", 0.0)
            ember = ev.get("detectors", {}).get("ember", {}).get("score", 1.0)
            malconv = ev.get("detectors", {}).get("malconv", {}).get("score", 1.0)
            clamav = ev.get("detectors", {}).get("clamav", {}).get("detected", False)
            verifier = ev.get("build", "PASSED" if fit > 0 else "FAIL")

            res_json = out_run / "result.json"
            if res_json.is_file():
                try:
                    d_res = json.loads(res_json.read_text())
                    origin = d_res.get("best_origin", "ea")
                except Exception:
                    pass

        print(f"  [Best]     Fit: {fit:.4f} | EMBER: {ember:.4f} | Verifier: {verifier} | Origin: {origin} ({elapsed:.1f}s)")

        summary[sid] = {
            "status": "COMPLETED",
            "group": group,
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
                "origin": origin,
                "delta_fitness": round(fit - orig_fit, 4),
                "delta_ember": round(ember - orig_ember, 4),
                "elapsed_seconds": round(elapsed, 1),
            }
        }

        # Flush incremental progress
        summary_file.write_text(json.dumps(summary, indent=2))

        csv_rows.append({
            "Sample": sid,
            "Group": group,
            "Orig_Fitness": round(orig_fit, 4),
            "Orig_EMBER": round(orig_ember, 4),
            "Best_Fitness": round(fit, 4),
            "Best_EMBER": round(ember, 4),
            "Delta_Fitness": round(fit - orig_fit, 4),
            "Delta_EMBER": round(ember - orig_ember, 4),
            "Verifier": verifier,
            "Origin": origin,
        })

        with summary_csv.open("w", newline="", encoding="utf-8") as f_csv:
            writer = csv.DictWriter(f_csv, fieldnames=[
                "Sample", "Group", "Orig_Fitness", "Orig_EMBER",
                "Best_Fitness", "Best_EMBER", "Delta_Fitness", "Delta_EMBER",
                "Verifier", "Origin"
            ])
            writer.writeheader()
            writer.writerows(csv_rows)

    print("\n" + "=" * 80)
    print(f"[+] All samples completed! Summary saved to:")
    print(f"    - {summary_file}")
    print(f"    - {summary_csv}")
    print("=" * 80)


if __name__ == "__main__":
    run_full_suite()
