#!/usr/bin/env python3
"""
Benchmark Proposed v3 (Surgical Multi-Variant LLM on Top Pareto Individuals) across 7 Groups:
  g1: g1_01_local_thread.c
  g2: g2_01_thread_context_hijack.c
  g3: g3_02_hash_djb2.c
  g4: g4_01_peb_debugger.c
  g5: g5_01_proc_enum_th32.c
  g6: g6_01_http_get_wininet.c
  g7: g7_01_file_crud.c
"""

import os
import sys
import json
import time
import shutil
import subprocess
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
SCORE_CMD = f"{PYTHON} -m pipeline.ga_only.static_score {{source}} --engines clamav,ember,malconv"
POOL = ROOT / "pipeline/mutators/native_pool.json"
BASE_OUT = ROOT / "baseline_results/7groups_proposed_v3"
BASE_OUT.mkdir(parents=True, exist_ok=True)

MODEL = "cf/@cf/qwen/qwen3.8-27b"
BASE_URL = "http://127.0.0.1:20128/v1"

SAMPLES = [
    {
        "id": "g1_01_local_thread",
        "path": ROOT / "sources/dataset/g1_process_injection/g1_01_local_thread.c",
        "group": "g1_process_injection",
        "technique": "Classic Local Thread Injection"
    },
    {
        "id": "g2_01_thread_context_hijack",
        "path": ROOT / "sources/dataset/g2_execution_hijacking/g2_01_thread_context_hijack.c",
        "group": "g2_execution_hijacking",
        "technique": "Thread Context Hijacking"
    },
    {
        "id": "g3_02_hash_djb2",
        "path": ROOT / "sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c",
        "group": "g3_api_hook_evasion",
        "technique": "PEB Walk & DJB2 API Hash Resolution"
    },
    {
        "id": "g4_01_peb_debugger",
        "path": ROOT / "sources/dataset/g4_anti_analysis/g4_01_peb_debugger.c",
        "group": "g4_anti_analysis",
        "technique": "PEB BeingDebugged Anti-Analysis"
    },
    {
        "id": "g5_01_proc_enum_th32",
        "path": ROOT / "sources/dataset/g5_recon_scraping/g5_01_proc_enum_th32.c",
        "group": "g5_recon_scraping",
        "technique": "Process Enumeration via Toolhelp32"
    },
    {
        "id": "g6_01_http_get_wininet",
        "path": ROOT / "sources/dataset/g6_c2_network/g6_01_http_get_wininet.c",
        "group": "g6_c2_network",
        "technique": "HTTP GET Periodic Beaconing via WinINet"
    },
    {
        "id": "g7_01_file_crud",
        "path": ROOT / "sources/dataset/g7_benign_controls/g7_01_file_crud.c",
        "group": "g7_benign_controls",
        "technique": "Benign System File CRUD Control"
    }
]

def score_source(src: Path) -> dict:
    cmd = [str(PYTHON), "-m", "pipeline.ga_only.static_score", str(src), "--engines", "clamav,ember,malconv"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode == 0:
        try:
            return json.loads(p.stdout)
        except Exception:
            pass
    return {"fitness": 0.0, "build": "FAIL", "error": p.stderr.strip()[:200]}

def run():
    print("=" * 80)
    print(" BENCHMARK: PROPOSED V3 (SURGICAL MULTI-VARIANT LLM) ACROSS 7 GROUPS")
    print("=" * 80, flush=True)

    summary_file = BASE_OUT / "proposed_v3_summary.json"
    summary_data = {}
    if summary_file.is_file():
        try:
            summary_data = json.loads(summary_file.read_text())
        except Exception:
            summary_data = {}

    for s in SAMPLES:
        sid = s["id"]
        src = s["path"]
        print(f"\n=======================================================", flush=True)
        print(f"[*] Target: {sid} ({s['group']} - {s['technique']})", flush=True)
        print(f"=======================================================", flush=True)

        if sid in summary_data and summary_data[sid].get("status") == "COMPLETED":
            print(f"  [Cached] Fit = {summary_data[sid]['fitness']:.4f} | EMBER = {summary_data[sid]['ember']:.4f}", flush=True)
            continue

        # 0. Original baseline
        orig_ev = score_source(src)
        orig_fit = orig_ev.get("fitness", 0.0)
        orig_emb = orig_ev.get("detectors", {}).get("ember", {}).get("score", 1.0)
        orig_mal = orig_ev.get("detectors", {}).get("malconv", {}).get("score", 1.0)
        print(f"  [Original]   Fit = {orig_fit:.4f} | EMBER = {orig_emb:.4f} | MalConv = {orig_mal:.4f}", flush=True)

        # Run Proposed v3
        out_dir = BASE_OUT / sid
        shutil.rmtree(out_dir, ignore_errors=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        cmd = [
            str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
            "--pool", str(POOL),
            "--output", str(out_dir),
            "--score-command", SCORE_CMD,
            "--population-size", "4",
            "--generations", "2",
            "--chromosome-length", "4",
            "--stagnation-patience", "1",
            "--max-llm-calls", "1",
            "--model", MODEL,
            "--base-url", BASE_URL,
            "--seed", "42"
        ]

        t0 = time.time()
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=900)
        elapsed = time.time() - t0

        res_file = out_dir / "result.json"
        best_c = out_dir / "best.c"

        if res_file.is_file() and best_c.is_file():
            best_ev = score_source(best_c)
            fit = best_ev.get("fitness", 0.0)
            emb = best_ev.get("detectors", {}).get("ember", {}).get("score", 1.0)
            mal = best_ev.get("detectors", {}).get("malconv", {}).get("score", 1.0)
            build = best_ev.get("build", "FAIL")

            res_json = json.loads(res_file.read_text())
            best_origin = res_json.get("best_origin", "")
            best_genes = res_json.get("best_genes", [])
            llm_calls = res_json.get("llm_calls", 0)

            delta_fit = fit - orig_fit
            delta_emb = emb - orig_emb

            print(f"  [Proposed v3] Fit = {fit:.4f} | EMBER = {emb:.4f} | MalConv = {mal:.4f} | Verifier = {build} ({elapsed:.1f}s)", flush=True)
            print(f"  [Metrics]     Delta Fit = {delta_fit:+.4f} | Delta EMBER = {delta_emb:+.4f} | Origin = {best_origin} | LLM Calls = {llm_calls}", flush=True)

            summary_data[sid] = {
                "id": sid,
                "group": s["group"],
                "technique": s["technique"],
                "status": "COMPLETED",
                "original_fitness": round(orig_fit, 4),
                "original_ember": round(orig_emb, 4),
                "fitness": round(fit, 4),
                "ember": round(emb, 4),
                "malconv": round(mal, 4),
                "verifier": build,
                "delta_fitness": round(delta_fit, 4),
                "delta_ember": round(delta_emb, 4),
                "best_origin": best_origin,
                "best_genes": best_genes,
                "llm_calls": llm_calls,
                "elapsed": round(elapsed, 1),
            }
        else:
            print(f"  [FAILED] Run failed or result.json missing! Stderr: {p.stderr[:200]}", flush=True)
            summary_data[sid] = {
                "id": sid,
                "group": s["group"],
                "technique": s["technique"],
                "status": "FAILED",
                "fitness": 0.0,
                "elapsed": round(elapsed, 1),
            }

        summary_file.write_text(json.dumps(summary_data, indent=2))

    # CSV output
    csv_file = BASE_OUT / "proposed_v3_table.csv"
    with open(csv_file, "w") as fp:
        fp.write("Group,Sample ID,Technique,Orig Fit,New Fit,Delta Fit,Orig EMBER,New EMBER,Delta EMBER,Verifier,Origin,LLM Calls,Elapsed (s)\n")
        for sid, d in summary_data.items():
            if d.get("status") == "COMPLETED":
                fp.write(f"{d['group']},{sid},{d['technique']},{d['original_fitness']:.4f},{d['fitness']:.4f},{d['delta_fitness']:+.4f},{d['original_ember']:.4f},{d['ember']:.4f},{d['delta_ember']:+.4f},{d['verifier']},{d['best_origin']},{d['llm_calls']},{d['elapsed']}\n")

    print(f"\n[+] Benchmark Proposed v3 Completed!")
    print(f"    - {summary_file}")
    print(f"    - {csv_file}")

if __name__ == "__main__":
    run()
