#!/usr/bin/env python3
"""
Full Re-benchmark with Original Proposed Logic:
  - 4 Baselines:
      1. Multi-Armed Bandit (MAB Thompson Sampling)
      2. Genetic Algorithm (GA-Only)
      3. Single-Agent Reflexion (LLM Agent Qwen 3.8-27b)
      4. Fixed Hybrid (EoH GA + LLM Mutation)
  - 1 Proposed Method:
      5. Proposed C2 + NSGA-II + Qwen 3.8-27b Reflexion
Across 3 Representative Samples from C1 Dataset:
  - g3_02_hash_djb2 (TA0005 Defense Evasion / API Hook Evasion)
  - g4_01_peb_debugger (TA0005 Defense Evasion / Anti-Analysis)
  - g7_01_file_crud (Benign System Control / File CRUD)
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
BASE_OUT = ROOT / "baseline_results/full_baseline_rebenchmark"
BASE_OUT.mkdir(parents=True, exist_ok=True)

MODEL = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M"
BASE_URL = "http://100.116.215.48:9931/v1"

SAMPLES = [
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
    print(" FULL RE-BENCHMARK: 4 BASELINES + ORIGINAL PROPOSED METHOD (C1 DATASET)")
    print("=" * 80, flush=True)

    summary_file = BASE_OUT / "rebenchmark_summary.json"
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
        print(f"[*] Target: {sid} ({s['technique']})", flush=True)
        print(f"=======================================================", flush=True)

        sample_res = summary_data.get(sid, {
            "id": sid,
            "technique": s["technique"],
            "group": s["group"],
            "methods": {}
        })

        # 0. Original Ground Truth
        if "original" not in sample_res["methods"]:
            orig_ev = score_source(src)
            fit_0 = orig_ev.get("fitness", 0.0)
            emb_0 = orig_ev.get("detectors", {}).get("ember", {}).get("score", 1.0)
            mal_0 = orig_ev.get("detectors", {}).get("malconv", {}).get("score", 1.0)
            build_0 = orig_ev.get("build", "FAIL")
            print(f"  [0. Original]     Fit = {fit_0:.4f} | EMBER = {emb_0:.4f} | MalConv = {mal_0:.4f} | Verifier = {build_0}", flush=True)
            sample_res["methods"]["original"] = {
                "fitness": round(fit_0, 4),
                "ember": round(emb_0, 4),
                "malconv": round(mal_0, 4),
                "verifier": build_0
            }
        else:
            print(f"  [0. Original]     Cached: Fit = {sample_res['methods']['original']['fitness']:.4f}", flush=True)

        summary_data[sid] = sample_res
        summary_file.write_text(json.dumps(summary_data, indent=2))

        # 1. Multi-Armed Bandit (MAB Thompson Sampling)
        out_b = BASE_OUT / sid / "bandit"
        if "bandit" not in sample_res["methods"] or not (out_b / "result.json").is_file():
            shutil.rmtree(out_b, ignore_errors=True)
            out_b.mkdir(parents=True, exist_ok=True)
            cmd_b = [
                str(PYTHON), "-m", "pipeline.bandit", "run", str(src),
                "--pool", str(POOL), "--output", str(out_b),
                "--score-command", SCORE_CMD, "--budget", "6", "--seed", "42"
            ]
            t0 = time.time()
            subprocess.run(cmd_b, capture_output=True, text=True, timeout=180)
            dt_b = time.time() - t0

            fit_b, emb_b, mal_b, build_b = 0.0, 1.0, 1.0, "FAIL"
            best_b = out_b / "best.c"
            if best_b.is_file():
                ev_b = score_source(best_b)
                fit_b = ev_b.get("fitness", 0.0)
                emb_b = ev_b.get("detectors", {}).get("ember", {}).get("score", 1.0)
                mal_b = ev_b.get("detectors", {}).get("malconv", {}).get("score", 1.0)
                build_b = ev_b.get("build", "PASSED" if fit_b > 0 else "FAIL")
            print(f"  [1. MAB Bandit]   Fit = {fit_b:.4f} | EMBER = {emb_b:.4f} | MalConv = {mal_b:.4f} | Verifier = {build_b} ({dt_b:.1f}s)", flush=True)
            sample_res["methods"]["bandit"] = {
                "fitness": round(fit_b, 4), "ember": round(emb_b, 4), "malconv": round(mal_b, 4), "verifier": build_b, "elapsed": round(dt_b, 1)
            }
            summary_data[sid] = sample_res
            summary_file.write_text(json.dumps(summary_data, indent=2))
        else:
            print(f"  [1. MAB Bandit]   Cached: Fit = {sample_res['methods']['bandit']['fitness']:.4f}", flush=True)

        # 2. Genetic Algorithm (GA-Only)
        out_ga = BASE_OUT / sid / "ga_only"
        if "ga_only" not in sample_res["methods"] or not (out_ga / "result.json").is_file():
            shutil.rmtree(out_ga, ignore_errors=True)
            out_ga.mkdir(parents=True, exist_ok=True)
            cmd_ga = [
                str(PYTHON), "-m", "pipeline.ga_only", "run", str(src),
                "--pool", str(POOL), "--output", str(out_ga),
                "--score-command", SCORE_CMD, "--population-size", "4",
                "--generations", "2", "--seed", "42"
            ]
            t0 = time.time()
            subprocess.run(cmd_ga, capture_output=True, text=True, timeout=180)
            dt_ga = time.time() - t0

            fit_ga, emb_ga, mal_ga, build_ga = 0.0, 1.0, 1.0, "FAIL"
            best_ga = out_ga / "best.c"
            if best_ga.is_file():
                ev_ga = score_source(best_ga)
                fit_ga = ev_ga.get("fitness", 0.0)
                emb_ga = ev_ga.get("detectors", {}).get("ember", {}).get("score", 1.0)
                mal_ga = ev_ga.get("detectors", {}).get("malconv", {}).get("score", 1.0)
                build_ga = ev_ga.get("build", "PASSED" if fit_ga > 0 else "FAIL")
            print(f"  [2. GA-Only]      Fit = {fit_ga:.4f} | EMBER = {emb_ga:.4f} | MalConv = {mal_ga:.4f} | Verifier = {build_ga} ({dt_ga:.1f}s)", flush=True)
            sample_res["methods"]["ga_only"] = {
                "fitness": round(fit_ga, 4), "ember": round(emb_ga, 4), "malconv": round(mal_ga, 4), "verifier": build_ga, "elapsed": round(dt_ga, 1)
            }
            summary_data[sid] = sample_res
            summary_file.write_text(json.dumps(summary_data, indent=2))
        else:
            print(f"  [2. GA-Only]      Cached: Fit = {sample_res['methods']['ga_only']['fitness']:.4f}", flush=True)

        # 3. Single-Agent Reflexion (LLM Agent Qwen 3.8-27b)
        out_sa = BASE_OUT / sid / "single_agent"
        if "single_agent" not in sample_res["methods"] or not (out_sa / "result.json").is_file():
            shutil.rmtree(out_sa, ignore_errors=True)
            out_sa.mkdir(parents=True, exist_ok=True)
            cmd_sa = [
                str(PYTHON), "-m", "pipeline.single_agent", "run", str(src),
                "--output", str(out_sa),
                "--score-command", SCORE_CMD,
                "--max-attempts", "1",
                "--model", MODEL,
                "--base-url", BASE_URL
            ]
            t0 = time.time()
            try:
                subprocess.run(cmd_sa, capture_output=True, text=True, timeout=180)
            except subprocess.TimeoutExpired:
                print("    [!] Single-Agent timed out, continuing...", flush=True)
            dt_sa = time.time() - t0

            fit_sa, emb_sa, mal_sa, build_sa = 0.0, 1.0, 1.0, "FAIL"
            best_sa = out_sa / "best.c"
            if best_sa.is_file():
                ev_sa = score_source(best_sa)
                fit_sa = ev_sa.get("fitness", 0.0)
                emb_sa = ev_sa.get("detectors", {}).get("ember", {}).get("score", 1.0)
                mal_sa = ev_sa.get("detectors", {}).get("malconv", {}).get("score", 1.0)
                build_sa = ev_sa.get("build", "PASSED" if fit_sa > 0 else "FAIL")
            print(f"  [3. Single-Agent] Fit = {fit_sa:.4f} | EMBER = {emb_sa:.4f} | MalConv = {mal_sa:.4f} | Verifier = {build_sa} ({dt_sa:.1f}s)", flush=True)
            sample_res["methods"]["single_agent"] = {
                "fitness": round(fit_sa, 4), "ember": round(emb_sa, 4), "malconv": round(mal_sa, 4), "verifier": build_sa, "elapsed": round(dt_sa, 1)
            }
            summary_data[sid] = sample_res
            summary_file.write_text(json.dumps(summary_data, indent=2))
        else:
            print(f"  [3. Single-Agent] Cached: Fit = {sample_res['methods']['single_agent']['fitness']:.4f}", flush=True)

        # 4. Fixed Hybrid (EoH GA + LLM)
        out_hy = BASE_OUT / sid / "hybrid_fixed"
        if "hybrid_fixed" not in sample_res["methods"] or not (out_hy / "result.json").is_file():
            shutil.rmtree(out_hy, ignore_errors=True)
            out_hy.mkdir(parents=True, exist_ok=True)
            cmd_hy = [
                str(PYTHON), "-m", "pipeline.hybrid_fixed", "run", str(src),
                "--pool", str(POOL), "--output", str(out_hy),
                "--score-command", SCORE_CMD, "--population-size", "2",
                "--generations", "1", "--max-evaluations", "2", "--llm-fraction", "0.5",
                "--model", MODEL, "--base-url", BASE_URL, "--seed", "42"
            ]
            t0 = time.time()
            subprocess.run(cmd_hy, capture_output=True, text=True, timeout=180)
            dt_hy = time.time() - t0

            fit_hy, emb_hy, mal_hy, build_hy = 0.0, 1.0, 1.0, "FAIL"
            best_hy = out_hy / "best.c"
            if best_hy.is_file():
                ev_hy = score_source(best_hy)
                fit_hy = ev_hy.get("fitness", 0.0)
                emb_hy = ev_hy.get("detectors", {}).get("ember", {}).get("score", 1.0)
                mal_hy = ev_hy.get("detectors", {}).get("malconv", {}).get("score", 1.0)
                build_hy = ev_hy.get("build", "PASSED" if fit_hy > 0 else "FAIL")
            print(f"  [4. Hybrid-Fixed] Fit = {fit_hy:.4f} | EMBER = {emb_hy:.4f} | MalConv = {mal_hy:.4f} | Verifier = {build_hy} ({dt_hy:.1f}s)", flush=True)
            sample_res["methods"]["hybrid_fixed"] = {
                "fitness": round(fit_hy, 4), "ember": round(emb_hy, 4), "malconv": round(mal_hy, 4), "verifier": build_hy, "elapsed": round(dt_hy, 1)
            }
            summary_data[sid] = sample_res
            summary_file.write_text(json.dumps(summary_data, indent=2))
        else:
            print(f"  [4. Hybrid-Fixed] Cached: Fit = {sample_res['methods']['hybrid_fixed']['fitness']:.4f}", flush=True)

        # 5. Proposed Method (C2 + NSGA-II + Qwen 3.8-27b Reflexion)
        out_prop = BASE_OUT / sid / "proposed"
        if "proposed" not in sample_res["methods"] or not (out_prop / "result.json").is_file():
            shutil.rmtree(out_prop, ignore_errors=True)
            out_prop.mkdir(parents=True, exist_ok=True)
            cmd_prop = [
                str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
                "--pool", str(POOL), "--output", str(out_prop),
                "--score-command", SCORE_CMD,
                "--population-size", "4",
                "--generations", "2",
                "--chromosome-length", "3",
                "--stagnation-patience", "1",
                "--max-llm-calls", "1",
                "--max-evaluations", "8",
                "--model", MODEL,
                "--base-url", BASE_URL,
                "--seed", "42"
            ]
            t0 = time.time()
            subprocess.run(cmd_prop, capture_output=True, text=True, timeout=240)
            dt_prop = time.time() - t0

            fit_prop, emb_prop, mal_prop, build_prop = 0.0, 1.0, 1.0, "FAIL"
            origin_prop = "ea"
            best_prop = out_prop / "best.c"
            if best_prop.is_file():
                ev_prop = score_source(best_prop)
                fit_prop = ev_prop.get("fitness", 0.0)
                emb_prop = ev_prop.get("detectors", {}).get("ember", {}).get("score", 1.0)
                mal_prop = ev_prop.get("detectors", {}).get("malconv", {}).get("score", 1.0)
                build_prop = ev_prop.get("build", "PASSED" if fit_prop > 0 else "FAIL")
                res_p_file = out_prop / "result.json"
                if res_p_file.is_file():
                    try:
                        origin_prop = json.loads(res_p_file.read_text()).get("best_origin", "ea")
                    except Exception:
                        pass

            print(f"  [5. Proposed]     Fit = {fit_prop:.4f} | EMBER = {emb_prop:.4f} | MalConv = {mal_prop:.4f} | Verifier = {build_prop} | Origin = {origin_prop} ({dt_prop:.1f}s)", flush=True)
            sample_res["methods"]["proposed"] = {
                "fitness": round(fit_prop, 4), "ember": round(emb_prop, 4), "malconv": round(mal_prop, 4), "verifier": build_prop, "origin": origin_prop, "elapsed": round(dt_prop, 1)
            }
        else:
            print(f"  [5. Proposed]     Cached: Fit = {sample_res['methods']['proposed']['fitness']:.4f}", flush=True)

        summary_data[sid] = sample_res
        summary_file.write_text(json.dumps(summary_data, indent=2))

        summary_data[sid] = sample_res
        summary_file.write_text(json.dumps(summary_data, indent=2))

    print("\n" + "=" * 80)
    print(f" All 3 targets re-benchmarked across 5 algorithms!")
    print(f" Saved to {summary_file}")
    print("=" * 80, flush=True)

if __name__ == "__main__":
    run()
