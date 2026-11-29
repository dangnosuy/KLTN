#!/usr/bin/env python3
"""
Interactive Step-by-Step Baseline Inspector & Runner
Usage:
    python3 inspect_baseline.py <path/to/sample.c> --method <method_name> [--engines clamav,ember,malconv]

Available methods:
    1. original     : Compile and score original source code
    2. random       : Random search (uniform operator sampling)
    3. heuristic    : Deterministic recipe obfuscation
    4. ga           : Genetic Algorithm (Tournament, Crossover, Mutation)
    5. bandit       : Multi-Armed Bandit (Thompson Sampling Beta)
    6. single-agent : LLM Reflexion Agent (Actor-Reflector loop)
    7. hybrid       : Fixed Hybrid Schedule (EoH: GA + periodic LLM)
    8. proposed     : Proposed Method (C2 Coordinator + NSGA-II + Reflexion)
"""

import os
import sys
import json
import time
import shutil
import argparse
import subprocess
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN").resolve()
PYTHON = Path.home() / "Documents/venv/bin/python3"
POOL_FILE = ROOT / "pipeline/mutators/native_pool.json"
RECIPE_FILE = ROOT / "pipeline/heuristic/native_recipe.json"
MODEL_NAME = "cf/@cf/qwen/qwen3.8-27b"
BASE_URL = "http://127.0.0.1:20128/v1"

# ANSI Colors for terminal clarity
C_RESET  = "\033[0m"
C_BOLD   = "\033[1m"
C_RED    = "\033[91m"
C_GREEN  = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE   = "\033[94m"
C_CYAN   = "\033[96m"
C_GRAY   = "\033[90m"

def log_header(title: str):
    print(f"\n{C_BOLD}{C_CYAN}{'='*80}{C_RESET}")
    print(f"{C_BOLD}{C_CYAN}>>> {title}{C_RESET}")
    print(f"{C_BOLD}{C_CYAN}{'='*80}{C_RESET}\n", flush=True)

def log_step(step_num: int, title: str):
    print(f"\n{C_BOLD}{C_BLUE}[Step {step_num}] {title}{C_RESET}", flush=True)

def log_info(msg: str):
    print(f"  {C_GRAY}* {msg}{C_RESET}", flush=True)

def log_success(msg: str):
    print(f"  {C_GREEN}[+] {msg}{C_RESET}", flush=True)

def log_warn(msg: str):
    print(f"  {C_YELLOW}[!] {msg}{C_RESET}", flush=True)

def log_error(msg: str):
    print(f"  {C_RED}[-] {msg}{C_RESET}", flush=True)

def print_score_breakdown(res: dict, prefix: str = "    "):
    fit = res.get("fitness", 0.0)
    build = res.get("build", "UNKNOWN")
    sha = res.get("pe_sha256", "N/A")[:16]
    detectors = res.get("detectors", {})

    status_color = C_GREEN if build == "PASSED" else C_RED
    print(f"{prefix}{C_BOLD}Verdict / Build : {status_color}{build}{C_RESET} (PE SHA256: {sha}...)")
    print(f"{prefix}{C_BOLD}Overall Fitness : {C_YELLOW}{fit:.4f}{C_RESET} (Normalized [0.0 = Det, 1.0 = Clean])")
    print(f"{prefix}Detector Components:")

    for eng, rep in detectors.items():
        det = rep.get("detected", False)
        status = rep.get("status", "UNKNOWN")
        det_color = C_RED if det else C_GREEN
        det_str = "DETECTED" if det else "CLEAN"

        extra = ""
        if "score" in rep:
            extra = f"score = {rep['score']:.4f} (threshold = {rep.get('threshold', 0.5)})"
        elif "threat_names" in rep and rep["threat_names"]:
            extra = f"threats = {rep['threat_names']}"

        print(f"{prefix}  - {eng:<10}: {det_color}{det_str:<8}{C_RESET} [{status}] {extra}")

def run_score(src: Path, engines: str) -> dict:
    cmd = [str(PYTHON), "-m", "pipeline.ga_only.static_score", str(src), "--engines", engines]
    t0 = time.time()
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=120)
    elapsed = time.time() - t0
    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
            data["elapsed"] = elapsed
            return data
        except Exception as e:
            return {"fitness": 0.0, "build": "FAIL", "error": f"JSON decode error: {e}"}
    return {"fitness": 0.0, "build": "BUILD_FAIL", "error": p.stderr.strip()[:400], "elapsed": elapsed}

def run_cmd_stream(cmd: list[str], label: str):
    log_info(f"Command: {' '.join(cmd)}")
    p = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for line in iter(p.stdout.readline, ''):
        if line.strip():
            print(f"  {C_GRAY}[{label}]{C_RESET} {line.rstrip()}")
    p.stdout.close()
    return p.wait()

def main():
    parser = argparse.ArgumentParser(description="Live Step-by-Step Baseline & Evaluation Inspector")
    parser.add_argument("source", type=Path, help="Path to input .c file")
    parser.add_argument(
        "--method",
        required=True,
        choices=["original", "random", "heuristic", "ga", "bandit", "single-agent", "hybrid", "proposed"],
        help="Optimization baseline algorithm to run"
    )
    parser.add_argument("--engines", default="clamav,ember,malconv", help="Comma-separated detection engines")
    parser.add_argument("--output", type=Path, default=None, help="Custom output directory")
    args = parser.parse_args()

    src = args.source.resolve()
    if not src.is_file() or src.suffix.lower() != ".c":
        print(f"{C_RED}Error: File not found or not a .c file: {src}{C_RESET}")
        sys.exit(1)

    out_dir = args.output.resolve() if args.output else (ROOT / "baseline_results/interactive_inspect" / f"{src.stem}_{args.method}")
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    log_header(f"INSPECTING BASELINE: {args.method.upper()} on {src.name}")
    print(f"  Source Path : {src}")
    print(f"  Output Dir  : {out_dir}")
    print(f"  Engines     : {args.engines}")
    print(f"  Python Venv : {PYTHON}")

    # STEP 1: Ground Truth Scoring
    log_step(1, f"Evaluating Original Source (Ground Truth)")
    orig_res = run_score(src, args.engines)
    print_score_breakdown(orig_res)

    if args.method == "original":
        log_header("FINISHED ORIGINAL EVALUATION")
        return

    # STEP 2: Configure & Execute Selected Baseline
    log_step(2, f"Executing Algorithm Pipeline: {args.method.upper()}")
    score_cmd = f"{PYTHON} -m pipeline.ga_only.static_score {{source}} --engines {args.engines}"

    if args.method == "random":
        cmd = [
            str(PYTHON), "-m", "pipeline.random_search", "run", str(src),
            "--pool", str(POOL_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--budget", "6",
            "--k-actions", "2",
            "--seed", "42"
        ]
    elif args.method == "heuristic":
        cmd = [
            str(PYTHON), "-m", "pipeline.heuristic", "run", str(src),
            "--pool", str(POOL_FILE),
            "--recipe", str(RECIPE_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd
        ]
    elif args.method == "ga":
        cmd = [
            str(PYTHON), "-m", "pipeline.ga_only", "run", str(src),
            "--pool", str(POOL_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--population-size", "4",
            "--generations", "2",
            "--chromosome-length", "2",
            "--seed", "42"
        ]
    elif args.method == "bandit":
        cmd = [
            str(PYTHON), "-m", "pipeline.bandit", "run", str(src),
            "--pool", str(POOL_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--budget", "6",
            "--max-actions", "2",
            "--seed", "42"
        ]
    elif args.method == "single-agent":
        cmd = [
            str(PYTHON), "-m", "pipeline.single_agent", "run", str(src),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--model", MODEL_NAME,
            "--base-url", BASE_URL,
            "--target", "ember",
            "--max-attempts", "2"
        ]
    elif args.method == "hybrid":
        cmd = [
            str(PYTHON), "-m", "pipeline.hybrid_fixed", "run", str(src),
            "--pool", str(POOL_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--population-size", "4",
            "--generations", "2",
            "--llm-fraction", "0.5",
            "--model", MODEL_NAME,
            "--base-url", BASE_URL,
            "--seed", "42"
        ]
    elif args.method == "proposed":
        cmd = [
            str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
            "--pool", str(POOL_FILE),
            "--output", str(out_dir),
            "--score-command", score_cmd,
            "--population-size", "4",
            "--generations", "2",
            "--chromosome-length", "4",
            "--stagnation-patience", "1",
            "--max-llm-calls", "2",
            "--model", MODEL_NAME,
            "--base-url", BASE_URL,
            "--seed", "42"
        ]

    t0 = time.time()
    code = run_cmd_stream(cmd, label=args.method.upper())
    elapsed = time.time() - t0

    if code != 0:
        log_error(f"Process terminated with exit code {code}")
    else:
        log_success(f"Algorithm finished successfully in {elapsed:.1f}s")

    # STEP 3: Inspect Produced Candidate & Detailed Verification
    log_step(3, "Inspecting Best Generated Variant (best.c)")
    best_c = out_dir / "best.c"
    res_file = out_dir / "result.json"

    if not best_c.is_file():
        log_error(f"best.c was not created at {best_c}")
        return

    best_size = best_c.stat().st_size
    orig_size = src.stat().st_size
    log_info(f"File size: Original = {orig_size} bytes -> Variant = {best_size} bytes (ratio: {orig_size/best_size:.2f}x)")

    # Score best.c independently to verify consistency
    best_res = run_score(best_c, args.engines)
    print_score_breakdown(best_res)

    # STEP 4: Comparative Summary & Delta
    log_step(4, "Evaluation Comparison (Before vs After)")
    f0 = orig_res.get("fitness", 0.0)
    f1 = best_res.get("fitness", 0.0)
    delta_fit = f1 - f0

    emb0 = orig_res.get("detectors", {}).get("ember", {}).get("score", 1.0)
    emb1 = best_res.get("detectors", {}).get("ember", {}).get("score", 1.0)
    delta_emb = emb1 - emb0

    fit_color = C_GREEN if delta_fit > 0 else (C_RED if delta_fit < 0 else C_GRAY)
    emb_color = C_GREEN if delta_emb < 0 else (C_RED if delta_emb > 0 else C_GRAY)

    print(f"  {C_BOLD}Original Fitness : {f0:.4f}{C_RESET}")
    print(f"  {C_BOLD}Variant Fitness  : {f1:.4f} ({fit_color}{delta_fit:+.4f}{C_RESET})")
    print(f"  {C_BOLD}Original EMBER   : {emb0:.4f}")
    print(f"  {C_BOLD}Variant EMBER    : {emb1:.4f} ({emb_color}{delta_emb:+.4f}{C_RESET})")

    if res_file.is_file():
        try:
            meta = json.loads(res_file.read_text())
            origin = meta.get("best_origin", "N/A")
            genes = meta.get("best_genes", [])
            print(f"  {C_BOLD}Best Solution Origin : {C_CYAN}{origin}{C_RESET}")
            if genes:
                print(f"  {C_BOLD}Applied Operators    : {C_YELLOW}{[g.get('operator') for g in genes]}{C_RESET}")
        except Exception:
            pass

    log_header("INSPECTION COMPLETE")
    print(f"Artifacts saved in: {out_dir}/\n")

if __name__ == "__main__":
    main()
