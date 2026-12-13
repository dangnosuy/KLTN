#!/usr/bin/env python3
"""5-ENGINE BENCHMARK for non-LLM baselines: heuristic, bandit, random_search.
35 samples, budget=8 evals (heuristic=1 fixed recipe), matching GA-Only/Proposed config
(pop=4 gen=2 chrom=3 max_eval=8). Fitness = clamav+ember+malconv+defender+cape.
Method-major order so each baseline completes as a whole table early.
Resume via summary.json + result.json. Requires full_score_daemon on :8010."""
import csv
import json
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
SCORE_CMD = f"{PYTHON} pipeline/ga_only/full_score_client.py {{source}}"
OUT_ROOT = ROOT / "baseline_results/baselines_5engine"
OUT_ROOT.mkdir(parents=True, exist_ok=True)

# Method-major order: cheapest/most-unique first.
METHODS = {
    "heuristic": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.heuristic", "run", str(src),
            "--pool", str(ROOT / "pipeline/mutators/native_pool.json"),
            "--recipe", str(ROOT / "pipeline/heuristic/native_recipe.json"),
            "--output", str(out),
            "--score-command", SCORE_CMD,
        ],
        "timeout": 2700,   # 1 eval (~5 min) x 3x margin
    },
    "bandit": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.bandit", "run", str(src),
            "--pool", "vast", "--output", str(out),
            "--score-command", SCORE_CMD,
            "--budget", "8", "--max-actions", "3", "--seed", "42",
        ],
        "timeout": 5400,   # 8 evals (~20-25 min) + retries margin
    },
    "random_search": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.random_search", "run", str(src),
            "--pool", "vast", "--output", str(out),
            "--score-command", SCORE_CMD,
            "--budget", "8", "--k-actions", "3", "--no-stop-on-success", "--seed", "42",
        ],
        "timeout": 5400,
    },
}


def discover_samples():
    return [p for p in sorted((ROOT / "sources/dataset").glob("**/*.c")) if "evil.c" not in p.name]


def parse_result(out_dir: Path, method: str) -> dict | None:
    rj_file = out_dir / "result.json"
    if not rj_file.is_file():
        return None
    try:
        rj = json.loads(rj_file.read_text())
    except Exception:
        return None
    if method == "heuristic":
        fit = rj.get("fitness")
        ev = rj.get("evaluation") or {}
    else:
        fit = rj.get("best_fitness")
        ev = rj.get("best_evaluation") or {}
    if fit is None:
        return None
    return {
        "fitness": round(float(fit), 4),
        "detectors": ev.get("detectors", {}),
        "build": ev.get("build", "UNKNOWN"),
        "evaluations": int(rj.get("evaluations", 0) or 0),
        "success": bool(rj.get("success", False)),
    }


def run_method(method: str, src: Path, out_dir: Path) -> dict:
    done = parse_result(out_dir, method)
    if done:
        print(f"  [{method:13s}] RESUMED Fit={done['fitness']:.4f} build={done['build']}", flush=True)
        return done
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = METHODS[method]["cmd"](src, out_dir)
    t0 = time.time()
    timed_out = False
    try:
        subprocess.run(cmd, capture_output=True, text=True,
                       timeout=METHODS[method]["timeout"], cwd=str(ROOT))
    except subprocess.TimeoutExpired:
        timed_out = True
    dt = round(time.time() - t0, 1)
    res = parse_result(out_dir, method)
    if res:
        res["elapsed"] = dt
        print(f"  [{method:13s}] Fit={res['fitness']:.4f} | build={res['build']} "
              f"| evals={res['evaluations']} ({dt}s)", flush=True)
    else:
        res = {"fitness": 0.0, "build": "TIMEOUT" if timed_out else "FAIL",
               "elapsed": dt, "evaluations": 0, "detectors": {}, "success": False}
        print(f"  [{method:13s}] {res['build']} ({dt}s)", flush=True)
    return res


def export_csv(summary: dict, csv_path: Path):
    fields = ["sample_id", "group", "method", "fitness", "build", "evaluations", "success", "elapsed"]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for sid, sdata in summary.items():
            for mname, mdata in sdata["methods"].items():
                w.writerow({
                    "sample_id": sid, "group": sdata["group"], "method": mname,
                    "fitness": mdata.get("fitness"), "build": mdata.get("build"),
                    "evaluations": mdata.get("evaluations", 0),
                    "success": mdata.get("success", False),
                    "elapsed": mdata.get("elapsed", 0.0),
                })


def main():
    samples = discover_samples()
    summary_file = OUT_ROOT / "summary.json"
    summary = json.loads(summary_file.read_text()) if summary_file.is_file() else {}
    t_start = time.time()
    for method in METHODS:
        print(f"\n########## METHOD: {method} ##########", flush=True)
        for idx, src in enumerate(samples, 1):
            sid = src.stem
            grp = src.parent.name
            entry = summary.setdefault(sid, {"id": sid, "group": grp, "methods": {}})
            if method in entry["methods"] and entry["methods"][method].get("build") not in (None,):
                continue
            print(f"[{idx}/{len(samples)}] {grp}/{sid}  (elapsed {(time.time()-t_start)/3600:.2f}h)", flush=True)
            entry["methods"][method] = run_method(method, src, OUT_ROOT / sid / method)
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            export_csv(summary, OUT_ROOT / "summary.csv")
    print("\n===== BASELINES 5-ENGINE DONE =====", flush=True)
    print(f"total wall: {(time.time()-t_start)/3600:.2f}h", flush=True)


if __name__ == "__main__":
    main()
