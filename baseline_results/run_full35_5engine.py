#!/usr/bin/env python3
"""FULL 5-ENGINE BENCHMARK: 35 samples x {ga_only, proposed}, fitness = clamav+ember+malconv+defender+cape.
Config matches original benchmark: pop=4 gen=2 chrom=3 max_eval=8 patience=1 llm_calls=4 seed=42.
Resume via summary.json. Requires full_score_daemon on :8010."""
import csv
import json
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
SCORE_CMD = f"{PYTHON} pipeline/ga_only/full_score_client.py {{source}}"
MODEL = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M"
BASE_URL = "http://100.116.215.48:9931/v1"
ENGINES = "clamav,ember,malconv,defender,cape"
OUT_ROOT = ROOT / "baseline_results/full_35_5engine"
OUT_ROOT.mkdir(parents=True, exist_ok=True)
EVAL_TIMEOUT = 1800  # 30 min per evaluation is far beyond expected ~8 min


def discover_samples():
    return [p for p in sorted((ROOT / "sources/dataset").glob("**/*.c")) if "evil.c" not in p.name]


def _read_best_from_evals(out_dir: Path, best_fitness: float) -> dict | None:
    """Proposed result.json lacks best_evaluation; recover build/detectors from evaluations.jsonl."""
    ev_file = out_dir / "evaluations.jsonl"
    if not ev_file.is_file():
        return None
    best_rec = None
    best_gap = 1e9
    for line in ev_file.read_text(errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        ev = rec.get("evaluation") if isinstance(rec.get("evaluation"), dict) else rec
        fit = ev.get("fitness", rec.get("fitness"))
        if fit is None:
            continue
        gap = abs(float(fit) - best_fitness)
        if gap < best_gap:
            best_gap = gap
            best_rec = ev
    if best_rec is None or best_gap > 0.01:
        return None
    return {"build": best_rec.get("build", "UNKNOWN"), "detectors": best_rec.get("detectors", {})}


def run_method(label: str, cmd: list, out_dir: Path, timeout: int) -> dict:
    if out_dir.exists() and (out_dir / "result.json").is_file():
        try:
            rj = json.loads((out_dir / "result.json").read_text())
            if rj.get("best_fitness") is not None:
                bf = float(rj["best_fitness"])
                ev = rj.get("best_evaluation") or {}
                if not ev.get("build"):
                    ev = _read_best_from_evals(out_dir, bf) or {}
                res = {
                    "fitness": round(bf, 4),
                    "detectors": ev.get("detectors", {}),
                    "build": ev.get("build", "UNKNOWN"),
                    "origin": rj.get("best_origin", "-"),
                    "elapsed": 0.0, "resumed": True,
                    "metrics": {"queries": rj.get("evaluations", 0), "llm_calls": rj.get("llm_calls", 0)},
                }
                print(f"  [{label}] RESUMED Fit={res['fitness']:.4f}", flush=True)
                return res
        except Exception:
            pass
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.time()
    timed_out = False
    returncode = None
    stderr = ""
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(ROOT))
        returncode = completed.returncode
        stderr = completed.stderr[-1000:]
    except subprocess.TimeoutExpired:
        timed_out = True
    dt = round(time.time() - t0, 1)
    rj_file = out_dir / "result.json"
    if returncode not in (None, 0):
        return {"fitness": None, "build": "RUN_FAIL", "error": stderr,
                "elapsed": dt, "returncode": returncode, "timed_out": timed_out}
    if rj_file.is_file():
        try:
            rj = json.loads(rj_file.read_text())
            bf = float(rj.get("best_fitness", 0.0) or 0.0)
            ev = rj.get("best_evaluation") or {}
            if not ev.get("build"):
                ev = _read_best_from_evals(out_dir, bf) or {}
            if not isinstance(ev, dict) or ev.get("build") != "PASSED":
                return {"fitness": None, "build": "INVALID", "error": "best evaluation is not PASSED",
                        "elapsed": dt, "returncode": returncode, "timed_out": timed_out}
            res = {
                "fitness": round(bf, 4),
                "detectors": ev.get("detectors", {}),
                "build": ev.get("build", "UNKNOWN"),
                "origin": rj.get("best_origin", "-"),
                "elapsed": dt, "resumed": False, "timed_out": timed_out,
                "metrics": {"queries": rj.get("evaluations", 0), "llm_calls": rj.get("llm_calls", 0)},
                "returncode": returncode,
            }
        except Exception as e:
            res = {"fitness": None, "build": "PARSE_FAIL", "error": str(e), "elapsed": dt,
                   "returncode": returncode}
    else:
        res = {"fitness": None, "build": "TIMEOUT" if timed_out else "FAIL", "elapsed": dt,
               "returncode": returncode}
    fit_text = "N/A" if res["fitness"] is None else f"{res['fitness']:.4f}"
    print(f"  [{label:8s}] Fit={fit_text} | build={res['build']} | origin={res.get('origin','-')} "
          f"| q={res.get('metrics',{}).get('queries')} ({dt}s)", flush=True)
    return res


def export_csv(summary: dict, csv_path: Path):
    fields = ["sample_id", "group", "method", "fitness", "build", "origin", "queries", "llm_calls", "elapsed"]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for sid, sdata in summary.items():
            for mname, mdata in sdata["methods"].items():
                met = mdata.get("metrics", {})
                w.writerow({
                    "sample_id": sid, "group": sdata["group"], "method": mname,
                    "fitness": mdata.get("fitness"), "build": mdata.get("build"),
                    "origin": mdata.get("origin", "-"),
                    "queries": met.get("queries", 0), "llm_calls": met.get("llm_calls", 0),
                    "elapsed": mdata.get("elapsed", 0.0),
                })


def main():
    samples = discover_samples()
    summary_file = OUT_ROOT / "summary.json"
    summary = json.loads(summary_file.read_text()) if summary_file.is_file() else {}
    t_start = time.time()
    for idx, src in enumerate(samples, 1):
        sid = src.stem
        grp = src.parent.name
        prev = summary.get(sid, {}).get("methods", {})
        if "ga_only" in prev and "proposed" in prev:
            continue
        print(f"\n[{idx}/{len(samples)}] {grp}/{sid}  (total elapsed {(time.time()-t_start)/3600:.1f}h)", flush=True)
        methods = prev if prev else {}
        sdir = OUT_ROOT / sid
        if "ga_only" not in methods:
            methods["ga_only"] = run_method("GA-Only", [
                str(PYTHON), "-m", "pipeline.ga_only", "run", str(src),
                "--pool", "vast", "--output", str(sdir / "ga_only"),
                "--score-command", SCORE_CMD,
                "--population-size", "4", "--generations", "2", "--chromosome-length", "3",
                "--max-evaluations", "8", "--seed", "42",
            ], sdir / "ga_only", timeout=EVAL_TIMEOUT * 8 + 900)
            summary[sid] = {"id": sid, "group": grp, "methods": methods}
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        if "proposed" not in methods:
            methods["proposed"] = run_method("Proposed", [
                str(PYTHON), "-m", "pipeline.proposed", "run", str(src),
                "--pool", "vast", "--output", str(sdir / "proposed"),
                "--score-command", SCORE_CMD,
                "--population-size", "4", "--generations", "2", "--chromosome-length", "3",
                "--stagnation-patience", "1", "--max-llm-calls", "4",
                "--max-evaluations", "8", "--model", MODEL, "--base-url", BASE_URL,
                "--seed", "42",
            ], sdir / "proposed", timeout=EVAL_TIMEOUT * 8 + 1800)
        summary[sid] = {"id": sid, "group": grp, "methods": methods}
        summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        export_csv(summary, OUT_ROOT / "summary.csv")

    print("\n===== FINAL 5-ENGINE SUMMARY =====", flush=True)
    win = loss = tie = 0
    for sid, s in summary.items():
        g, p = s["methods"].get("ga_only", {}), s["methods"].get("proposed", {})
        if g.get("build") != "PASSED" or p.get("build") != "PASSED":
            continue
        if p["fitness"] > g["fitness"]: win += 1
        elif p["fitness"] < g["fitness"]: loss += 1
        else: tie += 1
    print(f"Proposed wins={win} losses={loss} ties={tie}", flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
