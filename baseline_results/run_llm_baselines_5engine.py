#!/usr/bin/env python3
"""5-ENGINE BENCHMARK for LLM baselines: single_agent, multi_agent, hybrid_fixed + bonus xprimes.

35 samples, budget-fair against GA-Only/Proposed (max_eval=8):
  single_agent  : 1 baseline eval + 5 Reflexion attempts   (--max-attempts 5)
  multi_agent   : 1 baseline eval + 5 role-playing attempts(--max-attempts 5)
  hybrid_fixed  : GA pop=4 gen=2 chrom=3 max_eval=8, LLM fraction 0.25
  xprimes       : Tigress pool, query budget 8 (--bonus, non-LLM, needs /usr/local/bin/tigress)

All methods score via full_score_client.py -> daemon :8010 -> C1 gate + 5-engine fitness.
Method-major order, resume via summary.json + result.json (ledger backfill for
single_agent/multi_agent/xprimes whose result.json lacks best_evaluation).
Requires full_score_daemon on :8010 and Qwen at http://100.116.215.48:9931/v1
(xprimes does not need the LLM).

Usage:
  python3 baseline_results/run_llm_baselines_5engine.py --check-only
  python3 baseline_results/run_llm_baselines_5engine.py --samples 2          # smoke
  python3 baseline_results/run_llm_baselines_5engine.py                       # full run
  python3 baseline_results/run_llm_baselines_5engine.py --methods xprimes     # subset
"""
import argparse
import csv
import json
import shutil
import subprocess
import time
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
PYTHON = Path.home() / "Documents/venv/bin/python3"
SCORE_CMD = f"{PYTHON} pipeline/ga_only/full_score_client.py {{source}}"
OUT_ROOT = ROOT / "baseline_results/llm_baselines_5engine"
TIGRESS_POOL = ROOT / "pipeline/ga_only/operator_pool.example.json"
LLM_TIMEOUT = 7200  # generous: LLM latency dominates (600s/call worst case)

METHODS = {
    "single_agent": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.single_agent", "run", str(src),
            "--output", str(out),
            "--score-command", SCORE_CMD,
            "--max-attempts", "5",
        ],
        "timeout": 5400,
        "needs_llm": True,
    },
    "multi_agent": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.multi_agent", "run", str(src),
            "--output", str(out),
            "--score-command", SCORE_CMD,
            "--max-attempts", "5",
        ],
        "timeout": 7200,
        "needs_llm": True,
    },
    "hybrid_fixed": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.hybrid_fixed", "run", str(src),
            "--pool", "vast", "--output", str(out),
            "--score-command", SCORE_CMD,
            "--population-size", "4", "--generations", "2",
            "--chromosome-length", "3", "--max-evaluations", "8",
            "--llm-fraction", "0.25", "--seed", "42",
        ],
        "timeout": 7200,
        "needs_llm": True,
    },
    "xprimes": {
        "cmd": lambda src, out: [
            str(PYTHON), "-m", "pipeline.xprimes", "run", str(src),
            "--pool", str(TIGRESS_POOL), "--output", str(out),
            "--score-command", SCORE_CMD,
            "--budget", "8", "--max-actions", "3",
            "--target", "ember", "--seed", "42",
        ],
        "timeout": 5400,
        "needs_llm": False,
    },
}

DOCTOR_CMD = {
    "single_agent": [str(PYTHON), "-m", "pipeline.single_agent", "doctor"],
    "multi_agent": [str(PYTHON), "-m", "pipeline.multi_agent", "doctor"],
    "hybrid_fixed": [str(PYTHON), "-m", "pipeline.hybrid_fixed", "doctor", "--pool", "vast"],
    "xprimes": [str(PYTHON), "-m", "pipeline.xprimes", "doctor", "--pool", str(TIGRESS_POOL)],
}


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def other_runner_alive() -> bool:
    try:
        r = subprocess.run(["pgrep", "-f", "run_baselines_5engine.py"],
                           capture_output=True, text=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


def llm_alive() -> bool:
    """Cheap Qwen probe: /v1/models returns 200 with the model listed."""
    import urllib.request
    try:
        with urllib.request.urlopen("http://100.116.215.48:9931/v1/models", timeout=20) as resp:
            return resp.status == 200
    except Exception:
        return False


def method_ready(method: str) -> tuple[bool, str]:
    try:
        r = subprocess.run(DOCTOR_CMD[method], capture_output=True, text=True,
                           timeout=120, cwd=str(ROOT))
        if r.returncode == 0:
            return True, "ok"
        head = (r.stdout or r.stderr or "")[:200].replace("\n", " ")
        return False, f"doctor rc={r.returncode}: {head}"
    except Exception as err:
        return False, f"doctor error: {err}"


def _best_ledger_record(ledger: Path, fields: tuple[str, ...]) -> dict | None:
    """Pick the record with the highest fitness that carries a details/feedback dict."""
    if not ledger.is_file():
        return None
    best = None
    for line in ledger.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        payload = None
        for f in fields:
            if isinstance(rec.get(f), dict):
                payload = rec[f]
                break
        if payload is None:
            continue
        fit = rec.get("fitness")
        if not isinstance(fit, (int, float)):
            continue
        if best is None or fit > best[0]:
            best = (float(fit), payload)
    if best is None:
        return None
    return {"fitness": best[0], "payload": best[1]}


def parse_result(out_dir: Path, method: str) -> dict | None:
    rj_file = out_dir / "result.json"
    if not rj_file.is_file():
        return None
    try:
        rj = json.loads(rj_file.read_text())
    except Exception:
        return None
    fit = rj.get("best_fitness")
    if fit is None:
        return None
    ev = rj.get("best_evaluation") or {}
    build = ev.get("build")
    detectors = ev.get("detectors", {})
    if not build:
        # Ledger backfill: single_agent -> attempts.jsonl(feedback),
        # multi_agent -> attempts.jsonl(details), xprimes -> evaluations.jsonl(details)
        ledgers = {
            "single_agent": ((out_dir / "attempts.jsonl"), ("feedback",)),
            "multi_agent": ((out_dir / "attempts.jsonl"), ("details", "feedback")),
            "xprimes": ((out_dir / "evaluations.jsonl"), ("details",)),
        }
        spec = ledgers.get(method)
        if spec:
            hit = _best_ledger_record(spec[0], spec[1])
            if hit:
                if not build:
                    build = hit["payload"].get("build", "UNKNOWN")
                if not detectors:
                    detectors = hit["payload"].get("detectors", {})
        if not build and isinstance(rj.get("baseline_feedback"), dict):
            build = rj["baseline_feedback"].get("build", "UNKNOWN")
        if not build:
            build = "UNKNOWN"
    return {
        "fitness": round(float(fit), 4),
        "detectors": detectors or {},
        "build": build,
        "evaluations": int(rj.get("evaluations", rj.get("attempt_count", 0)) or 0),
        "success": bool(rj.get("success", build == "PASSED")),
        **({"llm_calls": int(rj["llm_calls"])} if isinstance(rj.get("llm_calls"), int) else {}),
    }


def run_method(method: str, src: Path, out_dir: Path) -> dict:
    done = parse_result(out_dir, method)
    if done:
        log(f"  [{method:13s}] RESUMED Fit={done['fitness']:.4f} build={done['build']}")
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
        log(f"  [{method:13s}] Fit={res['fitness']:.4f} | build={res['build']} "
            f"| evals={res['evaluations']} ({dt}s)")
    else:
        res = {"fitness": 0.0, "build": "TIMEOUT" if timed_out else "FAIL",
               "elapsed": dt, "evaluations": 0, "detectors": {}, "success": False}
        log(f"  [{method:13s}] {res['build']} ({dt}s)")
    return res


def export_csv(summary: dict, csv_path: Path):
    fields = ["sample_id", "group", "method", "fitness", "build",
              "evaluations", "success", "llm_calls", "elapsed"]
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for sid, sdata in summary.items():
            for mname, mdata in sdata["methods"].items():
                w.writerow({
                    "sample_id": sid, "group": sdata["group"], "method": mname,
                    "fitness": mdata.get("fitness"), "build": mdata.get("build"),
                    "evaluations": mdata.get("evaluations", 0),
                    "success": mdata.get("success", False),
                    "llm_calls": mdata.get("llm_calls", ""),
                    "elapsed": mdata.get("elapsed", 0.0),
                })


def discover_samples(limit: int | None = None):
    samples = [p for p in sorted((ROOT / "sources/dataset").glob("**/*.c"))
               if "evil.c" not in p.name]
    return samples[:limit] if limit else samples


def main():
    ap = argparse.ArgumentParser(description="LLM baselines 5-engine benchmark runner")
    ap.add_argument("--methods", default="single_agent,multi_agent,hybrid_fixed,xprimes",
                    help="Comma-separated subset of: single_agent,multi_agent,hybrid_fixed,xprimes")
    ap.add_argument("--samples", type=int, default=None, help="Limit number of samples (smoke)")
    ap.add_argument("--check-only", action="store_true", help="Run pre-flight doctors and exit")
    args = ap.parse_args()

    selected = [m.strip() for m in args.methods.split(",") if m.strip() in METHODS]
    if not selected:
        ap.error(f"no valid methods in: {args.methods}")

    if args.check_only:
        print("=== PRE-FLIGHT CHECKS ===", flush=True)
        ok_all = True
        up = _daemon_up()
        log(f"daemon :8010 -> {'UP' if up else 'DOWN'}")
        ok_all &= up
        for m in selected:
            if METHODS[m]["needs_llm"]:
                up = llm_alive()
                log(f"llm (Qwen) -> {'UP' if up else 'DOWN'}")
                ok_all &= up
                break
        for m in selected:
            ok, why = method_ready(m)
            log(f"{m:13s} -> {'READY' if ok else 'NOT READY'} ({why})")
            ok_all &= ok
        print("PRE-FLIGHT:", "ALL READY" if ok_all else "NOT READY", flush=True)
        raise SystemExit(0 if ok_all else 1)

    if other_runner_alive():
        print("ABORT: run_baselines_5engine.py (random_search) is still running. "
              "Wait for it to finish before starting the LLM runner.", flush=True)
        raise SystemExit(2)

    samples = discover_samples(args.samples)
    summary_file = OUT_ROOT / "summary.json"
    summary = json.loads(summary_file.read_text()) if summary_file.is_file() else {}
    t_start = time.time()

    for method in selected:
        print(f"\n########## METHOD: {method} ##########", flush=True)
        ok, why = method_ready(method)
        if not ok:
            log(f"SKIP {method}: {why}")
            continue
        if METHODS[method]["needs_llm"] and not llm_alive():
            log(f"SKIP {method}: LLM endpoint down")
            continue
        for idx, src in enumerate(samples, 1):
            sid = src.stem
            grp = src.parent.name
            entry = summary.setdefault(sid, {"id": sid, "group": grp, "methods": {}})
            if method in entry["methods"] and entry["methods"][method].get("build") is not None:
                continue
            log(f"[{idx}/{len(samples)}] {grp}/{sid}  (elapsed {(time.time()-t_start)/3600:.2f}h)")
            entry["methods"][method] = run_method(method, src, OUT_ROOT / sid / method)
            summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            export_csv(summary, OUT_ROOT / "summary.csv")

    print("\n===== LLM BASELINES 5-ENGINE DONE =====", flush=True)
    print(f"total wall: {(time.time()-t_start)/3600:.2f}h", flush=True)


def _daemon_up() -> bool:
    import urllib.request
    try:
        payload = json.dumps({"source": str(ROOT / "sources/dataset/g7_benign_controls/g7_01_file_crud.c")}).encode()
        req = urllib.request.Request("http://127.0.0.1:8010/score", data=payload,
                                     headers={"Content-Type": "application/json"})
        # Do not actually score in check-only; just TCP probe the port.
        import socket
        with socket.create_connection(("127.0.0.1", 8010), timeout=5):
            return True
    except Exception:
        return False


if __name__ == "__main__":
    main()
