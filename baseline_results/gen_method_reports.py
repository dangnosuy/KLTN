#!/usr/bin/env python3
"""Generate per-method markdown reports from 5-engine benchmark summaries.

Reads:
  baseline_results/full_35_5engine/summary.json      (ga_only, proposed)
  baseline_results/baselines_5engine/summary.json    (heuristic, bandit, random_search)
  baseline_results/llm_baselines_5engine/summary.json (single_agent, multi_agent, ...)

Writes one .md per method into baseline_results/method_reports/ with per-sample results.
"""
import json
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")
OUT = ROOT / "baseline_results/method_reports"
SOURCES = {
    "ga_only": ROOT / "baseline_results/full_35_5engine/summary.json",
    "proposed": ROOT / "baseline_results/full_35_5engine/summary.json",
    "heuristic": ROOT / "baseline_results/baselines_5engine/summary.json",
    "bandit": ROOT / "baseline_results/baselines_5engine/summary.json",
    "random_search": ROOT / "baseline_results/baselines_5engine/summary.json",
    "single_agent": ROOT / "baseline_results/llm_baselines_5engine/summary.json",
    "multi_agent": ROOT / "baseline_results/llm_baselines_5engine/summary.json",
    "hybrid_fixed": ROOT / "baseline_results/llm_baselines_5engine/summary.json",
    "xprimes": ROOT / "baseline_results/llm_baselines_5engine/summary.json",
}

TITLES = {
    "ga_only": "GA-Only (Genetic Algorithm, không LLM)",
    "proposed": "Proposed (Co-Evolutionary GA × LLM + C2 Coordinator + NSGA-II)",
    "heuristic": "Heuristic (recipe biến đổi cố định)",
    "bandit": "Bandit (UCB arm-selection trên operator pool)",
    "random_search": "Random Search (k-actions ngẫu nhiên)",
    "single_agent": "Single Agent (Reflexion LLM: Actor + Reflection)",
    "multi_agent": "Multi Agent (Planner-Coder-Reviewer)",
    "hybrid_fixed": "Hybrid Fixed (GA + LLM fraction 0.25)",
    "xprimes": "XPriMES (experience-driven search, Tigress)",
}


def verdict(cell: dict, engine: str) -> str:
    if not isinstance(cell, dict) or not cell:
        return "—"
    if cell.get("status") != "COMPLETED":
        return f"{cell.get('status', '—')}"
    if engine in ("defender", "clamav", "malconv"):
        return "DETECTED" if cell.get("detected") else "NO_ALERT"
    score = cell.get("score")
    return f"{float(score):.3f}" if isinstance(score, (int, float)) else "—"


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for method, src in SOURCES.items():
        if not src.is_file():
            continue
        summary = json.loads(src.read_text())
        rows = []
        for sid, entry in summary.items():
            m = entry.get("methods", {}).get(method)
            if not m:
                continue
            det = m.get("detectors", {})
            rows.append({
                "sid": sid, "group": entry["group"],
                "fitness": f"{m['fitness']:.4f}", "build": m.get("build", "—"),
                "ember": verdict(det.get("ember"), "ember"),
                "cape": verdict(det.get("cape"), "cape"),
                "defender": verdict(det.get("defender"), "defender"),
                "clamav": verdict(det.get("clamav"), "clamav"),
                "malconv": verdict(det.get("malconv"), "malconv"),
            })
        if not rows:
            continue
        n = len(rows)
        avg = sum(float(r["fitness"]) for r in rows) / n
        passed = sum(1 for r in rows if r["build"] == "PASSED")
        done = "đang chạy" if n < 35 else "hoàn tất"
        lines = [
            f"# {TITLES.get(method, method)} — kết quả từng mẫu (5-engine)",
            "",
            f"- Nguồn dữ liệu: `{src.relative_to(ROOT)}`",
            f"- Tiến độ: **{n}/35 mẫu** ({done}) | AVG fitness: **{avg:.4f}** | Build PASSED: **{passed}/{n}**",
            "- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).",
            "- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.",
            "",
            "| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
        for r in sorted(rows, key=lambda x: (x["group"], x["sid"])):
            lines.append(
                f"| {r['sid']} | {r['group']} | {r['fitness']} | {r['build']} "
                f"| {r['ember']} | {r['cape']} | {r['defender']} | {r['clamav']} | {r['malconv']} |"
            )
        fails = [r for r in rows if r["build"] != "PASSED"]
        if fails:
            lines += ["", "## Mẫu không PASSED", ""]
            for r in fails:
                lines.append(f"- `{r['sid']}` — build={r['build']}, fitness={r['fitness']}")
        (OUT / f"{method}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"wrote {method}.md ({n} samples, avg {avg:.4f})")


if __name__ == "__main__":
    main()
