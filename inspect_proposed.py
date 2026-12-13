#!/usr/bin/env python3
"""
Step-by-Step Live Inspector for PROPOSED Method (C2 + NSGA-II + Reflexion)
Usage:
    python3 inspect_proposed.py <path/to/sample.c> [--engines clamav,ember,malconv] [--pop 4] [--gen 2]

Traces every phase cleanly:
  1. Ground Truth evaluation (Mẫu gốc)
  2. Population Generation (Gen 0: Các cá thể & toán tử đột biến)
  3. Candidate Compilation & Multi-Engine Scoring (Chấm điểm chi tiết từng con)
  4. Non-Dominated Sorting & Pareto Front (Phân tầng Rank 1, 2... & Crowding Distance)
  5. C2 Coordinator Decision (Kiểm tra Stagnation ΔHV, Failure Rate, quyết định gọi LLM hay EA)
  6. Offspring Creation (Tournament, Crossover, Mutation, hoặc LLM Code Synthesis)
  7. Final Pareto Selection & Best Variant (best.c vs original.c)
"""

import os
import sys
import json
import time
import shutil
import argparse
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN").resolve()
PYTHON = Path.home() / "Documents/venv/bin/python3"

# ANSI Terminal Styling
RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
BLUE   = "\033[94m"
MAGENTA= "\033[95m"
CYAN   = "\033[96m"
GRAY   = "\033[90m"

def banner(title: str):
    print(f"\n{BOLD}{CYAN}{'='*85}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'='*85}{RESET}\n", flush=True)

def section(num: int, title: str):
    print(f"\n{BOLD}{BLUE}====================================================================={RESET}")
    print(f"{BOLD}{BLUE}[GIAI ĐOẠN {num}] {title}{RESET}")
    print(f"{BOLD}{BLUE}====================================================================={RESET}", flush=True)

def sub_box(title: str):
    print(f"\n  {BOLD}{MAGENTA}--- {title} ---{RESET}", flush=True)

def format_score(res: dict) -> str:
    build = res.get("build", "UNKNOWN")
    fit = res.get("fitness", 0.0)
    dets = res.get("detectors", {})
    
    parts = []
    if "clamav" in dets:
        c_det = dets["clamav"].get("detected", False)
        parts.append(f"ClamAV: {RED+'DETECTED'+RESET if c_det else GREEN+'CLEAN'+RESET}")
    if "ember" in dets:
        e_det = dets["ember"].get("detected", False)
        e_score = dets["ember"].get("score", 1.0)
        parts.append(f"EMBER: {RED+'DETECTED'+RESET if e_det else GREEN+'CLEAN'+RESET} ({e_score:.4f})")
    if "malconv" in dets:
        m_det = dets["malconv"].get("detected", False)
        m_score = dets["malconv"].get("score", 1.0)
        parts.append(f"MalConv: {RED+'DETECTED'+RESET if m_det else GREEN+'CLEAN'+RESET} ({m_score:.4f})")
    if "cape" in dets:
        k_det = dets["cape"].get("detected", False)
        k_score = dets["cape"].get("score", 0.0)
        parts.append(f"CAPE: {RED+'DETECTED'+RESET if k_det else GREEN+'CLEAN'+RESET} ({k_score:.1f}/10)")

    status_str = f"{GREEN}PASSED{RESET}" if build == "PASSED" else f"{RED}{build}{RESET}"
    return f"Build: {status_str} | Fitness: {YELLOW}{fit:.4f}{RESET} | {' | '.join(parts)}"

def main():
    parser = argparse.ArgumentParser(description="Live Step-by-Step Proposed Pipeline Inspector")
    parser.add_argument("source", type=Path, help="Đường dẫn file .c cần tối ưu")
    parser.add_argument("--engines", default="clamav,ember,malconv,cape", help="Các engine thẩm định (mặc định: clamav,ember,malconv,cape)")
    parser.add_argument("--pop", type=int, default=4, help="Kích thước quần thể (population size)")
    parser.add_argument("--gen", type=int, default=2, help="Số thế hệ tiến hóa (generations)")
    parser.add_argument("--model", default="unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M", help="Mô hình LLM Reflexion")
    parser.add_argument("--base-url", default="http://100.116.215.48:9931/v1", help="API base URL")
    parser.add_argument("--pool", choices=("vast", "native"), default="vast", help="Bộ operator pool (vast=24 toán tử AST/source mới, native=10 toán tử cũ)")
    args = parser.parse_args()

    src = args.source.resolve()
    if not src.is_file() or src.suffix.lower() != ".c":
        print(f"{RED}Lỗi: Không tìm thấy file C hợp lệ tại {src}{RESET}")
        sys.exit(1)

    out_dir = ROOT / "baseline_results/inspect_proposed_run" / src.stem
    shutil.rmtree(out_dir, ignore_errors=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    banner(f"QUY TRÌNH THỰC THI THUẬT TOÁN ĐỀ XUẤT (PROPOSED C2 + NSGA-II)\nMẫu kiểm thử: {src.name}")

    # Import trực tiếp các module lõi từ pipeline
    from pipeline.ga_only.static_score import score_source
    from pipeline.mutators.pool import NativePool
    from pipeline.mutators.vast_pool import VastOperatorPool
    from pipeline.single_agent.openai_compatible import OpenAICompatibleClient
    from pipeline.proposed.algorithm import (
        ProposedConfig,
        ProposedRunner,
        fast_non_dominated_sort,
        assign_crowding_distance,
        calculate_2d_hypervolume
    )

    if args.pool == "vast":
        pool = VastOperatorPool()
    else:
        pool_path = ROOT / "pipeline/mutators/native_pool.json"
        pool = NativePool.load(pool_path)
    engines_tuple = tuple(e.strip() for e in args.engines.split(",") if e.strip())

    # --------------------------------------------------------------------------
    # BƯỚC 1: Đánh giá mẫu gốc (Ground Truth)
    # --------------------------------------------------------------------------
    section(1, "ĐÁNH GIÁ MẪU GỐC (GROUND TRUTH)")
    print(f"  * Đường dẫn: {src}")
    print(f"  * Kích thước: {src.stat().st_size} bytes")
    print(f"  * Đang gửi vào compiler MinGW x86_64 và quét qua: {', '.join(engines_tuple)}...")

    t0 = time.time()
    orig_eval = score_source(src, engines=engines_tuple, weighted=True)
    orig_time = time.time() - t0

    print(f"  --> {format_score(orig_eval)} (Thời gian: {orig_time:.2f}s)")
    orig_fitness = orig_eval.get("fitness", 0.0)
    orig_ember = orig_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)
    orig_cape = orig_eval.get("detectors", {}).get("cape", {}).get("score")

    # --------------------------------------------------------------------------
    # BƯỚC 2: Cấu hình Khung tối ưu NSGA-II & C2
    # --------------------------------------------------------------------------
    section(2, "KHỞI TẠO BỘ TỐI ƯU C2 COORDINATOR & NSGA-II")
    print(f"  * Bể toán tử đột biến (Mutator Pool): {len(pool.operators)} toán tử ({', '.join(sorted(pool.operators))})")
    print(f"  * Kích thước quần thể (Population Size): {args.pop} cá thể")
    print(f"  * Số thế hệ tối đa (Generations): {args.gen}")
    print(f"  * Độ dài nhiễm sắc thể (Chromosome Length): 4 gen/cá thể")
    if "cape" in engines_tuple:
        print(f"  * Trọng số Fitness (Tĩnh + Động): EMBER=40% | CAPE=40% | ClamAV=15% | MalConv=5%")
    else:
        print(f"  * Trọng số Fitness (Tĩnh): EMBER=70% | ClamAV=20% | MalConv=10%")
    print(f"  * LLM Reflexion Agent: {args.model} qua {args.base_url}")

    llm_client = OpenAICompatibleClient(args.model, args.base_url, timeout=90, max_tokens=4096)
    t_size = min(3, args.pop)
    config = ProposedConfig(
        population_size=args.pop,
        generations=args.gen,
        tournament_size=t_size,
        chromosome_length=4,
        stagnation_patience=2,
        failure_rate_threshold=0.85,
        max_llm_calls=999,
        max_evaluations=args.pop * (args.gen + 1) + 10,
        seed=42
    )

    eval_counter = 0
    def wrapped_evaluator(cand_path: Path):
        nonlocal eval_counter
        eval_counter += 1
        t_eval = time.time()
        res = score_source(cand_path, engines=engines_tuple, weighted=True)
        print(f"    [{CYAN}Eval #{eval_counter:02d}{RESET}] {cand_path.parent.name}/{cand_path.name} ({time.time()-t_eval:.1f}s) -> {format_score(res)}", flush=True)
        return res.get("fitness", 0.0), res

    runner = ProposedRunner(
        pool=pool,
        evaluator=wrapped_evaluator,
        generate=llm_client.generate,
        config=config
    )

    # --------------------------------------------------------------------------
    # BƯỚC 3: Thực thi Co-Evolutionary ProposedRunner.run()
    # --------------------------------------------------------------------------
    section(3, "THỰC THI PROPOSED PIPELINE (CO-EVOLUTIONARY GA x LLM + C2)")
    result = runner.run(src, out_dir)

    evaluations_log = Path(result["evaluations_file"])
    c2_log = Path(result["c2_file"])
    eval_records = [json.loads(line) for line in evaluations_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    c2_records = [json.loads(line) for line in c2_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    c2_by_gen = {rec["generation"]: rec for rec in c2_records}

    for h in result.get("history", []):
        g = h["generation"]
        sub_box(f"TỔNG KẾT THẾ HỆ {g}")
        if g in c2_by_gen:
            c2 = c2_by_gen[g]
            print(f"  [C2 Decision] Action={MAGENTA}{c2['action']}{RESET} | Quota={c2.get('llm_quota')} | P1={c2.get('p1_origins')} | Stag={c2['stagnation_counter']} | LLM_calls={c2['llm_calls']}")
        gen_recs = [r for r in eval_records if r["generation"] == g]
        for r in gen_recs:
            ops = [gene["operator"] for gene in r["genes"] if gene["operator"] != "noop"]
            op_str = f"[{', '.join(ops)}]" if ops else "[Custom/LLM]"
            f1, f2 = r["objectives"]
            print(f"    - Cand {g}-{r['candidate']:02d} | {r['origin']:22s} | {op_str:<28} | f1={f1:.4f}, f2={f2:.4f}")
        print(f"  {BOLD}>> HV={h['hypervolume']:.4f} | BestFit={h['best_fitness']:.4f} | Pareto={h['pareto_count']} | Evals={h['evaluations']} | LLM={h['llm_calls']}{RESET}")

    # --------------------------------------------------------------------------
    # BƯỚC 4: Tổng kết & Xuất tệp biến thể tối ưu (best.c)
    # --------------------------------------------------------------------------
    section(4, "KẾT QUẢ TỐI ƯU HÓA CUỐI CÙNG & TỆP BIẾN THỂ (best.c)")
    best_c_path = Path(result["best_source"])
    best_origin = result["best_origin"]

    # Chấm điểm độc lập lại best.c
    final_eval = score_source(best_c_path, engines=engines_tuple, weighted=True)
    f_final = final_eval.get("fitness", 0.0)
    e_final = final_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)
    c_final = final_eval.get("detectors", {}).get("cape", {}).get("score")
    d_fit = f_final - orig_fitness
    d_emb = e_final - orig_ember

    result["best_evaluation"] = final_eval
    (out_dir / "result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"  * Tệp biến thể tốt nhất : {best_c_path}")
    print(f"  * Nguồn gốc nghiệm (Origin): {BOLD}{CYAN}{best_origin}{RESET}")
    print(f"  * Điểm số kiểm chứng lại: {format_score(final_eval)}\n")

    print(f"  {BOLD}BẢNG SO SÁNH TRƯỚC VÀ SAU KHI QUA PROPOSED PIPELINE:{RESET}")
    print(f"  ┌──────────────────────┬──────────────┬──────────────┬────────────────┐")
    print(f"  │ Chỉ số               │ Ban đầu      │ Biến thể mới │ Độ dịch chuyển │")
    print(f"  ├──────────────────────┼──────────────┼──────────────┼────────────────┤")
    fit_color = GREEN if d_fit > 0 else (RED if d_fit < 0 else GRAY)
    emb_color = GREEN if d_emb < 0 else (RED if d_emb > 0 else GRAY)
    print(f"  │ Overall Fitness (W)  │ {orig_fitness:12.4f} │ {f_final:12.4f} │ {fit_color}{d_fit:+14.4f}{RESET} │")
    print(f"  │ EMBER Anomaly        │ {orig_ember:12.4f} │ {e_final:12.4f} │ {emb_color}{d_emb:+14.4f}{RESET} │")
    if orig_cape is not None and c_final is not None:
        d_cape = c_final - orig_cape
        cape_color = GREEN if d_cape < 0 else (RED if d_cape > 0 else GRAY)
        print(f"  │ CAPE Dynamic (/10)   │ {orig_cape:12.2f} │ {c_final:12.2f} │ {cape_color}{d_cape:+14.2f}{RESET} │")
    orig_mal = orig_eval.get("detectors", {}).get("malconv", {}).get("score")
    mal_final = final_eval.get("detectors", {}).get("malconv", {}).get("score")
    if orig_mal is not None and mal_final is not None:
        print(f"  │ MalConv Score        │ {orig_mal:12.4f} │ {mal_final:12.4f} │ {mal_final-orig_mal:+14.4f} │")
    orig_clam = "DETECTED" if orig_eval.get("detectors", {}).get("clamav", {}).get("detected") else "CLEAN"
    clam_final = "DETECTED" if final_eval.get("detectors", {}).get("clamav", {}).get("detected") else "CLEAN"
    print(f"  │ ClamAV Verdict       │ {orig_clam:>12s} │ {clam_final:>12s} │ {'-':>14s} │")
    orig_sz = src.stat().st_size
    new_sz = best_c_path.stat().st_size
    print(f"  │ Kích thước file (B)  │ {orig_sz:12d} │ {new_sz:12d} │ {new_sz/orig_sz:13.2f}x │")
    print(f"  └──────────────────────┴──────────────┴──────────────┴────────────────┘")

    banner(f"HOÀN THÀNH KIỂM CHỨNG! TẤT CẢ FILE LƯU TẠI: {out_dir}/")

if __name__ == "__main__":
    main()
