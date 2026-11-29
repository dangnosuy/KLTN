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
    
    status_str = f"{GREEN}PASSED{RESET}" if build == "PASSED" else f"{RED}{build}{RESET}"
    return f"Build: {status_str} | Fitness: {YELLOW}{fit:.4f}{RESET} | {' | '.join(parts)}"

def main():
    parser = argparse.ArgumentParser(description="Live Step-by-Step Proposed Pipeline Inspector")
    parser.add_argument("source", type=Path, help="Đường dẫn file .c cần tối ưu")
    parser.add_argument("--engines", default="clamav,ember,malconv", help="Các engine thẩm định (clamav,ember,malconv)")
    parser.add_argument("--pop", type=int, default=4, help="Kích thước quần thể (population size)")
    parser.add_argument("--gen", type=int, default=2, help="Số thế hệ tiến hóa (generations)")
    parser.add_argument("--model", default="cf/@cf/qwen/qwen3.8-27b", help="Mô hình LLM Reflexion")
    parser.add_argument("--base-url", default="http://127.0.0.1:20128/v1", help="API base URL")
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
    from pipeline.single_agent.openai_compatible import OpenAICompatibleClient
    from pipeline.proposed.algorithm import (
        ProposedConfig,
        ProposedRunner,
        fast_non_dominated_sort,
        assign_crowding_distance,
        calculate_2d_hypervolume
    )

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
    orig_eval = score_source(src, engines=engines_tuple)
    orig_time = time.time() - t0

    print(f"  --> {format_score(orig_eval)} (Thời gian: {orig_time:.2f}s)")
    orig_fitness = orig_eval.get("fitness", 0.0)
    orig_ember = orig_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)

    # --------------------------------------------------------------------------
    # BƯỚC 2: Cấu hình Khung tối ưu NSGA-II & C2
    # --------------------------------------------------------------------------
    section(2, "KHỞI TẠO BỘ TỐI ƯU C2 COORDINATOR & NSGA-II")
    print(f"  * Bể toán tử đột biến (Mutator Pool): {len(pool.operators)} toán tử ({', '.join(sorted(pool.operators))})")
    print(f"  * Kích thước quần thể (Population Size): {args.pop} cá thể")
    print(f"  * Số thế hệ tối đa (Generations): {args.gen}")
    print(f"  * Độ dài nhiễm sắc thể (Chromosome Length): 4 gen/cá thể")
    print(f"  * LLM Reflexion Agent: {args.model} qua {args.base_url}")

    llm_client = OpenAICompatibleClient(args.model, args.base_url)
    t_size = min(3, args.pop)
    config = ProposedConfig(
        population_size=args.pop,
        generations=args.gen,
        tournament_size=t_size,
        chromosome_length=4,
        stagnation_patience=1,
        max_llm_calls=2,
        max_evaluations=args.pop * (args.gen + 1),
        seed=42
    )

    eval_counter = 0
    def wrapped_evaluator(cand_path: Path):
        nonlocal eval_counter
        eval_counter += 1
        res = score_source(cand_path, engines=engines_tuple)
        return res.get("fitness", 0.0), res

    runner = ProposedRunner(
        pool=pool,
        evaluator=wrapped_evaluator,
        generate=llm_client.generate,
        config=config
    )

    # --------------------------------------------------------------------------
    # BƯỚC 3: Vòng lặp tiến hóa từng thế hệ
    # --------------------------------------------------------------------------
    section(3, "BẮT ĐẦU VÒNG LẶP TIẾN HÓA & QUAN SÁT TỪNG CÁ THỂ")
    
    shutil.copyfile(src, out_dir / "original.c")
    source_text = src.read_text(encoding="utf-8", errors="replace")

    # THẾ HỆ 0 (Khởi tạo)
    sub_box(f"THẾ HỆ 0 (Khởi tạo Quần thể ban đầu - {args.pop} cá thể)")
    population = [runner._random_individual(origin="initial") for _ in range(config.population_size)]
    gen0_dir = out_dir / "candidates" / "generation-000"
    gen0_dir.mkdir(parents=True, exist_ok=True)

    for idx, ind in enumerate(population):
        cand_c = gen0_dir / f"candidate-{idx:03d}.c"
        runner._evaluate_individual(ind, src, cand_c)
        op_list = [g.operator for g in ind.genes if g.operator != "noop"]
        op_str = f"[{', '.join(op_list)}]" if op_list else "[noop/giữ nguyên]"
        
        f1, f2 = ind.objectives
        print(f"  [{CYAN}Cá thể 0-{idx:02d}{RESET}] Nguồn gốc: {ind.origin:8s} | Chuỗi gen: {YELLOW}{op_str:<32}{RESET}")
        print(f"      File sinh ra: {cand_c.name} ({cand_c.stat().st_size} bytes)")
        print(f"      Chấm điểm   : {format_score(ind.evaluation)}")
        print(f"      Mục tiêu    : f1 (Né detector) = {BOLD}{f1:.4f}{RESET} | f2 (Độ gọn Compactness) = {BOLD}{f2:.4f}{RESET}\n")

    # Đánh giá Pareto Front thế hệ 0
    fronts = fast_non_dominated_sort(population)
    assign_crowding_distance(fronts[0])
    hv0 = calculate_2d_hypervolume(fronts[0])
    runner.last_hypervolume = hv0
    print(f"  {BOLD}>> Tổng kết Thế hệ 0:{RESET} Hypervolume (HV) = {CYAN}{hv0:.4f}{RESET} | Số nghiệm không bị trội (Rank 1): {len(fronts[0])}/{len(population)}")

    # CÁC THẾ HỆ TIẾP THEO
    for gen in range(1, config.generations + 1):
        sub_box(f"THẾ HỆ {gen}: ĐIỀU PHỐI C2 + TẠO CON LAI (OFFSPRING)")

        # 1. C2 Coordinator Kiểm tra
        failures = [ind for ind in population if ind.evaluation and ind.evaluation.get("build") != "PASSED"]
        fail_rate = len(failures) / max(1, len(population))
        curr_hv = calculate_2d_hypervolume(fronts[0])
        hv_diff = curr_hv - runner.last_hypervolume

        print(f"  [C2 Monitor] Hypervolume hiện tại = {curr_hv:.4f} (ΔHV = {hv_diff:+.4f}) | Tỷ lệ cá thể lỗi = {fail_rate*100:.1f}%")

        if hv_diff < 0.005:
            runner.stagnation_counter += 1
            print(f"  {YELLOW}[C2 Alert] Phát hiện đình trệ (Stagnation Count = {runner.stagnation_counter}/{config.stagnation_patience})! Quần thể đang kẹt local optima.{RESET}")
        else:
            runner.stagnation_counter = 0
            runner.last_hypervolume = curr_hv

        c2_action = "STANDARD_EA"
        llm_candidates = []
        can_call_llm = (runner.llm_calls < config.max_llm_calls)

        if can_call_llm and runner.stagnation_counter >= config.stagnation_patience:
            c2_action = "TRIGGER_LLM_STAGNATION"
            print(f"  {MAGENTA}{BOLD}[C2 Action] KÍCH HOẠT LLM REFLEXION (PHẪU THUẬT TOP PARETO)! Gửi prompt...{RESET}")
            t_llm = time.time()
            llm_candidates = runner._call_c2_reflexion(source_text, "STAGNATION", fronts[0], failures, source_path=src)
            print(f"  {GREEN}[+] LLM phản hồi sau {time.time()-t_llm:.1f}s | Sinh {len(llm_candidates)} biến thể nâng cấp!{RESET}")
            for i, cand in enumerate(llm_candidates):
                print(f"      - Biến thể #{i+1}: Nguồn {cand.origin} | Suy ngẫm: {cand.thought[:60]}...")
        elif can_call_llm and fail_rate >= config.failure_rate_threshold:
            c2_action = "TRIGGER_LLM_FAILURE"
            print(f"  {MAGENTA}{BOLD}[C2 Action] KÍCH HOẠT LLM REFLEXION DO TỶ LỆ LỖI CAO ({fail_rate*100:.1f}%)!{RESET}")
            t_llm = time.time()
            llm_candidates = runner._call_c2_reflexion(source_text, "FAILURE", fronts[0], failures, source_path=src)
            print(f"  {GREEN}[+] LLM phản hồi sau {time.time()-t_llm:.1f}s | Sinh {len(llm_candidates)} biến thể nâng cấp!{RESET}")
        else:
            print(f"  {GREEN}[C2 Action] Tiếp tục giải thuật di truyền tiêu chuẩn (STANDARD_EA - Tốn 0 Token).{RESET}")

        # 2. Sinh tập cá thể con (Offspring Q_t)
        offspring = []
        if llm_candidates:
            offspring.extend(llm_candidates)

        while len(offspring) < config.population_size:
            p1 = runner._tournament(population)
            p2 = runner._tournament(population)
            c1, c2 = runner._crossover(p1, p2)
            for child in (runner._mutate(c1), runner._mutate(c2)):
                child.origin = "ea"
                offspring.append(child)
                if len(offspring) == config.population_size:
                    break

        # 3. Đánh giá tập cá thể con
        gen_dir = out_dir / "candidates" / f"generation-{gen:03d}"
        gen_dir.mkdir(parents=True, exist_ok=True)
        print(f"\n  * Đánh giá {len(offspring)} cá thể con mới sinh:")
        for idx, ind in enumerate(offspring):
            cand_c = gen_dir / f"candidate-{idx:03d}.c"
            runner._evaluate_individual(ind, src, cand_c)
            op_list = [g.operator for g in ind.genes if g.operator != "noop"]
            op_str = f"[{', '.join(op_list)}]" if op_list else "[Custom/LLM Rewrite]"
            f1, f2 = ind.objectives
            print(f"    [{CYAN}Con {gen}-{idx:02d}{RESET}] Nguồn: {ind.origin:15s} | Gen: {YELLOW}{op_str:<30}{RESET}")
            print(f"        Chấm điểm: {format_score(ind.evaluation)}")
            print(f"        Mục tiêu : f1 = {BOLD}{f1:.4f}{RESET} | f2 = {BOLD}{f2:.4f}{RESET}")

        # 4. Chọn lọc tự nhiên NSGA-II: Ghép P_t + Q_t (2N) -> Lọc N cá thể
        from pipeline.proposed.algorithm import environmental_selection
        combined = population + offspring
        print(f"\n  * Chọn lọc môi trường (Environmental Selection): Ghép {len(population)} cha mẹ + {len(offspring)} con ({len(combined)} cá thể) -> Lọc {config.population_size} cá thể sống sót.")
        population = environmental_selection(combined, config.population_size)
        fronts = fast_non_dominated_sort(population)
        assign_crowding_distance(fronts[0])
        best_in_gen = max(population, key=lambda item: item.fitness)
        print(f"  {BOLD}>> Kết thúc Thế hệ {gen}:{RESET} Cá thể tốt nhất gen có Fitness = {GREEN}{best_in_gen.fitness:.4f}{RESET} (Nguồn: {best_in_gen.origin})")

    # --------------------------------------------------------------------------
    # BƯỚC 4: Tổng kết & Xuất tệp biến thể tối ưu (best.c)
    # --------------------------------------------------------------------------
    section(4, "KẾT QUẢ TỐI ƯU HÓA CUỐI CÙNG & TỆP BIẾN THỂ (best.c)")
    best_overall = max(population, key=lambda ind: ind.fitness)
    best_c_path = out_dir / "best.c"
    if best_overall.source and Path(best_overall.source).is_file():
        shutil.copyfile(best_overall.source, best_c_path)
    else:
        shutil.copyfile(src, best_c_path)

    # Chấm điểm độc lập lại best.c
    final_eval = score_source(best_c_path, engines=engines_tuple)
    f_final = final_eval.get("fitness", 0.0)
    e_final = final_eval.get("detectors", {}).get("ember", {}).get("score", 1.0)
    d_fit = f_final - orig_fitness
    d_emb = e_final - orig_ember

    print(f"  * Tệp biến thể tốt nhất : {best_c_path}")
    print(f"  * Nguồn gốc nghiệm (Origin): {BOLD}{CYAN}{best_overall.origin}{RESET}")
    print(f"  * Điểm số kiểm chứng lại: {format_score(final_eval)}\n")

    print(f"  {BOLD}BẢNG SO SÁNH TRƯỚC VÀ SAU KHI QUA PROPOSED PIPELINE:{RESET}")
    print(f"  ┌─────────────────────┬──────────────┬──────────────┬────────────────┐")
    print(f"  │ Chỉ số              │ Ban đầu      │ Biến thể mới │ Độ dịch chuyển │")
    print(f"  ├─────────────────────┼──────────────┼──────────────┼────────────────┤")
    fit_color = GREEN if d_fit > 0 else (RED if d_fit < 0 else GRAY)
    emb_color = GREEN if d_emb < 0 else (RED if d_emb > 0 else GRAY)
    print(f"  │ Overall Fitness     │ {orig_fitness:12.4f} │ {f_final:12.4f} │ {fit_color}{d_fit:+14.4f}{RESET} │")
    print(f"  │ Điểm bất thường EMBER│ {orig_ember:12.4f} │ {e_final:12.4f} │ {emb_color}{d_emb:+14.4f}{RESET} │")
    orig_sz = src.stat().st_size
    new_sz = best_c_path.stat().st_size
    print(f"  │ Kích thước file (B) │ {orig_sz:12d} │ {new_sz:12d} │ {new_sz/orig_sz:13.2f}x │")
    print(f"  └─────────────────────┴──────────────┴──────────────┴────────────────┘")

    banner(f"HOÀN THÀNH KIỂM CHỨNG! TẤT CẢ FILE LƯU TẠI: {out_dir}/")

if __name__ == "__main__":
    main()
