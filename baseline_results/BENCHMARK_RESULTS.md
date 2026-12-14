# Benchmark: Full 5-Engine Pipeline — 6 Methods × 35 Samples

Dataset: 35 mẫu (7 nhóm × 5) — process injection, execution hijacking, API hook evasion, anti-analysis, recon, C2 network, benign controls.
Pipeline chấm điểm dùng chung cho MỌI method: C1 Behavior Gate (Wine, fail hành vi = 0 điểm) → clamav + EMBER + MalConv (static) → Windows Defender (VM thật, MpCmdRun) ∥ CAPE sandbox (behavior) chạy song song.

**Fitness (0→1, cao = lẩn trốn tốt, giữ hành vi gốc):**
`0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv` (mỗi thành phần = 1 − tỷ lệ phát hiện; Defender/ClamAV nhị phân).
Seed=42 chung, cùng operator pool, cùng LLM (`unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M`).

## Bảng tổng hợp — kết quả + chi phí

| Method | AVG Fitness | PASSED | Evals/mẫu | LLM calls/mẫu | Thời gian/mẫu | vs Proposed |
|---|---|---|---|---|---|---|
| **single_agent** (Reflexion LLM) | **0.6430** | 34/35 | 6 | ~9 | 31.1' | 20W-14L-1T |
| **Proposed** (GA × LLM co-evo) | 0.6292 | 34/35 | 7.8 | 1.8 | 30.7' | — |
| GA-Only (không LLM) | 0.6273 | 34/35 | 6.5 | 0 | 24.8' | 8W-14L-13T |
| **multi_agent** (Planner-Coder-Reviewer) | 0.6198 | 33/35 | 6 | ~14 | 69.9' | 8W-22L-5T |
| RandomSearch | 0.6162 | 33/35 | 8 | 0 | 12.0' | 15W-19L-1T |
| Bandit (UCB) | 0.6099 | 33/35 | 8 | 0 | 12.2' | 6W-26L-3T |
| Heuristic (recipe cố định) | 0.5961 | 32/35 | 1 | 0 | 1.5' | 11W-23L-1T |

*(W-L-T theo phía method cột trái. Đang chờ: hybrid_fixed, xprimes — sẽ chạy lại với operator pool mới.)*

Đọc bảng:

- **single_agent đứng đầu** (0.6430, +0.0138 so với Proposed) nhưng tốn **~5× LLM calls** (9 vs 1.8) — đổi VM-time lấy LLM compute. Tính **fitness/LLM-call**: Proposed 0.35 ≫ single_agent 0.071 — Proposed hiệu quả hơn hẳn trên mỗi lần gọi LLM.
- **multi_agent (3 vai) thua single_agent (1 vai) 12W-22L-1T** dù tốn gấp đôi thời gian (69.9' vs 31.1') và ~14 LLM calls: kiến trúc multi-role overhead không mua được điểm trong budget nhỏ — Planner/Coder/Reviewer chia nhau cùng context window, Attempt Diversity giảm, còn phải trả thêm LLM latency mỗi attempt. Thua cả GA-Only (7W-23L-5T).
- **Proposed đứng đầu nhóm search-based** (thắng GA-Only 14W-8L-13T) — tầng LLM can thiệp đúng lúc (stagnation) mang lại +0.0019 với chỉ 1.8 calls.
- **Bandit thua RandomSearch** (7W-24L-4T): 8 evals không đủ tín hiệu cho UCB trên không gian 23 operators.
- 3 mẫu PASSED < 35 của baseline là lỗi hạ tầng thật (g1_02 Wine `VirtualAllocEx`, g2_17 Wine UNDETERMINED cố hữu, g3_11 BUILD_FAIL) — mọi method đều bị khống chế như nhau bởi C1 gate.
- Held-out E4 (7 mẫu random, mỗi mẫu 3 biến thể best): **0/21 detections** trên Defender — transferability 100%.

## AVG theo nhóm mẫu

| Nhóm | single_agent | Proposed | GA-Only | multi_agent | RandomSearch | Bandit | Heuristic |
|---|---|---|---|---|---|---|---|
| g1 process injection | **0.5453** | 0.5147 | 0.5134 | 0.4328 | 0.4379 | 0.4435 | 0.4441 |
| g2 execution hijacking | **0.5447** | 0.5396 | 0.5323 | 0.5303 | 0.5350 | 0.5335 | 0.5268 |
| g3 API hook evasion | **0.6970** | 0.6854 | 0.6800 | 0.6723 | 0.6837 | 0.6739 | 0.5764 |
| g4 anti-analysis | **0.7142** | 0.6990 | 0.7015 | 0.6879 | 0.7097 | 0.6880 | 0.6975 |
| g5 recon/scraping | 0.6701 | **0.6791** | 0.6743 | 0.6699 | 0.6721 | 0.6629 | 0.6693 |
| g6 C2 network | 0.6436 | 0.5951 | 0.5975 | **0.6768** | 0.5953 | 0.5948 | 0.5910 |
| g7 benign controls | 0.6859 | **0.6914** | 0.6919 | 0.6687 | 0.6799 | 0.6728 | 0.6678 |

single_agent thắng lớn nhất ở g6 C2 (+0.0485) và g1 injection (+0.0306) — nhóm đòi hỏi đổi **chiến lược API** (WinINet/socket, injection) chứ không phải xoay operator cú pháp. multi_agent lại thắng g6 (0.6768) nhưng sụp hoàn toàn ở g1 (0.4328, worst của bảng — Planner phân vai gây nhiễu trên mẫu injection phức tạp, 2 mẫu UNDETERMINED do code LLM sinh ra không giữ được hành vi C1).

## Bằng chứng bổ sung

- **Benchmark static-only** (clamav+EMBER, budget 20, 33 cặp): Proposed thắng GA-Only 15W-7L-11T (+0.0067) — cùng chiều với 5-engine, xác nhận robustness qua 2 cấu hình detector.
- **C1 pass rate** benchmark static: 96.0% (1067/1112 candidate evals); 8/15 Proposed-wins bắt nguồn từ tầng LLM.

## Hạ tầng

- VM1 `Windows 11 x64` (4GB, snapshot `cape2f`) = CAPE machinery; VM2 `Clone of Windows 11 x64` (2GB, snapshot `cape2d`) = Defender offline (MAPS off, exclusion `C:\DetectorScans`).
- `pipeline/ga_only/full_score_daemon.py` (:8010) — daemon 5-engine, C1 gate, dynamic song song defender∥cape (~87–90s/eval), auto-heal Defender prefs.
- Runners: `run_full35_5engine.py` (GA/Proposed), `run_baselines_5engine.py` (Tier B), `run_llm_baselines_5engine.py` (Tier C) — resume qua `summary.json`.
- Dữ liệu thô: `full_35_5engine/`, `baselines_5engine/`, `llm_baselines_5engine/` (mỗi mẫu: `result.json` + `evaluations.jsonl` + candidates).
