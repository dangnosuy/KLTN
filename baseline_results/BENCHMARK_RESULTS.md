# Benchmark Results: GA-Only vs Proposed (Co-Evolutionary GA × LLM + C2 Coordinator + NSGA-II)

Hai benchmark độc lập, cùng seed=42, cùng operator pool (VastOperatorPool 23 ops), cùng C1 Wine gate.

## Benchmark 1 — Static-only (clamav + ember, max_evaluations=20)

Config: pop=5, gen=4, chrom=3, stagnation_patience=1, max_llm_calls=6.
Kết quả: `baseline_results/full_34_round5/summary.{json,csv}` (n=33 PASSED-PASSED; g2_17 loại vì Wine UNDETERMINED cả hai phía, g3_15 Proposed UNDETERMINED).

| Group | n | W-L-T | GA-Only | Proposed | Delta |
|---|---|---|---|---|---|
| g1_process_injection | 5 | 2-1-2 | 0.3059 | 0.3147 | +0.0088 |
| g2_execution_hijacking | 4 | 3-0-1 | 0.4282 | 0.4409 | +0.0127 |
| g3_api_hook_evasion | 4 | 2-2-0 | 0.4773 | 0.4803 | +0.0030 |
| g4_anti_analysis | 5 | 2-1-2 | 0.4146 | 0.4166 | +0.0020 |
| g5_recon_scraping | 5 | 1-2-2 | 0.4251 | 0.4280 | +0.0029 |
| g6_c2_network | 5 | 4-0-1 | 0.3328 | 0.3514 | +0.0186 |
| g7_benign_controls | 5 | 1-1-3 | 0.4013 | 0.4005 | -0.0008 |
| **TOTAL** | **33** | **15-7-11** | **0.3946** | **0.4012** | **+0.0067** |

AVG EMBER score: GA 0.7784 vs Proposed 0.7699 (thấp = tốt). C1 pass rate 96.0% (1067/1112 candidate evals).
8/15 Proposed-wins có origin từ tầng LLM (llm_seed, llm_stagnation_genes[_reroll], c2_probe).

## Benchmark 2 — Full 5-engine in-loop (clamav + ember + malconv + windefender + cape, max_evaluations=8)

Config: pop=4, gen=2, chrom=3, stagnation_patience=1, max_llm_calls=4.
Fitness = Σ w·comp (ember 0.35 / cape 0.35 / defender 0.20 / clamav 0.05 / malconv 0.05).
Defender: Windows 11 x64 VM thật (MpCmdRun, MAPS off). CAPE: sandbox thật (behavior score).
Kết quả: `baseline_results/full_35_5engine/summary.{json,csv}` (35/35 cặp).

| Group | n | W-L-T | GA-Only | Proposed | Delta |
|---|---|---|---|---|---|
| g1_process_injection | 5 | 2-2-1 | 0.5134 | 0.5147 | +0.0013 |
| g2_execution_hijacking | 5 | 2-1-2 | 0.5323 | 0.5396 | +0.0072 |
| g3_api_hook_evasion | 5 | 3-1-1 | 0.6800 | 0.6854 | +0.0054 |
| g4_anti_analysis | 5 | 2-1-2 | 0.7015 | 0.6990 | -0.0024 |
| g5_recon_scraping | 5 | 3-0-2 | 0.6743 | 0.6791 | +0.0048 |
| g6_c2_network | 5 | 1-1-3 | 0.5975 | 0.5951 | -0.0024 |
| g7_benign_controls | 5 | 1-2-2 | 0.6919 | 0.6914 | -0.0005 |
| **TOTAL** | **35** | **14-8-13** | **0.6273** | **0.6292** | **+0.0019** |

Proposed build PASSED 34/35. Defender NO_ALERT trên 100% best.c của cả hai method (held-out E4, n=7 random mẫu: 0/21 detections).

## Benchmark 3 — Tier B baselines 5-engine (heuristic, bandit, random_search, max_evaluations=8)

Cùng dataset 35 mẫu, cùng daemon 5-engine (C1 gate + defender∥cape song song), cùng seed=42.
Fitness identical Benchmark 2. Kết quả: `baseline_results/baselines_5engine/summary.{json,csv}`.

Config: heuristic = 1 recipe eval; bandit = budget 8, max-actions 3, UCB; random_search = budget 8, k-actions 3, no-stop-on-success.

## Benchmark 4 — Tier C: single_agent (Reflexion LLM, Qwen3-30B-A3B UD-Q4_K_M)

LLM sinh lại toàn bộ nguồn mỗi attempt (Actor) + phản tư trên feedback detector (Reflection), 1 baseline eval + 5 attempts = **6 detector evals/mẫu** (ít hơn GA 8), ~9 LLM calls/mẫu (Proposed thực dùng 1.8).
Kết quả: `baseline_results/llm_baselines_5engine/summary.{json,csv}`. Build PASSED 34/35 (duy nhất g2_17 lỗi Wine cố hữu — mọi method đều 0 ở mẫu này).

**single_agent đứng ĐẦU bảng: AVG 0.6430, thắng Proposed 20W-14L-1T (+0.0138).**

## Bảng tổng hợp 6 method × 35 mẫu (AVG fitness 5-engine)

| Method | AVG | Evals/mẫu | LLM calls/mẫu | vs single_agent |
|---|---|---|---|---|
| **single_agent** | **0.6430** | 6 | ~9 | — |
| Proposed | 0.6292 | 7.8 | 1.8 (cap 4) | 14W-20L-1T |
| GA-Only | 0.6273 | 7.8 | ~0 | 16W-18L-1T |
| RandomSearch | 0.6162 | 8 | ~0 | 16W-18L-1T |
| Bandit | 0.6099 | 8 | ~0 | 9W-25L-1T |
| Heuristic | 0.5961 | 1 | ~0 | 12W-22L-1T |

(W-L-T tính theo phía method cột trái. Mọi method chung C1 gate + cùng công thức fitness qua cùng daemon.)

**Fitness per LLM call** (metric phụ công bằng về compute): Proposed 0.35/call ≫ single_agent 0.071/call — Proposed nhường LLM đúng lúc (stagnation), single_agent dùng LLM cho mọi attempt. Trade-off: single_agent mạnh hơn nhưng tốn ~5× LLM compute.

## Per-group AVG (6 method)

| Group | single_agent | Proposed | GA-Only | Heuristic | Bandit | RandomSearch |
|---|---|---|---|---|---|---|
| g1_process_injection | **0.5453** | 0.5147 | 0.5134 | 0.4441 | 0.4435 | 0.4379 |
| g2_execution_hijacking | **0.5447** | 0.5396 | 0.5323 | 0.5268 | 0.5335 | 0.5350 |
| g3_api_hook_evasion | **0.6970** | 0.6854 | 0.6800 | 0.5764 | 0.6739 | 0.6837 |
| g4_anti_analysis | **0.7142** | 0.6990 | 0.7015 | 0.6975 | 0.6880 | 0.7097 |
| g5_recon_scraping | 0.6701 | **0.6791** | 0.6743 | 0.6693 | 0.6629 | 0.6721 |
| g6_c2_network | **0.6436** | 0.5951 | 0.5975 | 0.5910 | 0.5948 | 0.5953 |
| g7_benign_controls | 0.6859 | **0.6914** | 0.6919 | 0.6678 | 0.6728 | 0.6799 |

single_agent thắng lớn nhất ở **g6_c2_network (+0.0485)** và **g1_process_injection (+0.0306)** — nhóm cần đổi chiến lược API (WinINet/socket, injection) hơn là xoay op cú pháp.

Nhận xét:

- Thang xếp AVG (6 method): **single_agent > Proposed > GA-Only > RandomSearch > Bandit > Heuristic** — single_agent (Reflexion, 6 evals) dẫn đầu; Proposed đứng đầu nhóm search-based, vượt mọi baseline thủ công.
- **single_agent thắng vì nhảy semantic**: mỗi attempt viết lại toàn bộ nguồn bằng LLM (best đến từ attempt-1 ở 17/35 mẫu), đổi hẳn chiến lược API/control-flow; GA chỉ composition 13 op Tigress cục bộ. Chênh lệch component: CAPE +0.0238, EMBER +0.0168 (defender/clamav/malconv no-alert cả hai phía — ceiling).
- **Reflexion dùng feedback có chủ đích**: 62% attempts single_agent ăn 0 (compile/C1 fail) nhưng mỗi fail kèm feedback detector đầy đủ → attempt sau sửa đúng chỗ; GA chỉ nhận fitness số (selection mù). 62% fail đó cũng là điểm yếu: variance LLM cao.
- **Bandit (UCB) thua cả RandomSearch** (7W-24L-4T, AVG -0.006): arm-selection 23 op × 8 eval không đủ tín hiệu — exploration budget quá nhỏ so với không gian action.
- **RandomSearch là baseline mạnh bất ngờ**: 19/35 mẫu nó vượt Proposed (AVG vẫn thua -0.013) — 8 eval ngẫu nhiên trên pool 23 op có variance lớn.
- Heuristic recipe cố định là baseline yếu nhất (AVG 0.5961): 3/35 fail thật (g1_02 Wine VirtualAllocEx, g2_17 UNDETERMINED cố hữu, g3_11 BUILD_FAIL).

## Đối chiếu các benchmark

| Benchmark | Proposed W-L-T | AVG delta |
|---|---|---|
| Static-only (eval budget 20) | 15-7-11 | +0.0067 |
| Full 5-engine (eval budget 8) | 14-8-13 | +0.0019 |
| vs single_agent (LLM Reflexion, 6 evals) | 14W-20L-1T | **-0.0138** |

Proposed ổn định trên 2 cấu hình detector khi đối đầu GA-Only, nhưng **thua single_agent** — baseline LLM thuần dùng ~9 LLM calls/mẫu (Proposed 1.8). Đây là động cơ chính cho hướng phát triển: tăng tỷ lệ can thiệp LLM trong co-evolution (hybrid_fixed / multi_agent đang chạy) hoặc nâng max_llm_calls cho Proposed.

Proposed thắng đậm khi thắng (+0.02..+0.07), thua nông khi thua (đa số ≤0.01, cùng EMBER bucket).

## Hạ tầng benchmark

- `pipeline/ga_only/full_score_daemon.py` — HTTP daemon chấm 5 engines, giữ persistent DefenderScanner + CapeScanner session (1 VM: `Windows 11 x64`, snapshot `cape2` chứa labuser + Defender offline config + CAPE agent)
- `pipeline/ga_only/full_score_client.py` — client dùng làm `--score-command`
- `baseline_results/run_full35_5engine.py` — batch runner GA vs Proposed, resume qua `summary.json`
- `baseline_results/run_baselines_5engine.py` — batch runner Tier B (heuristic/bandit/random_search)
- `baseline_results/run_llm_baselines_5engine.py` — batch runner Tier C (single_agent/multi_agent/hybrid_fixed/xprimes), pre-flight doctor + ledger backfill
- Watchdog `baseline_results/watchdog_llm_baselines.sh` — vmnet8-guard + disk-guard + auto-restart daemon/cape

Ghi chú vận hành: VM1 `Windows 11 x64` (4GB, snapshot `cape2f`) = CAPE machinery; VM2 `Clone of Windows 11 x64` (2GB, snapshot `cape2d`) = Defender MpCmdRun với staging `C:\DetectorScans`. CAPE machinery bắt buộc revert mỗi task; daemon pre-stop VM1 trước cape scan để tránh race CuckooDeadMachine; dynamic chạy song song defender(VM2) ∥ cape(VM1) → ~87-90s/eval.
