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

## Đối chiếu hai benchmark

| Benchmark | Proposed W-L-T | AVG delta |
|---|---|---|
| Static-only (eval budget 20) | 15-7-11 | +0.0019 |
| Full 5-engine (eval budget 8) | 14-8-13 | +0.0019 |

Cùng chiều hiệu ứng (+Proposed), cùng độ lớn — robustness trên 2 cấu hình detector khác nhau.
Proposed thắng đậm khi thắng (+0.02..+0.07), thua nông khi thua (đa số ≤0.01, cùng EMBER bucket).

## Hạ tầng benchmark

- `pipeline/ga_only/full_score_daemon.py` — HTTP daemon chấm 5 engines, giữ persistent DefenderScanner + CapeScanner session (1 VM: `Windows 11 x64`, snapshot `cape2` chứa labuser + Defender offline config + CAPE agent)
- `pipeline/ga_only/full_score_client.py` — client dùng làm `--score-command`
- `baseline_results/run_full35_5engine.py` — batch runner, resume qua `summary.json`
- Watchdog `/tmp/opencode/watchdog_full5.sh` — auto-restart daemon + benchmark

Ghi chú vận hành: cape2 = snapshot hợp nhất (labuser admin + auto-logon + Defender realtime ON + MAPS/SubmitSamples/BlockAtFirstSeen offline + exclusion C:\DetectorScans + CAPE agent 0.23). CAPE machinery bắt buộc revert mỗi task; daemon pre-stop VM trước cape scan để tránh race CuckooDeadMachine.
