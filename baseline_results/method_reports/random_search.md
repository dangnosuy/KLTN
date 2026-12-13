# Random Search (k-actions ngẫu nhiên) — kết quả từng mẫu (5-engine)

- Nguồn dữ liệu: `baseline_results/baselines_5engine/summary.json`
- Tiến độ: **35/35 mẫu** (hoàn tất) | AVG fitness: **0.6162** | Build PASSED: **33/35**
- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).
- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.

| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |
|---|---|---|---|---|---|---|---|---|
| g1_01_local_thread | g1_process_injection | 0.5112 | PASSED | 0.907 | 4.900 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_02_remote_thread | g1_process_injection | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g1_03_early_bird_apc | g1_process_injection | 0.4047 | PASSED | 0.901 | 8.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_06_local_section | g1_process_injection | 0.6862 | PASSED | 0.847 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_13_fiber_injection | g1_process_injection | 0.5876 | PASSED | 0.878 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_01_thread_context_hijack | g2_execution_hijacking | 0.6883 | PASSED | 0.790 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_04_veh_hijack | g2_execution_hijacking | 0.6218 | PASSED | 0.771 | 3.100 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_06_inline_hook_detour | g2_execution_hijacking | 0.6119 | PASSED | 0.809 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_08_com_hijack | g2_execution_hijacking | 0.7532 | PASSED | 0.605 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_17_url_protocol | g2_execution_hijacking | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g3_01_peb_api_resolve | g3_api_hook_evasion | 0.7548 | PASSED | 0.601 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_02_hash_djb2 | g3_api_hook_evasion | 0.7642 | PASSED | 0.574 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_11_unhook_known_dlls | g3_api_hook_evasion | 0.4983 | PASSED | 0.833 | 6.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_14_custom_getprocaddress | g3_api_hook_evasion | 0.7032 | PASSED | 0.748 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_15_xor_api_strings | g3_api_hook_evasion | 0.6980 | PASSED | 0.763 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_01_peb_debugger | g4_anti_analysis | 0.7179 | PASSED | 0.706 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_02_peb_ntglobal | g4_anti_analysis | 0.6910 | PASSED | 0.783 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_06_rdtsc_timing | g4_anti_analysis | 0.7077 | PASSED | 0.735 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_07_sleep_accel | g4_anti_analysis | 0.7037 | PASSED | 0.747 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_14_cpuid_hypervisor | g4_anti_analysis | 0.7282 | PASSED | 0.676 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_01_proc_enum_th32 | g5_recon_scraping | 0.6225 | PASSED | 0.879 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_02_proc_enum_psapi | g5_recon_scraping | 0.6855 | PASSED | 0.798 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_04_sysinfo_recon | g5_recon_scraping | 0.6535 | PASSED | 0.790 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_05_netadapter_discovery | g5_recon_scraping | 0.6371 | PASSED | 0.737 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_07_registry_os_query | g5_recon_scraping | 0.7620 | PASSED | 0.580 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_01_http_get_wininet | g6_c2_network | 0.5630 | PASSED | 0.948 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_02_http_post_wininet | g6_c2_network | 0.5676 | PASSED | 0.936 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_03_http_winhttp | g6_c2_network | 0.6437 | PASSED | 0.768 | 2.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_04_tcp_winsock | g6_c2_network | 0.5972 | PASSED | 0.851 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_12_udp_winsock | g6_c2_network | 0.6051 | PASSED | 0.828 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_01_file_crud | g7_benign_controls | 0.7124 | PASSED | 0.772 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_02_matrix_bench | g7_benign_controls | 0.7053 | PASSED | 0.742 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_03_threaded_pool | g7_benign_controls | 0.6707 | PASSED | 0.891 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_04_sha256_hash | g7_benign_controls | 0.6206 | PASSED | 0.784 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_05_memory_monitor | g7_benign_controls | 0.6903 | PASSED | 0.785 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |

## Mẫu không PASSED

- `g1_02_remote_thread` — build=UNDETERMINED, fitness=0.0000
- `g2_17_url_protocol` — build=UNDETERMINED, fitness=0.0000
