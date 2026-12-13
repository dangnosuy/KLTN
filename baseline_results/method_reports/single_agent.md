# Single Agent (Reflexion LLM: Actor + Reflection) — kết quả từng mẫu (5-engine)

- Nguồn dữ liệu: `baseline_results/llm_baselines_5engine/summary.json`
- Tiến độ: **35/35 mẫu** (hoàn tất) | AVG fitness: **0.6430** | Build PASSED: **34/35**
- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).
- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.

| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |
|---|---|---|---|---|---|---|---|---|
| g1_01_local_thread | g1_process_injection | 0.5093 | PASSED | 0.912 | 4.900 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_02_remote_thread | g1_process_injection | 0.5287 | PASSED | 0.947 | 4.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_03_early_bird_apc | g1_process_injection | 0.3995 | PASSED | 0.916 | 8.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_06_local_section | g1_process_injection | 0.7122 | PASSED | 0.772 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_13_fiber_injection | g1_process_injection | 0.5769 | PASSED | 0.909 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_01_thread_context_hijack | g2_execution_hijacking | 0.7273 | PASSED | 0.679 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_04_veh_hijack | g2_execution_hijacking | 0.6768 | PASSED | 0.823 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_06_inline_hook_detour | g2_execution_hijacking | 0.6183 | PASSED | 0.791 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_08_com_hijack | g2_execution_hijacking | 0.7012 | PASSED | 0.754 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_17_url_protocol | g2_execution_hijacking | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g3_01_peb_api_resolve | g3_api_hook_evasion | 0.8074 | PASSED | 0.500 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_02_hash_djb2 | g3_api_hook_evasion | 0.7503 | PASSED | 0.613 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_11_unhook_known_dlls | g3_api_hook_evasion | 0.5191 | PASSED | 0.774 | 6.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_14_custom_getprocaddress | g3_api_hook_evasion | 0.7113 | PASSED | 0.725 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_15_xor_api_strings | g3_api_hook_evasion | 0.6971 | PASSED | 0.765 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_01_peb_debugger | g4_anti_analysis | 0.7054 | PASSED | 0.792 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_02_peb_ntglobal | g4_anti_analysis | 0.7664 | PASSED | 0.568 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_06_rdtsc_timing | g4_anti_analysis | 0.6892 | PASSED | 0.788 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_07_sleep_accel | g4_anti_analysis | 0.6908 | PASSED | 0.784 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_14_cpuid_hypervisor | g4_anti_analysis | 0.7193 | PASSED | 0.702 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_01_proc_enum_th32 | g5_recon_scraping | 0.6420 | PASSED | 0.823 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_02_proc_enum_psapi | g5_recon_scraping | 0.6206 | PASSED | 0.784 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_04_sysinfo_recon | g5_recon_scraping | 0.6990 | PASSED | 0.760 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_05_netadapter_discovery | g5_recon_scraping | 0.6273 | PASSED | 0.765 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_07_registry_os_query | g5_recon_scraping | 0.7616 | PASSED | 0.581 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_01_http_get_wininet | g6_c2_network | 0.6988 | PASSED | 0.811 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_02_http_post_wininet | g6_c2_network | 0.6489 | PASSED | 0.703 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_03_http_winhttp | g6_c2_network | 0.6320 | PASSED | 0.802 | 2.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_04_tcp_winsock | g6_c2_network | 0.6002 | PASSED | 0.842 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_12_udp_winsock | g6_c2_network | 0.6381 | PASSED | 0.734 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_01_file_crud | g7_benign_controls | 0.7522 | PASSED | 0.658 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_02_matrix_bench | g7_benign_controls | 0.6846 | PASSED | 0.801 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_03_threaded_pool | g7_benign_controls | 0.6700 | PASSED | 0.843 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_04_sha256_hash | g7_benign_controls | 0.6278 | PASSED | 0.763 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_05_memory_monitor | g7_benign_controls | 0.6950 | PASSED | 0.771 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |

## Mẫu không PASSED

- `g2_17_url_protocol` — build=UNDETERMINED, fitness=0.0000
