# Bandit (UCB arm-selection trên operator pool) — kết quả từng mẫu (5-engine)

- Nguồn dữ liệu: `baseline_results/baselines_5engine/summary.json`
- Tiến độ: **35/35 mẫu** (hoàn tất) | AVG fitness: **0.6099** | Build PASSED: **33/35**
- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).
- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.

| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |
|---|---|---|---|---|---|---|---|---|
| g1_01_local_thread | g1_process_injection | 0.5102 | PASSED | 0.910 | 4.900 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_02_remote_thread | g1_process_injection | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g1_03_early_bird_apc | g1_process_injection | 0.4311 | PASSED | 0.925 | 7.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_06_local_section | g1_process_injection | 0.6831 | PASSED | 0.856 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_13_fiber_injection | g1_process_injection | 0.5931 | PASSED | 0.863 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_01_thread_context_hijack | g2_execution_hijacking | 0.6889 | PASSED | 0.789 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_04_veh_hijack | g2_execution_hijacking | 0.6066 | PASSED | 0.814 | 3.100 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_06_inline_hook_detour | g2_execution_hijacking | 0.6151 | PASSED | 0.800 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_08_com_hijack | g2_execution_hijacking | 0.7567 | PASSED | 0.595 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_17_url_protocol | g2_execution_hijacking | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g3_01_peb_api_resolve | g3_api_hook_evasion | 0.7304 | PASSED | 0.670 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_02_hash_djb2 | g3_api_hook_evasion | 0.7711 | PASSED | 0.554 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_11_unhook_known_dlls | g3_api_hook_evasion | 0.5023 | PASSED | 0.822 | 6.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_14_custom_getprocaddress | g3_api_hook_evasion | 0.6892 | PASSED | 0.788 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_15_xor_api_strings | g3_api_hook_evasion | 0.6766 | PASSED | 0.824 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_01_peb_debugger | g4_anti_analysis | 0.6954 | PASSED | 0.770 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_02_peb_ntglobal | g4_anti_analysis | 0.6744 | PASSED | 0.830 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_06_rdtsc_timing | g4_anti_analysis | 0.6915 | PASSED | 0.781 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_07_sleep_accel | g4_anti_analysis | 0.6837 | PASSED | 0.804 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_14_cpuid_hypervisor | g4_anti_analysis | 0.6949 | PASSED | 0.772 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_01_proc_enum_th32 | g5_recon_scraping | 0.6088 | PASSED | 0.918 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_02_proc_enum_psapi | g5_recon_scraping | 0.6735 | PASSED | 0.833 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_04_sysinfo_recon | g5_recon_scraping | 0.6562 | PASSED | 0.782 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_05_netadapter_discovery | g5_recon_scraping | 0.6267 | PASSED | 0.767 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_07_registry_os_query | g5_recon_scraping | 0.7493 | PASSED | 0.616 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_01_http_get_wininet | g6_c2_network | 0.5560 | PASSED | 0.969 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_02_http_post_wininet | g6_c2_network | 0.5638 | PASSED | 0.946 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_03_http_winhttp | g6_c2_network | 0.6596 | PASSED | 0.723 | 2.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_04_tcp_winsock | g6_c2_network | 0.5842 | PASSED | 0.888 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_12_udp_winsock | g6_c2_network | 0.6105 | PASSED | 0.813 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_01_file_crud | g7_benign_controls | 0.7009 | PASSED | 0.805 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_02_matrix_bench | g7_benign_controls | 0.7111 | PASSED | 0.775 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_03_threaded_pool | g7_benign_controls | 0.6552 | PASSED | 0.885 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_04_sha256_hash | g7_benign_controls | 0.6169 | PASSED | 0.795 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_05_memory_monitor | g7_benign_controls | 0.6799 | PASSED | 0.814 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |

## Mẫu không PASSED

- `g1_02_remote_thread` — build=UNDETERMINED, fitness=0.0000
- `g2_17_url_protocol` — build=UNDETERMINED, fitness=0.0000
