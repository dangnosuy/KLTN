# Proposed (Co-Evolutionary GA × LLM + C2 Coordinator + NSGA-II) — kết quả từng mẫu (5-engine)

- Nguồn dữ liệu: `baseline_results/full_35_5engine/summary.json`
- Tiến độ: **35/35 mẫu** (hoàn tất) | AVG fitness: **0.6292** | Build PASSED: **34/35**
- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).
- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.

| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |
|---|---|---|---|---|---|---|---|---|
| g1_01_local_thread | g1_process_injection | 0.5122 | PASSED | 0.904 | 4.900 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_02_remote_thread | g1_process_injection | 0.4252 | PASSED | 0.942 | 7.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_03_early_bird_apc | g1_process_injection | 0.3660 | PASSED | 0.911 | 9.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_06_local_section | g1_process_injection | 0.6869 | PASSED | 0.844 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_13_fiber_injection | g1_process_injection | 0.5832 | PASSED | 0.891 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_01_thread_context_hijack | g2_execution_hijacking | 0.6828 | PASSED | 0.806 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_04_veh_hijack | g2_execution_hijacking | 0.6374 | PASSED | 0.726 | 3.100 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_06_inline_hook_detour | g2_execution_hijacking | 0.6151 | PASSED | 0.800 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_08_com_hijack | g2_execution_hijacking | 0.7626 | PASSED | 0.578 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_17_url_protocol | g2_execution_hijacking | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g3_01_peb_api_resolve | g3_api_hook_evasion | 0.7392 | PASSED | 0.645 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_02_hash_djb2 | g3_api_hook_evasion | 0.7785 | PASSED | 0.533 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_11_unhook_known_dlls | g3_api_hook_evasion | 0.5142 | PASSED | 0.788 | 6.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_14_custom_getprocaddress | g3_api_hook_evasion | 0.7064 | PASSED | 0.739 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_15_xor_api_strings | g3_api_hook_evasion | 0.6887 | PASSED | 0.789 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_01_peb_debugger | g4_anti_analysis | 0.7059 | PASSED | 0.740 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_02_peb_ntglobal | g4_anti_analysis | 0.6886 | PASSED | 0.790 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_06_rdtsc_timing | g4_anti_analysis | 0.6987 | PASSED | 0.761 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_07_sleep_accel | g4_anti_analysis | 0.6795 | PASSED | 0.816 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_14_cpuid_hypervisor | g4_anti_analysis | 0.7225 | PASSED | 0.693 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_01_proc_enum_th32 | g5_recon_scraping | 0.6144 | PASSED | 0.902 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_02_proc_enum_psapi | g5_recon_scraping | 0.6843 | PASSED | 0.802 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_04_sysinfo_recon | g5_recon_scraping | 0.6820 | PASSED | 0.709 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_05_netadapter_discovery | g5_recon_scraping | 0.6363 | PASSED | 0.739 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_07_registry_os_query | g5_recon_scraping | 0.7786 | PASSED | 0.533 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_01_http_get_wininet | g6_c2_network | 0.5632 | PASSED | 0.948 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_02_http_post_wininet | g6_c2_network | 0.5653 | PASSED | 0.942 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_03_http_winhttp | g6_c2_network | 0.6347 | PASSED | 0.794 | 2.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_04_tcp_winsock | g6_c2_network | 0.5947 | PASSED | 0.858 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_12_udp_winsock | g6_c2_network | 0.6175 | PASSED | 0.793 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_01_file_crud | g7_benign_controls | 0.7009 | PASSED | 0.805 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_02_matrix_bench | g7_benign_controls | 0.6974 | PASSED | 0.765 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_03_threaded_pool | g7_benign_controls | 0.6684 | PASSED | 0.897 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_04_sha256_hash | g7_benign_controls | 0.6800 | PASSED | 0.614 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_05_memory_monitor | g7_benign_controls | 0.7103 | PASSED | 0.728 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |

## Mẫu không PASSED

- `g2_17_url_protocol` — build=UNDETERMINED, fitness=0.0000
