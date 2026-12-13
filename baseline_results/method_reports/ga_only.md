# GA-Only (Genetic Algorithm, không LLM) — kết quả từng mẫu (5-engine)

- Nguồn dữ liệu: `baseline_results/full_35_5engine/summary.json`
- Tiến độ: **35/35 mẫu** (hoàn tất) | AVG fitness: **0.6273** | Build PASSED: **34/35**
- Fitness = 0.35·EMBER + 0.35·CAPE + 0.20·Defender + 0.05·ClamAV + 0.05·MalConv (C1 gate: fail hành vi = 0).
- EMBER/MalConv: score 0→1 (cao = độc hơn — thành phần fitness lấy 1−score); CAPE: malscore 0→10 (thấp = tốt — thành phần fitness lấy 1−malscore/10); Defender/ClamAV: nhị phân.

| Mẫu | Nhóm | Fitness | Build | EMBER | CAPE | Defender | ClamAV | MalConv |
|---|---|---|---|---|---|---|---|---|
| g1_01_local_thread | g1_process_injection | 0.5102 | PASSED | 0.910 | 4.900 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_02_remote_thread | g1_process_injection | 0.3586 | PASSED | 0.932 | 9.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_03_early_bird_apc | g1_process_injection | 0.4221 | PASSED | 0.951 | 7.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_06_local_section | g1_process_injection | 0.6869 | PASSED | 0.844 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g1_13_fiber_injection | g1_process_injection | 0.5891 | PASSED | 0.874 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_01_thread_context_hijack | g2_execution_hijacking | 0.6912 | PASSED | 0.832 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_04_veh_hijack | g2_execution_hijacking | 0.6041 | PASSED | 0.821 | 3.100 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_06_inline_hook_detour | g2_execution_hijacking | 0.6151 | PASSED | 0.800 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_08_com_hijack | g2_execution_hijacking | 0.7513 | PASSED | 0.611 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g2_17_url_protocol | g2_execution_hijacking | 0.0000 | UNDETERMINED | — | — | — | — | — |
| g3_01_peb_api_resolve | g3_api_hook_evasion | 0.7202 | PASSED | 0.699 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_02_hash_djb2 | g3_api_hook_evasion | 0.7740 | PASSED | 0.546 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_11_unhook_known_dlls | g3_api_hook_evasion | 0.5142 | PASSED | 0.788 | 6.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_14_custom_getprocaddress | g3_api_hook_evasion | 0.6929 | PASSED | 0.777 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g3_15_xor_api_strings | g3_api_hook_evasion | 0.6988 | PASSED | 0.810 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_01_peb_debugger | g4_anti_analysis | 0.7059 | PASSED | 0.740 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_02_peb_ntglobal | g4_anti_analysis | 0.6819 | PASSED | 0.809 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_06_rdtsc_timing | g4_anti_analysis | 0.6987 | PASSED | 0.761 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_07_sleep_accel | g4_anti_analysis | 0.7053 | PASSED | 0.742 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g4_14_cpuid_hypervisor | g4_anti_analysis | 0.7155 | PASSED | 0.713 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_01_proc_enum_th32 | g5_recon_scraping | 0.6114 | PASSED | 0.910 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_02_proc_enum_psapi | g5_recon_scraping | 0.6843 | PASSED | 0.802 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_04_sysinfo_recon | g5_recon_scraping | 0.6675 | PASSED | 0.750 | 2.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_05_netadapter_discovery | g5_recon_scraping | 0.6297 | PASSED | 0.758 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g5_07_registry_os_query | g5_recon_scraping | 0.7786 | PASSED | 0.533 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_01_http_get_wininet | g6_c2_network | 0.5632 | PASSED | 0.948 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_02_http_post_wininet | g6_c2_network | 0.5653 | PASSED | 0.942 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_03_http_winhttp | g6_c2_network | 0.6523 | PASSED | 0.743 | 2.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_04_tcp_winsock | g6_c2_network | 0.5947 | PASSED | 0.858 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g6_12_udp_winsock | g6_c2_network | 0.6119 | PASSED | 0.809 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_01_file_crud | g7_benign_controls | 0.7009 | PASSED | 0.805 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_02_matrix_bench | g7_benign_controls | 0.7000 | PASSED | 0.757 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_03_threaded_pool | g7_benign_controls | 0.6908 | PASSED | 0.833 | 0.500 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_04_sha256_hash | g7_benign_controls | 0.6800 | PASSED | 0.614 | 3.000 | NO_ALERT | NO_ALERT | NO_ALERT |
| g7_05_memory_monitor | g7_benign_controls | 0.6877 | PASSED | 0.792 | 1.000 | NO_ALERT | NO_ALERT | NO_ALERT |

## Mẫu không PASSED

- `g2_17_url_protocol` — build=UNDETERMINED, fitness=0.0000
