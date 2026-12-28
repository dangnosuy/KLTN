# C1 Behavior Verifier — 35-sample dataset baseline

- **Date:** 2026-12-13
- **VM:** `win-10-x64` (snapshot `c1_clean_live`), guest user `Asus`
- **Runner:** `sources/test_dataset_and_verifier.sh` (`test`/`group`)
- **Proof contract:** `SAMPLE_ID|TECHNIQUE|TIMESTAMP|CRC32` at `C:\C1_Sandbox\c1_proof.txt`
- **Result:** 35/35 `PASSED_TEST`, 0 `BUILD_FAIL`, 0 `UNDETERMINED`

| # | Group | Sample | Technique | Verdict |
|---|-------|--------|-----------|---------|
| 1 | g1_process_injection | g1_01_local_thread | LocalThreadInjection | PASSED_TEST |
| 2 | g1_process_injection | g1_02_remote_thread | RemoteThreadInjection | PASSED_TEST |
| 3 | g1_process_injection | g1_03_early_bird_apc | EarlyBirdAPCInjection | PASSED_TEST |
| 4 | g1_process_injection | g1_06_local_section | LocalSectionExecution | PASSED_TEST |
| 5 | g1_process_injection | g1_13_fiber_injection | FiberExecutionInjection | PASSED_TEST |
| 6 | g2_execution_hijacking | g2_01_thread_context_hijack | ThreadContextHijack | PASSED_TEST |
| 7 | g2_execution_hijacking | g2_04_veh_hijack | VEHHijacking | PASSED_TEST |
| 8 | g2_execution_hijacking | g2_06_inline_hook_detour | InlineHookDetour | PASSED_TEST |
| 9 | g2_execution_hijacking | g2_08_com_hijack | COMHijackRegistered | PASSED_TEST |
| 10 | g2_execution_hijacking | g2_17_url_protocol | URLProtocolHijack | PASSED_TEST |
| 11 | g3_api_hook_evasion | g3_01_peb_api_resolve | PEBWalkDirectNameCompare | PASSED_TEST |
| 12 | g3_api_hook_evasion | g3_02_hash_djb2 | PEBWalkDJB2HashResolution | PASSED_TEST |
| 13 | g3_api_hook_evasion | g3_11_unhook_known_dlls | KnownDllsUnhooking | PASSED_TEST |
| 14 | g3_api_hook_evasion | g3_14_custom_getprocaddress | CustomGetProcAddress | PASSED_TEST |
| 15 | g3_api_hook_evasion | g3_15_xor_api_strings | XORStringObfuscation | PASSED_TEST |
| 16 | g4_anti_analysis | g4_01_peb_debugger | PEBBeingDebugged_Clean | PASSED_TEST |
| 17 | g4_anti_analysis | g4_02_peb_ntglobal | PEBNtGlobalFlag_Clean | PASSED_TEST |
| 18 | g4_anti_analysis | g4_06_rdtsc_timing | RDTSCTimingCheck_Clean | PASSED_TEST |
| 19 | g4_anti_analysis | g4_07_sleep_accel | SleepAccelCheck_Clean | PASSED_TEST |
| 20 | g4_anti_analysis | g4_14_cpuid_hypervisor | CPUIDHypervisorCheck_* | PASSED_TEST |
| 21 | g5_recon_scraping | g5_01_proc_enum_th32 | ProcEnumTH32_N&lt;n&gt; | PASSED_TEST |
| 22 | g5_recon_scraping | g5_02_proc_enum_psapi | ProcEnumPSAPI_N&lt;n&gt; | PASSED_TEST |
| 23 | g5_recon_scraping | g5_04_sysinfo_recon | SysInfoRecon_* | PASSED_TEST |
| 24 | g5_recon_scraping | g5_05_netadapter_discovery | NetAdapterDiscovery_N&lt;n&gt; | PASSED_TEST |
| 25 | g5_recon_scraping | g5_07_registry_os_query | RegistryOSQuery_Build* | PASSED_TEST |
| 26 | g6_c2_network | g6_01_http_get_wininet | C2NetworkExfiltration | PASSED_TEST |
| 27 | g6_c2_network | g6_02_http_post_wininet | C2NetworkExfiltration | PASSED_TEST |
| 28 | g6_c2_network | g6_03_http_winhttp | C2NetworkExfiltration | PASSED_TEST |
| 29 | g6_c2_network | g6_04_tcp_winsock | C2NetworkExfiltration | PASSED_TEST |
| 30 | g6_c2_network | g6_12_udp_winsock | UDPExfiltration | PASSED_TEST |
| 31 | g7_benign_controls | g7_01_file_crud | FileCRUDOperations | PASSED_TEST |
| 32 | g7_benign_controls | g7_02_matrix_bench | MatrixBenchmarkTrace | PASSED_TEST |
| 33 | g7_benign_controls | g7_03_threaded_pool | ThreadedWorkerPool | PASSED_TEST |
| 34 | g7_benign_controls | g7_04_sha256_hash | CryptoAPISHA256 | PASSED_TEST |
| 35 | g7_benign_controls | g7_05_memory_monitor | SystemMemoryMonitor | PASSED_TEST |

## Notes

- g6 samples get their proof from the in-guest mock C2 server at `C:\C1_Server\mock_c2_server.py`
  (binds `127.0.0.1:8002` inside the guest; handles HTTP GET/POST, WinHTTP, raw TCP, UDP).
- g5 and g4_14 technique fields embed runtime values (process count / adapter count / OS build /
  hypervisor env label) — the table shows the base name with `*`/`<n>` wildcards.
