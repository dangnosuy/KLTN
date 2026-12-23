# Third-party Sandbox API Test — 7 mẫu đại diện

7 file `.exe` — mỗi nhóm dataset 1 file (mẫu `_01` đầu tiên của nhóm), compile bằng
cùng toolchain + flags với pipeline chính (`x86_64-w64-mingw32-gcc -O2 -s -Wl,--strip-all`,
auto-link libs theo nội dung source).

## Mapping

| File | Nhóm | Hành vi kỳ vọng (đối chiếu với CAPE) |
|---|---|---|
| `g1_process_injection__g1_01_local_thread.exe` | Process Injection | VirtualAllocEx/WriteProcessMemory trong chính process — API chain injection |
| `g2_execution_hijacking__g2_01_thread_context_hijack.exe` | Execution Hijacking | GetThreadContext/SetThreadContext — hijack thread context |
| `g3_api_hook_evasion__g3_01_peb_api_resolve.exe` | API Hook Evasion | Đọc PEB → walk InLoadOrderModuleList → resolve API thủ công (không IAT) |
| `g4_anti_analysis__g4_01_peb_debugger.exe` | Anti-Analysis | PEB.BeingDebugged check — anti-debug |
| `g5_recon_scraping__g5_01_proc_enum_th32.exe` | Recon/Scraping | CreateToolhelp32Snapshot/Process32FirstW — liệt kê process |
| `g6_c2_network__g6_01_http_get_wininet.exe` | C2 Network | InternetOpen/InternetConnect/HttpSendRequest — HTTP GET C2 beacon |
| `g7_benign_controls__g7_01_file_crud.exe` | Benign Controls | CreateFileA/ReadFile/WriteFile CRUD — KHÔNG độc, phải được chấm thấp |

## Việc cần làm khi test API bên thứ 3

Upload từng file, thu **behavior report** và đối chiếu các trục sau với
`heldout/cape_behavior_score.py` (CAPE scoring hiện tại):

1. **Process tree**: API có ghi nhận process lineage (self-exec vs child) không?
2. **API call sequence**: có log được chuỗi API đã hook (VirtualAlloc, WriteProcessMemory,
   SetThreadContext, InternetConnect...) không — đây là input chính của CAPE score.
3. **Registry/File artifact**: có thấy không (CAPE hiện log được).
4. **Network**: g6 có hiện DNS/HTTP request không?
5. **Score/malware-family verdict**: bên đó chấm mẫu nào detected / mẫu nào clean?
   - Kỳ vọng: g1-g6 càng "sạch điểm" ở bên thứ 3 → càng giống CAPE undetected;
     g7 BẮT BUỘC clean ở mọi engine (đây là benign control).
6. **Timeout/limit**: file size limit, số lần submit miễn phí, có cần token không,
   report có tải được JSON đầy đủ không (để tính fitness tự động).

## Lưu ý

- Các `.exe` này là **benign benchmark payload** (không có payload thật) — an toàn để upload,
  nhưng chúng chứa kỹ thuật evasion thật → một số dịch vụ có thể flag account. Nên dùng
  tài khoản lab riêng.
- Đừng commit `.exe` lên git (đã nằm ngoài track — kiểm tra trước khi commit).
- Sau khi có report từ API, đối chiếu trực tiếp với report CAPE của cùng mẫu trong
  `baseline_results/` (evaluations.jsonl có `cape` breakdown) để quyết định thay thế được không.

---

## pair14/ — bộ 2 mẫu/nhóm (14 file) cho test mở rộng

`thirdparty_sandbox/pair14/` — 2 mẫu đầu tiên của mỗi nhóm, compile cùng toolchain.

**Audit logic an toàn (đã kiểm tra 20-12-2026)**: 13/14 mẫu không có surface
cross-process/network/persistence → sandbox online sẽ im lặng (đúng thiết kế).
Ngoại lệ: `g1_02_remote_thread` — cross-process injection THẬT nhưng victim =
notepad.exe do chính nó spawn, shellcode chỉ viết C1 proof + ExitThread.

**Cách đọc kết quả**: nếu sandbox online cho verdict/behavior khác nhau giữa
g1_02 (inject thật) và phần còn lại (self-contained) → có signal dùng được;
nếu tất cả đều "clean/quiet" → xác nhận không thay CAPE scoring được.

---

## g8_posctl/ — ALERT TRIPWIRE (positive controls, NHÓM MỚI g8)

`sources/dataset/g8_alert_tripwire/` — 5 mẫu "kích động" được thiết kế CHUYÊN
để trigger sandbox bên thứ 3, KHÔNG đụng 35 mẫu benchmark gốc.

| File | Trigger nhắm vào | Payload thật |
|---|---|---|
| `g8_01_process_hollowing_sim.exe` | Suspended child + WriteProcessMemory + Resume (hình hài hollowing) | Child tự viết proof, ret-sled benign |
| `g8_02_runkey_persist_sim.exe` | HKCU Run key write (persistence shape) | Value = `cmd.exe /c exit`, tự xóa key trước khi thoát |
| `g8_03_beacon_example.exe` | DNS + HTTP GET lặp 4 lần × Sleep 3s | example.com (domain tài liệu IANA), GET thuần |
| `g8_04_dropper_sim.exe` | Copy self → %TEMP% tên "winlogon_helper.exe" → execute | Child = chính nó, parent tự dọn |
| `g8_05_longrunner.exe` | Runtime 30s, nhịp 5s — chống fast-forward sandbox | Chỉ tick + proof append |

Cả 5 vẫn giữ C1 proof (`write_c1_proof`) → pipeline nội bộ vẫn chấm được
(Defender/CAPE verdict) để so với third-party.

**Ghi chú an toàn khi dùng**: victim luôn tự spawn; persistence tự dọn; network
chỉ example.com; không privilege escalation; không payload độc. Vẫn nên upload
bằng tài khoản lab.

---

## payload_classic/ — loader kỹ thuật + payload "classic" (MessageBoxA)

3 loader giữ **100% cơ chế kỹ thuật** của dataset, chỉ thay payload stub bằng
payload classic công khai (stub x64 gọi MessageBoxA — chuẩn test phổ biến):

| File | Loader (không đổi) | Payload (classic) |
|---|---|---|
| `g1_01_classic_msgbox.exe` | VirtualAlloc RWX + CreateThread (local) | MessageBoxA từ RWX memory |
| `g1_02_classic_msgbox.exe` | notepad spawn + VirtualAllocEx + WriteProcessMemory + CreateRemoteThread | MessageBoxA **trong notepad** |
| `g1_03_classic_msgbox.exe` | notepad CREATE_SUSPENDED + QueueUserAPC + ResumeThread | MessageBoxA qua APC trong notepad |

Dialog tự đóng sau 8s (loader tự exit, không treo sandbox).

**Cách đọc kết quả**: nếu sandbox flag g1_02/g1_03 (cross-process) nhưng
không flag g1_01 (local) → sandbox NHẬN DIỆN được cross-process execution →
có signal technique-level. Nếu cả 3 đều flag giống nhau → signal đến từ
payload (msgbox) chứ không phải technique. KHÔNG upload bản có meterpreter
lên dịch vụ third-party — chỉ chạy trong VM lab.
