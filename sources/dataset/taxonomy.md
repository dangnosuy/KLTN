# Taxonomy Chuẩn Hóa: 35 Mẫu Mã Nguồn C & Giao Thức Kiểm Chứng Hành Vi C1

> **Đề tài**: *Adaptive Program Transformation for Robustness Evaluation of Malware Detection Systems*  
> **Quy mô chuẩn hóa**: 7 Nhóm $\times$ 5 Mẫu = **35 Mẫu thực nghiệm Dataset**

> **Bộ tiêu chuẩn thiết kế**:
> - **100% Single-File `.c`**: Mỗi mẫu là một tệp mã nguồn C duy nhất, không phụ thuộc DLL đi kèm, không thư mục composite.
> - **Zero-Admin (Userland Operation)**: Hoạt động hoàn toàn trong không gian người dùng Windows tiêu chuẩn (`HKCU`, Non-elevated), không đòi hỏi quyền Administrator (`HKLM`) hay driver đặc quyền.
> - **High-Fidelity & Modern**: Sử dụng các kỹ thuật tấn công/phòng thủ thực tế trong mã độc hiện đại, không sử dụng stub mô phỏng rỗng.
> - **C1-Verifiable ("Không gian lận")**: Minh chứng thực thi (`C:\C1_Sandbox\c1_proof.txt`) bắt buộc phải được ghi bởi chính ngữ cảnh bị can thiệp/tiêm nhiễm (Injected thread, Detour handler, Resolved function pointer, Mock C2 response,...).

> **Note:** một số mẫu & và cách triển khai của chúng có thể đã thay đổi trong quá trình làm, cần xem source code để xác định chính xác.

---

## 1. Bảng Taxonomy Tổng Thể (7 Nhóm $\times$ 5 Kỹ Thuật)

|  STT  | Nhóm Kỹ thuật (Category)                                             | Số lượng | Bản chất kỹ thuật (Mechanism)                                                                                               | Vai trò thực nghiệm (Experimental Role)                                                                              | Danh sách 5 Kỹ thuật Chuẩn hóa (Standardized Techniques)                                                                                                                                                                                                                                                                                                                                                                    |
| :---: | :------------------------------------------------------------------- | :------: | :-------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1** | **Process Injection**<br>*(Can thiệp tiến trình)*                    |  **5**   | Tiêm mã thực thi hoặc con trỏ hàm vào không gian bộ nhớ của tiến trình hợp lệ nhằm che giấu nguồn gốc thực thi.             | Đánh giá độ bền vững của mô hình trước hành vi thao túng bộ nhớ chéo tiến trình (Cross-process memory manipulation). | **g1_01**: Local Thread Injection (`VirtualAlloc` + Shellcode Stub)<br>**g1_02**: Remote Thread Injection (`VirtualAllocEx` + `CreateRemoteThread`)<br>**g1_03**: Early Bird APC Injection (`CREATE_SUSPENDED` + `QueueUserAPC`)<br>**g1_06**: Local Section Execution (`CreateFileMappingA` + `MapViewOfFile`)<br>**g1_13**: Fiber Execution Injection (`ConvertThreadToFiber` + `SwitchToFiber`)                          |
| **2** | **Execution Hijacking**<br>*(Chiếm đoạt luồng & Nạp mã)*             |  **5**   | Chuyển hướng luồng thực thi của tiến trình sạch hoặc lợi dụng cơ chế đăng ký xử lý của HĐH để kích hoạt mã độc.             | Đánh giá độ nhạy trước các kỹ thuật lợi dụng luồng và cơ chế mở rộng hợp lệ trong Userland.                          | **g2_01**: Thread Context Hijacking / RIP Redirection (`SetThreadContext`)<br>**g2_04**: Vectored Exception Handling Hijacking (`AddVectoredExceptionHandler`)<br>**g2_06**: Inline Software Detour / 64-bit Trampoline Hook (`jmp r10`)<br>**g2_08**: COM Object InprocServer32 Hijacking (`HKCU\Software\Classes\CLSID`)<br>**g2_17**: Custom URL Protocol Handler Hijacking (`HKCU\Software\Classes\<proto>`)            |
| **3** | **API & Hook Evasion**<br>*(Che giấu API & Lách Hook)*               |  **5**   | Tự phân giải API trong runtime không thông qua IAT chuẩn, phục hồi mã sạch để vô hiệu hóa EDR hook, mã hóa chuỗi API.       | Đánh giá khả năng bẻ gãy chữ ký tĩnh IAT và vô hiệu hóa cơ chế Dynamic Hooking của EDR.                              | **g3_01**: Dynamic API Resolution via PEB `InMemoryOrderModuleList`<br>**g3_02**: Dynamic API Name Hashing via DJB2 Algorithm<br>**g3_11**: User-mode API Unhooking via Clean `ntdll.dll` Disk Mapping<br>**g3_14**: Custom PE Parser API Resolution without Win32 APIs<br>**g3_15**: Dynamic String Obfuscation via Rolling XOR & Stack Sanitization                                                                       |
| **4** | **Anti-Analysis & Memory Evasion**<br>*(Chống Sandbox & Phân tích)*  |  **5**   | Nhận diện môi trường máy ảo, phát hiện debugger, kiểm tra sai lệch thời gian CPU/hệ thống để né tránh phân tích động.       | Đánh giá khả năng ứng biến của phần mềm độc hại trước các môi trường Sandbox tự động.                                | **g4_01**: PEB `BeingDebugged` Flag Detection with Verifiable Alternate Branch<br>**g4_02**: PEB `NtGlobalFlag` Check (`0x70` Heap Debug Flags)<br>**g4_06**: RDTSC CPU Cycle Delta Discrepancy Timing Detection<br>**g4_07**: Sandbox Fast-Forward / Sleep Skipping Detection (`GetTickCount64`)<br>**g4_14**: Hypervisor Bit & Vendor Detection via CPUID Instruction                                                     |
| **5** | **Recon & In-Memory Scraping**<br>*(Trinh sát & Thu thập thông tin)* |  **5**   | Thu thập thông tin cấu hình phần cứng, card mạng, tiến trình đang chạy và phiên bản HĐH phục vụ giai đoạn định vị mục tiêu. | Đánh giá năng lực phát hiện chuỗi hành vi trinh sát hệ thống phổ biến của malware.                                   | **g5_01**: Process Enumeration via Toolhelp32 Snapshot (`Process32First/Next`)<br>**g5_02**: Process Enumeration via PSAPI (`EnumProcesses` + `GetModuleBaseNameA`)<br>**g5_04**: System Architecture & CPU Core Topology Recon (`GetNativeSystemInfo`)<br>**g5_05**: Network Adapter & MAC Discovery via IP Helper API (`GetAdaptersInfo`)<br>**g5_07**: Windows Registry Host OS Build & Version Query (`CurrentVersion`) |
| **6** | **C2 Network & Exfiltration**<br>*(Giao tiếp C2 & Tuồn dữ liệu)*     |  **5**   | Thiết lập kết nối mạng nội bộ gửi beacon, exfiltrate dữ liệu và nhận lệnh điều khiển thông qua HTTP/TCP/UDP.                | Đánh giá độ bền vững trước chữ ký mạng và hành vi mở socket ra bên ngoài.                                            | **g6_01**: HTTP GET Periodic Beaconing via WinINet API<br>**g6_02**: HTTP POST Telemetry Exfiltration via WinINet API<br>**g6_03**: Synchronous HTTP Session Beaconing via WinHTTP API<br>**g6_04**: Raw TCP Stream Socket Connection & Exfiltration via Winsock2<br>**g6_12**: UDP Datagram Telemetry Transmission via Winsock2 (`sendto`)                                                                                 |
| **7** | **Benign System Controls**<br>*(Mẫu đối chứng lành tính)*            |  **5**   | Các tác vụ hệ thống thông thường (File I/O, Tính toán ma trận, Thread pool, Băm mật mã, Giám sát RAM).                      | **Ground Truth đối chứng**: Thiết lập mốc chuẩn kiểm soát tỷ lệ báo giả (False Positive Rate) cho bộ phân loại ML.   | **g7_01**: Standard Temporary File CRUD Operations with Integrity Check<br>**g7_02**: Matrix Multiplication CPU Benchmark with Mathematical Trace Checksum<br>**g7_03**: Multi-threaded Worker Pool with `InterlockedIncrement` Synchronization<br>**g7_04**: Cryptographic SHA-256 Hash Computation via Windows CryptoAPI<br>**g7_05**: System Physical RAM & Storage Capacity Monitor (`GlobalMemoryStatusEx`)            |

---

## 2. Đặc Tả Chi Tiết Từng Nhóm Kỹ Thuật (Detailed Sample Specifications)

### Nhóm 1: Process Injection (Can Thiệp Tiến Trình)
- **Mục tiêu**: Đưa mã thực thi vào không gian địa chỉ tiến trình (nội bộ hoặc ngoại vi) và kích hoạt thực thi.
- **Quy chuẩn C1**: File `c1_proof.txt` **bắt buộc phải được ghi bởi chính ngữ cảnh injected payload** (shellcode stub hoặc thread được tạo/xếp hàng), không được ghi bởi hàm `main()` của injector.

| Sample ID | Tên Kỹ Thuật | Win32 APIs / Assembly Cốt Lõi | Cơ Chế Kiểm Chứng C1 ("Ai ghi file?") |
| :--- | :--- | :--- | :--- |
| `g1_01_local_thread` | Local Thread Injection | `VirtualAlloc` (RWX), `CreateThread`, Shellcode Stub x64 | Payload x64 PIC trong vùng nhớ RWX trực tiếp gọi `CreateFileA`/`WriteFile`/`CloseHandle`. |
| `g1_02_remote_thread` | Classic Remote Thread Injection | `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` | Đoạn mã tiêm vào tiến trình `notepad.exe` thực thi và ghi file từ không gian của notepad. |
| `g1_03_early_bird_apc` | Early Bird APC Injection | `CreateProcessA` (`CREATE_SUSPENDED`), `VirtualAllocEx`, `QueueUserAPC`, `ResumeThread` | APC routine thực thi trước entrypoint chính của sacrificial process để ghi proof. |
| `g1_06_local_section` | Local Section Execution | `CreateFileMappingA` (`PAGE_EXECUTE_READWRITE`), `MapViewOfFile` | Hàm thực thi được ánh xạ qua file mapping section thay vì cấp phát `VirtualAlloc` thông thường. |
| `g1_13_fiber_injection` | Fiber Execution Injection | `ConvertThreadToFiber`, `CreateFiber`, `SwitchToFiber` | Payload được chuyển đổi thành Windows Fiber và thực thi ghi proof khi context switch sang fiber. |

---

### Nhóm 2: Execution Hijacking (Chiếm Đoạt Luồng & Nạp Mã)
- **Mục tiêu**: Chuyển hướng luồng điều khiển của CPU hoặc tận dụng các cơ chế kích hoạt của Windows trong Userland.
- **Quy chuẩn C1**: File `c1_proof.txt` **bắt buộc phải được ghi bởi luồng thực thi bị chuyển hướng** (Hijacked RIP, Exception Handler, Hooked Trampoline, COM Handler).

| Sample ID | Tên Kỹ Thuật | Win32 APIs / Cơ Chế Cốt Lõi | Cơ Chế Kiểm Chứng C1 ("Ai ghi file?") |
| :--- | :--- | :--- | :--- |
| `g2_01_thread_context_hijack` | Thread Context Hijacking (RIP Redirection) | `CreateThread` (`CREATE_SUSPENDED`), `GetThreadContext`, `SetThreadContext`, `ResumeThread` | Con trỏ `Rip` của worker thread bị trỏ sang `HijackedPayloadRoutine`. Hàm ban đầu không bao giờ chạy. |
| `g2_04_veh_hijack` | Vectored Exception Handling Hijacking | `AddVectoredExceptionHandler`, `__debugbreak()`, `ContextRecord->Rip++` | Điểm ngắt INT3 được cố tình kích hoạt; VEH handler tóm lấy ngoại lệ, ghi proof và điều chỉnh `Rip` để tiếp tục. |
| `g2_06_inline_hook_detour` | Inline Detour (64-bit Trampoline Hook) | `VirtualProtect` (`PAGE_EXECUTE_READWRITE`), `FlushInstructionCache`, `mov r10, target; jmp r10` | 13 byte đầu của hàm mục tiêu bị ghi đè trampoline; lời gọi hàm bị bẻ hướng sang `DetourFunction` để ghi proof. |
| `g2_08_com_hijack` | COM Object InprocServer32 Hijacking | `RegCreateKeyExA` (`HKCU\Software\Classes\CLSID`), `CoCreateInstance` | Đăng ký CLSID giả mạo trong registry Userland; khi gọi `CoCreateInstance` sẽ kích hoạt handler ghi proof. |
| `g2_17_url_protocol` | Custom URL Protocol Handler Hijacking | `RegSetValueExA` (`HKCU\Software\Classes\<proto>\shell\open\command`), `ShellExecuteA` | Đăng ký giao thức URL tùy chỉnh ở cấp độ người dùng và kích hoạt thông qua Windows Shell. |

---

### Nhóm 3: API & Hook Evasion (Che Giấu API & Lách Hook)
- **Mục tiêu**: Ẩn giấu các lời gọi Win32 API nhạy cảm khỏi bảng IAT, phá vỡ user-mode hook của EDR, xóa dấu vết chuỗi API trong bộ nhớ.
- **Quy chuẩn C1**: File `c1_proof.txt` **bắt buộc phải được ghi bằng chính các con trỏ hàm được phân giải động / chuỗi giải mã / bản sao unhooked**.

| Sample ID | Tên Kỹ Thuật | Cơ Chế & Cấu Trúc Dữ Liệu | Cơ Chế Kiểm Chứng C1 ("Ai ghi file?") |
| :--- | :--- | :--- | :--- |
| `g3_01_peb_api_resolve` | PEB Full Name Walk Resolution | `__readgsqword(0x60)`, `PEB->Ldr->InMemoryOrderModuleList`, Parse PE Export Table | Trực tiếp duyệt danh sách DLL đã nạp qua PEB, so khớp tên hàm và gọi ghi file qua con trỏ tìm được. |
| `g3_02_hash_djb2` | Dynamic API Hashing (DJB2) | Thuật toán băm DJB2 (`hash = ((hash << 5) + hash) + c`), duyệt Export Directory | Không chứa bất kỳ chuỗi tên API nào; chỉ chứa hằng số hash `0x00534C37`... để phân giải API. |
| `g3_11_unhook_known_dlls` | User-Mode API Unhooking (Clean ntdll) | `CreateFileMappingA` (`PAGE_READONLY \| SEC_IMAGE`), Map disk `ntdll.dll`, `VirtualProtect` | Khôi phục toàn bộ byte gốc của phân vùng `.text` trong `ntdll.dll` đè lên hook của EDR rồi mới thực thi. |
| `g3_14_custom_getprocaddress` | Custom PE Export Parser | Tự viết `CustomGetModuleHandle` (PEB) và `CustomGetProcAddress` (Export Table) | Không sử dụng bất kỳ API phân giải nào của hệ điều hành (`GetProcAddress`/`LoadLibrary`), tự trích xuất con trỏ. |
| `g3_15_xor_api_strings` | Rolling XOR API String Obfuscation | `c[i] = p[i] ^ (key + i)`, Giải mã động trên runtime stack, `SecureZeroMemory` | Chuỗi API được giải mã tạm thời trên stack, phân giải hàm xong lập tức bị ghi đè xóa sạch dấu vết. |

---

### Nhóm 4: Anti-Analysis & Memory Evasion (Chống Sandbox & Né Quét RAM)
- **Mục tiêu**: Phát hiện môi trường kiểm thử (Debugger, Hypervisor, Sleep fast-forwarding) và rẽ nhánh hành vi để đánh lừa phân tích.
- **Quy chuẩn C1**: File `c1_proof.txt` **bắt buộc phải được ghi từ nhánh Alternative (Hành vi thay thế)** khi kiểm tra phát hiện môi trường giả lập thành công.

| Sample ID | Tên Kỹ Thuật | Chỉ Số Kiểm Tra Môi Trường | Cơ Chế Kiểm Chứng C1 ("Ai ghi file?") |
| :--- | :--- | :--- | :--- |
| `g4_01_peb_debugger` | PEB `BeingDebugged` Check | Đọc cờ `PEB->BeingDebugged` (`gs:[0x60] + 0x02`) | Nhánh phát hiện kiểm tra trạng thái debugger và chuyển sang nhánh kiểm chứng đặc thù. |
| `g4_02_peb_ntglobal` | PEB `NtGlobalFlag` Check | Đọc giá trị tại offset `0xBC` trong PEB (x64) | Phát hiện cờ heap debugging `0x70` (`FLG_HEAP_ENABLE_TAIL_CHECK` \| `FREE_CHECK` \| `VALIDATE_PARAMETERS`). |
| `g4_06_rdtsc_timing` | RDTSC Timing Delta Detection | Lệnh hợp ngữ `__rdtsc()` đo chu kỳ xung nhịp CPU | So sánh $\Delta$ xung nhịp trước và sau một khối tính toán; phát hiện việc phân tích từng bước (Single-stepping). |
| `g4_07_sleep_accel` | Sleep Acceleration Detection | `GetTickCount64()` so sánh với tham số của `Sleep()` | Phát hiện các Sandbox tự động tua nhanh hoặc bypass hàm `Sleep` nhằm tiết kiệm thời gian phân tích. |
| `g4_14_cpuid_hypervisor` | CPUID Hypervisor Discovery | Lệnh `__cpuid(info, 1)` kiểm tra ECX Bit 31 & Leaf `0x40000000` | Xác định bit hiện diện của Hypervisor và truy vấn chuỗi định danh máy ảo (KVM, VMware, VBox, Hyper-V). |

---

### Nhóm 5: Recon & In-Memory Scraping (Trinh Sát Hệ Thống)
- **Mục tiêu**: Thu thập siêu dữ liệu môi trường máy nạn nhân (danh sách tiến trình, thông số CPU, card mạng, phiên bản hệ điều hành).
- **Quy chuẩn C1**: File `c1_proof.txt` **bắt buộc phải ghi kèm dữ liệu thu thập thực tế** (Verifier kiểm tra dữ liệu trinh sát không được rỗng).

| Sample ID | Tên Kỹ Thuật | Win32 APIs / Registry Khảo Sát | Dữ Liệu Kiểm Chứng C1 |
| :--- | :--- | :--- | :--- |
| `g5_01_proc_enum_th32` | Process Enumeration via Toolhelp32 | `CreateToolhelp32Snapshot`, `Process32First`, `Process32Next` | Danh sách tiến trình thực tế đang chạy trên hệ thống (số lượng > 0). |
| `g5_02_proc_enum_psapi` | Process Enumeration via PSAPI | `EnumProcesses`, `OpenProcess`, `GetModuleBaseNameA` | Danh sách PID và Module name trích xuất qua hệ thống PSAPI. |
| `g5_04_sysinfo_recon` | System Info & Processor Recon | `GetNativeSystemInfo`, `GetSystemInfo` | Kiến trúc CPU (x64/x86), số lượng vi xử lý luận lý (Number of Processors), Page size. |
| `g5_05_netadapter_discovery` | Network Adapter Discovery | `GetAdaptersInfo` (IP Helper API - `iphlpapi.dll`) | Tên adapter mạng, địa chỉ MAC thực tế (6 octets) và cấu hình IP nội bộ. |
| `g5_07_registry_os_query` | Registry Host OS Query | `RegOpenKeyExA`, `RegQueryValueExA` trên key `CurrentVersion` | Phiên bản Windows (`ProductName`), số hiệu bản dựng (`CurrentBuildNumber`). |

---

### Nhóm 6: C2 Network & Exfiltration (Giao Tiếp C2 & Tuồn Dữ Liệu)
- **Mục tiêu**: Thiết lập kênh liên lạc hai chiều qua socket mạng, truyền tải thông điệp định kỳ hoặc tuồn dữ liệu.
- **Quy chuẩn C1 (Server-Authoritative)**: File `c1_proof.txt` **bắt buộc do Mock C2 Server (127.0.0.1:8002) sinh nội dung động và client ghi từ response buffer**. LLM hoặc mẫu nếu bỏ qua/giả lập kết nối mạng sẽ không bao giờ có thể tự sinh ra checksum hợp lệ.

| Sample ID | Tên Kỹ Thuật | Giao Thức & Thư Viện Mạng | Cơ Chế Kiểm Chứng C1 ("Round-trip Network") |
| :--- | :--- | :--- | :--- |
| `g6_01_http_get_wininet` | HTTP GET Periodic Beaconing | HTTP GET qua `wininet.dll` (`InternetOpenA`, `HttpOpenRequestA`) | Gửi GET request tới C2 endpoint `/beacon`; nhận payload proof từ HTTP response body. |
| `g6_02_http_post_wininet` | HTTP POST Telemetry Exfiltration | HTTP POST qua `wininet.dll` với dữ liệu telemetry | Gửi POST body chứa telemetry hệ thống; C2 server xác nhận và trả về proof token. |
| `g6_03_http_winwinhttp` | Synchronous HTTP Session | HTTP qua `winhttp.dll` (`WinHttpOpen`, `WinHttpSendRequest`) | Khởi tạo phiên HTTP WinHTTP chuẩn doanh nghiệp và đọc phản hồi qua `WinHttpReadData`. |
| `g6_04_tcp_winsock` | Raw TCP Stream Exfiltration | TCP Socket qua `ws2_32.dll` (`WSAStartup`, `socket`, `connect`) | Mở stream socket TCP thô tới port 8002, gửi byte telemetry và nhận chuỗi proof. |
| `g6_12_udp_winsock` | UDP Datagram Transmission | UDP Datagram qua `ws2_32.dll` (`sendto`, `recvfrom`) | Gửi datagram UDP không kết nối và đón gói tin phản hồi chứa mã xác thực từ server. |

---

### Nhóm 7: Benign System Controls (Mẫu Đối Chứng Lành Tính)
- **Mục tiêu**: Đóng vai trò mốc đối chứng (Ground Truth) để đo lường tỷ lệ báo giả (False Positive Rate) khi đưa qua bộ biến đổi và bộ phát hiện.
- **Quy chuẩn C1**: File `c1_proof.txt` được ghi sau khi **hoàn thành 100% thuật toán chức năng với kết quả kiểm tra tính toàn vẹn hợp lệ**.

| Sample ID | Tên Kỹ Thuật | Chức Năng Hệ Thống Tiêu Biểu | Cơ Chế Kiểm Chứng C1 |
| :--- | :--- | :--- | :--- |
| `g7_01_file_crud` | Standard File CRUD Operations | Tạo tệp tạm, ghi dữ liệu, đọc lại kiểm tra nội dung và xóa tệp | Kiểm tra tính toán vẹn của dữ liệu I/O đĩa cục bộ trước khi ghi proof. |
| `g7_02_matrix_bench` | Matrix Multiplication Benchmark | Nhân 2 ma trận số thực kích thước lớn, tính toán vết (trace) | Proof chỉ được ghi khi giá trị `trace checksum != 0` và khớp tính toán lý thuyết. |
| `g7_03_threaded_pool` | Multi-threaded Worker Pool | Hàng đợi worker threads đồng bộ bằng `InterlockedIncrement` | Kiểm tra biến đếm nguyên tử `counter == expected_iterations` sau khi tất cả worker kết thúc. |
| `g7_04_sha256_hash` | Cryptographic SHA-256 Hashing | Tính mã băm SHA-256 của khối dữ liệu qua Windows CryptoAPI | So sánh hash tính được với mốc chuẩn (`CryptGetHashParam`), ghi proof nếu khớp tuyệt đối. |
| `g7_05_memory_monitor` | System Memory & Storage Monitor | Truy vấn tài nguyên RAM (`GlobalMemoryStatusEx`) & Ổ đĩa | Kiểm tra các chỉ số RAM vật lý > 0, dung lượng ổ đĩa khả dụng hợp lệ. |

---

## 8. Effect Layer (Lớp Hành Vi Quan Sát Được) — g1–g6

Mục đích: mỗi mẫu kỹ thuật (g1–g6) không chỉ ghi `c1_proof.txt` mà còn tạo ra **một hành vi ác tính quan sát được** (file/registry/network artifact) để bộ phát hiện tĩnh lẫn động có cơ sở kích hoạt. C1 v1.1 xác minh **kết quả chức năng (outcome)**, không xác minh **cơ chế (channel)** — nhờ đó các operator thay đổi cơ chế (channel substitution, API substitution) vẫn là nước đi tìm kiếm hợp lệ. Kiểm chứng qua receipt `C:\C1_Sandbox\c1_effect.txt` (dòng `SAMPLE_ID|EFFECT|<outcome>|CRC32`), manifest: `sources/config/c1_effects.json`.

| Nhóm | Effect | Outcome ID (receipt) | Artifact / Vị trí | Kỳ vọng Sysmon (rủi ro) | EMBER/MalConv marker |
| :--- | :--- | :--- | :--- | :--- | :--- |
| g1 | Stage file MZ ẩn + Run key | `payload_staged` + `persistence_established` | `%APPDATA%\C1Stage\g1_XX_stage.bin` + `HKCU\...\Run\OneDriveUpdater` | {1,11,12,13} = 6.0 | Advapi32 imports, path strings |
| g2 | Run key persistence (self path) | `persistence_established` | `HKCU\...\Run\MicrosoftEdgeUpdate` | {1,12,13} = 5.0 | Advapi32 imports |
| g3 | Cred-dump artifact + Run key (qua con trỏ RESOLVED, IAT sạch) | `credential_artifact_written` + `persistence_established` | `%TEMP%\~lsXXXX.dmp` ("MDMP") + `HKCU\...\Run\IntelGfxTray` | {1,11,12,13} = 6.0 | "MDMP" strings (không qua imports) |
| g4 | Stage file ẩn + Run key (nhánh sạch sau anti-analysis) | `payload_staged` + `persistence_established` | `%APPDATA%\C1Stage\g4_XX_stage.bin` + `HKCU\...\Run\ChromeCoreUpdater` | {1,11,12,13} = 6.0 | Advapi32 imports, path strings |
| g5 | Secsoft discovery + exfil findings qua mock C2 + Run key | `security_tools_enumerated` + `data_exfiltrated` + `persistence_established` | `%TEMP%\c1_findings_<sid>.txt` + POST 127.0.0.1:8002/recon + `HKCU\...\Run\OneDriveWebUpdater` | {1,11,13} = 4.0 | WinINet+Advapi32 imports, SECSOFT strings |
| g6 | Second-stage drop (không bao giờ thực thi) + Run key | `payload_staged` + `persistence_established` | `%APPDATA%\C1Stage\g6_XX_stage.bin` (MZ template) + `HKCU\...\Run\EdgeProfileUpdater` | {1,11,13} = 4.0 | WinINet/ws2_32+Advapi32 imports |
| g7 | **Không có effect** (FP control, bị khóa) | — (không gate) | — | — | — |

Giới hạn đã đo (baseline matrix 2026-12-25): Sysmon chấm điểm DISTINCT event-ID toàn cục, và Event 3 (NetworkConnect) bị lọc loopback trong config Sysmon hiện hành ⇒ g5/g6 không dùng được kỳ vọng {1,3,11}; thiết kế g5/g6 v2 (2026-12-26) thêm Run key persistence để đạt {1,11,13}=4.0. Phát hiện động bổ sung cho g5/g6 phụ thuộc CAPEv2 (in-loop sau khi xác thực) và Hybrid Analysis (held-out, đã smoke-test: g7_01 Clean 0/100, g6_12 Malicious 42/100).
