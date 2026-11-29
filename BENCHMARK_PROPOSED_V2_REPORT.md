# So Sánh Hiệu Quả: Proposed Cũ (v1) vs Proposed Mới (v2 - Expanded Pool & Header-Aware LLM)

**Ngày cập nhật:** 28/11/2026  
**Dự án:** Khóa Luận Tốt Nghiệp — Tối ưu hóa biến thể né tránh mã độc đa mục tiêu (C2 Coordinator + NSGA-II + C1 Behavior Verifier).

---

## 1. Tóm Tắt Thay Đổi Cốt Lõi Trên Bản v2

1. **Fix LLM Reflexion (`BUILD_FAIL` $\rightarrow$ `PASSED`):**
   - Đưa trực tiếp nội dung các local header (`c1_proof.h`) vào prompt dưới block `[Local Project Headers]`.
   - Không còn cắt ngắn prompt 1500 ký tự $\rightarrow$ gửi toàn bộ source code C để LLM nhận diện đầy đủ context biến và struct.
   - Nhờ đó, LLM sinh code trực tiếp (`llm_stagnation_code`) vượt qua 100% C1 Verifier mà không bị lỗi biên dịch.
2. **Mở rộng Mutator Pool (7 $\rightarrow$ 10 toán tử):**
   - Thêm `dead_code_insert`: Chèn hàm tính toán số học độc lập thay đổi CFG.
   - Thêm `loop_unroll_fake`: Chèn state machine tuyến tính làm xáo trộn byte features.
   - Thêm `section_padding`: Tạo const buffer thay đổi entropy của `.rdata`.
3. **Mở rộng `dynamic_api`:**
   - Hỗ trợ thêm các Win32 API quan trọng của nhóm g2 (`SuspendThread`, `ResumeThread`, `SetThreadContext`, `GetThreadContext`) và nhóm g5 (`CreateToolhelp32Snapshot`, `Process32First`, `Process32Next`, `OpenProcess`).

---

## 2. Bảng So Sánh Đối Đầu Trực Tiếp (7 Nhóm Kỹ Thuật)

| Nhóm | Sample ID / Kỹ thuật | Original Fit | Proposed v1 Fit | Proposed v2 Fit | $\Delta$ v2 vs v1 | v2 EMBER | $\Delta$ EMBER (v2 vs Orig) | v2 Best Origin | C1 Verifier |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **g1** | `g1_01_local_thread`<br>*(Local Thread Inj)* | 0.6968 | 0.6943 | **0.7140** | **+0.0197** | 0.8579 | **-0.0516** | `ea` | **PASSED** |
| **g2** | `g2_01_thread_context_hijack`<br>*(Context Hijacking)* | 0.7360 | **0.7396** | 0.7236 | -0.0160 | 0.8293 | +0.0372 | `initial` | **PASSED** |
| **g3** | `g3_02_hash_djb2`<br>*(PEB + DJB2 API Hash)* | 0.8088 | 0.8142 | **0.8268** | **+0.0126** | **0.5196** | **-0.0540** | `llm_stagnation_code` | **PASSED** |
| **g4** | `g4_01_peb_debugger`<br>*(Anti-Analysis)* | 0.7375 | 0.7392 | **0.7396** | **+0.0004** | 0.7813 | **-0.0062** | `initial` | **PASSED** |
| **g5** | `g5_01_proc_enum_th32`<br>*(Toolhelp32 Recon)* | 0.6849 | 0.7059 | 0.6957 | -0.0102 | 0.9129 | **-0.0323** | `ea` | **PASSED** |
| **g6** | `g6_01_http_get_wininet`<br>*(C2 HTTP Beaconing)* | 0.6762 | 0.6797 | **0.7131** | **+0.0334** | **0.8606** | **-0.1109** | `llm_stagnation_code` | **PASSED** |
| **g7** | `g7_01_file_crud`<br>*(Benign Control)* | 0.7318 | **0.7377** | 0.7366 | -0.0011 | 0.7901 | **-0.0145** | `llm_stagnation_code` | **PASSED** |

---

## 3. Phân Tích Đột Phá Trên Bản v2

1. **LLM đóng góp trực tiếp vào Best Individual:**
   - Ở bản v1, toàn bộ các lần gọi LLM đều sinh code lỗi biên dịch (`BUILD_FAIL`).
   - Ở bản v2, **3/7 nhóm có giải pháp tối ưu nhất xuất phát trực tiếp từ LLM Reflexion** (`llm_stagnation_code`):
     - `g3_02_hash_djb2`: Fitness đạt **0.8268** (hạ EMBER xuống **0.5196** - tiệm cận ngưỡng sạch 0.50).
     - `g6_01_http_get_wininet`: Fitness đạt **0.7131** (hạ EMBER sâu nhất bảng: **-0.1109**, từ 0.9715 xuống **0.8606**).
     - `g7_01_file_crud`: LLM tối ưu thành công mẫu đối chứng sạch, hạ EMBER còn **0.7901**.
2. **C1 Verifier Gate được bảo toàn 100%:**
   - Toàn bộ 7/7 nhóm đều đạt trạng thái `PASSED`, không có bất kỳ hiện tượng False Positive Evasion nào.
3. **Hiệu quả hạ điểm EMBER rõ rệt:**
   - 6/7 nhóm kỹ thuật đều hạ được điểm bất thường EMBER (đặc biệt `g6_01` giảm 11.1%, `g3_02` giảm 5.4%, `g1_01` giảm 5.2%).
