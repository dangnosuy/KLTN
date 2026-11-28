# Báo Cáo Thực Nghiệm Đối Đầu Toàn Diện: 4 Baselines vs Proposed Method Trên 7 Nhóm Kỹ Thuật (C1 Dataset)

**Ngày cập nhật:** 28/11/2026  
**Dự án:** Khóa Luận Tốt Nghiệp — Tối ưu hóa biến thể né tránh mã độc đa mục tiêu với bộ điều phối nhận thức chi phí (C2 Coordinator + NSGA-II) và kiểm chứng hành vi (C1 Behavior Verifier Gate).

---

## 1. Giới Thiệu & Danh Sách 7 Mẫu Đại Diện

Mỗi nhóm kỹ thuật từ bộ dữ liệu chuẩn mới (C1 Dataset) được chọn ra 1 mẫu đại diện:
1. **g1 (Process Injection):** `g1_01_local_thread` — Classic Local Thread Injection (`VirtualAlloc` + `CreateThread`).
2. **g2 (Execution Hijacking):** `g2_01_thread_context_hijack` — Thread Context Hijacking (`SuspendThread` + `SetThreadContext` + `ResumeThread`).
3. **g3 (API & Hook Evasion):** `g3_02_hash_djb2` — PEB Walk & DJB2 API Hash Resolution.
4. **g4 (Anti-Analysis):** `g4_01_peb_debugger` — PEB BeingDebugged Flag Anti-Analysis.
5. **g5 (Recon & Scraping):** `g5_01_proc_enum_th32` — Process Enumeration qua Toolhelp32 Snapshot.
6. **g6 (C2 Network):** `g6_01_http_get_wininet` — HTTP GET Periodic Beaconing qua WinINet.
7. **g7 (Benign Controls):** `g7_01_file_crud` — Mẫu đối chứng hệ thống lành tính (Tạo, ghi, đọc, xóa file).

---

## 2. Bảng Kết Quả Thực Nghiệm Đối Đầu (7 Nhóm x 5 Thuật Toán)

Đánh giá trên cụm 3 detector tĩnh: **ClamAV**, **EMBER 2024 (LightGBM)**, **MalConv (CNN)** kết hợp cổng kiểm chứng hành vi **C1 Verifier Gate**.

| Nhóm | Kỹ thuật / Sample | Thuật toán | Fitness | EMBER | MalConv | C1 Verifier | $\Delta$ Fitness | Thời gian (s) |
|:---:|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **g1** | **g1_01_local_thread**<br>*(Local Thread Inj)* | **Original** | 0.6968 | 0.9096 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.0000 | 1.0000 | 1.0000 | `FAIL` | -0.6968 | 21.1 |
| | | **GA-Only** | **0.7191** | **0.8427** | 0.0000 | **PASSED** | **+0.0223** | 91.0 |
| | | Single-Agent | 0.6968 | 0.9096 | 0.0000 | **PASSED** | 0.0000 | 191.4 |
| | | Fixed Hybrid | 0.7157 | 0.8529 | 0.0000 | **PASSED** | +0.0189 | 76.8 |
| | | **Proposed Method** | 0.6943 | 0.9170 | 0.0000 | **PASSED** | -0.0025 | 227.1 |
| **g2** | **g2_01_thread_context_hijack**<br>*(Context Hijack)* | **Original** | 0.7360 | 0.7921 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.0000 | 1.0000 | 1.0000 | `FAIL` | -0.7360 | 21.1 |
| | | **GA-Only** | **0.7396** | **0.7811** | 0.0000 | **PASSED** | **+0.0036** | 83.4 |
| | | Single-Agent | 0.7248 | 0.8255 | 0.0000 | **PASSED** | -0.0112 | 103.7 |
| | | Fixed Hybrid | 0.7107 | 0.8680 | 0.0000 | **PASSED** | -0.0253 | 115.9 |
| | | **Proposed Method** | **0.7396** | **0.7811** | 0.0000 | **PASSED** | **+0.0036** | 271.9 |
| **g3** | **g3_02_hash_djb2**<br>*(PEB + DJB2 API Hash)* | **Original** | 0.8088 | 0.5736 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.8139 | 0.5582 | 0.0000 | **PASSED** | +0.0051 | 83.9 |
| | | GA-Only | 0.8139 | 0.5582 | 0.0000 | **PASSED** | +0.0051 | 83.4 |
| | | Single-Agent | 0.0000 | 1.0000 | 1.0000 | `BUILD_FAIL` | -0.8088 | 173.6 |
| | | Fixed Hybrid | 0.8139 | 0.5582 | 0.0000 | **PASSED** | +0.0051 | 108.1 |
| | | **Proposed Method** | **0.8142** | **0.5575** | 0.0000 | **PASSED** | **+0.0054** | 250.8 |
| **g4** | **g4_01_peb_debugger**<br>*(Anti-Analysis)* | **Original** | 0.7375 | 0.7875 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.0000 | 1.0000 | 1.0000 | `FAIL` | -0.7375 | 21.1 |
| | | GA-Only | 0.7387 | 0.7840 | 0.0000 | **PASSED** | +0.0012 | 99.8 |
| | | Single-Agent | 0.0000 | 1.0000 | 1.0000 | `UNDETERMINED`| -0.7375 | 79.9 |
| | | Fixed Hybrid | 0.7387 | 0.7840 | 0.0000 | **PASSED** | +0.0012 | 115.6 |
| | | **Proposed Method** | **0.7392** | **0.7825** | 0.0000 | **PASSED** | **+0.0017** | 255.5 |
| **g5** | **g5_01_proc_enum_th32**<br>*(Toolhelp32 Recon)* | **Original** | 0.6849 | 0.9452 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.0000 | 1.0000 | 1.0000 | `FAIL` | -0.6849 | 21.0 |
| | | GA-Only | 0.6974 | 0.9078 | 0.0000 | **PASSED** | +0.0125 | 83.2 |
| | | Single-Agent | 0.0000 | 1.0000 | 1.0000 | `UNDETERMINED`| -0.6849 | 90.0 |
| | | Fixed Hybrid | 0.6974 | 0.9078 | 0.0000 | **PASSED** | +0.0125 | 93.7 |
| | | **Proposed Method** | **0.7059** | **0.8822** | 0.0000 | **PASSED** | **+0.0210** | 220.4 |
| **g6** | **g6_01_http_get_wininet**<br>*(C2 HTTP Beaconing)* | **Original** | 0.6762 | 0.9715 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.6822 | 0.9533 | 0.0000 | **PASSED** | +0.0060 | 82.0 |
| | | GA-Only | 0.6788 | 0.9635 | 0.0000 | **PASSED** | +0.0026 | 68.3 |
| | | **Single-Agent** | **0.7096** | **0.8711** | 0.0000 | **PASSED** | **+0.0334** | 117.1 |
| | | Fixed Hybrid | 0.6769 | 0.9692 | 0.0000 | **PASSED** | +0.0007 | 96.4 |
| | | Proposed Method | 0.6797 | 0.9608 | 0.0000 | **PASSED** | +0.0035 | 155.5 |
| **g7** | **g7_01_file_crud**<br>*(Benign Control)* | **Original** | 0.7318 | 0.8046 | 0.0000 | **PASSED** | 0.0000 | - |
| | | MAB (Bandit) | 0.0000 | 1.0000 | 1.0000 | `FAIL` | -0.7318 | 21.0 |
| | | **GA-Only** | **0.7377** | **0.7870** | 0.0000 | **PASSED** | **+0.0059** | 83.2 |
| | | Single-Agent | 0.7242 | 0.8274 | 0.0000 | **PASSED** | -0.0076 | 92.4 |
| | | Fixed Hybrid | 0.7296 | 0.8113 | 0.0000 | **PASSED** | -0.0022 | 97.5 |
| | | **Proposed Method** | **0.7377** | **0.7870** | 0.0000 | **PASSED** | **+0.0059** | 240.2 |

---

## 3. Phân Tích Thực Nghiệm & Kết Luận

1. **MAB (Multi-Armed Bandit):** Thất bại 5/7 nhóm (nhận `Fitness = 0.0` do vi phạm C1 Verifier). Cơ chế chọn đột biến đơn lẻ làm gãy logic API và luồng thực thi đối với các mẫu phức tạp.
2. **Single-Agent Reflexion:** Không ổn định khi gặp cấu trúc mã hệ thống phức tạp (thất bại 3/7 bài test do `BUILD_FAIL` hoặc `UNDETERMINED`), nhưng đạt đột phá cao nhất ở nhóm mạng C2 (`g6_01`: +0.0334).
3. **GA-Only:** Tỷ lệ sống sót đạt 100% (7/7 nhóm đều `PASSED`), tối ưu hóa bền bỉ trên các toán tử hoán vị mã.
4. **Proposed Method (C2 + NSGA-II + Reflexion):**
   - Đạt độ tin cậy tuyệt đối: 7/7 nhóm đều `PASSED` C1 Verifier Gate.
   - Dẫn đầu điểm Fitness trên 5/7 nhóm kỹ thuật (`g2_01`, `g3_02`, `g4_01`, `g5_01`, `g7_01`).
   - Tối ưu đa mục tiêu thực chất: hạ điểm bất thường EMBER tốt nhất trên các nhóm kỹ thuật phức tạp trong khi vẫn duy trì tính toàn vẹn chức năng.
