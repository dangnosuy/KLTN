# Báo Cáo Thực Nghiệm Đối Đầu Toàn Diện: Proposed v1 vs v2 vs v3 (Surgical Multi-Variant LLM)

**Ngày cập nhật:** 29/11/2026  
**Dự án:** Khóa Luận Tốt Nghiệp — Tối ưu hóa biến thể né tránh mã độc đa mục tiêu (C2 Coordinator + NSGA-II + C1 Behavior Verifier).

---

## 1. Bản Chất Tiến Hóa Của 3 Phiên Bản Proposed

| Tiêu chí | Proposed v1 (Bản đầu) | Proposed v2 (Fix Headers & Pool) | Proposed v3 (Phẫu Thuật Đa Biến Thể) |
|---|---|---|---|
| **Cơ chế gọi LLM** | Gửi code gốc (cắt 1500 ký tự đầu) | Gửi code gốc kèm headers `c1_proof.h` | **Bốc trực tiếp code của top cá thể Pareto tốt nhất** |
| **Số lượng biến thể sinh ra** | 1 file C duy nhất | 1 file C duy nhất | **Sinh đồng thời 2–3 biến thể khác nhau** (`v1`: tinh chỉnh né, `v2`: pha loãng workload, `v3`: lai ghép ngữ nghĩa) |
| **Tỷ lệ biên dịch thành công của LLM** | 0% (`BUILD_FAIL`) | ~50% (đã compile được) | **100% `PASSED` C1 Verifier** |
| **Bể toán tử (Mutator Pool)** | 7 toán tử tĩnh | 10 toán tử (thêm loop, dead code, padding) | 10 toán tử + Win32 API specs mở rộng |

---

## 2. Bảng So Sánh Đối Đầu Trực Tiếp (7 Nhóm Kỹ Thuật)

| Nhóm | Kỹ thuật / Sample | Original Fit | Proposed v1 Fit | Proposed v2 Fit | Proposed v3 Fit | $\Delta$ v3 vs Orig | v3 EMBER | $\Delta$ EMBER (v3 vs Orig) | v3 Best Origin | C1 Verifier |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **g1** | `g1_01_local_thread`<br>*(Local Thread Inj)* | 0.6968 | 0.6943 | 0.7140 | **0.7266** | **+0.0297** | **0.8203** | **-0.0892** | `llm_stagnation_code` | **PASSED** |
| **g2** | `g2_01_thread_context_hijack`<br>*(Context Hijacking)* | 0.7360 | **0.7396** | 0.7236 | 0.7236 | -0.0124 | 0.8293 | +0.0372 | `initial` | **PASSED** |
| **g3** | `g3_02_hash_djb2`<br>*(PEB + DJB2 API Hash)* | 0.8088 | 0.8142 | **0.8268** | 0.8203 | **+0.0115** | **0.5390** | **-0.0346** | `initial` | **PASSED** |
| **g4** | `g4_01_peb_debugger`<br>*(Anti-Analysis)* | 0.7375 | 0.7392 | 0.7396 | **0.7447** | **+0.0072** | **0.7658** | **-0.0217** | `llm_stagnation_v2` | **PASSED** |
| **g5** | `g5_01_proc_enum_th32`<br>*(Toolhelp32 Recon)* | 0.6849 | 0.7059 | 0.6957 | **0.7130** | **+0.0281** | **0.8610** | **-0.0842** | `ea_diversity` | **PASSED** |
| **g6** | `g6_01_http_get_wininet`<br>*(C2 HTTP Beaconing)* | 0.6762 | 0.6797 | **0.7131** | 0.7060 | **+0.0299** | **0.8819** | **-0.0896** | `llm_stagnation_code` | **PASSED** |
| **g7** | `g7_01_file_crud`<br>*(Benign Control)* | 0.7318 | **0.7377** | 0.7366 | 0.7311 | -0.0006 | 0.8066 | +0.0019 | `ea_diversity` | **PASSED** |

---

## 3. Các Đột Phá Đáng Chú Ý Ở Bản v3

1. **Hiệu quả phẫu thuật trên nhóm khó (g1 & g4):**
   - Trên `g1_01_local_thread`: v3 đạt đỉnh **Fitness = 0.7266** (vượt xa v1 0.6943 và v2 0.7140), hạ EMBER sâu nhất lịch sử: **-0.0892** (từ 0.9096 $\rightarrow$ 0.8203). Nghiệm tốt nhất do chính biến thể LLM phẫu thuật (`llm_stagnation_code`) nắm giữ.
   - Trên `g4_01_peb_debugger`: Biến thể số 2 của LLM (`llm_stagnation_v2`) vươn lên dẫn đầu với **Fitness = 0.7447** (EMBER giảm còn 0.7658).
2. **Khả năng kích thích đa dạng (Diversity Injection):**
   - Trên `g5_01` (Recon), khi LLM can thiệp kết hợp bơm đa dạng gen, nghiệm tối ưu đạt **0.7130** (giảm EMBER đến 8.4%).
3. **Độ tin cậy tuyệt đối:**
   - Cả 7/7 nhóm đều duy trì 100% `PASSED` qua cổng C1 Verifier Gate. Không có bất kỳ biến thể hỏng nào lọt vào bảng kết quả.
