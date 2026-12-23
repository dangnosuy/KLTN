# Dataset Analysis — Vì sao CAPE không bắt được hành vi một số mẫu?

**Ngày:** 2026-12-21
**Phạm vi:** 40 mẫu `sources/dataset/g1..g8`, scorer `heldout/cape_behavior_score.py`, CAPE v2.5 snapshot `cape2f`.

---

## 1. Trả lời trực tiếp câu hỏi

**Không phải do proof đơn giản quá, cũng không phải loader "không ngon".**
Bằng chứng: cùng một framework proof, `g8_01_process_hollowing_sim` (tripwire,
tự khai là mô phỏng) đạt **score 7.0 HIGH_RISK** với `creates_suspended_process`,
`injection_write_process`, `resumethread_remote_process` — tức proof mechanism
không phải vấn đề. Nguyên nhân thật nằm ở **4 nhóm riêng biệt**:

### Nhóm 1 — Hành vi KHÔNG sinh runtime IOC (signature-based không thể thấy)

| Mẫu | Kỹ thuật | Thực tế runtime |
|---|---|---|
| `g4_01_peb_debugger` | `__readgsqword(0x60)` đọc PEB inline asm | **0 API call** liên quan — không hook được, score 0.0 là đúng |
| `g4_07_sleep_accel` | `GetTickCount64` + `Sleep` | CAPE có sig `antidebug_gettickcount` nhưng `filter_apinames = {"GetTickCount"}` — **không match `GetTickCount64`** → không fire (CAPE signature gap) |

Đây là giới hạn **nội tại của dynamic signature analysis** đối với hành vi
"đọc và so sánh" trong user-mode. Không sửa được từ phía dataset; cần ghi nhận
trong threats-to-validity: g4 đo được bằng C1 verifier + static, không phải CAPE.

### Nhóm 2 — Signature fire nhưng scoring cap/noise filter nuốt

| Mẫu | Runtime | Sig fire | Score cuối |
|---|---|---|---|
| `g5_01_proc_enum_th32` | `Process32NextW` ×216 | `enumerates_running_processes` (sev2) → discovery | **1.0** (cap discovery 1.0) |
| `g2_04_veh_hijack` | `AddVectoredExceptionHandler` + `RaiseException` | `registers_vectored_exception_handler` (sev2, conf80) → memory_execution | **1.6** |

Đây là **policy choice** của scorer (cap 1.0/2.0), không phải detector miss.
Tái chấm bằng scorer hiện tại (có NOISE filter): g4_01→0.0, g4_07→0.0,
g5_01→1.0, g2_04→1.6. Các số cũ (3.1) là từ scorer trước khi thêm noise filter.

### Nhóm 3 — Hạ tầng: mock C2 không có trong snapshot

`g6_03/g6_04` beacon `127.0.0.1:8002` → `dead_connect` (1.0) thay vì
`http_request` (2.0+). Mock C2 (`sources/pipeline/mock_c2_server.py`) phải
**bake vào snapshot `cape2f`** hoặc chạy trên host IP của VM. Loader audit
cũng xác nhận guest→host:8002 bị chặn (mock host không nhận connection).

### Nhóm 4 — Dataset thiếu hành vi "nóng" (đây là vấn đề thật của dataset)

Các mẫu bị miss nhất (g2_04, g4_01) đều là **hành vi in-process, thầm lặng**.
So sánh với mẫu CAPE bắt tốt:

| Mẫu | API "nóng" runtime | CAPE score |
|---|---|---|
| g8_01 hollowing sim | CreateProcess suspended + VirtualAllocEx + WriteProcessMemory + ResumeThread | **7.0** |
| g1_03 early bird | WriteProcessMemory + QueueUserAPC + ResumeThread | 8.0–9.0 |
| loader_inject_remote (audit) | VirtualAllocEx RWX + WriteProcessMemory ×2 + CreateRemoteThread | 7.0 |
| local_exec | **4 process, 3604 calls** | 8.9 |

→ Điểm CAPE tỷ lệ thuận với **số lượng API cross-process/mem-exec**, không phải
độ "nguy hiểm" MITRE của kỹ thuật. Dataset g1–g6 có nhiều mẫu chỉ dùng 1–2 API
thầm lặng (VEH, PEB read, timing) → CAPE không có nguyên liệu để chấm.

### Thêm: chỉ 9/40 mẫu đã từng chạy CAPE

31 mẫu chưa có report nào (g1_01, g1_02, g1_06, g1_13, g2_01, g2_06, g2_08,
g2_17, g3_*, g4_02/06/14, g5_02/04/05/07, g6_01/02/12, g7_02–05, g8_01–05).
Mọi kết luận "không bắt được" hiện chỉ dựa trên 9 mẫu.

---

## 2. Đối chiếu "loader không ngon" — câu trả lời cho nghi ngờ của bạn

Kiểm tra 3 mẫu g1 bằng grep hành vi:

- `g1_06_local_section`: `CreateFileMappingA(PAGE_EXECUTE_READWRITE) + MapViewOfFile + CreateThread` — có RWX mapping thật, có stub x64 thực thi trong section view. **Loader ngon.**
- `g1_13_fiber_injection`: `VirtualAlloc(RWX) + CreateFiber` — có RWX thật. **Loader ngon.**
- `g1_02_remote_thread`: `VirtualAllocEx + WriteProcessMemory + CreateRemoteThread` vào notepad. **Loader ngon.**

Các loader này **đủ nóng để CAPE bắt** (tương tự loader_inject_remote đạt 7.0).
Chúng chưa từng được chạy CAPE — cần chạy đủ 40 mẫu trước khi kết luận dataset hỏng.

---

## 3. Đề xuất hành động (ưu tiên)

1. **[Hạ tầng] Bake mock C2 vào snapshot `cape2f`** — sửa nhóm 3, giúp g6 chấm đúng.
2. **[Đo lường] Chạy batch 31 mẫu còn lại qua CAPE** (`python3 -m pipeline.detectors run sources/dataset/g1_*/...exe --engines cape` sau khi build) để có data đầy đủ 40/40 trước khi sửa dataset.
3. **[Scorer] Cân nhắc thêm weight cho lặp API** (ví dụ `Process32NextW` ×216 nên ghi nhận cao hơn 1 call) hoặc tăng cap discovery. Hiện 216 lần lặp = 1 lần lẻ về điểm.
4. **[Dataset] Bổ sung biến thể "nóng" cho các nhóm thầm lặng** — mỗi mẫu g4/g2 hiện tại nên có bản companion thực hiện cùng kỹ thuật kèm 1 runtime IOC (vd. g4 có bản ghi registryRunMRU/audit file; g2_04 VEH kèm section mapping RWX).
5. **[Tài liệu] Ghi threats-to-validity**: g4 (anti-analysis thuần) không đo được bằng dynamic signature — đúng bản chất, không phải bug.

---

## 4. Số liệu đính kèm

| Mẫu | Campaign | malscore | Behavior score | Evidence chính |
|---|---|---|---|---|
| g8_01 tripwire | g8-tripwire-probe | 6.0 | **7.0 HIGH_RISK** | creates_suspended_process, injection_write_process, resumethread_remote_process |
| g1_03 early_bird | test-fix-cape-g1 | — | 8.0 HIGH_RISK | injection_rwx, thread_unbacked_memory |
| g4_01 | cape-g4-g6-probe | 2.7 | 0.0 (scorer mới) | — (inline asm, 0 API) |
| g4_07 | cape-g4-g6-probe | — | 0.0 (scorer mới) | — (GetTickCount64 không match sig) |
| g2_04 | cape-rule-probe | 3.0 | 1.6 (scorer mới) | registers_vectored_exception_handler |
| g5_01 | cape-rule-probe | 3.4 | 1.0 (scorer mới) | enumerates_running_processes (cap 1.0) |
| g6_03 | cape-g4-g6-probe | — | 1.0 | dead_connect (mock C2 thiếu) |
