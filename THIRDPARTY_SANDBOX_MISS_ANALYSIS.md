# Third-Party Sandbox "Behavior = An toàn" — Phân tích nguyên nhân

**Ngày:** 2026-12-21
**Phạm vi:** Hybrid Analysis, VirusTotal Behavior, Triage, FileScan (các nền tảng bạn đã upload)
**Đối tượng:** 35+ mẫu loader C `sources/dataset/g1..g7` (MinGW-built, payload = C1 proof benign)

---

## 1. Kết luận ngắn

**Không phải sandbox online "kém", mà là dataset hiện tại nằm ngoài vùng mà
behavior engine của họ được thiết kế để bắt.** Ba lý do cấu trúc:

1. **Không có "intent" độc hại thật** — payload cuối cùng là ghi file proof
   benign, không exfil, không persist thật, không C2 thật.
2. **Hành vi quá phổ biến trong benign software** — VirtualAlloc RWX +
   CreateThread chạy mỗi ngày trong Chrome/Electron/anti-cheat/game.
3. **Unknown binary ≠ malicious binary** — unsigned MinGW exe chưa từng thấy
   chỉ được gắn "unknown", không tự động thành "malicious".

Điều này **đúng thiết kế của họ** (giảm FP trên software thật) và **đúng thiết
kế của dataset bạn** (payload benign an toàn để upload). Hai thiết kế này đè
lên nhau → behavior engine im lặng.

---

## 2. Cơ chế verdict của từng nền tảng (theo tài liệu công khai)

| Nền tảng | Verdict behavior dựa vào | Ngưỡng "malicious" |
|---|---|---|
| **Hybrid Analysis** (Falcon) | Combination score: cloud reputation + static + behavior IOCs + family match | Cần behavior IOC + network/persistence indicator + family/CC signature; behavior đơn lẻ (alloc/thread) chỉ ra "suspicious items" trong report, không kéo verdict |
| **VirusTotal Behavior** | Tổng hợp sandbox partners (CAPEC, Cybele...) | Mỗi partner có scoring riêng; tab Behavior liệt kê "details" (files/registry/sockets/threads) nhưng verdict tổng phải có AV flag hoặc crowdsourced IOC |
| **Triage** | `analysis.score` 0-10 từ signatures | Signature score thường 1-3 cho memory/thread APIs; cần chain (inject + payload + C2) mới lên 5+ |
| **FileScan** | `threat_level` theo sections | Static section (ML + YARA) chiếm trọng số lớn; behavior "processes/registry" không tự nâng threat_level |

Điểm chung: **behavior "thấy nhưng không kết án"** — họ log API calls vào
report (bạn sẽ thấy trong details), nhưng verdict chỉ chuyển sang malicious
khi có **kết hợp intent** (network C2 + payload + persistence) hoặc **family
match** (hash/URL/mutex/aspect đã biết).

---

## 3. Đối chiếu từng nhóm dataset

| Nhóm | Hành vi runtime | Sandbox online sẽ thấy | Verdict dự kiến |
|---|---|---|---|
| g1 local (g1_01, g1_06, g1_13) | VirtualAlloc RWX + CreateThread/Fiber trong chính mình | Alloc + thread events | "suspicious items" nhưng verdict clean — pattern quá phổ biến |
| g1_02 remote thread | Notepad spawn + WriteProcessMemory + CreateRemoteThread | Cross-process write + remote thread | **Có thể "suspicious"**; lên "malicious" chỉ khi payload MessageBox/shellcode thật (đã có `payload_classic/` để test đúng điều này) |
| g2_04 VEH, g2_01 thread context | AddVectoredExceptionHandler / SetThreadContext | Events đơn lẻ, không chain | Clean/unknown |
| g3 PEB/hash resolve | In-process, không syscall | **Không gì cả** (hoặc chỉ module events) | Clean |
| g4 anti-analysis | PEB read inline / GetTickCount64 | **Không gì cả** | Clean |
| g5 recon | Process32Next ×216 | Process enum events | "suspicious (low)" — recon đơn thuần |
| g6 C2 | Beacon 127.0.0.1:8002 hoặc drop-network | Dead connect (PoC Triage set `network: drop`; Hybrid chặn network lab) | Clean — **không có C2 thật** |
| g7 benign | File CRUD | File events | Clean (đúng) |
| **g8 tripwire** | Hollowing sim / Run key / DNS beacon example.com / dropper / longrunner | Suspended child + WPM + resume; HKCU Run; DNS; self-copy; 30s runtime | **Đây mới là nhóm thiết kế đúng** để trigger sandbox online |

---

## 4. Nguyên nhân cốt lõi — payload không có "malicious intent"

Behavior engine được train trên **malware thật**: sau khi inject, payload làm
việc xấu (payload URL, exfil data, encrypt file, keylog, download stage 2).
Chuỗi đánh giá của họ:

```
suspicious primitive (alloc/thread/inject)  → chỉ là "hành vi đáng chú ý"
            + intent evidence (C2 IOC, payload family, exfil, persistence)
            ⇒ verdict malicious
```

Dataset của ta cố tình dừng ở bước 1 (an toàn để upload, đúng chuẩn học thuật).
Nên sandbox chỉ ghi nhận bước 1 rồi dừng — kết quả "an toàn ở behavior" là
**kết quả đúng**, không phải lỗi.

Đây cũng là lý do repo đã chuẩn bị `payload_classic/` (MessageBoxA — payload
"classic" công khai, an toàn): để tách bạch **loader technique** vs **payload
intent**. Nếu upload cả 3 bản classic mà Hybrid vẫn clean → họ không đánh giá
loader technique; nếu g1_02/g1_03 (cross-process) bị flag mà g1_01 (local)
không → họ có technique-level signal.

---

## 5. Fix theo từng lớp

### Lớp A — Kỳ vọng & diễn giải (không cần sửa gì)
Ghi vào threats-to-validity: sandbox online đánh giá **intent + reputation**,
không phải **technique primitive**. Kết quả "clean behavior" trên g1-g6 không
mâu thuẫn với CAPE nội bộ phát hiện 7-8 điểm — hai hệ thống đo 2 thứ khác nhau.

### Lớp B — Dataset (đã có nền móng, cần mở rộng)
1. **Nhóm g8** đã đi đúng hướng (tripwire). Mở rộng: mỗi nhóm g1-g6 cần 1
   "positive-control companion" có intent-safe nhưng behavior-nóng:
   - g1 companion: remote thread + payload kiểu `payload_classic` (MessageBox)
   - g6 companion: beacon tới DNS trỏ về host lab (không internet thật)
   - g5 companion: enum + đọc LSASS-like process name (không dump)
2. **Tăng runtime** để tránh anti-evasion fast-exit: thêm Sleep 3-5s cuối main
   (giữ proof trước đó) — g8_05 đã làm mẫu này.

### Lớp C — Cấu hình submit (sửa PoC script)
1. Triage: bỏ `defaults.network=drop` cho g6 (dùng `defaults.network=free` hoặc
   dedicated) — nếu không g6 chắc chắn dead connect.
2. Triage: tăng `defaults.timeout` lên 120-180s cho g8_05.
3. VT Behavior: dùng "rewritten to run in translated environment" không thay
   được — chọn partner có behavior chi tiết (CAPEC) khi đọc report.
4. Hybrid: bật "Save traffic/PCAP" và đọc tab "Behavior Signatures" thay vì
   verdict tổng — kỹ thuật nằm ở đó.

### Lớp D — Đo lường so sánh chuẩn
Không so sánh verdict "malicious/clean" mà so sánh **behavior events**:
- Hybrid: `behavior_signatures` count + names
- Triage: `signatures[]` (name, score, ttp)
- VT: `behavior.details` (files, registry, sockets, process_tree)
- CAPE nội bộ: `evidence[]` từ scorer
So sánh **overlap của event sets** (Jaccard) thay vì verdict — đây mới là số
liệu dùng được cho luận văn (E4 held-out transfer trong thesis-proposal).

---

## 6. Việc nên làm ngay (ưu tiên)

1. **Upload `payload_classic/` 3 bản** (g1_01/02/03 msgbox) lên Hybrid + Triage
   → trả lời câu hỏi sandbox có technique-level signal không.
2. **Upload cả 5 g8 tripwire** lên Hybrid + Triage (đây là nhóm thiết kế để
   trigger họ) → xác nhận baseline "detectable" của dataset.
3. Sửa `triage_poc.py`: g6 network free, timeout 120s+.
4. Viết `thirdparty_sandbox/compare.py`: gom report 4 nền tảng + CAPE,
   tính Jaccard event overlap per sample → bảng so sánh E4.
