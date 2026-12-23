# EMBER Fine-tune Report — MinGW Benign Calibration

**Ngày:** 2026-12-21
**Model gốc:** `EMBER2024_PE.model` (500 trees, LightGBM)
**Model mới:** `EMBER2024_PE_mingw_finetuned.model` (691 trees = 500 base + 191 mới)
**Script:** `ember_finetune/finetune_ember.py`
**Corpus:** `ember_finetune/benign_corpus/` (12 synthetic benign "lookalike") + g7 controls (5) + `loader_benign_utility` (1) + 24 malware MinGW-built

---

## 1. Kết quả fine-tune

| Tập đánh giá | Base FP/TP @0.5 | Fine-tuned FP/TP @0.5 |
|---|---|---|
| **12 benign MinGW lookalike** (RWX alloc, self-write, dyn resolve, XOR decode, VEH, anti-debug check, loopback HTTP, COM, crypto, enum, file CRUD, suspended thread) | **12/12 FP** | **0/12 FP** ⭐ |
| Holdout benign (5) | 5/5 FP | 0/5 FP |
| **24 malware MinGW-built** (dataset/advanced) | 24/24 TP | **24/24 TP** |
| Holdout malware (6) | 6/6 TP | 6/6 TP |

**Kết quả chính: model fine-tuned phân biệt hoàn hảo benign MinGW ↔ malware MinGW
trên corpus hiện có (0 FP, 24 TP), trong khi base model FP 100% benign.**

## 2. Giới hạn đã phát hiện

1. **Windows system PE**: base FP 10/25 → ft FP 11/25. Fine-tune làm vài DLL
   benign của Microsoft tăng điểm (`apisetschema.dll` 0.27→0.92; nhiều exe hệ
   thống 0.6→0.98). Nghĩa là corpus 12+5 benign MinGW **không phủ** phân phối
   PE hệ thống; model học lại biên nhưng lệch sang MinGW domain.
   → KHÔNG promotion model này vào pipeline yet.

2. **Corpus còn nhỏ** (17 benign train). Cần mở rộng: thêm PE hệ thống thực tế
   (Windows DLL/EXE chưa ký) + biến thể benign khác cho từng nhóm hành vi.

3. **Overfit risk**: holdout 11 mẫu quá nhỏ để khẳng định khái quát. Cần
   k-fold hoặc corpus ≥100 benign trước khi tin kết quả.

## 3. Cách dùng an toàn (khuyến nghị)

1. **KHÔNG thay model live** (`config.example.json` vẫn trỏ `EMBER2024_PE.model`).
2. Giữ `pipeline.ember_calibration` (Δscore/z-score) làm metric chính khi báo cáo.
3. Model fine-tuned lưu tại `EMBER2024_PE_mingw_finetuned.model` chỉ dùng cho
   so sánh/offline study cho đến khi corpus đủ lớn.

## 4. Việc tiếp theo

1. Mở rộng corpus benign: thêm Windows system PE thực tế (không signed-check),
   corpus từ `dataset/v2/programs/`, thêm biến thể benign mỗi nhóm g1–g6.
2. Re-fine-tune với corpus mở rộng + k-fold CV + threshold sweep.
3. Đánh giá trên tập held-out độc lập (không trùng training).
4. Nếu đạt: cập nhật `pipeline/detectors/config.example.json` trỏ model mới,
   chạy lại `pipeline.ember_calibration build`, và so sánh end-to-end với baseline.

## 5. Reproduce

```bash
# 1. Sinh corpus benign
python3 ember_finetune/generate_benign_corpus.py
cd ember_finetune/benign_corpus && mkdir -p build
for f in ben_*.c; do x86_64-w64-mingw32-gcc -O2 -s -Wl,--strip-all \
  -Wl,--no-insert-timestamp "$f" -o "build/${f%.c}.exe" \
  -lkernel32 -ladvapi32 -lole32 -lwinhttp -lws2_32; done

# 2. Fine-tune
python3 ember_finetune/finetune_ember.py --extra-rounds 200
```
