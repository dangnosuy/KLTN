# MalConv Engine — Điều tra nguyên nhân "luôn chấm 0.0000"

**Ngày:** 2026-12-21
**Engine:** `malconv` trong `pipeline/detectors/static.py`
**Model:** `Signature-base/ML-based/malconv/Reference/ember-malconv/malconv.h5`
**Kết luận ngắn:** không phải lỗi code — **model pretrained (EMBER2018) không có tín hiệu trên domain PE của ta**; nó hoạt động đúng trên domain gốc (DikeDataset) nhưng trả ~1e-10 cho toàn bộ mẫu MinGW của repo.

---

## 1. Bằng chứng: model *không* bị hỏng

Test model trực tiếp (không qua pipeline) trên DikeDataset (cùng thư mục với model,
ground truth):

| Nhóm | n | Score range |
|---|---|---|
| DikeDataset benign | 15 | 0.0000 – 0.9727 (vài FP do entropy cao 7.98) |
| DikeDataset malware | 15 | 0.0000 – 1.0000 (phần lớn ~1.0) |

→ Model load được (TF 2.22), kiến trúc đúng (Embedding 257→8, 2×Conv1D kernel500/stride500,
gated Multiply, GlobalMaxPooling, Dense 128, Dense 1 sigmoid), output trong [0,1],
phân biệt được trên domain gốc.

## 2. Vấn đề: score ≈ 0 cho **toàn bộ** mẫu của repo

| Tập | n | Score |
|---|---|---|
| `dataset/advanced/build/*.exe` (24 malware MinGW) | 24 | **~1e-12 – 1e-10** |
| `cape_score_audit/build/*.exe` (4 loader) | 4 | 5.9e-8 – 4.8e-8 |
| `sources/dataset/g7` benign | 5 | ~1e-11 |
| Wine `system32/*.exe` (Microsoft benign) | 5 | 4e-9 – 1.5e-5 |
| `crt_inject.exe` qua pipeline | 1 | **1.702e-10** (đã xác nhận) |

Không phân biệt benign/malware — tất cả đều 0.

## 3. Nguyên nhân gốc — model học "compiler/section fingerprint"

Thí nghiệm occlusion (thay từng đoạn 500 bytes của một Dike malware score=1.0 bằng
bytes của `crt_inject`):

| Đoạn thay (chunk 500B) | Score sau khi thay |
|---|---|
| **chunks 0–10 (= 5KB đầu, PE header + section table)** | **1.0 → 0.024** |
| chunks 10–20 | 0.9987 |
| chunks 50–60 | 0.9982 |
| chunks 100–110 | 0.9997 |
| chunks 200–210 | 0.9983 |

→ **Quyết định phân loại nằm gần như hoàn toàn ở ~5KB đầu (PE header + section
layout)**, không phải ở payload/nội dung thân file. So sánh header:

| | crt_inject (MinGW) | Dike malware (MSVC) |
|---|---|---|
| sections | `.text .data .rdata .pdata .xdata .bss .idata .CRT .tls .reloc` | `.text .rdata .data .rsrc` |
| SizeOfHeaders | 1536 | 4096 |
| entropy file | 5.39 | 7.73 |

MinGW gcc `-O2 -s` tạo header/section layout hoàn toàn khác MSVC — và model EMBER2018
học "header MSVC + packed sections = malware", nên mọi MinGW-built (kể cả benign)
rơi về 0.

Kiểm chứng thêm: random-fill nội dung file repo (tăng entropy) **không** làm score
tăng (2e-7 – 6.8e-6) — xác nhận không phải entropy mà là header fingerprint.

## 4. Vì sao model này không dùng được trong benchmark

1. **Domain mismatch**: EMBER2018 training corpus gần như toàn PE MSVC; repo build
   bằng MinGW-w64 → out-of-distribution hoàn toàn.
2. **Trong benchmark cũ**: mọi bảng report đều ghi `MalConv = 0.0000` cho mọi row —
   engine này thực tế **không đóng góp gì** vào fitness (trọng số 0.10 trong
   `BALANCED_STATIC_WEIGHTS` vẫn cộng 1.0 clean cho mọi mẫu → "thưởng oan" 0.1).
3. Không phải lỗi adapter `malconv_official.py` (dtype/padding đều đúng — đã test
   `pad=0`, `int32`, `float32`, repeat nhiều lần, đều cho cùng kết quả ~0).

## 5. Các lựa chọn xử lý

| Phương án | Ưu | Nhược |
|---|---|---|
| **A. Bỏ `malconv` khỏi pipeline** (hoặc gán weight 0) | Đơn giản, loại nhiễu "thưởng oan 0.1" khỏi fitness | Mất 1 engine (nhưng nó đang vô dụng) |
| **B. Fine-tune** trên corpus MinGW (cùng cách đã làm EMBER) | Có signal thực, tái dùng `ember_finetune/` corpus | Cần corpus malware+benign MinGW lớn (hiện 24+21); TF retrain chậm |
| **C. Thay model** bằng bản `src/` (DikeDataset) | Code có sẵn `predict.py` | **Không có weights `.h5`** trong repo — phải tự train từ DikeDataset (552MB có sẵn!) |
| **D. Ghi nhận là "compiler-artifact detector"** | Trung thực khoa học | Không dùng được cho evasion benchmark |

**Khuyến nghị**: (A) ngay — gán weight 0 cho malconv + ghi rõ limitation trong luận văn;
(B/C) nếu muốn giữ engine — train lại MalConv từ DikeDataset (có sẵn 552MB benign+malware)
+ thêm MinGW corpus.

## 6. Việc cần sửa ngay (nếu muốn benchmark "trung thực")

`pipeline/ga_only/static_score.py`:

```python
BALANCED_STATIC_WEIGHTS = {"ember": 0.70, "clamav": 0.20}
# Đang thiếu 'malconv' → nó vẫn được tính weight 1.0 khi weighted=False!
```

Trong `score_source`, khi `weighted=False` mọi engine weight = 1.0 → malconv cộng thêm
1.0 "clean" giả tạo vào mọi mẫu → fitness bị thổi lên hệ số đều. Cách sửa: đưa
`malconv` weight tường minh (0 hoặc vào BALANCED_STATIC_WEIGHTS với 0.10) và ghi
chú lý do.
