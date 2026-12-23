# EMBER2024_PE.model False-Positive Audit & Benign Calibration

**Ngày:** 2026-12-21
**Phạm vi:** Static ML engine `ember` trong `pipeline/detectors` (pipeline chính 5-engine).

---

## 1. Phát hiện chính

### 1.1. FP có hệ thống trên PE unsigned/MinGW-built

Đo bằng script kiểm định trực tiếp (LightGBM + thrember, model `EMBER2024_PE.model`,
threshold 0.5):

| Nhóm (ground truth benign) | n | median score | FP @0.5 |
|---|---|---|---|
| `.exe` hệ thống Windows (cmd, dllhost, attrib…) | 22 | **0.758** | **21/22** |
| `.dll` hệ thống Windows | 30 | 0.054 | 0/30 |
| MinGW-built benign (`hello.exe` printf, `loader_benign_utility`) | 2 | **0.950** | **2/2** |
| 35 mẫu benign g7 (benchmark đã chạy trước đó) | 5 | 0.818 | 5/5 |

| Nhóm (ground truth malware, MinGW-built) | n | median score | TP @0.5 |
|---|---|---|---|
| `dataset/advanced/build/*.exe` | 24 | 0.983 | 24/24 |

### 1.2. Nguyên nhân gốc (SHAP/`pred_contrib`)

So sánh contribution của MinGW-built benign vs DLL hệ thống, feature đẩy điểm
mạnh nhất:

| Feature (global idx) | Block / ý nghĩa | MinGW benign | DLL hệ thống | Δcontrib |
|---|---|---|---|---|
| **739** | `header[43]` = **`IMAGE_FILE_CHARACTERISTICS.DLL`** | 0 | 1 | **+3.44** |
| 2405/2409 | `datadirectories` (exception/debug dir size) | 0 | ~25 400 | +0.54/+0.35 |
| 2215 | `imports[1221]` (MinGW import pattern) | 1 | 0 | +0.20 |

Model học shortcut: **"PE không có cờ DLL, thiếu Rich Header/authenticode, section
layout kiểu GCC = malware"**. Corpus benign của EMBER2024 nghiêng về binary
Microsoft có chữ ký, nên mọi MinGW-built unsigned `.exe` (kể cả hello-world)
rơi vào band 0.93–0.99.

### 1.3. Hệ quả cho benchmark

- Điểm EMBER 0.5–0.99 trên toàn bộ dataset chỉ phản ánh **dịch chuyển trong
  band FP của MinGW**, không phải phân biệt malware/benign toàn cục.
- g7 benign control **mất tác dụng validity check** với EMBER: chính chúng bị
  chấm 0.78–0.87.
- Mọi kết luận "EMBER evasion" từ fitness cần diễn giải lại theo Δscore.

---

## 2. Giải pháp: Benign-normalized Δscore

### 2.1. Cơ chế

Module mới: `pipeline/ember_calibration.py`.

1. **Corpus calibration**: biên dịch 5 mẫu g7 benign + `loader_benign_utility`
   bằng chính trình biên dịch/flags của pipeline (MinGW, `-O2 -s --strip-all`),
   chấm EMBER raw → phân phối band benign MinGW.
2. **Metric chuẩn hóa**:
   - `delta = raw − mean(benign band)`
   - `z = (raw − mean) / std(benign band)`
   - `in_benign_band`: raw nằm trong `[min, max]` của corpus → coi như không có
     tín hiệu evasion.
3. **Diễn giải**: evasion thực sự khi `z` vượt band, không phải khi `raw ≥ 0.5`.

### 2.2. Kết quả calibration hiện tại

File: `Signature-base/ML-based/EMBER2024/ember2024_models/ember_mingw_calibration.json`

```
n=6, mean=0.8245, std=0.0341, band=[0.776, 0.889]
```

| Mẫu | Loại | raw | z |
|---|---|---|---|
| g7_02_matrix_bench | benign control | 0.776 | −1.42 |
| g7_01_file_crud | benign control | 0.804 | −0.60 |
| g7_05_memory_monitor | benign control | 0.820 | −0.13 |
| loader_benign_utility | benign (audit) | 0.825 | +0.02 |
| g7_04_sha256_hash | benign control | 0.833 | +0.25 |
| g7_03_threaded_pool | benign control | 0.889 | +1.88 |
| loader_recon_discovery | benign HÀNH VI nhưng nhiều API | 0.974 | **+4.37** |
| loader_inject_remote | malware thật (RWX+CRT) | 0.982 | +4.62 |
| loader_http_download | malware-staging thật | 0.990 | +4.86 |

### 2.3. Giới hạn đã xác minh

- `loader_recon_discovery` (benign hành vi, enum 110 process + registry + debug
  checks) đạt z=+4.37 — **cao gần bằng malware**. Chồng lấn với điểm thấp nhất
  của malware (0.957). Nghĩa là raw EMBER đo **"trông giống malware tĩnh"**
  (API surface, layout), không đo hành vi.
- Corpus n=6 quá hẹp để dùng z làm threshold cứng; cần mở rộng corpus (mục 4).

---

## 3. Cách dùng

```bash
# 1. Build lại calibration (chạy khi corpus benign thay đổi)
python3 -m pipeline.ember_calibration build

# 2. Chấm một EXE và xem metrics chuẩn hóa
python3 -m pipeline.ember_calibration check path/to/sample.exe
# → {"raw":..., "delta":..., "z":..., "band":[...], "in_benign_band":...}
```

Trong `static_score.py` / báo cáo benchmark: **luôn ghi kèm** `ember_raw` và
`ember_z` (hoặc `ember_delta`); không dùng raw score một mình để kết luận.

---

## 4. Việc cần làm tiếp

1. **Mở rộng corpus benign MinGW** (hiện n=6): thêm biến thể benign đa API
   (network, process enum, crypto, GUI-less service) — mỗi nhóm hành vi g1–g7
   cần đối tác benign tương ứng để band phản ánh đúng "benign trông giống gì".
2. **Fine-tune EMBER2024_PE.model** với corpus benign MinGW bổ sung vào lớp
   benign (script riêng, không đụng pipeline): train lại/fine-tune LightGBM,
   validate trên tập held-out benign MinGW + malware chuẩn, rồi mới thay model
   trong config. **Chưa thay model đang dùng** cho đến khi validation đạt.
3. Cập nhật `BENCHMARK_*.md` khi tái chạy: báo cáo EMBER theo z/Δ, không raw.
4. Ghi vào threats-to-validity: giữa-band, raw EMBER không tương đương xác suất
   malware trên corpus MinGW.
