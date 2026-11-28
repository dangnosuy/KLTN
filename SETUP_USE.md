# HƯỚNG DẪN THIẾT LẬP VÀ VẬN HÀNH TOÀN BỘ HỆ THỐNG (SETUP_USE.md)

Tài liệu này cung cấp hướng dẫn từng bước chuẩn xác để thiết lập môi trường, cài đặt dependencies, cấu hình detector, chuẩn bị dataset và chạy toàn bộ các phương pháp baseline, proposed algorithm cũng như pipeline kiểm thử tĩnh/động.

---

## 1. Yêu Cầu Hệ Thống & Môi Trường

### 1.1. Host OS & Phần Cứng
- **Hệ điều hành Host:** Linux (Ubuntu 22.04 LTS hoặc Linux x86_64 tương đương).
- **CPU/RAM:** Tối thiểu 8 cores, 16GB RAM (khuyến nghị 32GB nếu chạy song song VMware/CAPE).
- **Phần mềm ảo hóa (tùy chọn cho dynamic evaluation):** VMware Workstation Pro với tiện ích dòng lệnh `vmrun`.

### 1.2. Công Cụ & Trình Biên Dịch C
Hệ thống sử dụng MinGW-w64 để biên dịch mã nguồn C sang tệp thực thi Windows PE x86_64:
```bash
sudo apt-get update
sudo apt-get install -y build-essential gcc-mingw-w64-x86-64 clang llvm clamav clamav-daemon
sudo freshclam
```

### 1.3. Môi Trường Python & Thư Viện ML
Toàn bộ worker ML và pipeline chuẩn quy định đường dẫn virtualenv tại `~/Documents/venv`:
```bash
# Tạo virtualenv tại ~/Documents/venv
python3 -m venv ~/Documents/venv
source ~/Documents/venv/bin/activate

# Cài đặt các thư viện lõi
pip install --upgrade pip setuptools wheel
pip install numpy scipy lightgbm tensorflow torch torchvision pefile requests yara-python tqdm pandas

# Cài đặt thư viện trích xuất đặc trưng EMBER (thrember hoặc ember)
pip install thrember
```

---

## 2. Chuẩn Bị & Cấu Hình Detector (Detection Engines)

Hệ thống hỗ trợ 5 engines đánh giá chính (theo `pipeline/detectors/`):

### 2.1. ClamAV (Static Signature)
- Yêu cầu dịch vụ `clamav-daemon` hoạt động hoặc nhị phân `clamscan` trong `PATH`.
- Kiểm tra:
  ```bash
  clamscan --version
  ```

### 2.2. EMBER 2024 & MalConv (Static Machine Learning)
Các checkpoint mô hình nằm trong thư mục `Signature-base/`:
- **EMBER Model:** `Signature-base/ML-based/EMBER2024/ember2024_models/EMBER2024_Win64.model` (hoặc `EMBER2024_PE.model`).
- **MalConv Checkpoint:** `Signature-base/ML-based/malconv/` (TensorFlow/Keras model đọc 1 MiB raw bytes đầu PE).
- Kiểm tra tính sẵn sàng của 3 engines tĩnh cục bộ:
  ```bash
  source ~/Documents/venv/bin/activate
  python3 -m pipeline.detectors doctor --engines clamav,ember,malconv
  ```

### 2.3. Windows Defender CLI Offline (Tùy chọn Dynamic/VM)
- Cần một máy ảo Windows chạy trên VMware Workstation có Snapshot tên `normal_real`.
- Thiết lập một lần trong PowerShell Administrator của Guest VM:
  ```powershell
  New-Item -ItemType Directory -Path C:\DetectorScans -Force
  Add-MpPreference -ExclusionPath 'C:\DetectorScans'
  Set-MpPreference -MAPSReporting 0 -SubmitSamplesConsent 2 -DisableBlockAtFirstSeen $true
  ```
- Lưu lại Snapshot `normal_real`.
- Sao chép và cấu hình biến môi trường trên Host:
  ```bash
  cp pipeline/vmrun.env.example pipeline/vmrun.env
  # Điền VMRUN_VMX, VM_GUEST_USER, VM_GUEST_PASSWORD vào pipeline/vmrun.env
  set -a; source pipeline/vmrun.env; set +a
  ```

### 2.4. CAPE Sandbox (Tùy chọn Dynamic Behavior)
- Dịch vụ CAPE chạy tại `http://localhost:8000` (hoặc cấu hình URL trong `pipeline/detectors/config.example.json`).
- Cung cấp `CAPE_API_TOKEN` qua biến môi trường nếu bật xác thực API.
- Hàm tính điểm hành vi tái sử dụng tại `heldout/cape_behavior_score.py` (ngưỡng phát hiện $\ge 4.0/10$).

---

## 3. Cấu Trúc Dataset Mã Nguồn & Ràng Buộc C1 Verifier

### 3.1. Cấu Trúc Bộ Dữ Liệu
Mã nguồn C được tổ chức tại hai thư mục chính:
1. `sources/dataset/`: 35 mẫu C thuộc 7 nhóm kỹ thuật MITRE ATT&CK và nhóm đối chứng:
   - `g1_process_injection/`
   - `g2_process_hollowing/`
   - `g3_api_hook_evasion/` (VD: `g3_02_hash_djb2.c`)
   - `g4_anti_analysis/` (VD: `g4_01_peb_debugger.c`)
   - `g5_persistence/`
   - `g6_lateral_simulation/`
   - `g7_benign_controls/` (VD: `g7_01_file_crud.c`)
2. `dataset/advanced/sources/baseline/`: Tập mẫu XOR-encoded gốc cho benchmark truyền thống (`local_exec_xor.c`, `map_view_xor.c`, `anti_debug_exec_xor.c`, v.v.).

### 3.2. Cổng Kiểm Chứng Hành Vi C1 (C1 Behavior Verifier Gate)
- Định nghĩa trong `sources/verifier/c1_verifier.py`.
- Cơ chế: Biên dịch nhị phân với MinGW (`x86_64-w64-mingw32-gcc`), thực thi mô phỏng qua Wine/Sandbox hoặc kiểm tra trạng thái toàn vẹn CRC32 canary proof.
- Ba trạng thái phản hồi:
  - `PASSED`: Biên dịch thành công và bảo toàn hành vi cốt lõi.
  - `BUILD_FAIL`: Vi phạm ngữ pháp C, thiếu header hoặc lỗi liên kết cú pháp.
  - `UNDETERMINED` / `FAIL`: Crash runtime hoặc đảo ngược nhánh rẽ điều kiện hệ thống.
- **Quy tắc phạt:** Mọi mẫu vi phạm Verifier Gate đều bị gán `Fitness = 0.0`.

---

## 4. Chạy Kiểm Thử Đơn Vị (Hermetic Unit Tests)

Toàn bộ test suites được thiết kế độc lập, không phụ thuộc VM hay dịch vụ ngoài:
```bash
# Kích hoạt venv
source ~/Documents/venv/bin/activate

# Chạy toàn bộ unit tests
python3 -m unittest discover -s pipeline/tests -p 'test_*.py'

# Chạy kiểm thử từng module cụ thể:
python3 -m unittest pipeline.tests.test_detectors
python3 -m unittest pipeline.tests.test_bandit
python3 -m unittest pipeline.tests.test_ga_only
python3 -m unittest pipeline.tests.test_single_agent
python3 -m unittest pipeline.tests.test_hybrid_fixed
python3 -m unittest pipeline.tests.test_proposed
```

---

## 5. Hướng Dẫn Chạy Từng Baseline Đơn Lẻ

Các thuật toán nhận đầu vào là một file mã nguồn C (`.c`), áp dụng biến đổi và đánh giá qua câu lệnh score:
```bash
SCORE_CMD="python3 -m pipeline.ga_only.static_score {source} --engines clamav,ember,malconv"
```

### Baseline 1: Original (Ground Truth)
Đo lường mức độ phát hiện của mẫu gốc không biến đổi:
```bash
python3 -m pipeline.ga_only.static_score sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c --engines clamav,ember,malconv
```

### Baseline 2: Random Search
Chọn ngẫu nhiên toán tử từ pool mà không dùng hàm mục tiêu:
```bash
python3 -m pipeline.random_search run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --output baseline_results/random_search/g3_02 \
  --score-command "$SCORE_CMD" \
  --budget 8 \
  --k-actions 2 \
  --seed 42
```

### Baseline 3: Heuristic (Deterministic Obfuscation)
Áp dụng công thức biến đổi tĩnh cố định (Control Flow Flattening, Dead Code, Renaming):
```bash
python3 -m pipeline.heuristic run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --recipe pipeline/heuristic/native_recipe.json \
  --output baseline_results/heuristic/g3_02 \
  --score-command "$SCORE_CMD"
```

### Baseline 4: GA-Only (Giải thuật di truyền thuần)
Tối ưu hóa chuỗi toán tử bằng Tournament Selection và Crossover/Mutation nhị phân:
```bash
python3 -m pipeline.ga_only run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --output baseline_results/ga_only/g3_02 \
  --score-command "$SCORE_CMD" \
  --population-size 4 \
  --generations 2 \
  --chromosome-length 2 \
  --max-evaluations 8 \
  --seed 42
```

### Baseline 5: Bandit (Multi-Armed Bandit Thompson Sampling)
Mô hình hóa toán tử biến đổi qua phân phối Beta:
```bash
python3 -m pipeline.bandit run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --output baseline_results/bandit/g3_02 \
  --score-command "$SCORE_CMD" \
  --budget 8 \
  --max-actions 2 \
  --seed 42
```

### Baseline 6: Single-Agent (LLM Reflexion Loop)
Yêu cầu endpoint LLM tương thích OpenAI (ví dụ Qwen 2.5 / 3.8):
```bash
python3 -m pipeline.single_agent run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --output baseline_results/single_agent/g3_02 \
  --score-command "$SCORE_CMD" \
  --model "cf/@cf/qwen/qwen2.5-coder-32b-instruct" \
  --target ember \
  --max-attempts 2
```

### Baseline 7: Multi-Agent
Tác nhân phân vai (Planner, Coder, Reviewer):
```bash
python3 -m pipeline.multi_agent run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --output baseline_results/multi_agent/g3_02 \
  --score-command "$SCORE_CMD" \
  --model "cf/@cf/qwen/qwen2.5-coder-32b-instruct" \
  --target ember \
  --max-attempts 2
```

### Baseline 8: Hybrid Fixed (EoH GA + LLM)
Kết hợp GA và LLM theo tỷ lệ cứng định kỳ:
```bash
python3 -m pipeline.hybrid_fixed run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --output baseline_results/hybrid_fixed/g3_02 \
  --score-command "$SCORE_CMD" \
  --population-size 4 \
  --generations 2 \
  --chromosome-length 2 \
  --llm-fraction 0.25 \
  --model "ag/gemini-3.8-flash" \
  --seed 42
```

### Baseline 9 / Proposed Method (C2 Coordinator + NSGA-II + Reflexion)
Mô hình đề xuất cốt lõi tối ưu đa mục tiêu (Fitness & Compactness) và can thiệp ngữ nghĩa thích nghi:
```bash
python3 -m pipeline.proposed run sources/dataset/g3_api_hook_evasion/g3_02_hash_djb2.c \
  --pool pipeline/mutators/native_pool.json \
  --output baseline_results/proposed/g3_02 \
  --score-command "$SCORE_CMD" \
  --population-size 4 \
  --generations 2 \
  --chromosome-length 2 \
  --stagnation-patience 1 \
  --max-llm-calls 2 \
  --model "cf/@cf/qwen/qwen2.5-coder-32b-instruct" \
  --seed 42
```

---

## 6. Thực Thi Tự Động Toàn Bộ Benchmark Suite

Để chạy tái lập toàn bộ thí nghiệm và xuất bảng báo cáo tự động:

### 6.1. Chạy Benchmark Đối Đầu Đầy Đủ (4 Baselines vs Proposed Method trên C1 Dataset)
Script điều phối thực nghiệm:
```bash
source ~/Documents/venv/bin/activate
python3 run_full_baseline_rebenchmark.py
```
- **Kết quả xuất ra tại:**
  - `baseline_results/full_baseline_rebenchmark/rebenchmark_summary.json`
  - `baseline_results/full_baseline_rebenchmark/rebenchmark_table.csv`
- Báo cáo phân tích tương ứng: `BENCHMARK_FULL_BASELINES_REPORT.md`.

### 6.2. Chạy Benchmark Bộ Mẫu Nâng Cao XOR
```bash
source ~/Documents/venv/bin/activate
python3 run_baseline_suite.py
```
- Quét qua 5 mẫu XOR (`local_exec_xor.c`, `map_view_xor.c`, `anti_debug_exec_xor.c`, `timestomp_exec_xor.c`, `unhook_exec_xor.c`).
- Tổng hợp bảng so sánh độ hội tụ, tỷ lệ bypass và thời gian tại `baseline_results/`.

---

## 7. Khắc Phục Sự Cố & Lưu Ý (Troubleshooting)

1. **Lỗi `ModuleNotFoundError: No module named 'thrember'` hoặc `lightgbm`:**
   - Đảm bảo luôn kích hoạt virtualenv tại `~/Documents/venv`:
     ```bash
     source ~/Documents/venv/bin/activate
     ```
2. **Lỗi `x86_64-w64-mingw32-gcc: command not found`:**
   - Cài đặt gói cross-compiler: `sudo apt-get install -y gcc-mingw-w64-x86-64`.
3. **Lỗi Timeout khi gọi LLM Agent:**
   - Kiểm tra endpoint LLM cục bộ hoặc cloud proxy (mặc định tại `http://127.0.0.1:20128/v1` hoặc config API keys tương ứng trong môi trường shell).
4. **Không chạy tệp nhị phân độc hại trực tiếp trên Host Linux:**
   - Chỉ biên dịch và quét tĩnh trên Host; việc kích nổ hành vi động chỉ được thực hiện trong môi trường cô lập (CAPE Sandbox hoặc snapshot VM riêng).
