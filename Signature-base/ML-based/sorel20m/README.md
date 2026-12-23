# SOREL-20M PE Malware Detector

Tích hợp mô hình Deep Neural Network từ nghiên cứu **SOREL-20M: A Large Scale Benchmark Dataset for Malicious PE Detection** (Sophos AI & ReversingLabs, 2020).

## 1. Kiến trúc mô hình
- **Base Network**: 3-layer Feed-Forward Neural Network (MLP) với `[512, 512, 128]` hidden units, LayerNorm, ELU activation và Dropout.
- **Input**: 2,381 chiều đặc trưng cấu trúc PE (EMBER 2.0).
- **Multi-task Heads**:
  - `malware_head`: Xác suất phân loại độc hại (Sigmoid).
  - `count_head`: Dự đoán số lượng vendor AV phát hiện (Poisson NLL).
  - `tag_head`: Dự đoán 11 SMART tags (`adware`, `flooder`, `ransomware`, `dropper`, `spyware`, `packed`, `crypto_miner`, `file_infector`, `installer`, `worm`, `downloader`).

## 2. Cách sử dụng

### Quét một file PE:
```bash
python3 predict.py /path/to/sample.exe
```

### Quét xuất định dạng JSON (cho benchmark tự động):
```bash
python3 predict.py /path/to/sample.exe --json
```

### Quét cả thư mục:
```bash
python3 predict.py /path/to/malware_dir/
```
