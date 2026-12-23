# Elastic Defend Behavior Pipeline

Pipeline đánh giá khả năng nhận diện hành vi động của **Elastic Defend EDR** (Fleet / Elasticsearch SIEM) so sánh đối chiếu với **Windows Defender Behavior Monitoring** (`Behavior-base`).

## Kiến trúc hệ thống

```
Linux Host (Dev/Orchestration)              Windows Guest VM (Sandbox)
─────────────────────────────              ──────────────────────────
[shared_payloads/<sample>.exe] ──(SMB)──>  elastic_behavior_agent.py (Watchdog)
                                                    │
                                           Copy vào C:\Elastic_Testing\run_<ts>\
                                           Rải 4 decoy files (.xlsx, .docx, .jpg, .txt)
                                           Thực thi mẫu (20s timeout)
                                           Monitor child processes, net conns, decoys
                                                    │
                                           Elastic Agent trên VM tự động bắt
                                           behavior telemetry & đẩy về Elasticsearch
                                                    │
server_listener.py (Port 8002) <──(POST)── Kết thúc phiên chạy, gửi execution metadata
  │
  ├─ Settle time (10s) chờ ES index
  ├─ Query ES (.alerts-security.alerts-default)
  │    Filter: event.code: "behavior" + process.name + time range
  ├─ Bóc tách API telemetry, memory region, call stack, MITRE ATT&CK
  └─ Xuất báo cáo: ./elastic_scan_reports/<filename>_<timestamp>.json
```

## Các cổng mạng và phân tách

| Pipeline | Port | Listener Script | Engine |
|---|---|---|---|
| Static Signature | `8000` | `Signature-base/WinDefen-Signaturebase/server_listener.py` | Win Defender Static |
| Frida Verification | `8000` | `amvs/amvs_server.py` | AMVS Dynamic Frida |
| Defender Behavior | `8001` | `Behavior-base/server_listener.py` | Win Defender Behavior |
| **Elastic Defend EDR** | **`8002`** | `Elastic-Defend/server_listener.py` | Elastic Defend Behavior |

*Lưu ý*: Port `8002` hoàn toàn độc lập, có thể chạy song song với `Behavior-base` (port `8001`) để đo đạc đồng thời cùng một mẫu thử trên cả 2 EDR/AV engines.

## Hướng dẫn vận hành

### 1. Khởi động Listener trên Linux Host
```bash
python3 Elastic-Defend/server_listener.py
```

### 2. Khởi động Agent trên Windows Guest VM
Chạy dưới quyền Administrator trong PowerShell:
```powershell
python elastic_behavior_agent.py
```

### 3. Thả mẫu thử vào Shared Folder
```bash
cp /path/to/sample.exe shared_payloads/
```

### 4. Kết quả đầu ra
Báo cáo JSON được lưu tại `Elastic-Defend/elastic_scan_reports/<filename>_<timestamp>.json` với schema đồng bộ với `Behavior-base`:
- `filename`, `sha256`, `md5`, `file_size_bytes`
- `execution_status`
- `elastic_behavior_detected` (bool)
- `elastic_behavior_alert_count` (int)
- `elastic_alerts[]`: bóc tách chi tiết `api_name`, `api_summary`, `api_behaviors`, `memory_region_protection`, `call_stack_summary`, `mitre_attack`
- `child_processes[]`
- `network_connections[]`
- `decoy_file_modifications` (created, modified, deleted)
