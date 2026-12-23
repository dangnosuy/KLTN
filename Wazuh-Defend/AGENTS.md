# Wazuh Defend Behavior Pipeline

Pipeline đánh giá khả năng nhận diện hành vi động của **Wazuh EDR/SIEM** (kết hợp Sysmon trên Windows VM) tương tự **Elastic Defend EDR** (`Elastic-Defend`) và **Windows Defender Behavior** (`Behavior-base`).

## Kiến trúc hệ thống

```
Linux Host (Dev/Orchestration)                  Windows Guest VM (Sandbox)
─────────────────────────────                  ──────────────────────────
[shared_payloads/<sample>.exe] ──────(SMB)───> wazuh_behavior_agent.py (Watchdog)
                                                        │
                                               Copy vào C:\Wazuh_Testing\
                                               Rải 4 decoy files (.xlsx, .docx, .jpg, .txt)
                                               Thực thi mẫu (20s timeout)
                                               Monitor child processes, net conns, decoys
                                                        │
                                               Wazuh Agent + Sysmon trên VM
                                               bắt event & đẩy về Wazuh Manager (Port 1514)
                                                        │
server_listener.py (Port 8003) <────(POST)──── Kết thúc phiên chạy, gửi execution metadata
  │
  ├─ Trả ngay HTTP 200 (không làm treo VM)
  ├─ Background Thread: Polling Wazuh Indexer (Port 9200)
  │    Index: wazuh-alerts-4.x-*
  │    Filter: process name / sha256 + time window
  ├─ Bóc tách rule level, rule description, Sysmon Event ID, MITRE ATT&CK
  └─ Xuất báo cáo: ./wazuh_scan_reports/<filename>_<timestamp>.json
```

## Các cổng mạng và phân tách

| Pipeline | Port | Listener Script | Engine |
|---|---|---|---|
| Static Signature | `8000` | `Signature-base/WinDefen-Signaturebase/server_listener.py` | Win Defender Static |
| Frida Verification | `8000` | `amvs/amvs_server.py` | AMVS Dynamic Frida |
| Defender Behavior | `8001` | `Behavior-base/server_listener.py` | Win Defender Behavior |
| Elastic Defend EDR | `8002` | `Elastic-Defend/server_listener.py` | Elastic Defend Behavior |
| **Wazuh Defend EDR** | **`8003`** | `Wazuh-Defend/server_listener.py` | Wazuh SIEM + Sysmon Behavior |
| Wazuh Indexer (OpenSearch) | `9200` | Local Indexer (`admin:aQm6A86sgKiEwmOHJ*uT*4vLYqkPzz*g`) | Storage & Query Alerts |
| Wazuh Dashboard | `443` | Web UI (`https://192.168.183.1/`) | Dashboard Web |
| Wazuh API | `55000` | REST API (`wazuh:24tDa+kbFn8YXj2f*VofNmpPEM+zQ05b`) | Manager API |

## Hướng dẫn vận hành

### 1. Khởi động Listener trên Linux Host
```bash
python3 Wazuh-Defend/server_listener.py
```

### 2. Khởi động Agent trên Windows Guest VM
Chạy dưới quyền **Administrator** trong PowerShell trên máy Windows VM:
```powershell
python wazuh_behavior_agent.py
```

### 3. Thả mẫu thử vào Shared Folder
```bash
cp /path/to/sample.exe shared_payloads/
```

### 4. Kết quả đầu ra
Báo cáo JSON được lưu tại `Wazuh-Defend/wazuh_scan_reports/<filename>_<timestamp>.json`:
- `metadata`: `filename`, `sha256`, `md5`, `file_size_bytes`, `evaluated_at`
- `execution_telemetry`:
  - `execution_status`
  - `main_pid`
  - `child_processes[]`
  - `network_connections[]`
  - `decoy_file_modifications` (`created`, `modified`, `deleted`)
- `wazuh_behavior`:
  - `detected` (`true`/`false` dựa trên rule level >= 7, hoặc level >= 5 kèm MITRE tactic nguy hiểm như Execution/Evasion, hoặc nhóm quy tắc bất thường như malware/rootcheck/process-anomalies)
  - `suspicious_alert_count`
  - `total_alert_count`
  - `suspicious_alerts[]`: bóc tách chi tiết `rule_id`, `rule_level`, `rule_description`, `mitre_attack`, `channel`, `event_id`, `image`, `command_line`
