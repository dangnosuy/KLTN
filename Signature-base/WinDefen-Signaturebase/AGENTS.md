# WinDefen-Signaturebase

Automated static signature test pipeline between Linux host and Windows guest VM.

## Architecture

- **Host (Linux)**:
  - SMB share: `/home/dangnosuy/Documents/UIT/KLTN/shared_payloads` (share name `shared_payloads`).
  - Listener: `server_listener.py` (Flask on `0.0.0.0:8000`).
  - Output: Logs saved in `./static_scan_reports/<filename>_<timestamp>.json`.
- **Guest (Windows)**:
  - Agent: `watcher_agent.py` running in Windows environment.
  - Monitors SMB share (`SHARED_FOLDER`, default `\\192.168.183.1\shared_payloads`).
  - Copies incoming files to `LOCAL_DROP_DIR` (`C:\Payload_Testing`) to trigger Defender real-time scan.
  - Queries Defender Event Log (Event ID 1116 = detected, 1117 = action taken) via PowerShell `Get-WinEvent`.
  - Sends detection summary back to Linux endpoint (`http://192.168.183.1:8000/report`).

## Dependencies

- **Linux Host**: `python3`, `flask`
- **Windows Guest**: Python 3, `watchdog`, `requests`, PowerShell 5.1+

## Commands

### Start Listener (Linux)
```bash
python3 server_listener.py
```

### Start Agent (Windows)
```powershell
python watcher_agent.py
```

### Test File Drop (Linux Host)
```bash
cp /path/to/payload.exe shared_payloads/
```

## Configuration Quirks

- Network: requires host-only or bridged IP reachable from Windows guest to Linux host (`192.168.183.1` hardcoded in `watcher_agent.py:11,13`). Update IPs when subnet changes.
- Permissions: `LOCAL_DROP_DIR` (`C:\Payload_Testing`) on Windows guest must allow write and Defender real-time scanning. `watcher_agent.py` requires administrative privileges if `Get-WinEvent` query against Defender operational log is restricted.
