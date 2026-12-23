import os
import shutil
import time
import json
import subprocess
import requests
from watchdog.observers.polling import PollingObserver as Observer
from watchdog.events import FileSystemEventHandler

# --- CẤU HÌNH ĐƯỜNG DẪN & API ---
SHARED_FOLDER = r"\\192.168.183.1\shared_payloads"
LOCAL_DROP_DIR = r"C:\Payload_Testing"
LINUX_API_URL = "http://192.168.183.1:8002/report"

os.makedirs(LOCAL_DROP_DIR, exist_ok=True)

# Khử trùng lặp sự kiện watchdog trong vòng 10 giây
PROCESSED_RECENT = {}

def query_mpcomputer_status():
    """Lấy thông tin phiên bản động cơ Defender và cấu hình bảo vệ."""
    ps_script = """
    $sig = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($sig) {
        [PSCustomObject]@{
            AntivirusSignatureVersion     = $sig.AntivirusSignatureVersion
            AntivirusSignatureLastUpdated = if ($sig.AntivirusSignatureLastUpdated) { $sig.AntivirusSignatureLastUpdated.ToString("o") } else { $null }
            EngineVersion                 = $sig.EngineVersion
            ProductVersion                = $sig.AMProductVersion
            RealTimeProtectionEnabled     = $sig.RealTimeProtectionEnabled
            BehaviorMonitorEnabled        = $sig.BehaviorMonitorEnabled
            IoavProtectionEnabled         = $sig.IoavProtectionEnabled
        } | ConvertTo-Json
    }
    """
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], capture_output=True, text=True)
        out = proc.stdout.strip()
        return json.loads(out) if out else {}
    except Exception:
        return {}

DEFENDER_INFO = query_mpcomputer_status()

def trigger_defender_scan(target_path):
    """
    Kích hoạt Defender kiểm tra chữ ký tĩnh:
    1. Đọc byte đầu để kích hoạt bộ lọc On-Access WdFilter
    2. Gọi Start-MpScan chủ động quét file này
    """
    clean_path = target_path.replace("'", "''")
    ps_cmd = f"""
    $p = '{clean_path}'
    if (Test-Path $p) {{
        try {{ [System.IO.File]::ReadAllBytes($p) | Out-Null }} catch {{ }}
        Start-MpScan -ScanType CustomScan -ScanPath $p -ErrorAction SilentlyContinue | Out-Null
    }}
    """
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, timeout=10)
    except Exception:
        pass

def parse_origin_type(code):
    """Giải mã Detection Origin Type trong XML Defender."""
    origins = {
        "1": "Local Machine (Tập tin cục bộ)",
        "2": "Network Share (Thư mục mạng)",
        "3": "Internet / Download",
        "4": "Removable Media (USB/Ổ di động)",
        "5": "Unknown / Heuristic"
    }
    return origins.get(str(code), f"Code {code}")

def query_defender_events(target_filename, search_window_seconds=45):
    """
    Trích xuất toàn diện Event 1116 (Phát hiện) và 1117 (Hành động) từ XML Schema Defender:
    - Threat Name, Severity (ID + Name), Category (ID + Name)
    - Detection Type (Concrete, Heuristic, Cloud...)
    - Detection Origin (Local, Network...)
    - Process Name & Process ID kích hoạt
    - Engine Version & Security Intelligence Version tại thời điểm bắt
    """
    clean_filename = target_filename.replace("'", "''")
    ps_script = f"""
    $startTime = (Get-Date).AddSeconds(-{search_window_seconds})
    $events = Get-WinEvent -FilterHashtable @{{
        LogName = 'Microsoft-Windows-Windows Defender/Operational'
        Id = 1116, 1117
        StartTime = $startTime
    }} -ErrorAction SilentlyContinue

    $results = @()
    foreach ($e in $events) {{
        $xml = [xml]$e.ToXml()
        $dataMap = @{{}}
        foreach ($item in $xml.Event.EventData.Data) {{
            $name = $item.GetAttribute('Name')
            if ($name) {{
                $val = if ($item.'#text') {{ $item.'#text' }} else {{ $item.InnerText }}
                $dataMap[$name] = $val
            }}
        }}

        $path = $dataMap['Path']
        $threatName = $dataMap['Threat Name']

        if ($path -like "*{clean_filename}*" -or ($path -like "*Payload_Testing*" -and $threatName)) {{
            $results += [PSCustomObject]@{{
                Id                          = $e.Id
                TimeCreated                 = $e.TimeCreated.ToString("o")
                ThreatName                  = $threatName
                Severity                    = $dataMap['Severity Name']
                SeverityID                  = $dataMap['Severity ID']
                Category                    = $dataMap['Category Name']
                CategoryID                  = $dataMap['Category ID']
                DetectionType               = $dataMap['Detection Type Name']
                DetectionOrigin             = $dataMap['Detection Origin Type']
                Action                      = $dataMap['Action Name']
                ActionID                    = $dataMap['Action ID']
                Path                        = $path
                ProcessName                 = $dataMap['Process Name']
                ProcessID                   = $dataMap['Process ID']
                EngineVersion               = $dataMap['Engine Version']
                SignatureVersion            = $dataMap['Security Intelligence Version']
                ProductVersion              = $dataMap['Product Version']
                ErrorCode                   = $dataMap['Error Code']
            }}
        }}
    }}
    $results | ConvertTo-Json -Depth 4
    """
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], capture_output=True, text=True)
        if proc.stderr:
            print(f"[!] PowerShell stderr: {proc.stderr.strip()}")
        out = proc.stdout.strip()
        if out:
            parsed = json.loads(out)
            items = [parsed] if isinstance(parsed, dict) else parsed
            # Bổ sung giải nghĩa nguồn phát hiện và khử trùng lặp
            dedup_events = []
            seen_keys = set()
            for it in items:
                it["DetectionOriginName"] = parse_origin_type(it.get("DetectionOrigin"))
                # Key khử lặp trùng lặp cùng Threat, Id, DetectionType
                key = (it.get("Id"), it.get("ThreatName"), it.get("DetectionType"), it.get("Action"))
                if key not in seen_keys:
                    seen_keys.add(key)
                    dedup_events.append(it)
            return dedup_events
        return []
    except Exception as err:
        print(f"[-] Lỗi parse event: {err}")
        return [{"error": str(err)}]

class PayloadDropHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return

        source_path = event.src_path
        filename = os.path.basename(source_path)

        if filename.startswith("~") or filename.endswith(".tmp"):
            return

        now = time.time()
        if filename in PROCESSED_RECENT and (now - PROCESSED_RECENT[filename]) < 10:
            return
        PROCESSED_RECENT[filename] = now

        print(f"\n[*] Phát hiện file mới từ share: {filename}")
        time.sleep(1) # Chờ máy host hoàn tất ghi SMB

        target_local_path = os.path.join(LOCAL_DROP_DIR, filename)

        # 1. Copy sang ổ đĩa cục bộ Windows
        try:
            shutil.copy2(source_path, target_local_path)
            print(f"[+] Đã chuyển file vào ổ đĩa cục bộ: {target_local_path}")
        except Exception as e:
            print(f"[-] Lỗi copy file: {e}")
            return

        # 2. Kích hoạt quét chữ ký tĩnh Defender
        print("[*] Đang kích hoạt Defender kiểm tra chữ ký tĩnh...")
        trigger_defender_scan(target_local_path)
        time.sleep(3)

        # 3. Kiểm tra file tồn tại trên đĩa hay bị cách ly
        file_survived = os.path.exists(target_local_path)
        status = "SURVIVED" if file_survived else "DELETED_BY_DEFENDER"

        # 4. Trích xuất chi tiết Event log từ XML schema
        events = query_defender_events(filename)
        detected = (len(events) > 0) or (not file_survived)
        print(f"[+] Trạng thái: {status} | Defender bắt: {detected} ({len(events)} sự kiện độc lập)")

        # 5. Gửi toàn bộ dữ liệu phân tích về server Linux
        payload = {
            "filename": filename,
            "status": status,
            "defender_detected": detected,
            "events": events,
            "defender_system_info": DEFENDER_INFO
        }

        try:
            res = requests.post(LINUX_API_URL, json=payload, timeout=10)
            print(f"[+] Đã đẩy kết quả về Linux API: HTTP {res.status_code}")
        except Exception as e:
            print(f"[-] Không thể kết nối tới Linux API: {e}")

        # 6. Dọn dẹp file còn sót nếu có
        if os.path.exists(target_local_path):
            try:
                os.remove(target_local_path)
            except Exception:
                pass

if __name__ == "__main__":
    print(f"[*] Windows Watcher đang theo dõi thư mục: {SHARED_FOLDER}")
    if DEFENDER_INFO:
        print(f"[*] Defender Sig: {DEFENDER_INFO.get('AntivirusSignatureVersion')} | Engine: {DEFENDER_INFO.get('EngineVersion')}")
    event_handler = PayloadDropHandler()
    observer = Observer()
    observer.schedule(event_handler, SHARED_FOLDER, recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
