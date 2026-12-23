#!/usr/bin/env python3
from flask import Flask, request, jsonify
import json
import os
import hashlib
from datetime import datetime

app = Flask(__name__)
OUTPUT_DIR = "./static_scan_reports"
SHARED_DIR = "/home/dangnosuy/Documents/UIT/KLTN/shared_payloads"
if not os.path.exists(SHARED_DIR):
    SHARED_DIR = "./shared_payloads"
os.makedirs(OUTPUT_DIR, exist_ok=True)

def calc_file_hashes(filepath):
    if not os.path.exists(filepath):
        return "N/A", "N/A", 0
    md5 = hashlib.md5()
    sha256 = hashlib.sha256()
    size = os.path.getsize(filepath)
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest(), size

@app.route("/report", methods=["POST"])
def receive_report():
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No JSON received"}), 400

    filename = data.get("filename", "unknown")
    status = data.get("status", "UNKNOWN")
    detected = data.get("defender_detected", False)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Tính hash trực tiếp trên máy Linux host (tránh lỗi SMB lock trên Windows)
    shared_file_path = os.path.join(SHARED_DIR, filename)
    md5_val, sha256_val, file_size = calc_file_hashes(shared_file_path)
    data["sha256"] = sha256_val
    data["md5"] = md5_val
    data["file_size_bytes"] = file_size

    print("\n" + "=" * 70)
    print(f"[*] BÁO CÁO PHÂN TÍCH CHỮ KÝ TĨNH DEFENDER: {filename}")
    print("=" * 70)
    print(f"[+] SHA256              : {sha256_val}")
    print(f"[+] MD5                 : {md5_val}")
    print(f"[+] Kích thước          : {file_size} bytes")
    print(f"[+] Trạng thái trên đĩa : {status}")
    print(f"[+] Bị Defender bắt     : {detected}")

    events = data.get("events", [])
    if events:
        print(f"\n[!] CHI TIẾT TƯỜNG TẬN DEFENDER ({len(events)} sự kiện độc lập):")
        for i, ev in enumerate(events, 1):
            print(f"  ── [Sự kiện #{i} - Event ID {ev.get('Id')}] ──────────────────────────────")
            print(f"      ├─ Mã độc nhận diện   : {ev.get('ThreatName')}")
            print(f"      ├─ Mức độ (Severity)  : {ev.get('Severity')} (ID: {ev.get('SeverityID', 'N/A')})")
            print(f"      ├─ Phân loại (Category): {ev.get('Category')} (ID: {ev.get('CategoryID', 'N/A')})")
            print(f"      ├─ Kiểu phát hiện     : {ev.get('DetectionType', 'N/A')} (Concrete=Chữ ký tĩnh, Heuristic=Luật suy đoán)")
            print(f"      ├─ Nguồn phát hiện    : {ev.get('DetectionOriginName', ev.get('DetectionOrigin', 'N/A'))}")
            print(f"      ├─ Tiến trình quét    : {ev.get('ProcessName', 'N/A')} (PID: {ev.get('ProcessID', 'N/A')})")
            print(f"      ├─ Hành động xử lý    : {ev.get('Action', 'N/A')} (ID: {ev.get('ActionID', 'N/A')})")
            print(f"      ├─ Chữ ký (Sig Ver)   : {ev.get('SignatureVersion', 'N/A')}")
            print(f"      ├─ Antivirus Engine   : {ev.get('EngineVersion', 'N/A')}")
            print(f"      ├─ Product Version    : {ev.get('ProductVersion', 'N/A')}")
            print(f"      ├─ Đường dẫn tệp      : {ev.get('Path', 'N/A')}")
            print(f"      └─ Thời gian phát hiện: {ev.get('TimeCreated')}")
    else:
        print("[v] Không ghi nhận cảnh báo. File vượt qua chữ ký tĩnh Defender.")

    sys_info = data.get("defender_system_info", {})
    if sys_info:
        print(f"\n[*] Cấu hình bảo vệ Windows Guest:")
        print(f"    ├─ Antivirus Sig Ver : {sys_info.get('AntivirusSignatureVersion', 'N/A')}")
        print(f"    ├─ Engine Version    : {sys_info.get('EngineVersion', 'N/A')}")
        print(f"    ├─ Real-Time Scan    : {sys_info.get('RealTimeProtectionEnabled', 'N/A')}")
        print(f"    └─ Behavior Monitor  : {sys_info.get('BehaviorMonitorEnabled', 'N/A')}")

    out_file = os.path.join(OUTPUT_DIR, f"{filename}_{timestamp}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    print(f"\n[+] Đã lưu log chi tiết đầy đủ vào: {out_file}")
    print("=" * 70)

    return jsonify({"status": "success", "received_file": filename}), 200

if __name__ == "__main__":
    print("[*] API Server Linux đang lắng nghe tại port 8000...")
    app.run(host="0.0.0.0", port=8000)
