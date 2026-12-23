#!/usr/bin/env python3
"""
Wazuh Defend Behavior Analysis Server Listener (Linux Host)
Receives dynamic execution telemetry from Windows Guest VM, returns HTTP 200 immediately,
and polls Wazuh Indexer (OpenSearch on port 9200) in background to capture Sysmon & Wazuh alerts.
"""
import os
import sys
import json
import time
import hashlib
import threading
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# --- CONFIGURATION ---
PORT = 8003
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wazuh_scan_reports")
SHARED_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "shared_payloads")
if not os.path.exists(SHARED_DIR):
    SHARED_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shared_payloads")

WAZUH_INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "https://127.0.0.1:9200")
WAZUH_USER = os.getenv("WAZUH_USER", "admin")
WAZUH_PASS = os.getenv("WAZUH_PASS", "aQm6A86sgKiEwmOHJ*uT*4vLYqkPzz*g")
WAZUH_AUTH = (WAZUH_USER, WAZUH_PASS)
WAZUH_AGENT_ID = os.getenv("WAZUH_AGENT_ID", "001")
ALERT_INDEX_PATTERN = "wazuh-alerts-4.x-*"

POLL_INTERVAL_SECONDS = 5
MAX_POLL_ATTEMPTS = 6

os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(SHARED_DIR, exist_ok=True)


def calc_file_hashes(filepath):
    """Calculate MD5 and SHA256 on Linux host to prevent SMB file locking."""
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


def query_wazuh_alerts_once(process_name, time_from, time_to, sha256_hash=None):
    """Query Wazuh Indexer for alerts matching process name, sha256, or time window."""
    should_clauses = [
        # Sysmon process & target file
        {"wildcard": {"data.win.eventdata.image": f"*{process_name}*"}},
        {"wildcard": {"data.win.eventdata.targetFilename": f"*{process_name}*"}},
        {"wildcard": {"data.win.eventdata.parentImage": f"*{process_name}*"}},
        # Windows Security channel (EID 4688)
        {"wildcard": {"data.win.eventdata.newProcessName": f"*{process_name}*"}},
        {"wildcard": {"data.win.eventdata.parentProcessName": f"*{process_name}*"}},
        # Generic logs
        {"match_phrase": {"full_log": process_name}}
    ]

    if sha256_hash and sha256_hash != "N/A":
        # Sysmon hashes field is keyword: 'MD5=...,SHA256=<HASH>,IMPHASH=...'
        should_clauses.append({"wildcard": {"data.win.eventdata.hashes": f"*{sha256_hash.upper()}*"}})
        should_clauses.append({"wildcard": {"data.win.eventdata.hashes": f"*{sha256_hash.lower()}*"}})

    must_clauses = [
        {"term": {"agent.id": WAZUH_AGENT_ID}},
        {
            "bool": {
                "should": should_clauses,
                "minimum_should_match": 1
            }
        }
    ]

    query = {
        "query": {
            "bool": {
                "must": must_clauses,
                "filter": [
                    {
                        "range": {
                            "@timestamp": {
                                "gte": time_from,
                                "lte": time_to
                            }
                        }
                    }
                ]
            }
        },
        "sort": [{"@timestamp": "asc"}],
        "size": 100
    }

    try:
        resp = requests.post(
            f"{WAZUH_INDEXER_URL}/{ALERT_INDEX_PATTERN}/_search",
            auth=WAZUH_AUTH,
            verify=False,
            json=query,
            timeout=10
        )
        if resp.status_code == 200:
            hits = resp.json().get("hits", {}).get("hits", [])
            return [h["_source"] for h in hits]
        else:
            print(f"[-] Wazuh Indexer returned HTTP {resp.status_code}: {resp.text[:200]}")
            return []
    except Exception as e:
        print(f"[-] Wazuh Indexer query error: {e}")
        return []


def parse_wazuh_alert(src):
    """Normalize Wazuh alert record into clean schema."""
    rule = src.get("rule", {})
    mitre = rule.get("mitre", {})
    data_win = src.get("data", {}).get("win", {})
    event_data = data_win.get("eventdata", {})
    sys_info = data_win.get("system", {})

    mitre_list = []
    t_ids = mitre.get("id", [])
    tactics = mitre.get("tactic", [])
    techniques = mitre.get("technique", [])

    # Robust handling for variable-length MITRE arrays in Wazuh alerts
    max_len = max(len(t_ids), len(techniques), 1) if (t_ids or techniques) else 0
    for idx in range(max_len):
        tid = t_ids[idx] if idx < len(t_ids) else (t_ids[0] if t_ids else "N/A")
        tech = techniques[idx] if idx < len(techniques) else (techniques[0] if techniques else "Unknown")
        tac = tactics[idx] if idx < len(tactics) else (", ".join(tactics) if tactics else "Unknown")
        mitre_list.append({
            "id": tid,
            "tactic": tac,
            "technique": tech
        })

    level = rule.get("level", 0)
    groups = rule.get("groups", [])
    desc = rule.get("description", "")

    # High-risk MITRE tactics indicating active compromise/evasion
    HIGH_RISK_TACTICS = {
        "execution", "defense evasion", "privilege escalation",
        "persistence", "credential access", "lateral movement", "impact"
    }
    has_high_risk_mitre = any(
        any(hrt in str(m.get("tactic", "")).lower() for hrt in HIGH_RISK_TACTICS)
        for m in mitre_list
    )

    SUSPICIOUS_GROUPS = {
        "malware", "rootcheck", "sysmon_process-anomalies",
        "sysmon_eid8_detections", "sysmon_eid10_detections"
    }

    # Suspicious indicator:
    # 1. Rule level >= 7 (Wazuh high/critical alert threshold)
    # 2. Rule level >= 4 AND associated with high-risk MITRE tactic (Execution, Evasion, Persistence, etc.)
    # 3. Explicit suspicious rules: 92052 (abnormal process spawned cmd.exe)
    # 4. Known threat groups: malware, rootcheck, process-anomalies, injection
    rule_id_str = str(rule.get("id"))
    is_suspicious = (
        level >= 7
        or (level >= 4 and has_high_risk_mitre)
        or rule_id_str in ["92052"]
        or any(g in SUSPICIOUS_GROUPS for g in groups)
    )

    return {
        "timestamp": src.get("@timestamp"),
        "rule_id": rule.get("id"),
        "rule_level": level,
        "rule_description": desc,
        "rule_groups": groups,
        "is_suspicious": is_suspicious,
        "mitre_attack": mitre_list,
        "event_id": sys_info.get("eventID"),
        "channel": sys_info.get("channel"),
        "image": event_data.get("image") or event_data.get("newProcessName"),
        "command_line": event_data.get("commandLine"),
        "parent_image": event_data.get("parentImage") or event_data.get("parentProcessName"),
        "target_filename": event_data.get("targetFilename"),
        "hashes": event_data.get("hashes")
    }


def background_poll_and_report(data, filename, sha256_val, md5_val, file_size, timestamp):
    """Background worker: Polls Wazuh Indexer for up to 30s to correlate alerts."""
    exec_start = data.get("exec_start_iso")
    exec_end = data.get("exec_end_iso")
    exec_status = data.get("execution_status", "UNKNOWN")

    if exec_start:
        try:
            st = datetime.fromisoformat(exec_start.replace("Z", "+00:00"))
            time_from = (st - timedelta(seconds=30)).isoformat()
        except Exception:
            time_from = "now-5m"
    else:
        time_from = "now-5m"

    if exec_end:
        try:
            et = datetime.fromisoformat(exec_end.replace("Z", "+00:00"))
            time_to = (et + timedelta(seconds=90)).isoformat()
        except Exception:
            time_to = "now"
    else:
        time_to = "now"

    print(f"\n[*] [Wazuh Background] Polling Wazuh for '{filename}' ({MAX_POLL_ATTEMPTS} attempts, interval {POLL_INTERVAL_SECONDS}s)...")
    print(f"[*] Time window: {time_from} -> {time_to}")

    all_raw_hits = []
    seen_keys = set()

    for attempt in range(1, MAX_POLL_ATTEMPTS + 1):
        time.sleep(POLL_INTERVAL_SECONDS)
        print(f"[*] [Poll #{attempt}/{MAX_POLL_ATTEMPTS}] Querying Wazuh Indexer for '{filename}'...")

        raw_hits = query_wazuh_alerts_once(
            process_name=filename,
            time_from=time_from,
            time_to=time_to,
            sha256_hash=sha256_val
        )

        new_count = 0
        for h in raw_hits:
            key = (h.get("@timestamp"), h.get("rule", {}).get("id"), h.get("id"))
            if key not in seen_keys:
                seen_keys.add(key)
                all_raw_hits.append(h)
                new_count += 1

        if new_count > 0:
            print(f"[+] [Poll #{attempt}] Captured {new_count} new alert(s) (Total: {len(all_raw_hits)})")

        parsed_temp = [parse_wazuh_alert(h) for h in all_raw_hits]
        suspicious_hits = [a for a in parsed_temp if a["is_suspicious"]]

        # Early exit if high severity threat is confirmed
        if suspicious_hits and attempt >= 2:
            print(f"[+] Early stop: Detected {len(suspicious_hits)} suspicious Wazuh alert(s) at poll #{attempt}.")
            break

    parsed_alerts = [parse_wazuh_alert(h) for h in all_raw_hits]
    suspicious_alerts = [a for a in parsed_alerts if a["is_suspicious"]]
    wazuh_detected = len(suspicious_alerts) > 0

    print("\n" + "=" * 75)
    print(f"[*] WAZUH DEFEND EVALUATION RESULT: {filename}")
    print("=" * 75)
    print(f"[+] SHA256                 : {sha256_val}")
    print(f"[+] Execution Status       : {exec_status}")
    print(f"[+] Wazuh Behavior Detected: {wazuh_detected} ({len(suspicious_alerts)} suspicious / {len(parsed_alerts)} total alert(s))")

    if suspicious_alerts:
        print(f"\n[!] SUSPICIOUS BEHAVIOR ALERTS ({len(suspicious_alerts)}):")
        for i, a in enumerate(suspicious_alerts, 1):
            print(f"  ── [Alert #{i}] Level {a['rule_level']} (Rule {a['rule_id']}) ────────────────")
            print(f"     Description : {a['rule_description']}")
            if a["mitre_attack"]:
                mitre_str = ", ".join(f"{m['technique']} ({m['id']})" for m in a["mitre_attack"])
                print(f"     MITRE ATT&CK: {mitre_str}")
            if a["channel"]:
                print(f"     Channel/EID : {a['channel']} (EID: {a['event_id']})")
    print("=" * 75 + "\n")

    report = {
        "metadata": {
            "filename": filename,
            "sha256": sha256_val,
            "md5": md5_val,
            "file_size_bytes": file_size,
            "evaluated_at": datetime.now(timezone.utc).isoformat()
        },
        "execution_telemetry": {
            "execution_status": exec_status,
            "exec_start_iso": exec_start,
            "exec_end_iso": exec_end,
            "main_pid": data.get("main_pid"),
            "child_processes": data.get("child_processes", []),
            "network_connections": data.get("network_connections", []),
            "decoy_file_modifications": data.get("decoy_file_modifications", {})
        },
        "wazuh_behavior": {
            "detected": wazuh_detected,
            "suspicious_alert_count": len(suspicious_alerts),
            "total_alert_count": len(parsed_alerts),
            "suspicious_alerts": suspicious_alerts,
            "all_alerts": parsed_alerts
        }
    }

    report_filename = f"{filename}_{timestamp}.json"
    report_path = os.path.join(OUTPUT_DIR, report_filename)
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)
    print(f"[+] Saved standardized report to: {report_path}")


@app.route("/wazuh_behavior_report", methods=["POST"])
def receive_behavior_report():
    data = request.json
    if not data:
        return jsonify({"error": "No JSON payload provided"}), 400

    filename = data.get("filename")
    if not filename:
        return jsonify({"error": "Missing filename"}), 400

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    local_sample_path = os.path.join(SHARED_DIR, filename)
    md5_val, sha256_val, file_size = calc_file_hashes(local_sample_path)

    print(f"\n[+] Received execution report from Windows Agent for: {filename}")
    print(f"    - Execution Status : {data.get('execution_status')}")
    print(f"    - Main PID         : {data.get('main_pid')}")
    print(f"    - Child Processes  : {len(data.get('child_processes', []))}")
    print(f"    - Net Connections  : {len(data.get('network_connections', []))}")

    worker = threading.Thread(
        target=background_poll_and_report,
        args=(data, filename, sha256_val, md5_val, file_size, timestamp),
        daemon=True
    )
    worker.start()

    return jsonify({
        "status": "accepted",
        "message": f"Wazuh background query initiated for {filename}",
        "sha256": sha256_val
    }), 200


if __name__ == "__main__":
    print(f"[*] Wazuh Defend Behavior Listener starting on 0.0.0.0:{PORT}...")
    print(f"[*] Output directory       : {OUTPUT_DIR}")
    print(f"[*] Shared payload watch   : {SHARED_DIR}")
    print(f"[*] Wazuh Indexer URL      : {WAZUH_INDEXER_URL}")
    print(f"[*] Wazuh Alert Index      : {ALERT_INDEX_PATTERN}")
    print(f"[*] Ready for Windows Agent POST at http://192.168.183.1:{PORT}/wazuh_behavior_report")
    app.run(host="0.0.0.0", port=PORT, debug=False)
