#!/usr/bin/env python3
"""
Elastic Defend Behavior Analysis Server Listener (Linux Host)
Receives dynamic execution reports from Windows Guest, immediately acknowledges
the agent (HTTP 200), and polls Elasticsearch asynchronously in the background
to reliably capture both real-time endpoint alerts and scheduled SIEM alerts.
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
PORT = 8002
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "elastic_scan_reports")
SHARED_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "shared_payloads")

ES_URL = os.getenv("ES_URL", "https://localhost:9201")
ES_USER = os.getenv("ES_USER", "elastic")
ES_PASS = os.getenv("ES_PASS", "UXZCvzc5BNI_J1k6-z+2")
ES_AUTH = (ES_USER, ES_PASS)

# Search both real-time Elastic Agent ingest stream and Kibana scheduled rule alerts
ALERT_INDICES = ["logs-endpoint.alerts-*", ".alerts-security.alerts-default"]

# Polling parameters
POLL_INTERVAL_SECONDS = 5   # Ping ES every 5 seconds
MAX_POLL_ATTEMPTS = 6       # Total wait budget: 30 seconds

os.makedirs(OUTPUT_DIR, exist_ok=True)
os.makedirs(SHARED_DIR, exist_ok=True)


def calc_file_hashes(filepath):
    """Calculate MD5 and SHA256 directly on Linux host to prevent Windows SMB locks."""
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


def query_elastic_alerts_once(process_name, time_from, time_to, sha256_hash=None):
    """Query Elasticsearch once across all alert indices."""
    query = {
        "query": {
            "bool": {
                "must": [
                    {
                        "bool": {
                            "should": [
                                {"term": {"process.name": process_name}},
                                {"wildcard": {"process.executable": f"*{process_name}*"}},
                                {"wildcard": {"kibana.alert.reason": f"*{process_name}*"}},
                                {"term": {"file.hash.sha256": sha256_hash or ""}}
                            ],
                            "minimum_should_match": 1
                        }
                    }
                ],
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

    hits_by_id = {}
    for idx in ALERT_INDICES:
        try:
            resp = requests.get(
                f"{ES_URL}/{idx}/_search",
                auth=ES_AUTH,
                verify=False,
                json=query,
                timeout=10
            )
            if resp.status_code == 200:
                for h in resp.json().get("hits", {}).get("hits", []):
                    # Prefer deduplication key from unique event.id or Elasticsearch document ID
                    doc_id = (
                        h.get("_source", {}).get("event", {}).get("id")
                        or h.get("_source", {}).get("kibana.alert.uuid")
                        or h.get("_id")
                    )
                    if doc_id not in hits_by_id:
                        hits_by_id[doc_id] = h["_source"]
        except Exception as e:
            print(f"[-] ES query error on {idx}: {e}")

    return list(hits_by_id.values())


def parse_alert_source(src):
    """Extract behavior and malware telemetry and MITRE ATT&CK mappings."""
    proc = src.get("process", {})
    proc_ext = proc.get("Ext", {})
    api_info = proc_ext.get("api", {})
    mem_info = proc_ext.get("memory_region", {})
    thread_ext = proc.get("thread", {}).get("Ext", {})

    mitre_list = []
    for th in src.get("threat", []):
        tactic_name = th.get("tactic", {}).get("name")
        tactic_id = th.get("tactic", {}).get("id")
        for tech in th.get("technique", []):
            tech_name = tech.get("name")
            tech_id = tech.get("id")
            sub_id = None
            if tech.get("subtechnique"):
                sub_id = tech["subtechnique"][0].get("id")
            mitre_list.append({
                "tactic": f"{tactic_name} ({tactic_id})" if tactic_id else tactic_name,
                "technique": f"{tech_name} ({sub_id or tech_id})" if (tech_id or sub_id) else tech_name
            })

    rule_name = (
        src.get("kibana.alert.rule.name")
        or src.get("message")
        or src.get("rule", {}).get("name")
    )
    severity = src.get("kibana.alert.severity") or src.get("event", {}).get("severity")
    risk = src.get("kibana.alert.risk_score") or src.get("event", {}).get("risk_score")
    event_code = (
        src.get("event", {}).get("code")
        or src.get("kibana.alert.original_event", {}).get("code")
    )

    return {
        "timestamp": src.get("@timestamp"),
        "rule_name": rule_name,
        "severity": severity,
        "risk_score": risk,
        "event_code": event_code,
        "process_name": proc.get("name"),
        "process_pid": proc.get("pid"),
        "api_name": api_info.get("name"),
        "api_summary": api_info.get("summary"),
        "api_behaviors": api_info.get("behaviors", []),
        "api_parameters": api_info.get("parameters", {}),
        "memory_region_protection": mem_info.get("region_protection"),
        "call_stack_summary": thread_ext.get("call_stack_summary"),
        "mitre_attack": mitre_list,
        "reason": src.get("kibana.alert.reason") or src.get("message")
    }


def background_poll_and_report(data, filename, sha256_val, md5_val, file_size, timestamp):
    """
    Background worker: Polls Elasticsearch every POLL_INTERVAL_SECONDS
    for up to MAX_POLL_ATTEMPTS (30s total) to capture all alerts.
    """
    exec_start = data.get("exec_start_iso")
    exec_end = data.get("exec_end_iso")
    exec_status = data.get("execution_status", "UNKNOWN")

    # Time window: start - 30s to end + 60s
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

    print(f"\n[*] [Background Task] Starting ES poll loop for '{filename}' ({MAX_POLL_ATTEMPTS} attempts, interval {POLL_INTERVAL_SECONDS}s)...")
    print(f"[*] Time window: {time_from} -> {time_to}")

    all_raw_hits = []
    seen_ids = set()

    for attempt in range(1, MAX_POLL_ATTEMPTS + 1):
        time.sleep(POLL_INTERVAL_SECONDS)
        print(f"[*] [Poll #{attempt}/{MAX_POLL_ATTEMPTS}] Querying Elasticsearch for '{filename}'...")

        raw_hits = query_elastic_alerts_once(
            process_name=filename,
            time_from=time_from,
            time_to=time_to,
            sha256_hash=sha256_val
        )

        new_found = 0
        for h in raw_hits:
            doc_id = (
                h.get("event", {}).get("id")
                or h.get("kibana.alert.uuid")
                or str(h.get("@timestamp")) + str(h.get("message"))
            )
            if doc_id not in seen_ids:
                seen_ids.add(doc_id)
                all_raw_hits.append(h)
                new_found += 1

        if new_found > 0:
            print(f"[+] [Poll #{attempt}] Discovered {new_found} new alert(s) (Total so far: {len(all_raw_hits)})")

        # If behavior alert is already captured, we can finish early after a short confirmation
        behavior_hits = [
            h for h in all_raw_hits
            if (h.get("event", {}).get("code") == "behavior"
                or h.get("kibana.alert.original_event", {}).get("code") == "behavior")
        ]
        if behavior_hits and attempt >= 2:
            print(f"[+] Early stop: Captured {len(behavior_hits)} dynamic behavior alert(s) on poll #{attempt}.")
            break

    # Parse all captured alerts
    parsed_alerts = [parse_alert_source(h) for h in all_raw_hits]
    behavior_alerts = [a for a in parsed_alerts if a.get("event_code") == "behavior"]
    file_alerts = [a for a in parsed_alerts if a.get("event_code") == "malicious_file"]
    behavior_detected = len(behavior_alerts) > 0
    file_detected = len(file_alerts) > 0

    print("\n" + "=" * 75)
    print(f"[*] ELASTIC DEFEND EVALUATION RESULT: {filename}")
    print("=" * 75)
    print(f"[+] SHA256                   : {sha256_val}")
    print(f"[+] Execution Status         : {exec_status}")
    print(f"[+] Elastic Behavior Detected: {behavior_detected} ({len(behavior_alerts)} behavior alert(s))")
    print(f"[+] Elastic File Detected    : {file_detected} ({len(file_alerts)} file alert(s))")

    if behavior_alerts:
        print(f"\n[!] BEHAVIOR ALERTS DETAIL ({len(behavior_alerts)}):")
        for i, a in enumerate(behavior_alerts, 1):
            print(f"  ── [Behavior Alert #{i}] ──────────────────────────────────────────────────")
            print(f"      ├─ Rule Name      : {a.get('rule_name')}")
            print(f"      ├─ Severity       : {a.get('severity')} (Risk Score: {a.get('risk_score')})")
            print(f"      ├─ API Target     : {a.get('api_name')} -> {a.get('api_summary', 'N/A')}")
            print(f"      ├─ Behaviors      : {', '.join(a.get('api_behaviors', [])) or 'N/A'}")
            print(f"      ├─ Mem Protection : {a.get('memory_region_protection', 'N/A')}")
            print(f"      ├─ Call Stack     : {a.get('call_stack_summary', 'N/A')}")
            for m in a.get("mitre_attack", []):
                print(f"      ├─ MITRE Tactic   : {m.get('tactic')}")
                print(f"      ├─ MITRE Technique: {m.get('technique')}")
            print(f"      └─ Timestamp      : {a.get('timestamp')}")
    else:
        print("\n[v] Elastic Defend: No behavioral violations detected during execution.")

    if file_alerts:
        print(f"\n[!] FILE / STATIC ALERTS DETAIL ({len(file_alerts)}):")
        for i, a in enumerate(file_alerts, 1):
            print(f"  ── [File Alert #{i}] ──────────────────────────────────────────────────────")
            print(f"      ├─ Rule Name      : {a.get('rule_name')}")
            print(f"      ├─ Severity       : {a.get('severity')} (Risk Score: {a.get('risk_score')})")
            print(f"      └─ Timestamp      : {a.get('timestamp')}")

    # Build final report schema synchronized with Behavior-base
    final_report = {
        "filename": filename,
        "sha256": sha256_val,
        "md5": md5_val,
        "file_size_bytes": file_size,
        "execution_status": exec_status,
        "elastic_behavior_detected": behavior_detected,
        "elastic_behavior_alert_count": len(behavior_alerts),
        "elastic_file_detected": file_detected,
        "elastic_file_alert_count": len(file_alerts),
        "elastic_alerts": parsed_alerts,
        "child_processes": data.get("child_processes", []),
        "network_connections": data.get("network_connections", []),
        "decoy_file_modifications": data.get("decoy_file_modifications", {}),
        "execution_telemetry": {
            "main_pid": data.get("main_pid"),
            "exec_start_iso": exec_start,
            "exec_end_iso": exec_end,
            "observation_timeout_sec": data.get("observation_timeout_sec", 20)
        }
    }

    out_file = os.path.join(OUTPUT_DIR, f"{filename}_{timestamp}.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(final_report, f, indent=4, ensure_ascii=False)
    print(f"\n[+] Saved final Elastic Defend report to: {out_file}")
    print("=" * 75 + "\n")


@app.route("/elastic_behavior_report", methods=["POST"])
def receive_elastic_report():
    data = request.get_json()
    if not data:
        return jsonify({"status": "error", "message": "No JSON received"}), 400

    filename = data.get("filename", "unknown")
    exec_status = data.get("execution_status", "UNKNOWN")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Hash file on Linux host (avoids Windows SMB lock)
    shared_file_path = os.path.join(SHARED_DIR, filename)
    md5_val, sha256_val, file_size = calc_file_hashes(shared_file_path)

    print("\n" + "=" * 75)
    print(f"[*] INCOMING SAMPLE RUN: {filename}")
    print("=" * 75)
    print(f"[+] SHA256           : {sha256_val}")
    print(f"[+] Size             : {file_size} bytes")
    print(f"[+] Execution Status : {exec_status}")
    print(f"[+] Spawning background polling thread for Elasticsearch...")

    # Spawn background thread to poll Elasticsearch
    poll_thread = threading.Thread(
        target=background_poll_and_report,
        args=(data, filename, sha256_val, md5_val, file_size, timestamp),
        daemon=True
    )
    poll_thread.start()

    # Immediately respond HTTP 200 so Windows VM agent is never blocked
    return jsonify({
        "status": "acknowledged",
        "received_file": filename,
        "message": "Execution metadata accepted. Polling ES in background."
    }), 200


if __name__ == "__main__":
    print(f"[*] Elastic Defend Behavior Listener starting on port {PORT}...")
    print(f"[*] Elasticsearch Endpoint : {ES_URL}")
    print(f"[*] Polling strategy       : {MAX_POLL_ATTEMPTS} attempts x {POLL_INTERVAL_SECONDS}s")
    print(f"[*] Indices queried        : {ALERT_INDICES}")
    print(f"[*] Reports Directory      : {OUTPUT_DIR}")
    print(f"[*] Shared Directory       : {SHARED_DIR}")
    app.run(host="0.0.0.0", port=PORT)
