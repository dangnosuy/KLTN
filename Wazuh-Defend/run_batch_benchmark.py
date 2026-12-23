#!/usr/bin/env python3
"""
Batch Benchmark Runner for Wazuh-Defend
Sequentially deploys all pilot seeds to shared_payloads, waits for Windows VM
agent evaluation & Wazuh Indexer correlation, and aggregates results.
"""
import os
import sys
import time
import json
import shutil
import glob
from pathlib import Path
from datetime import datetime

BASE_DIR = Path("/home/dangnosuy/Documents/UIT/KLTN")
SHARED_DIR = BASE_DIR / "shared_payloads"
SEEDS_DIR = BASE_DIR / "dataset" / "build_output"
REPORTS_DIR = BASE_DIR / "Wazuh-Defend" / "wazuh_scan_reports"

SAMPLE_TIMEOUT_SECONDS = 45  # 20s execution + 15s polling + safety margin


def clean_shared_payloads():
    """Clear shared_payloads folder."""
    for item in SHARED_DIR.glob("*"):
        try:
            if item.is_file():
                item.unlink()
            elif item.is_dir():
                shutil.rmtree(item)
        except Exception:
            pass


def get_latest_report(filename: str, start_time: float):
    """Find newly generated report for filename created after start_time."""
    pattern = str(REPORTS_DIR / f"{filename}_*.json")
    for report_file in glob.glob(pattern):
        try:
            mtime = os.path.getmtime(report_file)
            if mtime >= start_time - 2:  # allow 2s clock skew
                with open(report_file, "r", encoding="utf-8") as f:
                    return json.load(f), report_file
        except Exception:
            pass
    return None, None


def run_benchmark():
    if not SEEDS_DIR.exists():
        print(f"[-] Seeds directory not found: {SEEDS_DIR}")
        sys.exit(1)

    seed_files = sorted(list(SEEDS_DIR.glob("*.exe")))
    if not seed_files:
        print("[-] No .exe seed files found to test.")
        sys.exit(1)

    print("=" * 80)
    print("🚀 WAZUH-DEFEND AUTOMATED BATCH BENCHMARK")
    print(f"[*] Target Seeds       : {len(seed_files)} files in {SEEDS_DIR}")
    print(f"[*] Shared Folder      : {SHARED_DIR}")
    print(f"[*] Reports Directory  : {REPORTS_DIR}")
    print(f"[*] Per-sample Timeout : {SAMPLE_TIMEOUT_SECONDS}s")
    print("=" * 80)

    clean_shared_payloads()
    results = []

    for idx, seed_path in enumerate(seed_files, 1):
        filename = seed_path.name
        print(f"\n[{idx}/{len(seed_files)}] 📦 Testing: {filename}...")

        # Check if already evaluated
        existing_reports = sorted(glob.glob(str(REPORTS_DIR / f"{filename}_*.json")))
        if existing_reports:
            print(f"  [✓] Existing report found: {Path(existing_reports[-1]).name}. Loading...")
            with open(existing_reports[-1], "r", encoding="utf-8") as f:
                report_data = json.load(f)
        else:
            # 1. Clean and drop
            clean_shared_payloads()
            time.sleep(1)
            test_start_ts = time.time()
            shutil.copy2(seed_path, SHARED_DIR / filename)
            print(f"  [+] Dropped into shared_payloads/. Waiting for VM agent (max {SAMPLE_TIMEOUT_SECONDS}s)...")

            # 2. Wait for report
            report_data = None
            report_path = None
            elapsed = 0

            while elapsed < SAMPLE_TIMEOUT_SECONDS:
                time.sleep(2)
                elapsed = time.time() - test_start_ts
                report_data, report_path = get_latest_report(filename, test_start_ts)
                if report_data:
                    break
                print(f"      ... waiting for VM execution & Wazuh poll ({int(elapsed)}s)", end="\r", flush=True)

            print()

            # 3. Clean drop folder immediately
            clean_shared_payloads()

        if not report_data:
            print(f"  ❌ TIMEOUT: No report returned within {SAMPLE_TIMEOUT_SECONDS}s.")
            results.append({
                "filename": filename,
                "status": "TIMEOUT",
                "detected": False,
                "suspicious_count": 0,
                "total_alerts": 0,
                "top_rule": "N/A",
                "mitre": []
            })
            time.sleep(2)
            continue

        # 4. Parse results
        exec_telemetry = report_data.get("execution_telemetry", {})
        exec_status = exec_telemetry.get("execution_status", "UNKNOWN")
        wazuh_info = report_data.get("wazuh_behavior", {})
        detected = wazuh_info.get("detected", False)
        suspicious_count = wazuh_info.get("suspicious_alert_count", 0)
        total_alerts = wazuh_info.get("total_alert_count", 0)
        suspicious_alerts = wazuh_info.get("suspicious_alerts", [])

        top_rule = "None"
        mitre_tags = []
        if suspicious_alerts:
            first = suspicious_alerts[0]
            top_rule = f"L{first.get('rule_level')}: {first.get('rule_description', '')[:50]}"
            for m in first.get("mitre_attack", []):
                mitre_tags.append(f"{m.get('technique')} ({m.get('id')})")
        elif wazuh_info.get("all_alerts"):
            first = wazuh_info.get("all_alerts")[0]
            top_rule = f"L{first.get('rule_level')}: {first.get('rule_description', '')[:50]}"

        status_badge = "🔴 DETECTED" if detected else "🟢 EVADED (Clean)"
        print(f"  [+] Execution Status : {exec_status}")
        print(f"  [+] Wazuh Result     : {status_badge} ({suspicious_count} suspicious / {total_alerts} total alerts)")
        if top_rule != "None":
            print(f"  [+] Top Rule Trigger : {top_rule}")
        if mitre_tags:
            print(f"  [+] MITRE ATT&CK     : {', '.join(mitre_tags)}")

        results.append({
            "filename": filename,
            "status": exec_status,
            "detected": detected,
            "suspicious_count": suspicious_count,
            "total_alerts": total_alerts,
            "top_rule": top_rule,
            "mitre": mitre_tags
        })

        time.sleep(2)

    # Summary
    print("\n" + "=" * 95)
    print("📊 WAZUH DYNAMIC DETECTION BENCHMARK SUMMARY")
    print("=" * 95)
    header = f"{'#':<3} | {'Payload':<25} | {'Exec Status':<22} | {'Wazuh':<10} | {'Alerts':<8} | {'Top Rule / MITRE'}"
    print(header)
    print("-" * 95)

    detected_count = sum(1 for r in results if r["detected"])
    total_count = len(results)
    evaded_count = total_count - detected_count
    detection_rate = (detected_count / total_count * 100) if total_count > 0 else 0
    evasion_rate = 100 - detection_rate

    for idx, r in enumerate(results, 1):
        det_str = "DETECTED" if r["detected"] else "EVADED"
        stat_short = (r["status"][:20] + "..") if len(r["status"]) > 22 else r["status"]
        rule_short = (r["top_rule"][:35] + "..") if len(r["top_rule"]) > 37 else r["top_rule"]
        print(f"{idx:<3} | {r['filename']:<25} | {stat_short:<22} | {det_str:<10} | {r['suspicious_count']:<8} | {rule_short}")

    print("-" * 95)
    print(f"🎯 Total Samples Tested : {total_count}")
    print(f"🔴 Detected by Wazuh    : {detected_count} ({detection_rate:.1f}%)")
    print(f"🟢 Evaded Wazuh         : {evaded_count} ({evasion_rate:.1f}%)")
    print("=" * 95)

    summary_file = REPORTS_DIR / "summary_benchmark.json"
    with open(summary_file, "w", encoding="utf-8") as f:
        json.dump({
            "evaluated_at": datetime.utcnow().isoformat() + "Z",
            "total_samples": total_count,
            "detected": detected_count,
            "evaded": evaded_count,
            "detection_rate_pct": round(detection_rate, 2),
            "evasion_rate_pct": round(evasion_rate, 2),
            "results": results
        }, f, indent=4)
    print(f"[+] Saved summary data to: {summary_file}")


if __name__ == "__main__":
    run_benchmark()
