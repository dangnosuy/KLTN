#!/usr/bin/env python3
"""Score a CAPE report using dynamic behavior only (ported from my-friend-source).

The root port keeps the same policy as the donor pipeline: static signature
noise is excluded, background network chatter is filtered, dynamic signatures
are grouped into behavior dimensions with per-dimension caps, and a chain
bonus rewards related injection/evasion evidence.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path


STATIC_CATEGORIES = {"static", "packer", "obfuscation", "malware"}
STATIC_SIGNATURES = {"binary_yara", "procmem_yara"}
NOISE_SIGNATURES = {
    "antidebug_setunhandledexceptionfilter",
    "stealth_timeout",
    "dllload_suspicious_directory",
    "antivm_checks_available_memory",
    "network_icmp",
    "stealth_network",
}
NETWORK_DATA_KEYS = {
    "url",
    "ip",
    "IP",
    "domain",
    "dst",
    "src",
    "host",
    "request",
    "suspicious_request",
}
NETWORK_CATEGORIES = {"network", "c2", "C&C", "command_and_control", "downloader"}
BACKGROUND_NETWORK_MARKERS = (
    "msftconnecttest",
    "microsoft",
    "windowsupdate",
    "azure.net",
    "localdomain",
    "pki.goog",
    "digicert",
    "ocsp",
    "windows.com",
)
WEIGHTLESS_EVIDENCE = {"dead_connect"}
DYNAMIC_DATA_KEYS = {
    "command",
    "created_process",
    "driver",
    "DynamicLoader",
    "file",
    "injection",
    "module",
    "mutex",
    "pipe",
    "process",
    "reg_query_data",
    "reg_query_name",
    "regkey",
    "service",
    "service_path",
    "suspicious_dll_load",
    "suspicious_process",
    "technique",
    "unbacked_library_loads",
    "unbacked_memory_threads",
    "unbacked_processes",
}
GROUPS = (
    (
        "memory_execution",
        {
            "allocation",
            "dotnet",
            "execution",
            "fileless",
            "injection",
            "memory scraping",
            "process hollowing",
            "shellcode",
            "side loading",
            "syscall",
            "unhooking",
            "unpacking",
        },
        5.0,
    ),
    ("command", {"command", "ipc", "macro", "martians"}, 1.0),
    ("discovery", {"discovery", "domain", "geofence", "lateral", "location_discovery", "recon", "reconnaissance", "system_discovery"}, 1.0),
    (
        "evasion",
        {
            "anti-analysis",
            "anti-av",
            "anti-debug",
            "anti-edr",
            "anti-emulation",
            "anti-sandbox",
            "anti-vm",
            "anti_debugging",
            "anti_sandbox",
            "antivm",
            "bypass",
            "byovd",
            "defense-evasion",
            "defense_evasion",
            "driver",
            "evasion",
            "lolbin",
            "masquerading",
            "privilege-escalation",
            "privilege_escalation",
            "stealth",
            "uac",
        },
        1.0,
    ),
    ("persistence", {"account", "dropper", "lateral_movement", "persistence"}, 2.0),
    ("network", {"C&C", "c2", "command_and_control", "dns", "downloader", "exfiltration", "living-off-trusted-sites", "network"}, 2.0),
    ("credential_access", {"credential_access", "credential_dumping", "credentials", "infostealer", "keylogger"}, 2.0),
    ("impact", {"bootkit", "cryptomining", "destruction", "encryption", "impact", "locker", "ransomware", "rootkit", "wiper"}, 2.0),
)
CHAIN_SIGNATURES = {
    "apc_injection",
    "antisandbox_unhook",
    "direct_syscall_evasion",
    "dynamic_function_loading",
    "injection_createremotethread",
    "injection_process_hollowing",
    "injection_runpe",
    "injection_rwx",
    "injection_write_exe_process",
    "injection_write_process",
    "malicious_dynamic_function_loading",
    "registers_vectored_exception_handler",
    "resumethread_remote_process",
    "section_mapping_injection",
    "suspicious_ntdll_disk_load",
    "thread_unbacked_memory",
    "unbacked_amsi_patching",
    "unbacked_api_resolution",
    "unbacked_debug_object_query",
    "unbacked_etw_patching",
    "unbacked_hardware_breakpoint_set",
    "unbacked_library_load",
    "unbacked_memory_apc_execution",
    "unbacked_memory_network_connection",
    "unbacked_memory_protection_alteration",
    "unbacked_ntdll_unhooking",
    "unbacked_process_creation",
    "unbacked_process_enumeration",
    "unbacked_syscall_execution",
    "unbacked_veh_registration",
}


def signature_points(signature):
    severity = signature.get("severity", 1)
    base = 1.0 if severity <= 1 else float(severity)
    conf = signature.get("confidence", 100)
    weight = signature.get("weight", 1)
    if not weight and signature.get("name") in WEIGHTLESS_EVIDENCE:
        weight = 1
    return base * weight * max(conf, 50) / 100.0


def _background_network(signature):
    values = []
    for item in signature.get("data", []) or []:
        if not isinstance(item, dict):
            continue
        for key, value in item.items():
            if key in NETWORK_DATA_KEYS and isinstance(value, str) and " " not in value:
                values.append(value.lower())
    if not values:
        return False
    return all(any(marker in value for marker in BACKGROUND_NETWORK_MARKERS) for value in values)


def has_dynamic_evidence(signature):
    if signature.get("name") in STATIC_SIGNATURES or signature.get("name") in NOISE_SIGNATURES:
        return False
    categories = set(signature.get("categories", []))
    if categories and categories <= STATIC_CATEGORIES:
        return False
    if _background_network(signature):
        return False
    for item in signature.get("data", []):
        if not isinstance(item, dict):
            continue
        if {"cid", "pid"} <= item.keys() or DYNAMIC_DATA_KEYS & item.keys() or any(
            isinstance(key, str) and key.startswith("unbacked_") for key in item.keys()
        ):
            return True
        if NETWORK_DATA_KEYS & item.keys() and categories & NETWORK_CATEGORIES:
            if any(isinstance(item.get(key), str) and item.get(key) for key in NETWORK_DATA_KEYS):
                return True
    return False


def signature_group(signature):
    categories = set(signature.get("categories", []))
    for name, group_categories, _ in GROUPS:
        if categories & group_categories:
            return name
    return "other"


def process_metrics(report):
    processes = report.get("behavior", {}).get("processes", [])
    return len(processes), sum(len(process.get("calls", [])) for process in processes)


def score_report(report):
    process_count, api_call_count = process_metrics(report)
    if not report.get("behavior", {}).get("processtree"):
        return {
            "status": "NO_TELEMETRY",
            "verdict": "INFRA_FAILURE",
            "score": None,
            "process_count": process_count,
            "api_call_count": api_call_count,
            "evidence": [],
            "excluded_signatures": [sig.get("name") for sig in report.get("signatures", [])],
        }

    dynamic = [sig for sig in report.get("signatures", []) if has_dynamic_evidence(sig)]
    grouped = {}
    for signature in dynamic:
        group = signature_group(signature)
        grouped.setdefault(group, []).append(signature)

    dimensions = []
    total = 0.0
    caps = {name: cap for name, _, cap in GROUPS} | {"other": 1.0}
    for group, signatures in grouped.items():
        points = min(sum(signature_points(sig) for sig in signatures), caps[group])
        total += points
        dimensions.append({
            "name": group,
            "score": round(points, 2),
            "cap": caps[group],
            "signatures": [sig["name"] for sig in signatures],
        })

    names = {signature["name"] for signature in dynamic}
    group_names = set(grouped.keys())
    chain_bonus = 1.0 if (
        len(CHAIN_SIGNATURES & names) >= 2
        or ("memory_execution" in group_names and "evasion" in group_names)
    ) else 0.0
    score = round(min(total + chain_bonus, 10.0), 2)
    verdict = "HIGH_RISK" if score >= 7 else "SUSPICIOUS" if score >= 4 else "OBSERVED"
    return {
        "status": "COMPLETED",
        "verdict": verdict,
        "score": score,
        "process_count": process_count,
        "api_call_count": api_call_count,
        "chain_bonus": chain_bonus,
        "dimensions": sorted(dimensions, key=lambda item: item["name"]),
        "evidence": [signature["name"] for signature in dynamic],
        "excluded_signatures": [
            signature.get("name")
            for signature in report.get("signatures", [])
            if signature not in dynamic
        ],
    }


def summarize(report):
    target = report.get("target", {}).get("file", {})
    return {
        "task_id": report.get("info", {}).get("id"),
        "sample": target.get("name"),
        "sha256": target.get("sha256"),
        "cape_malscore": report.get("malscore"),
        "behavior": score_report(report),
    }


def main():
    parser = argparse.ArgumentParser(description="Score a CAPE report using dynamic behavior only")
    parser.add_argument("report", type=Path, help="Path to CAPE report.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    result = summarize(json.loads(args.report.read_text(encoding="utf-8")))
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if result["behavior"]["status"] == "COMPLETED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
