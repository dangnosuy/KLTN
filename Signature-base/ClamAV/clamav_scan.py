#!/usr/bin/env python3
import os
import sys
import subprocess
import argparse
import json
import re

def scan_file_clamav(file_path):
    """
    Scan a file using local clamscan engine.
    Returns:
        dict: {
            "file": abs_path,
            "detected": bool,
            "verdict": "MALWARE" | "BENIGN",
            "threat_name": str or None,
            "engine": "ClamAV",
            "raw_output": str
        }
    """
    if not os.path.isfile(file_path):
        return {
            "file": file_path,
            "detected": False,
            "verdict": "ERROR",
            "threat_name": None,
            "error": "File not found"
        }

    abs_path = os.path.abspath(file_path)
    
    try:
        proc = subprocess.run(
            ["clamscan", "--no-summary", abs_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60
        )
        stdout = proc.stdout.strip()
        # clamscan returns 0 if clean, 1 if infected, 2 if error
        detected = (proc.returncode == 1)
        threat_name = None

        if detected:
            # Pattern: /path/to/file: Virus.Name FOUND
            match = re.search(r':\s+(.+?)\s+FOUND', stdout)
            if match:
                threat_name = match.group(1).strip()
            else:
                threat_name = "Unknown.Infection"

        return {
            "file": abs_path,
            "size_bytes": os.path.getsize(abs_path),
            "detected": detected,
            "verdict": "MALWARE" if detected else "BENIGN",
            "threat_name": threat_name,
            "engine": "ClamAV",
            "returncode": proc.returncode
        }
    except subprocess.TimeoutExpired:
        return {
            "file": abs_path,
            "detected": False,
            "verdict": "ERROR",
            "threat_name": None,
            "error": "Scan timed out (60s)"
        }
    except Exception as e:
        return {
            "file": abs_path,
            "detected": False,
            "verdict": "ERROR",
            "threat_name": None,
            "error": str(e)
        }

def main():
    parser = argparse.ArgumentParser(description="ClamAV Static Scanner Wrapper")
    parser.add_argument("target", nargs="?", help="File or directory to scan")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    args = parser.parse_args()

    if not args.target:
        parser.print_help()
        sys.exit(1)

    targets = []
    if os.path.isdir(args.target):
        for root, _, files in os.walk(args.target):
            for file in files:
                targets.append(os.path.join(root, file))
    elif os.path.isfile(args.target):
        targets.append(args.target)
    else:
        print(f"Error: Target not found: {args.target}")
        sys.exit(1)

    results = []
    for fp in sorted(targets):
        res = scan_file_clamav(fp)
        results.append(res)
        if not args.json:
            status_icon = "🔴" if res["detected"] else "🟢"
            verdict_str = f"[{status_icon} {res['verdict']}] {res['file']}"
            if res["threat_name"]:
                verdict_str += f" -> Threat: {res['threat_name']}"
            print(verdict_str)

    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))

if __name__ == "__main__":
    main()
