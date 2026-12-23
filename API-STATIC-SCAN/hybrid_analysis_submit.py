#!/usr/bin/env python3
"""Upload a file to Hybrid Analysis, submit it, and poll its public report."""

import argparse
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

BASE_URL = "https://hybrid-analysis.com"


def http_json(url, *, method="GET", headers=None, body=None, timeout=60):
    request = Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urlopen(request, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except HTTPError as exc:
        raise RuntimeError(
            f"HTTP {exc.code}: {exc.read()[:500].decode(errors='replace')}"
        ) from exc


def multipart_file(field, path):
    boundary = f"----PythonHybridAnalysis{uuid.uuid4().hex}"
    filename = path.name
    content = path.read_bytes()
    header = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode()
    body = header + content + f"\r\n--{boundary}--\r\n".encode()
    return boundary, body


def request_headers(cookie, csrf, *, accept="application/json"):
    return {
        "Cookie": cookie,
        "X-Csrf-Token": csrf,
        "Origin": BASE_URL,
        "Referer": f"{BASE_URL}/",
        "Accept": accept,
        "User-Agent": "hybrid-analysis-submit/1.0",
    }


def upload(path, cookie, csrf):
    boundary, body = multipart_file("file", path)
    headers = request_headers(cookie, csrf)
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    status, _, raw = http_json(
        f"{BASE_URL}/bff/sample/upload-file",
        method="POST",
        headers=headers,
        body=body,
    )
    if status < 200 or status >= 300:
        raise RuntimeError(f"upload failed with HTTP {status}: {raw[:500].decode(errors='replace')}")
    return json.loads(raw)


def submit(request_id, cookie, csrf, runtime, network):
    payload = {
        "request_id": request_id,
        "reports": {"full_scan": True},
        "sandbox_settings": {
            "environment_id": 160,
            "runtime_duration": runtime,
            "network_settings": network,
            "enable_anti_evasion": True,
            "enable_script_logging": True,
            "allow_input_tampering": True,
        },
    }
    headers = request_headers(cookie, csrf)
    headers["Content-Type"] = "application/json"
    status, _, raw = http_json(
        f"{BASE_URL}/bff/sample/submit",
        method="POST",
        headers=headers,
        body=json.dumps(payload).encode(),
    )
    if status < 200 or status >= 300:
        raise RuntimeError(f"submit failed with HTTP {status}: {raw[:500].decode(errors='replace')}")
    return json.loads(raw)


def fetch_report(sha256, cookie, timeout=60):
    headers = {"Cookie": cookie, "Accept": "text/markdown", "User-Agent": "hybrid-analysis-submit/1.0"}
    status, _, raw = http_json(
        f"{BASE_URL}/sample/{sha256}.md",
        headers=headers,
        timeout=timeout,
    )
    if status not in (200, 202):
        raise RuntimeError(f"report request failed with HTTP {status}")
    return status, raw.decode(errors="replace")


def report_is_complete(report):
    return bool(re.search(r"^##?\s+(?:Malicious|Suspicious|Clean|Undetected)", report, re.MULTILINE)) and "Last Analyzed:" in report


def extract_report_fields(report):
    fields = {}
    match = re.search(r"^#\s+(.+)$", report, re.MULTILINE)
    if match:
        fields["heading"] = match.group(1).strip()
    match = re.search(
        r"Threat Score:\s*([^|]+)\|\s*Verdict:\s*([^|\n]+)(?:\|\s*Family:\s*(.+))?",
        report,
    )
    if match:
        fields["threat_score"] = match.group(1).strip()
        fields["verdict"] = match.group(2).strip()
        if match.group(3):
            fields["family"] = match.group(3).strip()
    match = re.search(r"^\s*(\d+/\d+) engines flagged", report, re.MULTILINE)
    if match:
        fields["antivirus_detections"] = match.group(1)
    return fields


def scan_one(path, args):
    print(f"Uploading {path} ...", flush=True)
    upload_result = upload(path, args.cookie, args.csrf)
    request_id = upload_result["request_id"]
    sha256 = upload_result["sha256"]
    print(f"Uploaded: sha256={sha256}", flush=True)

    submit_result = submit(request_id, args.cookie, args.csrf, args.runtime, args.network)
    print(f"Submitted: submission_id={submit_result.get('submission_id')}", flush=True)
    report_url = f"{BASE_URL}/sample/{sha256}"
    print(f"Report URL: {report_url}", flush=True)

    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        status, report = fetch_report(sha256, args.cookie)
        if status == 200 and report_is_complete(report):
            result = extract_report_fields(report)
            result.update(
                file=str(path),
                sha256=sha256,
                request_id=request_id,
                submission_id=submit_result.get("submission_id"),
                report_id=submit_result.get("report_id"),
                report_url=report_url,
            )
            return result
        print(f"Report is still processing (HTTP {status}); polling again ...", flush=True)
        time.sleep(args.poll_interval)
    raise TimeoutError(f"report did not complete within {args.timeout} seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="file or directory to upload")
    parser.add_argument("--cookie", default=os.getenv("HA_COOKIE"), help="session cookie; defaults to HA_COOKIE")
    parser.add_argument("--csrf", default=os.getenv("HA_CSRF"), help="CSRF token; defaults to HA_CSRF")
    parser.add_argument("--runtime", type=int, default=180, help="sandbox runtime in seconds (default: 180)")
    parser.add_argument(
        "--network", choices=("fully-operating", "no-network"), default="no-network",
        help="sandbox network mode (default: no-network; some accounts require fully-operating)",
    )
    parser.add_argument("--poll-interval", type=int, default=10, help="seconds between report checks")
    parser.add_argument("--timeout", type=int, default=1800, help="maximum polling time per file in seconds")
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"path does not exist: {args.path}")
    if not args.cookie or not args.csrf:
        parser.error("set HA_COOKIE and HA_CSRF, or pass --cookie and --csrf")
    if args.runtime < 1 or args.poll_interval < 1 or args.timeout < 1:
        parser.error("runtime, poll interval, and timeout must be positive")

    paths = sorted(args.path.glob("*.exe")) if args.path.is_dir() else [args.path]
    if not paths:
        parser.error(f"no .exe files found in {args.path}")

    failures = 0
    for path in paths:
        try:
            print(f"[{paths.index(path) + 1}/{len(paths)}]", flush=True)
            print(json.dumps(scan_one(path, args), ensure_ascii=False), flush=True)
        except (HTTPError, URLError, KeyError, json.JSONDecodeError, RuntimeError, TimeoutError) as exc:
            failures += 1
            print(json.dumps({"file": str(path), "error": str(exc)}, ensure_ascii=False), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
