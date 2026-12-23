from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .core import failed, result

BASE_URL = "https://hybrid-analysis.com"


def _request(url, *, method="GET", headers=None, body=None, timeout=60):
    try:
        with urlopen(Request(url, data=body, headers=headers or {}, method=method), timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except HTTPError as error:
        detail = error.read()[:500].decode(errors="replace")
        raise RuntimeError(f"Hybrid Analysis HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise RuntimeError(f"Hybrid Analysis connection failed: {error.reason}") from error


def _headers(cookie, csrf, accept="application/json"):
    return {"Cookie": cookie, "X-Csrf-Token": csrf, "Origin": BASE_URL,
            "Referer": f"{BASE_URL}/", "Accept": accept,
            "User-Agent": "thesis-detector-hybrid-analysis/1.0"}


def _multipart(path):
    boundary = f"----ThesisHybridAnalysis{uuid.uuid4().hex}"
    body = (f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{path.name}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n").encode()
    return boundary, body + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()


def _complete(report):
    return bool(re.search(r"^##?\s+(?:Malicious|Suspicious|Clean|Undetected)", report, re.MULTILINE)) and "Last Analyzed:" in report


def _fields(report):
    fields = {}
    match = re.search(r"Threat Score:\s*([^|]+)\|\s*Verdict:\s*([^|\n]+)(?:\|\s*Family:\s*(.+))?", report)
    if match:
        fields.update(threat_score_text=match.group(1).strip(), verdict_text=match.group(2).strip())
        if match.group(3):
            fields["family"] = match.group(3).strip()
    match = re.search(r"^\s*(\d+/\d+) engines flagged", report, re.MULTILINE)
    if match:
        fields["antivirus_detections"] = match.group(1)
    return fields


def parse_verdict(fields):
    verdict = str(fields.get("verdict_text", "")).casefold()
    if verdict in {"malicious", "suspicious"}:
        return True
    if verdict in {"clean", "undetected", "benign"}:
        return False
    raise ValueError("Hybrid Analysis report has no recognized verdict")


class HybridAnalysisScanner:
    def __init__(self, config):
        self.config = config["hybrid_analysis"]
        self.url = self.config["url"].rstrip("/")
        self.cookie = os.getenv("HA_COOKIE")
        self.csrf = os.getenv("HA_CSRF")

    def _require_credentials(self):
        if not self.cookie or not self.csrf:
            raise RuntimeError("Hybrid Analysis requires HA_COOKIE and HA_CSRF environment variables")

    def doctor(self):
        self._require_credentials()
        status, _, _ = _request(f"{self.url}/", headers=_headers(self.cookie, self.csrf, "text/html"),
                                timeout=self.config["request_timeout"])
        if status < 200 or status >= 400:
            raise RuntimeError(f"Hybrid Analysis web endpoint returned HTTP {status}")
        return {"api": "reachable", "web_endpoint_status": status, "network": self.config["network"]}

    def scan(self, artifact):
        self._require_credentials()
        path = Path(artifact["path"])
        if hashlib.sha256(path.read_bytes()).hexdigest() != artifact["sha256"]:
            raise ValueError("Hybrid Analysis input hash mismatch")
        boundary, body = _multipart(path)
        headers = _headers(self.cookie, self.csrf)
        headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
        _, _, raw = _request(f"{self.url}/bff/sample/upload-file", method="POST", headers=headers,
                             body=body, timeout=self.config["request_timeout"])
        uploaded = json.loads(raw)
        request_id, sha256 = uploaded["request_id"], uploaded["sha256"].lower()
        if sha256 != artifact["sha256"].lower():
            raise ValueError("Hybrid Analysis returned a different SHA-256")
        payload = {"request_id": request_id, "reports": {"full_scan": True}, "sandbox_settings": {
            "environment_id": self.config["environment_id"], "runtime_duration": self.config["runtime"],
            "network_settings": self.config["network"], "enable_anti_evasion": True,
            "enable_script_logging": True, "allow_input_tampering": True}}
        submit_headers = _headers(self.cookie, self.csrf)
        submit_headers["Content-Type"] = "application/json"
        _, _, raw = _request(f"{self.url}/bff/sample/submit", method="POST", headers=submit_headers,
                             body=json.dumps(payload).encode(), timeout=self.config["request_timeout"])
        submitted = json.loads(raw)
        report_url = f"{self.url}/sample/{sha256}"
        deadline = time.monotonic() + self.config["timeout"]
        while time.monotonic() < deadline:
            status, _, raw = _request(f"{self.url}/sample/{sha256}.md",
                                      headers=_headers(self.cookie, self.csrf, "text/markdown"),
                                      timeout=self.config["request_timeout"])
            report = raw.decode(errors="replace")
            if status == 200 and _complete(report):
                fields = _fields(report)
                return result(parse_verdict(fields), verdict_source=fields.get("verdict_text"),
                              threat_score=fields.get("threat_score_text"),
                              antivirus_detections=fields.get("antivirus_detections"), family=fields.get("family"),
                              sha256=sha256, request_id=request_id, submission_id=submitted.get("submission_id"),
                              report_id=submitted.get("report_id"), report_url=report_url, raw_report=report,
                              version={"service": "Hybrid Analysis", "api_url": self.url})
            time.sleep(self.config["poll_interval"])
        return failed(f"Hybrid Analysis report not complete within {self.config['timeout']}s", "INFRA_FAILURE")

    def close(self):
        return None
