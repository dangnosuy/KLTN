"""Hybrid Analysis sandbox scanner (held-out, dynamic/behavioral).

Ported from the friend's ``API-STATIC-SCAN/hybrid_analysis_submit.py`` (the
web-BFF upload/submit/report flow that works with a browser session) and
adapted to the root detector contract:

    upload -> submit -> poll ``/sample/{sha256}.md`` until the verdict block
    (Malicious|Suspicious|Clean|Undetected + "Last Analyzed:") is present.

Credentials come from the ``HA_COOKIE`` / ``HA_CSRF`` environment variables
(browser session cookie and CSRF token) and are never committed. Detection is
verdict-driven: ``Malicious`` or ``Suspicious`` counts as detected; the 0-100
``threat_score`` is reported as ``raw_score`` for diagnostics.

Data-sharing caveat: Hybrid Analysis submissions may become publicly
accessible. Only submit artifacts deliberately chosen for held-out evaluation
(frozen variants / originals), never confidential material.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from .core import failed, load_dotenv, log, result

BASE_URL = "https://hybrid-analysis.com"

DETECTED_VERDICTS = ("Malicious", "Suspicious")
COMPLETE_HEADING = re.compile(
    r"^#\s+(?:Malicious|Suspicious|Clean|Undetected)", re.MULTILINE
)
THREAT_LINE = re.compile(
    r"Threat Score:\s*([^|]+)\|\s*Verdict:\s*([^|\n]+)(?:\|\s*Family:\s*([^|\n]+))?",
)
AV_LINE = re.compile(r"^\s*(\d+/\d+) engines flagged", re.MULTILINE)


def ha_cookie():
    load_dotenv()
    return os.getenv("HA_COOKIE")


def ha_csrf():
    load_dotenv()
    return os.getenv("HA_CSRF")


def parse_report_fields(report: str) -> dict:
    """Extract verdict/threat score/family/AV count from the markdown report."""
    fields = {}
    match = re.search(r"^#\s+(.+)$", report, re.MULTILINE)
    if match:
        fields["heading"] = match.group(1).strip()
    match = THREAT_LINE.search(report)
    if match:
        fields["threat_score"] = match.group(1).strip()
        fields["verdict"] = match.group(2).strip()
        if match.group(3):
            fields["family"] = match.group(3).strip()
    match = AV_LINE.search(report)
    if match:
        fields["antivirus_detections"] = match.group(1)
    return fields


def report_is_complete(report: str) -> bool:
    return bool(COMPLETE_HEADING.search(report)) and "Last Analyzed:" in report


class HybridAnalysisScanner:
    def __init__(self, config):
        self.config = config["hybrid_analysis"]
        self.cookie = None
        self.csrf = None

    def _credentials(self):
        if self.cookie is None or self.csrf is None:
            self.cookie = ha_cookie()
            self.csrf = ha_csrf()
        if not self.cookie or not self.csrf:
            raise RuntimeError("HA_COOKIE/HA_CSRF are not set")

    def _headers(self, content_type=None, accept="application/json"):
        headers = {
            "Cookie": self.cookie,
            "X-Csrf-Token": self.csrf,
            "Origin": BASE_URL,
            "Referer": f"{BASE_URL}/",
            "Accept": accept,
            "User-Agent": "hybrid-analysis-submit/1.0",
        }
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def _http(self, url, *, method="GET", headers=None, body=None):
        request = Request(url, data=body, headers=headers or {}, method=method)
        try:
            with urlopen(request, timeout=self.config["request_timeout"]) as response:
                return response.status, response.read()
        except HTTPError as error:
            raise RuntimeError(
                f"HTTP {error.code}: {error.read()[:500].decode(errors='replace')}"
            ) from error

    def _multipart(self, artifact):
        boundary = f"----RootHybridAnalysis{uuid.uuid4().hex}"
        header = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{artifact["name"]}"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        with Path(artifact["path"]).open("rb") as handle:
            content = handle.read()
        body = header + content + f"\r\n--{boundary}--\r\n".encode()
        return boundary, body

    def doctor(self):
        self._credentials()
        return {"api": "bff-cookie", "base_url": BASE_URL}

    def _upload(self, artifact):
        boundary, body = self._multipart(artifact)
        status, raw = self._http(
            f"{BASE_URL}/bff/sample/upload-file",
            method="POST",
            headers=self._headers(f"multipart/form-data; boundary={boundary}"),
            body=body,
        )
        if not 200 <= status < 300:
            raise RuntimeError(f"upload failed with HTTP {status}")
        return json.loads(raw)

    def _submit(self, request_id):
        payload = {
            "request_id": request_id,
            "reports": {"full_scan": True},
            "sandbox_settings": {
                "environment_id": 160,
                "runtime_duration": self.config["runtime"],
                "network_settings": self.config["network"],
                "enable_anti_evasion": True,
                "enable_script_logging": True,
                "allow_input_tampering": True,
            },
        }
        status, raw = self._http(
            f"{BASE_URL}/bff/sample/submit",
            method="POST",
            headers=self._headers("application/json"),
            body=json.dumps(payload).encode(),
        )
        if not 200 <= status < 300:
            raise RuntimeError(f"submit failed with HTTP {status}")
        return json.loads(raw)

    def _fetch_report(self, sha256):
        status, raw = self._http(
            f"{BASE_URL}/sample/{sha256}.md",
            headers=self._headers(accept="text/markdown"),
        )
        if status not in (200, 202):
            raise RuntimeError(f"report request failed with HTTP {status}")
        return status, raw.decode(errors="replace")

    def scan(self, artifact):
        try:
            self._credentials()
            base = self.config["base_url"] or BASE_URL
            upload_result = self._upload(artifact)
            request_id = upload_result["request_id"]
            sha256 = upload_result.get("sha256") or artifact["sha256"]
            submit_result = self._submit(request_id)
            report_url = f"{base}/sample/{sha256}"
            log(f"HA submitted {artifact['name']}; polling report ...")
            deadline = time.monotonic() + self.config["timeout"]
            while time.monotonic() < deadline:
                status, report = self._fetch_report(sha256)
                if status == 200 and report_is_complete(report):
                    break
                time.sleep(self.config["poll_interval"])
            else:
                return failed(
                    f"Hybrid Analysis report did not complete within {self.config['timeout']}s",
                    "INFRA_FAILURE",
                )
            fields = parse_report_fields(report)
            if "verdict" not in fields:
                return failed(
                    "Hybrid Analysis report completed but no verdict was parsed",
                    "INFRA_FAILURE",
                )
            detected = fields["verdict"] in DETECTED_VERDICTS
            threat_score = fields.get("threat_score")
            response = result(detected, **fields)
            response.update(
                sha256=sha256,
                submission_id=submit_result.get("submission_id"),
                report_id=submit_result.get("report_id"),
                report_url=report_url,
                version={"api": "bff-md"},
            )
            return response
        except (HTTPError, URLError, RuntimeError, KeyError, json.JSONDecodeError, OSError) as error:
            return failed(f"Hybrid Analysis scan failed: {error}", "INFRA_FAILURE")

    def close(self):
        pass
