"""VirusTotal scanner — RETIRED from the locked engine set (2026-12-26).

Not registered in ``detectors.core.ENGINES`` / ``normalize.ENGINE_META`` /
``orchestration.detectors._SCANNER_BUILDERS`` anymore; kept only as a
diagnostic tool. Rationale: the multi-AV verdict (``last_analysis_stats``)
is a weak 1-vendor-threshold signal with Bkav false positives on all g7
controls, and the dynamic ``sandbox_verdicts`` attribute is data-dependent
(null until some sandbox detonates the file), so it cannot back a reliable
held-out detector. Hybrid Analysis (``hybrid_analysis``) is the locked
held-out dynamic engine instead. Previously collected VT columns in
``sources/build/baseline/*.json`` remain valid as report-only appendix data.

Queries the VT API v3 by SHA-256 (``GET /api/v3/files/{sha256}``), uploading
the file via ``POST /api/v3/files`` only on a 404. The API key comes from the
``VIRUSTOTAL_API_KEY`` (or ``VT_API_KEY``) environment variable and is never
committed. Detection is ``positives >= 1`` (``positives`` = malicious +
suspicious engines).
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from .core import digest, failed, load_dotenv, result


def _api_key():
    load_dotenv()
    return os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("VT_API_KEY")


def parse_report(payload):
    """Return (positives, total, detected_engines) from a VT v3 file report."""
    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or {}
    results = attributes.get("last_analysis_results") or {}
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    undetected = int(stats.get("undetected", 0))
    harmless = int(stats.get("harmless", 0))
    positives = malicious + suspicious
    total = positives + undetected + harmless
    detected_engines = sorted(
        name for name, verdict in results.items()
        if verdict.get("category") in ("malicious", "suspicious")
    )
    return positives, total, detected_engines


class VirusTotalScanner:
    def __init__(self, config):
        self.config = config["virustotal"]
        self._session = None

    def _request(self, method, url, **kwargs):
        import requests  # defer: requests only in .venv

        if self._session is None:
            key = _api_key()
            if not key:
                raise RuntimeError("VIRUSTOTAL_API_KEY is not set")
            self._session = requests.Session()
            self._session.headers["x-apikey"] = key
            self._session.trust_env = False
        response = self._session.request(
            method, url, timeout=self.config["request_timeout"], **kwargs
        )
        if response.status_code == 401 or response.status_code == 403:
            raise RuntimeError("VirusTotal API rejected the key (401/403)")
        return response

    def doctor(self):
        if not _api_key():
            raise RuntimeError("VIRUSTOTAL_API_KEY is not set")
        return {"api": "key-present"}

    def scan(self, artifact):
        sha256 = artifact["sha256"] or digest(artifact["path"])
        try:
            import requests
        except ImportError:
            return failed("requests is not installed in the detector venv", "INFRA_FAILURE")
        try:
            response = self._request(
                "GET", f"https://www.virustotal.com/api/v3/files/{sha256}"
            )
            if response.status_code == 404:
                with Path(artifact["path"]).open("rb") as handle:
                    response = self._request(
                        "POST",
                        "https://www.virustotal.com/api/v3/files",
                        files={"file": (artifact["name"], handle)},
                    )
            if response.status_code != 200:
                return failed(f"VirusTotal API returned {response.status_code}", "INFRA_FAILURE")
            payload = response.json()
            positives, total, detected_engines = parse_report(payload)
            response = result(positives >= 1, positives=positives, total=total, detected_engines=detected_engines)
            response.update(
                sha256=sha256,
                version={"api": "v3"},
            )
            return response
        except Exception as error:
            return failed(f"VirusTotal scan failed: {error}", "INFRA_FAILURE")

    def close(self):
        if self._session is not None:
            self._session.close()
            self._session = None
