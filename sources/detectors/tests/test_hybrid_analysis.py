"""Hermetic tests for the Hybrid Analysis sandbox scanner (no network)."""

import unittest
import unittest.mock

from detectors.hybrid_analysis import (
    DETECTED_VERDICTS,
    HybridAnalysisScanner,
    parse_report_fields,
    report_is_complete,
)
from detectors.core import load_config


MALICIOUS_REPORT = """# Malicious

| Threat Score: 100 | Verdict: Malicious | Family: Backdoor.Win32 |
| Last Analyzed: 2026-12-26 10:00 |
...

  12/72 engines flagged
"""

CLEAN_REPORT = """# Undetected

| Threat Score: 5 | Verdict: No Specific Threat |
| Last Analyzed: 2026-12-26 10:00 |

  0/72 engines flagged
"""

INCOMPLETE_REPORT = """# Processing

Report is still being generated...
"""


class ParseReportFieldsTest(unittest.TestCase):
    def test_malicious_fields(self):
        fields = parse_report_fields(MALICIOUS_REPORT)
        self.assertEqual(fields["heading"], "Malicious")
        self.assertEqual(fields["threat_score"], "100")
        self.assertEqual(fields["verdict"], "Malicious")
        self.assertEqual(fields["family"], "Backdoor.Win32")
        self.assertEqual(fields["antivirus_detections"], "12/72")

    def test_clean_fields(self):
        fields = parse_report_fields(CLEAN_REPORT)
        self.assertEqual(fields["verdict"], "No Specific Threat")
        self.assertEqual(fields["threat_score"], "5")

    def test_completeness(self):
        self.assertTrue(report_is_complete(MALICIOUS_REPORT))
        self.assertTrue(report_is_complete(CLEAN_REPORT))
        self.assertFalse(report_is_complete(INCOMPLETE_REPORT))

    def test_detected_verdicts_constant(self):
        self.assertEqual(DETECTED_VERDICTS, ("Malicious", "Suspicious"))


class CredentialsTest(unittest.TestCase):
    def test_missing_credentials_fail_infra(self):
        scanner = HybridAnalysisScanner(load_config())
        scanner.cookie = None
        scanner.csrf = None
        with unittest.mock.patch(
            "detectors.hybrid_analysis.ha_cookie", return_value=None
        ), unittest.mock.patch(
            "detectors.hybrid_analysis.ha_csrf", return_value=None
        ):
            response = scanner.scan({"path": "x.exe", "name": "x.exe", "sha256": "0" * 64})
        self.assertEqual(response["status"], "INFRA_FAILURE")
        self.assertIn("HA_COOKIE", response["error"])


if __name__ == "__main__":
    unittest.main()
