"""Hermetic unit tests for the newly ported detectors (Defender, Sysmon, YARA)
and the updated config loader."""

import unittest

from detectors.core import load_config
from detectors.defender import parse_scan
from detectors.sysmon import parse_effect_receipt, score_events
from detectors.yara import parse_matches


class DefenderParseScanTest(unittest.TestCase):
    def test_detected(self):
        rec = parse_scan(0, "Threat Name: Trojan:Win32/Test\n", "")
        self.assertTrue(rec["detected"])
        self.assertEqual(rec["threat_names"], ["Trojan:Win32/Test"])

    def test_clean(self):
        rec = parse_scan(0, "Scan finished: found no threats.", "")
        self.assertFalse(rec["detected"])
        self.assertEqual(rec["threat_names"], [])

    def test_error_code_two(self):
        rec = parse_scan(2, "", "Scan failed: 0x80508019")
        self.assertEqual(rec["status"], "INFRA_FAILURE")

    def test_ambiguous(self):
        rec = parse_scan(0, "something odd but not clean", "")
        self.assertEqual(rec["status"], "INFRA_FAILURE")


class SysmonScoreTest(unittest.TestCase):
    def test_weighted_sum(self):
        scored = score_events([1, 3, 8])
        # 1 + 2 + 3 = 6
        self.assertEqual(scored["score"], 6.0)
        self.assertEqual(scored["verdict"], "SUSPICIOUS")
        self.assertEqual(scored["event_ids"], [1, 3, 8])

    def test_cap_at_ten(self):
        scored = score_events([1, 3, 5, 7, 8, 10, 11, 12, 13, 14, 22])
        self.assertEqual(scored["score"], 10.0)
        self.assertEqual(scored["verdict"], "HIGH_RISK")

    def test_empty(self):
        scored = score_events([])
        self.assertEqual(scored["score"], 0.0)
        self.assertEqual(scored["verdict"], "OBSERVED")
        self.assertEqual(scored["techniques"], [])

    def test_unknown_ids_ignored(self):
        scored = score_events([1, 999])
        self.assertEqual(scored["score"], 1.0)
        self.assertEqual(scored["event_ids"], [1])

    def test_techniques(self):
        scored = score_events([8, 10])
        self.assertEqual(scored["techniques"], ["T1055"])


class EffectReceiptParseTest(unittest.TestCase):
    def test_parse_outcomes(self):
        text = (
            "g4_01_peb_debugger|EFFECT|payload_staged|DEADBEEF\n"
            "g4_01_peb_debugger|EFFECT|persistence_established|CAFEBABE\n"
        )
        self.assertEqual(parse_effect_receipt(text), ["payload_staged", "persistence_established"])

    def test_parse_dedup_and_malformed(self):
        text = (
            "g6_01|EFFECT|payload_staged|AA\n"
            "g6_01|EFFECT|payload_staged|AA\n"
            "garbage line\n"
            "\n"
        )
        self.assertEqual(parse_effect_receipt(text), ["payload_staged"])

    def test_parse_empty(self):
        self.assertEqual(parse_effect_receipt(""), [])


class YaraParseMatchesTest(unittest.TestCase):
    def test_rule_names(self):
        matches = [type("M", (), {"rule": "Win_Trojan_X"})() for _ in range(2)]
        self.assertEqual(parse_matches(matches), ["Win_Trojan_X", "Win_Trojan_X"])

    def test_empty(self):
        self.assertEqual(parse_matches([]), [])


class ConfigLoadTest(unittest.TestCase):
    def test_cape_and_sysmon_sections_are_present(self):
        config = load_config()
        self.assertIn("sysmon", config)
        self.assertIn("cape", config)
        self.assertEqual(config["sysmon"]["threshold"], 4.0)
        self.assertEqual(config["cape"]["threshold"], 4.0)
        self.assertEqual(config["cape"]["verify_tls"], False)
        self.assertEqual(config["defender"]["snapshot"], "defender_clean")
        self.assertEqual(config["sysmon"]["snapshot"], "defender_clean")
        self.assertIn("malconv2", config)
        self.assertIn("yara", config)
        self.assertIn("hybrid_analysis", config)
        self.assertEqual(config["hybrid_analysis"]["threat_threshold"], 50)

    def test_invalid_cape_threshold(self):
        import json
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"cape": {"threshold": 11.0}}, handle)
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            import os

            os.unlink(path)

    def test_invalid_sysmon_threshold(self):
        import json
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"sysmon": {"threshold": 11.0}}, handle)
            path = handle.name
        try:
            with self.assertRaises(ValueError):
                load_config(path)
        finally:
            import os

            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
