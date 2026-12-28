"""Unit tests for the detector normalisation layer (hermetic)."""

import unittest

from detectors.normalize import ENGINE_META, aggregate, normalize
from detectors.static import parse_clamav


class NormalizeBinaryTest(unittest.TestCase):
    def test_clamav_detected(self):
        raw = {
            "status": "COMPLETED",
            "verdict": "DETECTED",
            "detected": True,
            "threat_names": ["Win.Trojan.Test"],
            "returncode": 1,
        }
        rec = normalize("clamav", raw)
        self.assertEqual(rec["family"], "static_signature")
        self.assertEqual(rec["role"], "in_domain")
        self.assertTrue(rec["detected"])
        self.assertEqual(rec["risk"], 1.0)
        self.assertIsNone(rec["raw_score"])
        self.assertEqual(rec["evidence"], ["Win.Trojan.Test"])

    def test_clamav_clean(self):
        raw = {
            "status": "COMPLETED",
            "verdict": "NO_ALERT",
            "detected": False,
            "threat_names": [],
            "returncode": 0,
        }
        rec = normalize("clamav", raw)
        self.assertFalse(rec["detected"])
        self.assertEqual(rec["risk"], 0.0)


class NormalizeScoreTest(unittest.TestCase):
    def test_ember_score(self):
        raw = {
            "status": "COMPLETED",
            "verdict": "DETECTED",
            "detected": True,
            "score": 0.84,
            "threshold": 0.8,
        }
        rec = normalize("ember", raw)
        self.assertEqual(rec["family"], "static_ml")
        self.assertEqual(rec["risk"], 0.84)
        self.assertEqual(rec["raw_score"], 0.84)
        self.assertEqual(rec["threshold"], 0.8)

    def test_ember_below_threshold(self):
        raw = {
            "status": "COMPLETED",
            "verdict": "NO_ALERT",
            "detected": False,
            "score": 0.2,
            "threshold": 0.8,
        }
        rec = normalize("ember", raw)
        self.assertFalse(rec["detected"])
        self.assertEqual(rec["risk"], 0.2)


class NormalizeSysmonTest(unittest.TestCase):
    def test_sysmon_risk_scale(self):
        raw = {
            "status": "COMPLETED",
            "detected": True,
            "score": 8.0,
            "threshold": 4.0,
            "behavior_verdict": "HIGH_RISK",
        }
        rec = normalize("sysmon", raw)
        self.assertEqual(rec["risk"], 0.8)
        self.assertEqual(rec["raw_score"], 8.0)
        self.assertEqual(rec["evidence"], ["HIGH_RISK"])

    def test_sysmon_risk_caps_at_one(self):
        raw = {"status": "COMPLETED", "detected": True, "score": 10.0, "threshold": 4.0}
        rec = normalize("sysmon", raw)
        self.assertEqual(rec["risk"], 1.0)


class NormalizeRatioTest(unittest.TestCase):
    pass


class NormalizeVerdictTest(unittest.TestCase):
    def test_hybrid_analysis_detected(self):
        raw = {
            "status": "COMPLETED",
            "detected": True,
            "verdict": "Malicious",
            "family": "Backdoor",
            "antivirus_detections": "3/72",
            "threat_score": 100,
        }
        rec = normalize("hybrid_analysis", raw)
        self.assertEqual(rec["family"], "dynamic")
        self.assertEqual(rec["role"], "held_out")
        self.assertTrue(rec["detected"])
        self.assertEqual(rec["raw_score"], 100)
        self.assertEqual(rec["threshold"], 50)
        self.assertAlmostEqual(rec["risk"], 1.0)
        self.assertIn("Malicious", rec["evidence"])

    def test_hybrid_analysis_clean(self):
        raw = {
            "status": "COMPLETED",
            "detected": False,
            "verdict": "Clean",
            "threat_score": 5,
        }
        rec = normalize("hybrid_analysis", raw)
        self.assertFalse(rec["detected"])
        self.assertAlmostEqual(rec["risk"], 0.05)


class ParseClamAVTest(unittest.TestCase):
    def test_found(self):
        out = "/x.exe: Win.Trojan.Agent-123 FOUND\n"
        rec = parse_clamav(1, out)
        self.assertTrue(rec["detected"])
        self.assertEqual(rec["threat_names"], ["Win.Trojan.Agent-123"])

    def test_clean(self):
        out = "/x.exe: OK\n"
        rec = parse_clamav(0, out)
        self.assertFalse(rec["detected"])
        self.assertEqual(rec["threat_names"], [])

    def test_error_code(self):
        rec = parse_clamav(2, "", "boom")
        self.assertEqual(rec["status"], "ERROR")


class AggregateTest(unittest.TestCase):
    def test_detection_rate_excludes_infra_failure(self):
        records = [
            normalize("clamav", {"status": "COMPLETED", "detected": True, "threat_names": ["X"]}),
            normalize("ember", {"status": "COMPLETED", "detected": False, "score": 0.2, "threshold": 0.8}),
            {
                "engine": "malconv",
                "family": "static_ml",
                "role": "in_domain",
                "status": "INFRA_FAILURE",
                "verdict": "N/A",
                "detected": None,
                "risk": 0.0,
                "raw_score": None,
                "threshold": None,
                "evidence": [],
                "version": {},
                "error": "worker crash",
            },
        ]
        agg = aggregate("g1_01", "abc123", records)
        self.assertEqual(agg["engines_total"], 3)
        self.assertEqual(agg["engines_completed"], 2)
        self.assertAlmostEqual(agg["detection_rate"], 0.5)
        self.assertEqual(agg["detected_by"], ["clamav"])
        self.assertFalse(agg["evaded"])

    def test_evaded(self):
        records = [
            normalize("clamav", {"status": "COMPLETED", "detected": False, "threat_names": []}),
            normalize("ember", {"status": "COMPLETED", "detected": False, "score": 0.1, "threshold": 0.8}),
        ]
        agg = aggregate("g1_01", "abc123", records)
        self.assertEqual(agg["detection_rate"], 0.0)
        self.assertTrue(agg["evaded"])


class EngineMetaTest(unittest.TestCase):
    def test_all_engines_registered(self):
        self.assertEqual(set(ENGINE_META), {"clamav", "defender", "ember", "malconv", "sysmon", "cape", "malconv2", "yara", "hybrid_analysis"})

    def test_roles(self):
        self.assertEqual(ENGINE_META["malconv2"]["role"], "held_out")
        self.assertEqual(ENGINE_META["yara"]["role"], "held_out")
        self.assertEqual(ENGINE_META["ember"]["role"], "in_domain")


if __name__ == "__main__":
    unittest.main()
