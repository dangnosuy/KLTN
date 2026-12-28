"""Hermetic unit tests for the CAPE scanner/behavior scorer port."""

import tempfile
import unittest
from pathlib import Path

from detectors.cape import bundle, score_task


def make_sample():
    return {"name": "a.exe", "sha256": "abc", "path": "unused"}


def report_for(sample, task_id=7, sha=None, score=4):
    return {
        "info": {"id": task_id, "version": "2.5"},
        "target": {"file": {"sha256": sha or sample["sha256"]}},
        "malscore": 10,
        "behavior": {
            "processtree": [
                {"name": sample["name"], "pid": 42, "children": [{"name": "cmd.exe", "pid": 43}]},
            ],
            "processes": [
                {"process_id": 42, "calls": [{"api": "Test"}]},
                {"process_id": 43, "calls": []},
            ],
        },
        "signatures": [
            {
                "name": "runtime_rule",
                "severity": score + 1,
                "confidence": 100,
                "weight": 1,
                "categories": ["execution"],
                "data": [{"pid": 42, "cid": 0}],
            }
        ],
    }


class CapeScoreTaskTest(unittest.TestCase):
    def test_runtime_threshold_and_ignored_static_score(self):
        sample = make_sample()
        report = report_for(sample, score=4)
        response = score_task(report, sample, 7, "abc", 4)
        self.assertTrue(response["detected"])
        self.assertEqual(response["behavior_verdict"], "SUSPICIOUS")

        report["signatures"] = [
            {
                "name": "binary_yara",
                "severity": 10,
                "confidence": 100,
                "weight": 1,
                "categories": ["static"],
                "data": [{"pid": 42, "cid": 0}],
            }
        ]
        response = score_task(report, sample, 7, "abc", 4)
        self.assertFalse(response["detected"])
        self.assertEqual(response["score"], 0)
        self.assertEqual(response["cape_malscore"], 10)

    def test_mismatched_task_hash_entrypoint(self):
        sample = make_sample()
        for change in ("hash", "task"):
            report = report_for(sample)
            if change == "hash":
                report["target"]["file"]["sha256"] = "wrong"
            else:
                report["info"]["id"] = 8
            with self.subTest(change=change), self.assertRaises(ValueError):
                score_task(report, sample, 7, "abc", 4)

    def test_background_or_missing_telemetry_is_infrastructure_failure(self):
        sample = make_sample()
        for change in ("tree", "name", "calls", "pid"):
            report = report_for(sample)
            if change == "tree":
                report["behavior"]["processtree"] = []
            elif change == "name":
                report["behavior"]["processtree"][0]["name"] = "unrelated.exe"
            elif change == "calls":
                report["behavior"]["processes"][0]["calls"] = []
            else:
                report["behavior"]["processes"][0]["process_id"] = 1234
            with self.subTest(change=change):
                response = score_task(report, sample, 7, "abc", 4)
                self.assertEqual(response["status"], "INFRA_FAILURE")
                self.assertIsNone(response["detected"])

    def test_signature_from_unrelated_pid_is_not_counted(self):
        sample = make_sample()
        report = report_for(sample)
        report["signatures"][0]["data"][0]["pid"] = 9999
        self.assertEqual(score_task(report, sample, 7, "abc", 4)["score"], 0)

    def test_bundle_single_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.exe"
            path.write_bytes(b"payload")
            sample = {"name": "a.exe", "path": str(path), "sha256": "abc"}
            self.assertEqual(bundle(sample)[0], "a.exe")


if __name__ == "__main__":
    unittest.main()
