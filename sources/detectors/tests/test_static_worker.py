"""Hermetic tests for the persistent ML worker daemon (``detectors.static serve``).

These tests never load real models or the project venv: they exercise the
line-JSON protocol against a tiny fake worker script spawned with the host
interpreter, plus the StaticScanner routing/fallback with stubbed workers.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from detectors.static import StaticScanner, _MLWorker

FAKE_WORKER = r"""
import json, sys
while True:
    line = sys.stdin.readline()
    if not line:
        break
    line = line.strip()
    if not line:
        continue
    request = json.loads(line)
    if "die" in request.get("path", ""):
        sys.exit(3)
    reply = {"ok": True, "score": 0.42, "version": {"fake": 1}}
    print(json.dumps(reply), flush=True)
"""

# One-shot fallback payload used when the worker is unavailable.
ONE_SHOT_STDOUT = json.dumps({"score": 0.42, "version": {"one_shot": 1}})


def _fake_worker_script(tmpdir: Path) -> Path:
    script = tmpdir / "fake_worker.py"
    script.write_text(FAKE_WORKER, encoding="utf-8")
    return script


class MLWorkerProtocolTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.script = _fake_worker_script(Path(self._tmp.name))
        self.worker = _MLWorker(
            python=sys.executable,
            engines=["ember"],
            timeout=10,
            command=[sys.executable, str(self.script)],
        )
        self.worker.start()

    def tearDown(self):
        self.worker.close()
        self._tmp.cleanup()

    def test_request_returns_reply(self):
        reply = self.worker.request("ember", "sample.exe", "model.file")
        self.assertTrue(reply["ok"])
        self.assertEqual(reply["score"], 0.42)
        self.assertEqual(reply["version"], {"fake": 1})

    def test_worker_restarts_after_death(self):
        with self.assertRaises(RuntimeError):
            self.worker.request("ember", "die.exe", "model.file")
        # The daemon died mid-request; the next request must transparently
        # restart the process and succeed.
        reply = self.worker.request("ember", "sample.exe", "model.file")
        self.assertTrue(reply["ok"])
        self.assertGreaterEqual(self.worker.diagnostics()["restarts"], 1)

    def test_close_stops_daemon(self):
        process = self.worker._process
        self.worker.close()
        self.assertIsNotNone(process.wait(timeout=10))
        self.assertFalse(self.worker.diagnostics()["alive"])


class StaticScannerWorkerTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.sample = Path(self._tmp.name) / "sample.exe"
        self.sample.write_bytes(b"MZ" + b"\x00" * 64)

    def tearDown(self):
        self._tmp.cleanup()

    def _config(self):
        return {
            "python": sys.executable,
            "timeout": 30,
            "ember_model": "sources/detectors/models/EMBER2024_PE.model",
            "malconv_model": "sources/detectors/models/malconv.h5",
            "ember_threshold": 0.8,
            "malconv_threshold": 0.5,
            "persistent_worker": True,
        }

    def test_worker_path_used_when_available(self):
        scanner = StaticScanner({"static": self._config()})
        scanner.ensure_worker(["ember"])
        stub = mock.Mock()
        stub.request.return_value = {"ok": True, "score": 0.42, "version": {"stub": 1}}
        scanner._worker = stub
        response = scanner.scan("ember", {"path": str(self.sample), "name": "sample.exe"})
        self.assertFalse(response["detected"])
        self.assertGreaterEqual(response["score"], 0)
        stub.request.assert_called_once()
        self.assertIn("model_sha256", response["version"])
        self.assertEqual(response["version"]["stub"], 1)
        scanner.close()

    def test_falls_back_to_one_shot_on_worker_error(self):
        scanner = StaticScanner({"static": self._config()})
        scanner.ensure_worker(["ember"])
        broken = mock.Mock()
        broken.request.side_effect = RuntimeError("daemon exploded")
        scanner._worker = broken
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=ONE_SHOT_STDOUT, stderr=""
        )
        with mock.patch("detectors.static.subprocess.run", return_value=completed) as run:
            response = scanner.scan("ember", {"path": str(self.sample), "name": "sample.exe"})
        run.assert_called_once()
        self.assertFalse(response["detected"])
        self.assertEqual(response["version"]["one_shot"], 1)
        scanner.close()

    def test_disabled_worker_uses_one_shot(self):
        config = self._config()
        config["persistent_worker"] = False
        scanner = StaticScanner({"static": config})
        scanner.ensure_worker(["ember"])
        self.assertIsNone(scanner._worker)
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=ONE_SHOT_STDOUT, stderr=""
        )
        with mock.patch("detectors.static.subprocess.run", return_value=completed):
            response = scanner.scan("ember", {"path": str(self.sample), "name": "sample.exe"})
        self.assertFalse(response["detected"])
        self.assertEqual(response["version"]["one_shot"], 1)


if __name__ == "__main__":
    unittest.main()
