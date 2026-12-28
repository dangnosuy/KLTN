"""Static detectors: ClamAV, EMBER, MalConv.

Ported from the friend's ``pipeline/detectors/static.py`` and adapted to the
root layout: models live in ``sources/detectors/models/``, adapters in
``sources/detectors/_adapters/``, and the ML worker runs under the project
``.venv/``. The worker (``python -m detectors.static ...``) MUST keep its
``if __name__ == "__main__":`` entry point — a missing one historically made
EMBER/MalConv return INFRA_FAILURE.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from .core import ADAPTERS_DIR, SOURCES_ROOT, digest, failed, local_path, probability, result


def parse_clamav(code, stdout, stderr=""):
    if code not in (0, 1):
        return failed(f"ClamAV scan failed ({code}): {stderr or stdout}")
    threats = [
        line.rsplit(": ", 1)[-1][:-6]
        for line in stdout.splitlines()
        if line.endswith(" FOUND")
    ]
    if code == 1 and not threats:
        return failed("ClamAV reported a detection without threat evidence")
    if code == 0 and (threats or not stdout.strip().endswith(": OK")):
        return failed("ClamAV did not confirm a complete clean scan")
    return result(code == 1, threat_names=threats, returncode=code)


class StaticScanner:
    def __init__(self, config):
        self.config = config["static"]
        self._worker: _MLWorker | None = None
        self._worker_engines: tuple[str, ...] = ()

    def _ml_scan(self, engine, artifact, model, timeout):
        """Scan with the persistent daemon; fall back to the one-shot worker."""
        if (
            self.config.get("persistent_worker", True)
            and engine in self._worker_engines
            and self._worker is not None
        ):
            try:
                reply = self._worker.request(engine, artifact["path"], str(model))
                response = probability(reply["score"], self.config[f"{engine}_threshold"])
                response.update(
                    version={**reply["version"], "model_sha256": digest(model)},
                    stderr="",
                )
                return response
            except Exception as error:  # noqa: BLE001 - degrade to one-shot, never fail the eval
                from .core import log

                log(f"STATIC persistent worker failed for {engine} ({error}); falling back to one-shot")
        command = [
            str(local_path(self.config["python"])),
            "-m",
            "detectors.static",
            engine,
            artifact["path"],
            str(model),
        ]
        process = subprocess.run(
            command, cwd=SOURCES_ROOT, capture_output=True, text=True, timeout=timeout
        )
        if process.returncode:
            return failed(f"{engine} worker failed ({process.returncode}): {process.stderr[-1500:]}")
        lines = [line for line in process.stdout.splitlines() if line.startswith("{")]
        if not lines:
            return failed(f"{engine} worker did not return JSON")
        output = json.loads(lines[-1])
        response = probability(output["score"], self.config[f"{engine}_threshold"])
        response.update(
            version={**output["version"], "model_sha256": digest(model)},
            stderr=process.stderr,
        )
        return response

    def ensure_worker(self, engines):
        """Start the persistent daemon once for the ML engines being used."""
        wanted = tuple(engine for engine in engines if engine in ("ember", "malconv"))
        if not wanted or not self.config.get("persistent_worker", True):
            return
        if self._worker is None:
            self._worker = _MLWorker(
                local_path(self.config["python"]),
                wanted,
                float(self.config["timeout"]),
            )
        self._worker_engines = wanted

    def close(self):
        if self._worker is not None:
            self._worker.close()
            self._worker = None

    def scan(self, engine, artifact):
        timeout = self.config["timeout"]
        if engine == "clamav":
            version = subprocess.run(
                ["clamscan", "--version"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=True,
            ).stdout.strip()
            process = subprocess.run(
                ["clamscan", "--no-summary", "--", artifact["path"]],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            response = parse_clamav(process.returncode, process.stdout, process.stderr)
            response.update(
                stdout=process.stdout,
                stderr=process.stderr,
                version={"engine_database": version},
            )
            return response

        model = local_path(self.config[f"{engine}_model"])
        return self._ml_scan(engine, artifact, model, timeout)

    def doctor(self, engine):
        if engine == "clamav":
            process = subprocess.run(
                ["clamscan", "--version"],
                capture_output=True,
                text=True,
                timeout=15,
                check=True,
            )
            if process.stdout.count("/") < 2:
                raise RuntimeError("ClamAV did not report a signature database version")
            with tempfile.TemporaryDirectory(prefix="detector-doctor-") as temporary:
                probe = Path(temporary) / "probe.txt"
                probe.write_bytes(b"Detector scanner health check\n")
                scanned = subprocess.run(
                    ["clamscan", "--no-summary", "--", str(probe)],
                    capture_output=True,
                    text=True,
                    timeout=self.config["timeout"],
                )
                if parse_clamav(scanned.returncode, scanned.stdout, scanned.stderr)["detected"] is not False:
                    raise RuntimeError("ClamAV failed to load its database and scan a harmless probe")
            return {"engine_database": process.stdout.strip()}
        command = [
            str(local_path(self.config["python"])),
            "-m",
            "detectors.static",
            engine,
            "--doctor",
            str(local_path(self.config[f"{engine}_model"])),
        ]
        process = subprocess.run(
            command, cwd=SOURCES_ROOT, capture_output=True, text=True, timeout=self.config["timeout"]
        )
        if process.returncode:
            raise RuntimeError(process.stderr[-1500:] or "Model readiness check failed")
        return json.loads(
            next(line for line in reversed(process.stdout.splitlines()) if line.startswith("{"))
        )


def _dist_version(*names):
    for name in names:
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            continue
    return "unknown"


def _load_engine(engine, model):
    """Load one ML engine; return ``(predict, version)`` with a cached model.

    ``predict`` is a callable ``(path) -> float``. Splitting load from predict
    lets the persistent daemon amortise model loading (malconv's keras import +
    model load dominated one-shot scan time).
    """
    model = Path(model)
    if not model.is_file():
        raise FileNotFoundError(f"Model not found: {model}")
    os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
    os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
    if engine == "ember":
        sys.path.insert(0, str(ADAPTERS_DIR))
        import lightgbm
        from thrember import PEFeatureExtractor

        predictor = lightgbm.Booster(model_file=str(model))
        extractor = PEFeatureExtractor()
        version = {
            "lightgbm": lightgbm.__version__,
            "numpy": importlib.metadata.version("numpy"),
            "pefile": importlib.metadata.version("pefile"),
            "extractor_sha256": digest(ADAPTERS_DIR / "thrember" / "features.py"),
        }

        def predict(path):
            features = extractor.feature_vector(Path(path).read_bytes())
            return float(predictor.predict([features])[0])

        return predict, version
    if engine == "malconv":
        sys.path.insert(0, str(ADAPTERS_DIR))
        import malconv_official
        import tensorflow as tf

        predictor = tf.keras.models.load_model(str(model), compile=False)
        version = {
            "tensorflow": _dist_version("tensorflow", "tensorflow-cpu"),
            "adapter_sha256": digest(ADAPTERS_DIR / "malconv_official.py"),
            "max_input_bytes": 1 << 20,
        }

        def predict(path):
            data = malconv_official.prepare_input(path)
            return float(predictor.predict(data[None, :], verbose=0)[0][0])

        return predict, version
    raise ValueError("Unknown static worker")


def worker(engine, path, model):
    """One-shot scan (kept for fallback and CLI compatibility)."""
    if path == "--doctor":
        model = Path(model)
        if not model.is_file():
            raise FileNotFoundError(f"Model not found: {model}")
        os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
        os.environ.setdefault("TF_CPP_MIN_LOG_LEVEL", "3")
        if engine == "ember":
            sys.path.insert(0, str(ADAPTERS_DIR))
            import lightgbm
            from thrember import PEFeatureExtractor

            predictor = lightgbm.Booster(model_file=str(model))
            extractor = PEFeatureExtractor()
            version = {
                "lightgbm": lightgbm.__version__,
                "numpy": importlib.metadata.version("numpy"),
                "pefile": importlib.metadata.version("pefile"),
                "extractor_sha256": digest(ADAPTERS_DIR / "thrember" / "features.py"),
            }
            predictor.predict([extractor.feature_vector(b"MZ")])
            return {"version": version, "model_sha256": digest(model)}
        if engine == "malconv":
            import numpy as np
            import tensorflow as tf

            predictor = tf.keras.models.load_model(str(model), compile=False)
            score = float(
                predictor.predict(np.full((1, 1 << 20), 256, dtype=np.uint16), verbose=0)[0][0]
            )
            probability(score, 0.5)
            return {
                "version": {
                    "tensorflow": _dist_version("tensorflow", "tensorflow-cpu"),
                    "adapter_sha256": digest(ADAPTERS_DIR / "malconv_official.py"),
                    "max_input_bytes": 1 << 20,
                },
                "model_sha256": digest(model),
            }
        raise ValueError("Unknown static worker")
    predict, version = _load_engine(engine, model)
    score = predict(path)
    probability(score, 0.5)
    return {"score": score, "version": version}


def _serve(engines):
    """Persistent daemon: line-JSON protocol on stdin/stdout.

    Request:  ``{"engine": ..., "path": ..., "model": ...}``
    Response: ``{"ok": true, "score": ..., "version": {...}}`` or
              ``{"ok": false, "error": "..."}``
    Models are loaded lazily per engine and cached for the process lifetime.
    """
    allowed = {name.strip() for name in engines.split(",") if name.strip()}
    cache: dict[str, tuple] = {}

    # NOTE: never iterate ``sys.stdin``/pipe streams directly (``for line in``):
    # file iteration uses read-ahead buffering and blocks until a full buffer or
    # EOF arrives, which deadlocks a line-oriented pipe protocol. ``readline()``
    # returns as soon as one complete line is available.
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
            engine = request["engine"]
            if allowed and engine not in allowed:
                raise ValueError(f"engine not served: {engine}")
            key = engine
            if key not in cache:
                cache[key] = _load_engine(engine, request["model"])
            predict, version = cache[key]
            score = predict(request["path"])
            probability(score, 0.5)
            print(json.dumps({"ok": True, "score": score, "version": version}, allow_nan=False), flush=True)
        except Exception as error:  # noqa: BLE001 - daemon must answer every request
            print(json.dumps({"ok": False, "error": str(error)[:1500]}, allow_nan=False), flush=True)


class _MLWorker:
    """Host-side handle for the persistent ML daemon.

    The daemon keeps EMBER/MalConv models in memory; requests are one JSON
    line each so a ``readline`` reply is guaranteed even on worker errors.
    A reader thread + queue enforces per-request timeouts without blocking
    the caller forever; a dead/timed-out daemon is restarted once before the
    caller falls back to the one-shot worker.
    """

    def __init__(self, python: str, engines, timeout: float, command: list[str] | None = None):
        self.python = str(python)
        self.engines = list(engines)
        self.timeout = float(timeout)
        self._command = command
        self._process: subprocess.Popen | None = None
        self._reader: threading.Thread | None = None
        self._queue: queue.Queue | None = None
        self._stderr_file = None
        # RLock: request() holds the lock across start(); a plain Lock would
        # deadlock the same thread on re-acquisition.
        self._lock = threading.RLock()
        self._restarts = 0

    def _build_command(self) -> list[str]:
        if self._command is not None:
            return list(self._command)
        return [
            self.python,
            "-m",
            "detectors.static",
            "serve",
            "--engines",
            ",".join(self.engines),
        ]

    def _spawn(self):
        self._stderr_file = tempfile.TemporaryFile(mode="w+")  # avoid pipe deadlock (TF logs)
        self._process = subprocess.Popen(
            self._build_command(),
            cwd=SOURCES_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr_file,
            text=True,
            bufsize=1,
        )
        self._queue = queue.Queue()

        def read_lines():
            assert self._process is not None and self._queue is not None
            stream = self._process.stdout
            while True:
                line = stream.readline()
                if not line:
                    break
                self._queue.put(line)
            self._queue.put("")  # EOF sentinel

        self._reader = threading.Thread(target=read_lines, daemon=True)
        self._reader.start()

    def start(self):
        with self._lock:
            if self._process is None:
                self._spawn()
                self._restarts = 0

    def _stderr_tail(self, limit: int = 1500) -> str:
        if self._stderr_file is None:
            return ""
        try:
            self._stderr_file.seek(0)
            return self._stderr_file.read()[-limit:]
        except (ValueError, OSError):
            return ""

    def request(self, engine: str, path: str, model: str) -> dict:
        """Send one scan request; restart the daemon once on failure."""
        with self._lock:
            self.start()
            assert self._process is not None and self._queue is not None
            for attempt in (1, 2):
                if self._process.poll() is not None:
                    self._kill_locked()
                    self._spawn()
                    self._restarts += 1
                payload = json.dumps({"engine": engine, "path": path, "model": str(model)})
                try:
                    self._process.stdin.write(payload + "\n")
                    self._process.stdin.flush()
                except (BrokenPipeError, ValueError, OSError):
                    self._kill_locked()
                    self._spawn()
                    self._restarts += 1
                    if attempt == 1:
                        continue
                    raise RuntimeError("ML worker stdin is closed")
                try:
                    line = self._queue.get(timeout=self.timeout)
                except queue.Empty:
                    # A late reply may still arrive after the timeout; leaving
                    # the daemon alive would desync the next request (it would
                    # consume the stale reply). Kill + restart on both
                    # attempts.
                    self._kill_locked()
                    self._spawn()
                    self._restarts += 1
                    if attempt == 1:
                        continue
                    raise RuntimeError(
                        f"ML worker timed out after {self.timeout}s; stderr: {self._stderr_tail()}"
                    )
                if not line:
                    self._kill_locked()
                    self._spawn()
                    self._restarts += 1
                    if attempt == 1:
                        continue
                    raise RuntimeError(
                        f"ML worker exited without a reply; stderr: {self._stderr_tail()}"
                    )
                reply = json.loads(line)
                if not reply.get("ok"):
                    raise RuntimeError(str(reply.get("error") or "ML worker error"))
                return reply
        raise RuntimeError("ML worker request failed")

    def _kill_locked(self):
        if self._process is not None:
            self._process.kill()
            self._process.wait(timeout=10)
        if self._stderr_file is not None:
            self._stderr_file.close()
            self._stderr_file = None
        self._process = None
        self._reader = None
        self._queue = None

    def close(self):
        with self._lock:
            if self._process is not None:
                try:
                    self._process.stdin.close()
                except (BrokenPipeError, ValueError, OSError):
                    pass
                try:
                    self._process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self._process.kill()
                    self._process.wait(timeout=10)
            self._kill_locked()

    def diagnostics(self) -> dict:
        return {
            "engines": list(self.engines),
            "restarts": self._restarts,
            "alive": self._process is not None and self._process.poll() is None,
        }


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        engines = sys.argv[sys.argv.index("--engines") + 1] if "--engines" in sys.argv else ""
        _serve(engines)
    else:
        print(json.dumps(worker(*sys.argv[1:]), allow_nan=False))
