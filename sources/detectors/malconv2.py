"""MalConv2 (SOREL-20M) scanner — held-out static DL detector.

Runs the PyTorch ``MalConvGCT`` model (``sources/detectors/_adapters/malconv2_model.py``)
against a PE. The model is loaded in a subprocess worker (mirroring
``detectors.static``) so the heavy ``torch`` import stays out of the control
process; the worker runs under the project ``.venv/``. The worker MUST keep its
``if __name__ == "__main__":`` entry point.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path

from .core import ADAPTERS_DIR, SOURCES_ROOT, digest, failed, local_path, probability


def worker(path, model):
    model = Path(model)
    if not model.is_file():
        raise FileNotFoundError(f"Model not found: {model}")
    os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
    sys.path.insert(0, str(ADAPTERS_DIR))
    from malconv2_model import load_model, predict_file  # noqa: E402

    version = {
        "torch": importlib.metadata.version("torch"),
        "numpy": importlib.metadata.version("numpy"),
        "adapter_sha256": digest(ADAPTERS_DIR / "malconv2_model.py"),
    }
    if path == "--doctor":
        import numpy as np
        import torch

        net = load_model(str(model))
        with torch.no_grad():
            probe = torch.tensor(np.full((1, 512), 256, dtype=np.int64))
            outputs, _, _ = net(probe)
            score = float(torch.softmax(outputs, dim=-1)[0, 1].item())
        probability(score, 0.5)
        return {"version": version, "model_sha256": digest(model)}
    net = load_model(str(model))
    score = predict_file(path, net)
    probability(score, 0.5)
    return {"score": score, "version": version}


class MalConv2Scanner:
    def __init__(self, config):
        self.config = config["malconv2"]

    def scan(self, artifact):
        model = local_path(self.config["model"])
        command = [
            str(local_path(self.config["python"])),
            "-m",
            "detectors.malconv2",
            artifact["path"],
            str(model),
        ]
        process = subprocess.run(
            command, cwd=SOURCES_ROOT, capture_output=True, text=True, timeout=self.config["timeout"]
        )
        if process.returncode:
            return failed(f"malconv2 worker failed ({process.returncode}): {process.stderr[-1500:]}")
        lines = [line for line in process.stdout.splitlines() if line.startswith("{")]
        if not lines:
            return failed("malconv2 worker did not return JSON")
        output = json.loads(lines[-1])
        response = probability(output["score"], self.config["threshold"])
        response.update(
            version={**output["version"], "model_sha256": digest(model)},
            stderr=process.stderr,
        )
        return response

    def doctor(self):
        model = local_path(self.config["model"])
        command = [
            str(local_path(self.config["python"])),
            "-m",
            "detectors.malconv2",
            "--doctor",
            str(model),
        ]
        process = subprocess.run(
            command, cwd=SOURCES_ROOT, capture_output=True, text=True, timeout=self.config["timeout"]
        )
        if process.returncode:
            raise RuntimeError(process.stderr[-1500:] or "MalConv2 readiness check failed")
        return json.loads(
            next(line for line in reversed(process.stdout.splitlines()) if line.startswith("{"))
        )


if __name__ == "__main__":
    print(json.dumps(worker(*sys.argv[1:]), allow_nan=False))
