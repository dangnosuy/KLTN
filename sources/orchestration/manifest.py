"""Run manifest (cluster #1): reproducibility record for every search run.

Collected once per run and persisted next to the metrics as
``manifest.json``. Contains no secrets — only file hashes, config values,
engine/model identity and VM/snapshot names, so any E1–E4 result can be tied
to the exact code, configuration and detector state that produced it.
"""

from __future__ import annotations

import hashlib
import json
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from detectors import core as detector_core

SOURCES_ROOT = Path(__file__).resolve().parents[1]  # <repo>/sources
REPO_ROOT = SOURCES_ROOT.parent

# Config files fingerprinted wholesale (config fingerprint).
_CONFIG_FILES = (
    "config/experiment.json",
    "config/detectors.json",
    "config/models.json",
    "config/coordinator.json",
    "config/llm.json",
    "config/requirements.txt",
)

# Model/rule artefacts hashed individually (engine-version identity).
_MODEL_FILES = (
    "detectors/models/EMBER2024_PE.model",
    "detectors/models/malconv.h5",
    "detectors/models/malconvGCT_nocat.checkpoint",
    "detectors/yara_rules/combined_rules.yarc",
    "detectors/_adapters/thrember/features.py",
    "detectors/_adapters/malconv_official.py",
)


def _sha256(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _git_state() -> dict:
    """Best-effort git commit + dirty flag of the root repo."""
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=10,
        )
        status = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            capture_output=True, text=True, timeout=10,
        )
        return {
            "commit": head.stdout.strip() if head.returncode == 0 else None,
            "dirty": bool(status.stdout.strip()) if status.returncode == 0 else None,
        }
    except (OSError, subprocess.TimeoutExpired):
        return {"commit": None, "dirty": None}


def _detector_identity(config: dict) -> dict:
    """Per-engine identity: thresholds + model/rule hashes (no secrets)."""
    out: dict[str, dict] = {}
    for engine, section in config.items():
        if not isinstance(section, dict):
            continue
        identity: dict = {}
        for key in section:
            if key.endswith(("_threshold", "snapshot", "staging_dir", "url", "base_url")):
                identity[key] = section[key]
            if key.endswith(("_model", "model", "rules")):
                identity[key] = {
                    "path": section[key],
                    "sha256": _sha256(detector_core.local_path(section[key]))
                    if isinstance(section[key], str)
                    else None,
                }
        if identity:
            out[engine] = identity
    return out


def _vm_state() -> dict:
    """VMX paths + snapshot names (environment wins over defaults)."""
    return {
        "vmrun_vmx_c1": detector_core.os.getenv("VMRUN_VMX_C1"),
        "snapshot_c1": detector_core.os.getenv("VMRUN_SNAPSHOT_C1", "c1_clean_live"),
        "vmrun_vmx_defender": detector_core.os.getenv("VMRUN_VMX_DEFENDER"),
        "snapshot_defender": detector_core.os.getenv(
            "VMRUN_SNAPSHOT_DEFENDER", "defender_clean"
        ),
    }


def build_manifest(
    config,
    sample_path: Path | None = None,
    method: str | None = None,
    detectors_config: dict | None = None,
) -> dict:
    """Build the manifest dict for one run.

    ``config`` is the :class:`orchestration.run.RunConfig`; ``sample_path`` the
    dataset ``.c`` file being searched; ``detectors_config`` the parsed
    ``detectors.json`` (defaults to ``detector_core.load_config()``).
    """
    detector_core.load_dotenv()
    detectors_config = detectors_config or detector_core.load_config()

    fingerprints = {}
    for name in _CONFIG_FILES:
        path = detector_core.local_path(f"sources/{name}")
        digest = _sha256(path)
        if digest:
            fingerprints[name] = digest

    artefacts = {}
    for name in _MODEL_FILES:
        path = detector_core.local_path(f"sources/{name}")
        digest = _sha256(path)
        if digest:
            artefacts[name] = digest

    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "git": _git_state(),
        "method": method,
        "seed": config.seed,
        "sample": {
            "id": Path(sample_path).stem if sample_path else None,
            "sha256": _sha256(sample_path) if sample_path else None,
        },
        "engines": list(config.engines),
        "held_out_engines": list(config.held_out_engines),
        "config_fingerprints": fingerprints,
        "artefact_sha256": artefacts,
        "detector_identity": _detector_identity(detectors_config),
        "vm": _vm_state(),
        "budget": {
            "max_queries": config.max_queries,
            "max_edits": config.max_edits,
            "max_llm_calls": config.max_llm_calls,
            "max_llm_tokens": config.max_llm_tokens,
        },
    }
    # llm.json may carry model names (never keys) — record them if present.
    try:
        llm_cfg = json.loads(
            detector_core.local_path("sources/config/llm.json").read_text(encoding="utf-8")
        )
        manifest["llm"] = {
            k: llm_cfg.get(k)
            for k in ("model", "fallback_model", "base_url", "fallback_base_url")
            if k in llm_cfg
        }
    except (OSError, json.JSONDecodeError):
        pass
    return manifest
