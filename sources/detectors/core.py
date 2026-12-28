"""Core helpers for the detector layer.

Foundation of ``sources/detectors``: path anchors (computed from ``__file__``
so they are cwd-independent), raw result builders (``result``/``failed``/
``probability``), configuration loading/validation, and PE/JSON utilities.

Raw records produced here are normalised into the canonical schema (adding
``engine``/``family``/``role``/``risk``/``raw_score``/``threshold``/
``evidence``) by :mod:`detectors.normalize`.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import struct
import sys
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

# --- Path anchors -----------------------------------------------------------
SOURCES_ROOT = Path(__file__).resolve().parents[1]  # <repo>/sources
REPO_ROOT = SOURCES_ROOT.parent                       # <repo>
ADAPTERS_DIR = SOURCES_ROOT / "detectors" / "_adapters"

# In-domain engines first, then held-out. ``IN_LOOP_ENGINES`` is the locked
# fitness set for E1–E3 (static 4 + Sysmon dynamic); ``HELD_OUT_ENGINES`` is the
# locked E4 transfer set. ``cape`` stays registered for a future validated
# run but is not part of either locked list this cycle.
ENGINES = (
    "clamav",
    "ember",
    "malconv",
    "defender",
    "sysmon",
    "cape",
    "malconv2",
    "yara",
    "hybrid_analysis",
)

IN_LOOP_ENGINES = ("clamav", "ember", "malconv", "defender", "sysmon")
HELD_OUT_ENGINES = ("malconv2", "yara", "hybrid_analysis")

# Defaults are repo-root-relative and portable; resolve with local_path().
DEFAULTS = {
    "output_dir": "sources/build/detectors",
    "static": {
        "python": ".venv/bin/python3",
        "timeout": 120,
        "ember_model": "sources/detectors/models/EMBER2024_PE.model",
        "malconv_model": "sources/detectors/models/malconv.h5",
        "ember_threshold": 0.8,
        "malconv_threshold": 0.5,
        "persistent_worker": True,
    },
    "defender": {
        "snapshot": "defender_clean",
        "staging_dir": "C:\\DetectorScans",
        "timeout": 180,
    },
    "sysmon": {
        "snapshot": "defender_clean",
        "staging_dir": "C:\\DetectorScans",
        "timeout": 180,
        "run_timeout": 30,
        "threshold": 4.0,
    },
    "cape": {
        "url": "http://127.0.0.1:8000",
        "machine": "",
        "threshold": 4.0,
        "analysis_timeout": 120,
        "timeout": 900,
        "poll_interval": 10,
        "request_timeout": 30,
        "verify_tls": False,
    },
    "malconv2": {
        "python": ".venv/bin/python3",
        "timeout": 180,
        "model": "sources/detectors/models/malconvGCT_nocat.checkpoint",
        "threshold": 0.5,
    },
    "yara": {
        "rules": "sources/detectors/yara_rules/combined_rules.yarc",
        "timeout": 180,
    },
    "hybrid_analysis": {
        "base_url": "https://hybrid-analysis.com",
        "runtime": 180,
        "network": "fully-operating",
        "timeout": 1800,
        "poll_interval": 15,
        "request_timeout": 60,
        "threat_threshold": 50,
    },
}


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest(path) -> str:
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def json_hash(value) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, allow_nan=False).encode()
    ).hexdigest()


def write_json(path, value) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def local_path(value) -> Path:
    path = Path(os.path.expandvars(value)).expanduser()
    return path if path.is_absolute() else REPO_ROOT / path


def log(message) -> None:
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {message}", file=sys.stderr, flush=True)


def load_dotenv(path=None) -> None:
    """Load the gitignored repo-root ``.env`` into ``os.environ`` (no overwrite).

    Credentials moved to ``<repo>/.env`` on 19/12 (VirusTotal key, vmrun.exe
    path, both VMX paths, C1/Defender snapshots, guest credentials). The file is
    gitignored and never committed; values already present in the environment
    always win, so callers may inject overrides without touching the file.
    """
    env_path = Path(path) if path else REPO_ROOT / ".env"
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key and key not in os.environ:
            os.environ[key] = value.strip().strip("'\"")


# --- Raw result builders ----------------------------------------------------

def result(detected=None, *, status="COMPLETED", **details):
    if status != "COMPLETED":
        detected = None
    elif not isinstance(detected, bool):
        raise ValueError("Completed results require a boolean detected value")
    verdict = "N/A"
    if status == "COMPLETED":
        verdict = "DETECTED" if detected else "NO_ALERT"
    return {"status": status, "verdict": verdict, "detected": detected, **details}


def failed(error, status="ERROR"):
    return result(status=status, error=str(error))


def probability(value, threshold):
    if (
        isinstance(value, bool)
        or not isinstance(value, (float, int))
        or not math.isfinite(value)
        or not 0 <= value <= 1
    ):
        raise ValueError("Model score must be finite and within [0, 1]")
    return result(value >= threshold, score=value, threshold=threshold)


# --- PE validation ----------------------------------------------------------

def validate_pe(path) -> None:
    with Path(path).open("rb") as handle:
        header = handle.read(64)
        if len(header) < 64 or header[:2] != b"MZ":
            raise ValueError(f"Not a PE file: {path}")
        offset = struct.unpack_from("<I", header, 60)[0]
        if offset < 64 or offset > Path(path).stat().st_size - 24:
            raise ValueError(f"Invalid PE header offset: {path}")
        handle.seek(offset)
        if handle.read(4) != b"PE\0\0":
            raise ValueError(f"Invalid PE signature: {path}")
        coff = handle.read(20)
        machine, sections = struct.unpack_from("<HH", coff)
        optional_size, characteristics = struct.unpack_from("<HH", coff, 16)
        if (
            machine not in (0x14C, 0x8664, 0xAA64)
            or not sections
            or optional_size < 2
            or not characteristics & 0x0002
            or characteristics & 0x2000
        ):
            raise ValueError(f"Expected an executable PE image, not a DLL: {path}")
        if offset + 24 + optional_size + sections * 40 > Path(path).stat().st_size:
            raise ValueError(f"Truncated PE headers: {path}")
        if handle.read(2) not in (b"\x0b\x01", b"\x0b\x02"):
            raise ValueError(f"Invalid PE optional header: {path}")


# --- Configuration ----------------------------------------------------------

def load_config(path=None):
    config = deepcopy(DEFAULTS)
    if path is None:
        # Default to the repo's detectors.json so the checked-in configuration
        # actually takes effect (previously the file was silently ignored and
        # only DEFAULTS/env overrides applied).
        default_path = local_path("sources/config/detectors.json")
        if default_path.exists():
            path = default_path
    if path:
        incoming = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(incoming, dict) or set(incoming) - set(config):
            raise ValueError(
                "Unknown configuration fields; credentials belong in environment variables"
            )
        for key, value in incoming.items():
            if isinstance(config[key], dict):
                if not isinstance(value, dict) or set(value) - set(config[key]):
                    raise ValueError(f"Unknown or invalid {key} configuration")
                config[key].update(value)
            else:
                config[key] = value
    threshold_upper = {"sysmon": 10.0, "cape": 10.0, "hybrid_analysis": 100.0}
    for section in ("static", "defender", "sysmon", "cape", "malconv2", "yara", "hybrid_analysis"):
        for key, value in config[section].items():
            if key in ("verify_tls", "persistent_worker"):
                if not isinstance(value, bool):
                    raise ValueError(f"{section}.{key} must be a boolean")
            elif key.endswith("threshold") or key == "threshold":
                upper = threshold_upper.get(section, 1)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or not 0 <= value <= upper
                ):
                    raise ValueError(f"Invalid {section}.{key}")
            elif "timeout" in key or key in ("poll_interval", "runtime"):
                if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                    raise ValueError(f"{section}.{key} must be a positive integer")
            elif not isinstance(value, str) or (not value and key != "machine"):
                raise ValueError(f"Invalid {section}.{key}")
    if not isinstance(config["output_dir"], str) or not config["output_dir"]:
        raise ValueError("output_dir must be a path")
    for section in ("defender", "sysmon"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", config[section]["snapshot"]):
            raise ValueError(f"Invalid {section} snapshot name")
        if not re.fullmatch(
            r"[A-Za-z]:\\[A-Za-z0-9_-]+(?:\\[A-Za-z0-9_-]+)*",
            config[section]["staging_dir"],
        ):
            raise ValueError(f"{section} staging_dir must be a dedicated absolute Windows directory")
    return config
