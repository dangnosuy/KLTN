"""In-domain / held-out dataset split (Phase 7.3).

The held-out program set is locked to **1 sample per group** (7 held-out +
28 in-domain, current_direction.md §7.1).  The selection is deterministic
(lexicographically last sample of each group) and recorded explicitly in
``sources/config/experiment.json`` so it is reproducible and not seed-dependent.
"""

from __future__ import annotations

import json
from pathlib import Path

from operators import dataset_files, sample_id

SOURCES_ROOT = Path(__file__).resolve().parents[1]  # <repo>/sources
EXPERIMENT_CONFIG = SOURCES_ROOT / "config" / "experiment.json"


def load_held_out(config_path: Path | None = None) -> set[str]:
    """Return the locked held-out sample-ID set."""
    p = Path(config_path) if config_path is not None else EXPERIMENT_CONFIG
    data = json.loads(p.read_text(encoding="utf-8"))
    return set(data.get("held_out", {}).get("samples", []))


def split_dataset(config_path: Path | None = None) -> tuple[list[Path], list[Path]]:
    """Return ``(in_domain_paths, held_out_paths)`` over the whole dataset."""
    held_out = load_held_out(config_path)
    in_domain: list[Path] = []
    held_out_paths: list[Path] = []
    for path in dataset_files():
        (held_out_paths if sample_id(path) in held_out else in_domain).append(path)
    return in_domain, held_out_paths


def is_held_out(sid: str, config_path: Path | None = None) -> bool:
    return sid in load_held_out(config_path)
