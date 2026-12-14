"""Filesystem locations used by the operator pool."""

from __future__ import annotations

from pathlib import Path

SOURCES_ROOT = Path(__file__).resolve().parents[1]
DATASET_DIR = SOURCES_ROOT / "dataset"
SHARED_INC = DATASET_DIR / "shared"
BUILD_DIR = SOURCES_ROOT / "build" / "operators"
REPORT_DIR = SOURCES_ROOT / "operators" / "reports"

#: Instrumentation literals that must never be rewritten by an operator.
#: They are the C1 proof contract: changing them would make the proof
#: unverifiable and would silently invalidate every downstream measurement.
PROTECTED_LITERALS = (
    "C1_Sandbox",
    "c1_proof",
    "SAMPLE_ID",
    "TECHNIQUE_NAME",
    "c1_crc32",
    "C1_PROOF_PATH",
)

#: Sample groups in the corpus.
GROUPS = tuple(f"g{i}" for i in range(1, 8))


def dataset_files() -> list[Path]:
    """The 35 corpus samples.

    Dot-prefixed files are excluded: ``core/validate.py`` stages every build as
    ``.__c1_stage.c`` inside the sample's own directory, and a run that is
    killed mid-build leaves one behind.  Without this filter a stale staging
    file would silently become a 36th "sample".
    """
    return sorted(p for p in DATASET_DIR.glob("g*/*.c") if not p.name.startswith("."))


def sample_id(path: Path) -> str:
    return path.stem


def group_of(path: Path) -> str:
    return path.parent.name.split("_")[0]
