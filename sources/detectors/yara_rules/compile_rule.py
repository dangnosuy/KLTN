#!/usr/bin/env python3
"""
Validate YARA rulesets, quarantine broken files into ./temp/,
and compile valid rules into a single .yarc binary.
"""

from __future__ import annotations

import argparse
import logging
import shutil
import sys
from pathlib import Path
import yara


def discover_rule_files(root: Path, temp_dir: Path) -> list[Path]:
    temp_resolved = temp_dir.resolve()
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if temp_resolved in path.resolve().parents:
            continue
        if path.suffix.lower() in {".yar", ".yara"}:
            files.append(path)
    return sorted(files)


def move_to_temp(file_path: Path, root: Path, temp_dir: Path) -> Path:
    try:
        rel = file_path.relative_to(root)
    except ValueError:
        rel = Path(file_path.name)

    dest = temp_dir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)

    # Avoid overwriting if a file with the same path already exists in ./temp/
    if dest.exists():
        stem, suffix = dest.stem, dest.suffix
        idx = 1
        while True:
            candidate = dest.with_name(f"{stem}_{idx}{suffix}")
            if not candidate.exists():
                dest = candidate
                break
            idx += 1

    shutil.move(str(file_path), str(dest))
    return dest


def validate_files(
    files: list[Path],
    root: Path,
    temp_dir: Path,
    error_on_warning: bool,
    logger: logging.Logger,
) -> list[Path]:
    valid_files: list[Path] = []

    for path in files:
        if not path.exists():
            continue
        try:
            yara.compile(filepath=str(path), error_on_warning=error_on_warning)
            valid_files.append(path)
        except (yara.SyntaxError, yara.Error, OSError) as exc:
            dest = move_to_temp(path, root, temp_dir)
            logger.error("BAD (single): %s -> %s | %s", path, dest, exc)

    return valid_files


def compile_batch_with_quarantine(
    valid_files: list[Path],
    root: Path,
    temp_dir: Path,
    output_yarc: Path,
    error_on_warning: bool,
    logger: logging.Logger,
) -> bool:
    candidates = list(valid_files)

    while candidates:
        filepaths = {
            f"ns_{i}_{p.relative_to(root).as_posix()}": str(p)
            for i, p in enumerate(candidates)
        }
        try:
            rules = yara.compile(filepaths=filepaths, error_on_warning=error_on_warning)
            output_yarc.parent.mkdir(parents=True, exist_ok=True)
            rules.save(str(output_yarc))
            logger.info("Compiled %d files -> %s", len(candidates), output_yarc)
            return True
        except (yara.SyntaxError, yara.Error) as exc:
            # Try to pinpoint a file path from YARA's error message; fallback to last item
            msg = str(exc)
            offending = next((p for p in candidates if str(p) in msg), candidates[-1])
            dest = move_to_temp(offending, root, temp_dir)
            logger.error("BAD (batch conflict): %s -> %s | %s", offending, dest, exc)
            candidates.remove(offending)

    logger.warning("No valid rules left to compile.")
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Filter bad YARA rules and compile .yarc")
    parser.add_argument("input_dir", type=Path, help="Directory containing .yar/.yara files")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=Path("./combined.yarc"),
        help="Output compiled .yarc path (default: ./combined.yarc)",
    )
    parser.add_argument(
        "-t",
        "--temp-dir",
        type=Path,
        default=Path("./temp"),
        help="Quarantine folder for broken rules (default: ./temp)",
    )
    parser.add_argument(
        "--error-on-warning",
        action="store_true",
        help="Treat YARA compiler warnings as errors",
    )
    args = parser.parse_args()

    input_dir = args.input_dir.resolve()
    temp_dir = args.temp_dir.resolve()
    output_yarc = args.output.resolve()

    if not input_dir.is_dir():
        print(f"Input directory not found: {input_dir}", file=sys.stderr)
        return 2

    temp_dir.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("yara_builder")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    log_path = temp_dir / "errors.log"
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    files = discover_rule_files(input_dir, temp_dir)
    if not files:
        logger.warning("No .yar or .yara files found in %s", input_dir)
        return 1

    logger.info("Found %d rule files.", len(files))
    valid_files = validate_files(files, input_dir, temp_dir, args.error_on_warning, logger)
    ok = compile_batch_with_quarantine(
        valid_files, input_dir, temp_dir, output_yarc, args.error_on_warning, logger
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

