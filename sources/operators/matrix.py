"""Operator x sample measurement matrix.

Usage (from ``sources/``)::

    python3 -m operators.matrix                       # all samples, all ops
    python3 -m operators.matrix --samples g7          # benign controls only
    python3 -m operators.matrix --ops str_encrypt,api_indirect
    python3 -m operators.matrix --strategy all --limit 3

For every cell it reports whether the operator *applied* (anchor resolved and
source still parses), whether it *built*, whether the produced binary differs
from the reference build (**yield**), and a set of proxy deltas over the PE
surface: size, sections, imports, strings, byte-histogram L1 and entropy.

C1 verification is deliberately out of scope here: it needs the Windows guest.
The column exists so that a later run can fill it in without changing the
schema.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from .core.edit import apply_edit
from .core.pe import (PEInfo, l1_distance, normalized_histogram, parse_file,
                      read_bytes_retry)
from .core.program import Program, load_program
from .core.registry import OperatorRegistry, default_registry
from .core.validate import MINGW, compile_program
from .paths import (BUILD_DIR, REPORT_DIR, SHARED_INC, dataset_files, group_of,
                    sample_id)

NEGATIVE_CONTROLS = ("comment_inject", "whitespace_rand", "ident_rename")


@dataclass
class Cell:
    sample: str
    group: str
    op: str
    #: Pool version of ``op`` that produced this cell.  ``0`` means the cell
    #: predates version tracking; ``matrix --check`` treats that as stale
    #: rather than as a measurement of the current pool.
    op_version: int = 0
    status: str = "no_candidate"
    built: bool = False
    yield_: bool = False
    size_delta: int = 0
    sections_delta: int = 0
    imports_delta: int = 0
    strings_delta: int = 0
    histogram_l1: float = 0.0
    diff_bytes: int = 0
    entropy_delta: float = 0.0
    ms: int = 0
    detail: str = ""
    c1: str = "not_run"

    def to_dict(self) -> dict:
        return {
            "sample": self.sample, "group": self.group, "op": self.op,
            "op_version": self.op_version,
            "status": self.status, "built": self.built, "yield": self.yield_,
            "size_delta": self.size_delta, "sections_delta": self.sections_delta,
            "imports_delta": self.imports_delta, "strings_delta": self.strings_delta,
            "histogram_l1": round(self.histogram_l1, 2),
            "diff_bytes": self.diff_bytes,
            "entropy_delta": round(self.entropy_delta, 4),
            "ms": self.ms, "detail": self.detail, "c1": self.c1,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Cell":
        cell = cls(sample=d["sample"], group=d.get("group", ""), op=d["op"])
        for key, value in d.items():
            if key == "yield":
                cell.yield_ = bool(value)
            elif hasattr(cell, key):
                setattr(cell, key, value)
        return cell


def _entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _compare(base: PEInfo, base_bytes: bytes, cand: PEInfo, cand_bytes: bytes) -> dict:
    return {
        "size_delta": cand.size - base.size,
        "sections_delta": cand.number_of_sections - base.number_of_sections,
        "imports_delta": cand.total_imports - base.total_imports,
        "strings_delta": len(cand.strings) - len(base.strings),
        "histogram_l1": l1_distance(normalized_histogram(base_bytes),
                                    normalized_histogram(cand_bytes)),
        "diff_bytes": sum(1 for a, b in zip(base_bytes, cand_bytes) if a != b)
                      + abs(len(base_bytes) - len(cand_bytes)),
        "entropy_delta": _entropy(cand_bytes) - _entropy(base_bytes),
    }


def build_reference(program: Program, out_dir: Path) -> tuple[Path | None, PEInfo | None, str]:
    out = out_dir / f"{program.path.stem}__base.exe"
    ok, err = compile_program(program.source, out, program.path)
    if not ok:
        return None, None, err
    return out, parse_file(out), ""


def run_cell(program: Program, edit, registry: OperatorRegistry, base_exe: Path,
             base_pe: PEInfo, base_bytes: bytes, out_dir: Path) -> Cell:
    cell = Cell(sample=program.path.stem, group=group_of(program.path), op=edit.op,
                op_version=edit.op_version)
    t0 = time.time()
    result = apply_edit(program, edit, registry, validate=True)
    cell.status = result.status
    if not result.ok:
        cell.detail = result.detail[:200]
        cell.ms = int((time.time() - t0) * 1000)
        return cell

    out = out_dir / f"{program.path.stem}__{edit.op}.exe"
    ok, err = compile_program(result.program.source, out, program.path,
                              extra_flags=result.program.build.command_flags())
    cell.built = ok
    if not ok:
        cell.status = "build_fail"
        cell.detail = err[:200]
        cell.ms = int((time.time() - t0) * 1000)
        return cell

    cand_bytes = read_bytes_retry(out)
    cand_pe = parse_file(out)
    cell.yield_ = cand_bytes != base_bytes
    for k, v in _compare(base_pe, base_bytes, cand_pe, cand_bytes).items():
        setattr(cell, k, v)
    cell.status = "ok"
    cell.ms = int((time.time() - t0) * 1000)
    return cell


def _select_edits(candidates: list, strategy: str, limit: int) -> list:
    if strategy == "all":
        return candidates[:limit] if limit else candidates
    return candidates[:1]


def run(samples: list[Path], ops: list[str] | None, strategy: str, limit: int,
        registry: OperatorRegistry, work_dir: Path,
        checkpoint=None, skip: frozenset[tuple[str, str]] = frozenset()) -> list[Cell]:
    work_dir.mkdir(parents=True, exist_ok=True)
    cells: list[Cell] = []
    for path in samples:
        program = load_program(path)
        base_exe, base_pe, err = build_reference(program, work_dir)
        if base_exe is None:
            print(f"[!] reference build failed: {path.name}: {err[:160]}")
            continue
        base_bytes = read_bytes_retry(base_exe)
        candidates = registry.candidates(program)
        by_op: dict[str, list] = {}
        for c in candidates:
            by_op.setdefault(c.op, []).append(c)
        for op in (ops or [o.id for o in registry.list()]):
            if (path.stem, op) in skip:
                continue
            picked = _select_edits(by_op.get(op, []), strategy, limit)
            if not picked:
                op_obj = registry.get(op)
                cells.append(Cell(sample=path.stem, group=group_of(path), op=op,
                                  op_version=op_obj.version if op_obj else 0))
                continue
            for edit in picked:
                try:
                    cells.append(run_cell(program, edit, registry, base_exe,
                                          base_pe, base_bytes, work_dir))
                except Exception as exc:  # noqa: BLE001 - one bad cell must not kill the run
                    cell = Cell(sample=path.stem, group=group_of(path),
                                op=edit.op, op_version=edit.op_version,
                                status="error",
                                detail=f"{type(exc).__name__}: {exc}"[:200])
                    cells.append(cell)
                    print(f"[!] {path.stem}/{edit.op}: {cell.detail}")
        print(f"[+] {path.name}: {len(cells)} cells so far")
        if checkpoint is not None:
            # Persist after every sample: a crash on sample 30 of 35 must not
            # throw away the 29 samples already measured.
            checkpoint(cells)
    return cells


def summarise(cells: list[Cell]) -> list[dict]:
    ops: dict[str, list[Cell]] = {}
    for c in cells:
        ops.setdefault(c.op, []).append(c)
    rows = []
    for op, group in sorted(ops.items()):
        total = len(group)
        with_candidate = sum(1 for c in group if c.status != "no_candidate")
        applied = sum(1 for c in group if c.status in ("ok", "build_fail"))
        built = sum(1 for c in group if c.built)
        yielded = sum(1 for c in group if c.yield_)
        rows.append({
            "op": op,
            "samples": total,
            "candidate": with_candidate,
            "applied": applied,
            "built": built,
            "yield": yielded,
            # Rates are *conditional on the previous stage*: an operator that
            # only applies to 15/35 samples (e.g. call_via_pointer) must not be
            # penalised for the 20 samples where it has nothing to do.
            "coverage": round(with_candidate / total, 3) if total else 0.0,
            "apply_rate": round(applied / with_candidate, 3) if with_candidate else 0.0,
            "build_rate": round(built / applied, 3) if applied else 0.0,
            "yield_rate": round(yielded / built, 3) if built else 0.0,
            "mean_size_delta": round(sum(c.size_delta for c in group) / max(built, 1), 1),
            "mean_hist_l1": round(sum(c.histogram_l1 for c in group) / max(built, 1), 1),
            "mean_diff_bytes": round(sum(c.diff_bytes for c in group) / max(built, 1), 1),
            "mean_ms": round(sum(c.ms for c in group) / max(total, 1), 1),
        })
    return rows


def to_markdown(rows: list[dict], header_: dict | None = None) -> str:
    lines: list[str] = []
    if header_ is not None:
        # Provenance travels with the table: a MATRIX.md pasted into a slide
        # must still say which compiler and which shared headers produced it.
        lines.append(f"> toolchain: `{header_.get('toolchain', 'unknown')}`  ")
        lines.append(f"> dataset/shared: `{str(header_.get('shared_hash'))[:16]}`")
        lines.append("")
    head = ("| operator | n | coverage | applied | built | yield | "
            "apply% | build% | yield% | mean Δsize | mean hist L1 | mean Δbytes | mean ms |")
    sep = "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    lines += [head, sep]
    for r in rows:
        lines.append(
            f"| `{r['op']}` | {r['samples']} | {r['coverage']:.0%} | {r['applied']} | "
            f"{r['built']} | {r['yield']} | {r['apply_rate']:.0%} | "
            f"{r['build_rate']:.0%} | {r['yield_rate']:.0%} | "
            f"{r['mean_size_delta']:+.1f} | {r['mean_hist_l1']:.1f} | "
            f"{r['mean_diff_bytes']:.0f} | {r['mean_ms']:.0f} |"
        )
    return "\n".join(lines)


def toolchain_version() -> str:
    """First line of ``x86_64-w64-mingw32-gcc --version`` (or ``unknown``)."""
    try:
        proc = subprocess.run([MINGW, "--version"], capture_output=True,
                              text=True, timeout=10)
        lines = (proc.stdout or "").strip().splitlines()
        return lines[0].strip() if lines else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def shared_fingerprint(directory: Path = SHARED_INC) -> str:
    """sha256 over every header in ``dataset/shared`` (name + content).

    The toolchain and the pool are not the only inputs to a measured binary:
    the C1 instrumentation header and the helper headers are included by every
    sample, so editing one of them changes every PE just as surely as a
    compiler upgrade.  Hashing all of them makes ``--resume`` and report
    merging refuse to combine cells measured against different headers.
    """
    digest = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        digest.update(path.relative_to(directory).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(read_bytes_retry(path)).digest())
    return digest.hexdigest()


def report_header() -> dict:
    """The reproducibility header written into every matrix report."""
    return {"toolchain": toolchain_version(), "shared_hash": shared_fingerprint()}


def header_mismatches(stored: dict, current: dict) -> list[str]:
    """Differences between a stored report header and the current environment.

    ``shared_hash`` is tolerated when absent: reports written before the pin
    was added cannot prove which headers they used, but they are still accepted
    once so that they can be regenerated (the new report records the hash).
    A *present* hash that differs is always a mismatch.
    """
    problems: list[str] = []
    old_tc = stored.get("toolchain")
    if old_tc and old_tc != current.get("toolchain"):
        problems.append(f"toolchain changed since measurement ({old_tc!r} -> "
                        f"{current.get('toolchain')!r})")
    old_shared = stored.get("shared_hash")
    if old_shared and old_shared != current.get("shared_hash"):
        problems.append("dataset/shared headers changed since measurement "
                        f"({old_shared[:12]} -> {str(current.get('shared_hash'))[:12]})")
    return problems


def check(rows: list[dict], cells: list[Cell] | None = None,
          registry: OperatorRegistry | None = None,
          complete_run: bool = True,
          stored_header: dict | None = None,
          current_header: dict | None = None) -> list[str]:
    """Definition-of-done gates for pool v1.

    * every non-control operator must build ≥ 90% of what it applies and must
      change the binary for ≥ 90% of what it builds;
    * every negative control must be byte-identical (``yield == 0``);
    * when ``cells`` is given, every measured cell must have been produced by
      the *current* pool version of its operator;
    * when both headers are given, the report must have been measured with the
      current toolchain and with the current ``dataset/shared`` headers.

    The last two gates matter as much as the first two: a report that still
    quotes a v1 cell after the operator changed to v2 is measuring code that no
    longer exists, and a report measured against edited helper headers is
    measuring a different corpus.  ``op_version == 0`` means "not recorded" and
    is treated as stale.
    """
    problems: list[str] = []
    for r in rows:
        if r["op"] in NEGATIVE_CONTROLS:
            if r["yield"]:
                problems.append(f"{r['op']}: negative control changed the binary "
                                f"on {r['yield']} sample(s)")
            continue
        if r["built"] and r["build_rate"] < 0.9:
            problems.append(f"{r['op']}: build_rate {r['build_rate']:.0%} < 90%")
        if r["built"] and r["yield_rate"] < 0.9:
            problems.append(f"{r['op']}: yield_rate {r['yield_rate']:.0%} < 90%")
        if r["candidate"] == 0 and complete_run:
            problems.append(f"{r['op']}: no candidate on any sample")

    if cells is not None and registry is not None:
        stale: dict[str, list[str]] = {}
        for cell in cells:
            if cell.status == "no_candidate":
                continue
            current = registry.get(cell.op)
            if current is None:
                stale.setdefault(cell.op, []).append(
                    f"{cell.sample}: op disappeared from the pool")
            elif cell.op_version != current.version:
                seen = cell.op_version or "unversioned"
                stale.setdefault(cell.op, []).append(
                    f"{cell.sample}: v{seen} != pool v{current.version}")
        for op, items in sorted(stale.items()):
            problems.append(
                f"{op}: {len(items)} cell(s) measured under a different pool "
                f"version ({items[0]}) -- re-run before reporting")

    if stored_header is not None and current_header is not None:
        problems.extend(header_mismatches(stored_header, current_header))
    return problems


def _payload(cells: list[Cell], files: list[Path],
             registry: OperatorRegistry, header_: dict | None = None) -> dict:
    head = header_ if header_ is not None else report_header()
    return {
        "schema": 2,
        "generated_by": "operators.matrix",
        # Reproducibility header.  A matrix without the exact toolchain and
        # pool versions is an anecdote, not a measurement: PE deltas depend on
        # both, and a version bump means the operator's output changed.  The
        # shared-header hash covers the third input: the code injected by
        # every sample through ``dataset/shared``.
        "toolchain": head["toolchain"],
        "shared_hash": head["shared_hash"],
        "pool": {o.id: o.version for o in registry.list()},
        "samples": [f.name for f in files],
        "cells": [c.to_dict() for c in cells],
        "summary": summarise(cells),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", default="all",
                        help="'all', a group id (g1..g7) or a comma-separated list of sample ids")
    parser.add_argument("--ops", default="all", help="'all' or a comma-separated operator list")
    parser.add_argument("--strategy", choices=("first", "all"), default="first")
    parser.add_argument("--limit", type=int, default=0, help="max candidates per op per sample")
    parser.add_argument("--work-dir", default=str(BUILD_DIR / "matrix"))
    parser.add_argument("--out", default=str(REPORT_DIR / "matrix.json"))
    parser.add_argument("--from-json", default=None,
                        help="re-summarise existing matrix JSON (comma-separated) instead of running")
    parser.add_argument("--check", action="store_true",
                        help="exit non-zero if the v1 definition-of-done gates fail")
    parser.add_argument("--resume", action="store_true",
                        help="keep cells in --out that were measured under the "
                             "current pool version, and only re-run the rest")
    args = parser.parse_args(argv)
    registry = default_registry()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    current_header = report_header()
    stored_header: dict | None = None

    if args.from_json:
        # Later files override earlier ones for the same (sample, op) pair, so
        # a partial re-run can be merged over a stale full run.
        merged: dict[tuple[str, str], Cell] = {}
        for path in args.from_json.split(","):
            doc = json.loads(Path(path.strip()).read_text(encoding="utf-8"))
            if stored_header is None:
                stored_header = {k: doc.get(k) for k in current_header}
            mismatches = header_mismatches(doc, current_header)
            if mismatches:
                for problem in mismatches:
                    print(f"[!] {path.strip()}: {problem}")
                print("[!] refusing to merge cells measured in a different "
                      "environment; re-measure them instead")
                return 2
            if not doc.get("shared_hash"):
                print(f"[!] {path.strip()}: report predates the dataset/shared "
                      f"pin; accepting it once (the merged report records the hash)")
            for raw in doc["cells"]:
                cell = Cell.from_dict(raw)
                merged[(cell.sample, cell.op)] = cell
        cells = list(merged.values())
        files = dataset_files()
    else:
        files = dataset_files()
        if args.samples != "all":
            wanted = {s.strip() for s in args.samples.split(",")}
            files = [f for f in files
                     if group_of(f) in wanted or sample_id(f) in wanted]

        ops = None if args.ops == "all" else [o.strip() for o in args.ops.split(",")]

        done: set[tuple[str, str]] = set()
        kept: list[Cell] = []
        if args.resume and out.exists():
            current = {o.id: o.version for o in registry.list()}
            try:
                doc = json.loads(out.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                doc = {}
            same_env = (doc.get("toolchain") == current_header["toolchain"]
                        and doc.get("shared_hash") == current_header["shared_hash"])
            if same_env:
                for raw in doc.get("cells", []):
                    cell = Cell.from_dict(raw)
                    if (cell.status in ("ok", "build_fail")
                            and cell.op_version == current.get(cell.op, -1)):
                        done.add((cell.sample, cell.op))
                        kept.append(cell)
                print(f"[*] resume: keeping {len(kept)} cells, "
                      f"re-running the rest")
            else:
                print("[!] resume: toolchain or dataset/shared headers changed "
                      "(or the report predates the header pin); cached cells "
                      "are not comparable, re-running everything")

        def checkpoint(partial: list[Cell]) -> None:
            out.write_text(json.dumps(
                _payload(kept + partial, files, registry, current_header),
                indent=1), encoding="utf-8")

        cells = kept + run(files, ops, args.strategy, args.limit, registry,
                           Path(args.work_dir), checkpoint=checkpoint,
                           skip=frozenset(done))

    payload = _payload(cells, files, registry, current_header)
    out.write_text(json.dumps(payload, indent=1), encoding="utf-8")

    rows = payload["summary"]
    md = to_markdown(rows, current_header)
    (out.parent / "MATRIX.md").write_text(md + "\n", encoding="utf-8")
    print(md)
    print(f"\n[+] {len(cells)} cells -> {out}")

    if args.check:
        complete_run = len({c.sample for c in cells}) == len(files)
        if not complete_run:
            print(f"\n[!] partial report: {len({c.sample for c in cells})}/{len(files)} "
                  f"samples; the 'no candidate' gate is skipped")
        problems = check(rows, cells, registry, complete_run=complete_run,
                         stored_header=stored_header,
                         current_header=current_header)
        if problems:
            print("\n[!] definition-of-done FAILED:")
            for problem in problems:
                print(f"    - {problem}")
            return 1
        print("\n[+] definition-of-done: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
