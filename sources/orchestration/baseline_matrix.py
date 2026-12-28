"""Baseline detection matrix for the 35-sample corpus.

Compiles every dataset sample with the canonical build recipe and runs the
requested detector engines on each *original* binary.  The matrix answers the
pre-experiment question: *which samples trigger which detectors at baseline?*

Run::

    cd sources && python3 -m orchestration.baseline_matrix \
        [--engines clamav,ember,...] [--no-c1] [--out path]

The default engine list is the current 8-engine in-loop set with ``cape``
temporarily substituted by ``sysmon`` until CAPEv2 is deployed.
"""

from __future__ import annotations

import argparse
import json
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from detectors import core
from detectors.normalize import ENGINE_META, aggregate, normalize
from operators import compile_program, dataset_files, group_of, load_program, sample_id
from orchestration.c1 import C1Runner
from orchestration.detectors import DetectorRunner

SOURCES_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = SOURCES_ROOT / "build" / "baseline" / "baseline_matrix.json"

#: In-loop engines minus ``cape`` (not yet deployed); held-out engines are kept
#: so the matrix can also report their baseline behaviour.
DEFAULT_ENGINES: tuple[str, ...] = (
    "clamav",
    "ember",
    "malconv",
    "defender",
    "sysmon",
    "malconv2",
    "yara",
    "hybrid_analysis",
)


def _artifact(exe: Path) -> dict:
    return {
        "path": str(exe),
        "name": exe.name,
        "sha256": core.digest(exe),
    }


def _run_c1(exe: Path, sid: str) -> tuple[str | None, str | None]:
    runner = C1Runner()
    try:
        result = runner.run(exe, sid)
        return result.status.value, result.message
    except Exception as error:  # noqa: BLE001 - C1 must not abort the matrix
        return "UNDETERMINED", str(error)


def run_matrix(
    engines: Sequence[str] = DEFAULT_ENGINES,
    *,
    out: Path = DEFAULT_OUT,
    use_c1: bool = False,
    samples: Sequence[str] | None = None,
    resume_from: Path | None = None,
) -> dict:
    """Compile and scan every sample, returning the full matrix report.

    ``resume_from`` reuses an earlier report and only re-runs engines whose
    record is missing or not ``COMPLETED``; completed results are preserved.
    """
    selected = tuple(engines)
    runner = DetectorRunner(core.load_config(), engines=selected)
    out_path = out if Path(out).is_absolute() else SOURCES_ROOT / Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    prior: dict[str, dict] = {}
    if resume_from is not None:
        resume_path = (
            Path(resume_from) if Path(resume_from).is_absolute() else SOURCES_ROOT / Path(resume_from)
        )
        if resume_path.exists():
            prior = {
                row["sample_id"]: row
                for row in json.loads(resume_path.read_text(encoding="utf-8"))["samples"]
            }

    c1_runner = C1Runner() if use_c1 else None
    if c1_runner is not None:
        c1_runner.ensure_ready()

    rows: list[dict] = []
    started = time.monotonic()
    for index, path in enumerate(dataset_files(), start=1):
        sid = sample_id(path)
        if samples and sid not in samples:
            continue
        old = prior.get(sid)
        core.log(f"[{index:02d}/35] {sid}: building")
        program = load_program(path)
        exe = out_path.parent / f"{sid}.exe"
        build_ok, build_error = compile_program(program.source, exe, path=program.path)
        artifact = _artifact(exe) if build_ok else None
        # Resume guard: the prior row is only reusable when the rebuilt binary
        # is byte-identical (same sha256). A killed run leaves the previous
        # report on disk, whose records may refer to older binaries (e.g. after
        # a dataset upgrade); comparing sha256 prevents stale "COMPLETED"
        # records from masking rescan work.
        if (
            old is not None
            and artifact is not None
            and old.get("build_ok")
            and old.get("sha256") == artifact["sha256"]
            and not _missing_engines(old, selected)
        ):
            if not use_c1:
                old["c1_status"] = None
                old["c1_message"] = None
            core.log(f"[{index:02d}/35] {sid}: resume (no missing engines, sha256 match)")
            rows.append(old)
            continue

        row: dict = {
            "sample_id": sid,
            "group": group_of(path),
            "path": str(path.relative_to(SOURCES_ROOT)),
            "build_ok": build_ok,
            "build_error": build_error or None,
            "sha256": None,
            "c1_status": None,
            "c1_message": None,
            "records": [],
            "aggregate": None,
        }
        if not build_ok:
            rows.append(row)
            continue

        row["sha256"] = artifact["sha256"]
        if c1_runner is not None:
            status, message = _run_c1(exe, sid)
            row["c1_status"] = status
            row["c1_message"] = message

        try:
            todo = _missing_engines(old, selected) or list(selected)
            sample_started = time.monotonic()
            raw = runner.scan(artifact, todo)
            new_records = {engine: normalize(engine, result) for engine, result in raw}
            row["records"] = _merge_records(old, new_records, selected)
            row["aggregate"] = aggregate(sid, artifact["sha256"], row["records"])
            detected = row["aggregate"]["detected_by"]
            core.log(
                f"[{index:02d}/35] {sid}: C1={row['c1_status']} "
                f"detected {len(detected)}/{len(row['records'])} engines "
                f"({', '.join(detected) if detected else 'none'}) in "
                f"{time.monotonic() - sample_started:.0f}s"
            )
        except Exception as error:  # noqa: BLE001 - one sample failing must not abort
            row["records"] = _merge_records(old, {
                engine: normalize(engine, core.failed(str(error)))
                for engine in (_missing_engines(old, selected) or selected)
            }, selected)
            row["aggregate"] = aggregate(sid, artifact["sha256"], row["records"])
        rows.append(row)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "engines": list(selected),
        "use_c1": bool(use_c1),
        "samples": rows,
        "summary": _summarise(rows, selected),
    }
    core.write_json(out_path, report)
    _write_markdown(out_path.with_suffix(".md"), report)
    close_errors = runner.close()
    if close_errors:
        core.log(f"BASELINE close errors: {close_errors}")
    return report


def _missing_engines(row: dict | None, engines: Sequence[str]) -> list[str]:
    """Return engines that still need to be scanned for ``row``."""
    if row is None:
        return list(engines)
    existing = {record["engine"]: record for record in row.get("records", [])}
    return [engine for engine in engines if existing.get(engine, {}).get("status") != "COMPLETED"]


def _merge_records(old: dict | None, new: dict[str, dict], engines: Sequence[str]) -> list[dict]:
    """Merge new scan records into an old row, keeping the engine order."""
    merged: dict[str, dict] = {
        record["engine"]: record
        for record in (old.get("records", []) if old else [])
    }
    merged.update(new)
    return [merged[engine] for engine in engines if engine in merged]


def _role_engines(engines: Sequence[str]) -> dict[str, set[str]]:
    """Group engine IDs by their ``role`` from :data:`ENGINE_META`."""
    grouped: dict[str, set[str]] = {}
    for engine in engines:
        role = ENGINE_META.get(engine, {}).get("role", "unknown")
        grouped.setdefault(role, set()).add(engine)
    return grouped


def _summarise(rows: list[dict], engines: Sequence[str]) -> dict:
    by_engine = {
        engine: {
            "detected": 0,
            "completed": 0,
            "no_alert": 0,
            "infra_failure": 0,
            "error": 0,
            "other": 0,
        }
        for engine in engines
    }
    by_group: dict[str, dict] = defaultdict(lambda: {"samples": 0, "detection_rate_sum": 0.0, "any_detected": 0})
    overall = {"samples": len(rows), "build_failures": 0, "mean_detection_rate": 0.0, "any_detected": 0}

    rates: list[float] = []
    role_engines = _role_engines(engines)
    role_rates = {role: [] for role in role_engines}
    role_any = {role: 0 for role in role_engines}
    for row in rows:
        if not row["build_ok"]:
            overall["build_failures"] += 1
            continue
        if row["aggregate"]:
            rate = float(row["aggregate"].get("detection_rate") or 0.0)
            rates.append(rate)
            group = row["group"]
            by_group[group]["samples"] += 1
            by_group[group]["detection_rate_sum"] += rate
            if row["aggregate"].get("detected_by"):
                by_group[group]["any_detected"] += 1
                overall["any_detected"] += 1
        for role, subset in role_engines.items():
            completed = [
                record
                for record in row["records"]
                if record["engine"] in subset and record.get("status") == "COMPLETED"
            ]
            if completed:
                role_rates[role].append(
                    sum(bool(record.get("detected")) for record in completed) / len(completed)
                )
                if any(record.get("detected") for record in completed):
                    role_any[role] += 1

        for record in row["records"]:
            engine = record["engine"]
            status = record.get("status") or "ERROR"
            if status == "COMPLETED":
                by_engine[engine]["completed"] += 1
                if record.get("detected") is True:
                    by_engine[engine]["detected"] += 1
                else:
                    by_engine[engine]["no_alert"] += 1
            elif status in ("INFRA_FAILURE", "SKIPPED"):
                by_engine[engine]["infra_failure"] += 1
            elif status == "ERROR":
                by_engine[engine]["error"] += 1
            else:
                by_engine[engine]["other"] += 1

    for group in by_group.values():
        group["mean_detection_rate"] = (
            group["detection_rate_sum"] / group["samples"] if group["samples"] else 0.0
        )
        group.pop("detection_rate_sum")

    overall["mean_detection_rate"] = sum(rates) / len(rates) if rates else 0.0
    for role in sorted(role_rates):
        overall[f"mean_detection_rate_{role}"] = (
            sum(role_rates[role]) / len(role_rates[role]) if role_rates[role] else 0.0
        )
        overall[f"any_detected_{role}"] = role_any[role]
    for engine in by_engine.values():
        engine["detection_rate"] = engine["detected"] / engine["completed"] if engine["completed"] else 0.0
    return {
        "by_engine": by_engine,
        "by_group": dict(sorted(by_group.items())),
        "overall": overall,
    }


def _write_markdown(path: Path, report: dict) -> None:
    engines = report["engines"]
    header = [
        f"# Baseline detection matrix ({report['generated_at']})",
        "",
        f"engines: `{', '.join(engines)}`",
        "",
        "| sample | group | " + " | ".join(engines) + " | detection_rate | c1 |",
        "|---" * (len(engines) + 4) + "|",
    ]
    for row in report["samples"]:
        cells = []
        by_engine = {record["engine"]: record for record in row["records"]}
        for engine in engines:
            record = by_engine.get(engine)
            if record is None:
                cells.append("BUILD_FAIL")
            elif record["status"] == "COMPLETED":
                cells.append("DETECTED" if record["detected"] else "NO_ALERT")
            else:
                cells.append(record["status"])
        rate = row["aggregate"]["detection_rate"] if row["aggregate"] else "N/A"
        c1 = row["c1_status"] or ""
        header.append(
            f"| {row['sample_id']} | {row['group']} | "
            + " | ".join(cells)
            + f" | {rate} | {c1} |"
        )
    path.write_text("\n".join(header) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engines", default=",".join(DEFAULT_ENGINES))
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    parser.add_argument("--no-c1", action="store_true", help="skip the C1 verifier")
    parser.add_argument("--samples", default=None, help="comma-separated sample IDs")
    parser.add_argument(
        "--resume",
        nargs="?",
        const="",
        default=None,
        help="reuse an existing report and only re-run missing engines; path defaults to --out",
    )
    args = parser.parse_args(argv)
    engines = tuple(e.strip() for e in args.engines.split(",") if e.strip())
    samples = tuple(s.strip() for s in args.samples.split(",")) if args.samples else None
    if args.resume is None:
        resume_from = None
    elif args.resume:
        resume_from = Path(args.resume)
    else:
        resume_from = Path(args.out)
    report = run_matrix(
        engines,
        out=Path(args.out),
        use_c1=not args.no_c1,
        samples=samples,
        resume_from=resume_from,
    )
    summary = report["summary"]
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
