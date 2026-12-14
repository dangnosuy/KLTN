"""Manual per-operator tester.

The measurement matrix (``operators.matrix``) answers *"does the pool work on
the whole corpus?"*.  This tool answers *"what exactly does operator X do to
sample Y, and is the result still a valid program?"* -- one (operator, sample)
pair at a time, with the artefacts kept on disk so they can be inspected by
hand.

Usage (from ``sources/``)::

    python3 -m operators.tester list                     # pool + corpus
    python3 -m operators.tester show  str_encrypt g1_01  # what would change
    python3 -m operators.tester build str_encrypt g1_01  # apply + compile
    python3 -m operators.tester test  str_encrypt g1_01  # + C1 round-trip in the VM
    python3 -m operators.tester rebuild str_encrypt g1_01  # byte-identical rebuild check
    python3 -m operators.tester sweep str_encrypt        # same op, all 35 samples
    python3 -m operators.tester sweep g3_02 --ops all    # same sample, all ops
    python3 -m operators.tester repl                     # interactive walk

Every command accepts ``--candidate N`` because a source-level operator usually
has several applicable sites in one sample (``str_encrypt`` has 17 in
``g1_01_local_thread``).  ``--candidate 0`` is the first candidate in corpus
order and is what ``operators.matrix --strategy first`` measures, so a manual
run and a matrix cell refer to the same edit.

Artefacts (gitignored) land in ``sources/build/operators/manual/``::

    <sample>/original.exe                  reference build, built once, cached
    <sample>/baseline.json                 cached C1 verdict of original.exe
    <sample>/<op>/c0000/<sample>.c         mutated source   (named for the VM)
    <sample>/<op>/c0000/<sample>.exe       mutated binary
    <sample>/<op>/c0000/edit.json          anchor + params that produced it
    <sample>/<op>/c0000/result.json        apply/build/PE deltas/flags/C1 verdict
    <sample>/<op>/c0000/recipe.txt         gcc command for inspection (see rebuild)
    manual_log.csv                         one row per build/test, append-only

``recipe.txt`` rebuilds a *functionally* identical file, not a byte-identical
one: the measured binary went through the fixed staging names in
``core/validate.py``.  ``tester rebuild`` re-runs the pinned recipe (or
``rebuild --dir <artefact>`` recompiles a stored source) and compares the sha256
with ``result.json``, which is the byte-level reproducibility check.

Build model
-----------
Compilation goes through :func:`operators.core.validate.compile_program`, i.e.
the same recipe as ``sources/test_dataset_and_verifier.sh`` (``-O2``, auto-detected Win32 libs,
``-I dataset/shared``) plus the two determinism pins documented in
``core/validate.py``.  That is what makes "mutated binary differs from the
original" a statement about the operator rather than about the clock.

The VM leg shells out to ``sources/test_dataset_and_verifier.sh`` (``push``, ``run``, ``pull``,
``verify``, ``del``) instead of reimplementing ``vmrun`` path translation.
The mutated ``.c`` file is therefore named after the sample: ``test_dataset_and_verifier.sh``
derives the expected ``SAMPLE_ID`` from the source filename, and a staged file
called ``mutated.c`` would make the C1 proof unverifiable.

Without a VM (or without ``pipeline/vmrun.env``) ``build``/``sweep`` still work;
``test`` reports ``NO_VM`` instead of pretending to verify anything.
"""

from __future__ import annotations

import argparse
import csv
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

from .core.anchor import resolve
from .core.edit import ApplyResult, Edit, apply_edit
from .core.pe import PEInfo, parse_file, read_bytes_retry
from .core.program import Program, load_program
from .core.registry import Operator, OperatorRegistry, default_registry
from .core.validate import MINGW, compile_program, detect_libraries
from .matrix import _compare, _entropy, shared_fingerprint
from .paths import BUILD_DIR, SOURCES_ROOT, dataset_files, group_of

NEGATIVE_CONTROLS = ("comment_inject", "whitespace_rand", "ident_rename")
RUNNER = SOURCES_ROOT / "test_dataset_and_verifier.sh"
VM_ENV = SOURCES_ROOT / "pipeline" / "vmrun.env"
GUEST_SANDBOX = r"C:\C1_Sandbox"

#: C1 verdicts.  ``NO_VM``/``UNDETERMINED`` never count as a failure of the
#: operator: they mean the experiment could not run, not that it failed.
C1_NOT_RUN = "not_run"
C1_PASS = "PASSED_TEST"
C1_FAIL = "FAILED"
C1_UNDETERMINED = "UNDETERMINED"
C1_NO_VM = "NO_VM"


class UsageError(Exception):
    """Bad operator/sample/candidate selection -- never a measurement result."""


# ---------------------------------------------------------------------------
# terminal helpers
# ---------------------------------------------------------------------------

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _COLOR else text


def info(msg: str) -> None:
    print(f"{paint('[*]', '94')} {msg}")


def good(msg: str) -> None:
    print(f"{paint('[+]', '92')} {msg}")


def warn(msg: str) -> None:
    print(f"{paint('[!]', '93')} {msg}")


def bad(msg: str) -> None:
    print(f"{paint('[-]', '91')} {msg}")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _tail(proc: subprocess.CompletedProcess, lines: int = 4) -> str:
    text = _strip_ansi((proc.stdout or "") + (proc.stderr or "")).strip()
    if not text:
        return f"exit {proc.returncode}"
    return " / ".join(text.splitlines()[-lines:])


def table(headers: list[str], rows: list[list[str]], right: set[int] | None = None) -> str:
    """Minimal aligned table; ``right`` holds column indices to right-align."""
    right = right or set()
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    out = []

    def fmt(row: list[str]) -> str:
        cells = []
        for i, cell in enumerate(row):
            cells.append(cell.rjust(widths[i]) if i in right else cell.ljust(widths[i]))
        return "  ".join(cells).rstrip()

    out.append(fmt(headers))
    out.append("  ".join("-" * w for w in widths))
    out.extend(fmt(row) for row in rows)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# selection: operators, samples, candidates
# ---------------------------------------------------------------------------

def resolve_ops(spec: str | None, registry: OperatorRegistry) -> list[Operator]:
    """``all``, an exact op id, a unique substring, or a comma-separated list."""
    if not spec or spec in ("all", "*"):
        return registry.list()
    chosen: list[Operator] = []
    for token in (t.strip() for t in spec.split(",")):
        if not token:
            continue
        exact = [op for op in registry.list() if op.id == token]
        hits = exact or [op for op in registry.list() if token in op.id]
        if not hits:
            raise UsageError(
                f"no operator matches {token!r}; run 'python3 -m operators.tester list'")
        if len(hits) > 1:
            names = ", ".join(sorted(op.id for op in hits))
            raise UsageError(f"{token!r} is ambiguous: {names}")
        if hits[0] not in chosen:
            chosen.append(hits[0])
    return chosen


def resolve_samples(spec: str | None) -> list[Path]:
    """``all``, a group (``g3``), a sample id, a path, or a comma-separated list."""
    files = dataset_files()
    if not spec or spec in ("all", "*"):
        return files
    chosen: list[Path] = []
    for token in (t.strip() for t in spec.split(",")):
        if not token:
            continue
        path = Path(token)
        if path.exists() and path.suffix == ".c":
            hits = [f for f in files if f.resolve() == path.resolve()] or [path]
            exact = hits
        else:
            exact = [f for f in files
                     if token in (f.stem, f.parent.name) or token == group_of(f)]
            hits = exact or [f for f in files if token in f.stem]
        if not hits:
            raise UsageError(f"no sample matches {token!r}; try 'g7' or a sample id")
        if len(hits) > 1 and not exact:
            names = ", ".join(sorted(f.stem for f in hits)[:10])
            raise UsageError(f"{token!r} is ambiguous ({len(hits)} matches): {names}")
        for hit in hits:
            if hit not in chosen:
                chosen.append(hit)
    return sorted(chosen)


def candidates_for(program: Program, op: Operator, registry: OperatorRegistry) -> list[Edit]:
    return registry.candidates(program, [op.id])


def pick_candidate(edits: list[Edit], index: int, op: Operator, sample: str) -> Edit:
    if not edits:
        raise UsageError(
            f"{op.id} has no candidate in {sample} "
            f"(the operator is conditional; see README section 8.1)")
    if index < 0 or index >= len(edits):
        raise UsageError(
            f"{sample} has {len(edits)} candidate(s) for {op.id} "
            f"(indices 0..{len(edits) - 1}), not {index}")
    return edits[index]


def line_col(source: str, offset: int) -> tuple[int, int]:
    line = source.count("\n", 0, offset) + 1
    col = offset - (source.rfind("\n", 0, offset) + 1) + 1
    return line, col


def _one_line(text: str, limit: int = 90) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 1] + "…"


# ---------------------------------------------------------------------------
# artefacts
# ---------------------------------------------------------------------------

@dataclass
class Run:
    sample: str
    op: str
    candidate: int
    directory: Path
    edit: Edit | None = None
    status: str = "pending"
    detail: str = ""
    #: Anchor resolution quality: ``exact`` / ``hash`` / ``ordinal``.  Only
    #: ``ordinal`` is a warning: the node was found by position because an
    #: earlier edit changed its text, so the edit *might* have landed on the
    #: wrong node.  Recorded in ``result.json`` for the same reason.
    quality: str | None = None
    mutated_source: str | None = None
    base_exe: Path | None = None
    base_pe: PEInfo | None = None
    base_bytes: bytes = b""
    exe: Path | None = None
    pe: PEInfo | None = None
    deltas: dict = field(default_factory=dict)
    changed: bool | None = None
    c1: str = C1_NOT_RUN
    c1_detail: str = ""
    warnings: str = ""
    #: Build-level flags recovered from the edit (empty for source operators).
    #: Stored so that `tester rebuild --dir` can reproduce a build-level cell.
    flags: list[str] = field(default_factory=list)
    #: Fingerprint of ``dataset/shared`` at build time (empty before a build).
    shared_hash: str = ""
    ms: int = 0

    @property
    def applied(self) -> bool:
        return self.mutated_source is not None

    @property
    def built(self) -> bool:
        return self.exe is not None

    def to_dict(self) -> dict:
        return {
            "sample": self.sample,
            "op": self.op,
            "candidate": self.candidate,
            "apply": self.status,
            "detail": self.detail,
            "quality": self.quality,
            "built": self.built,
            "changed": self.changed,
            "size": self.pe.size if self.pe else None,
            "sha256": self.pe.sha256 if self.pe else None,
            "deltas": {k: (round(v, 4) if isinstance(v, float) else v)
                       for k, v in self.deltas.items()},
            "c1": self.c1,
            "c1_detail": self.c1_detail,
            "warnings": self.warnings,
            "flags": list(self.flags),
            "shared_hash": self.shared_hash,
            "ms": self.ms,
            "dir": str(self.directory),
            "edit": self.edit.to_dict() if self.edit else None,
        }


def artifact_dir(root: Path, sample: str, op: str, candidate: int) -> Path:
    return root / sample / op / f"c{candidate:04d}"


def reference_build(program: Program, root: Path, rebuild: bool = False
                    ) -> tuple[Path | None, PEInfo | None, bytes, str]:
    """Build ``original.c`` once per sample; the result is the byte baseline.

    The cache is keyed on a fingerprint of the *source text* and the build
    flags, not just on the file name.  A cached ``original.exe`` that was
    produced from a different ``.c`` (edited sample, changed helper header,
    changed include path) would silently become the wrong baseline and every
    delta computed against it would be meaningless.
    """
    sample_dir = root / program.path.stem
    sample_dir.mkdir(parents=True, exist_ok=True)
    exe = sample_dir / "original.exe"
    meta = sample_dir / "original.meta.json"
    fingerprint = _source_fingerprint(program)
    if exe.exists() and not rebuild:
        try:
            cached = json.loads(meta.read_text(encoding="utf-8"))
            if cached == fingerprint:
                return exe, parse_file(exe), read_bytes_retry(exe), ""
            # Stale or missing fingerprint: fall through and rebuild.
        except (OSError, ValueError):
            pass
    ok, err = compile_program(program.source, exe, program.path)
    if not ok:
        return None, None, b"", err
    meta.write_text(json.dumps(fingerprint, indent=2) + "\n", encoding="utf-8")
    return exe, parse_file(exe), read_bytes_retry(exe), ""


def _source_fingerprint(program: Program) -> dict:
    """Identity of the baseline build: source bytes + flags + shared headers.

    The shared-header hash is not optional: every sample includes
    ``dataset/shared/c1_proof.h``, so editing that header changes the reference
    binary just as surely as editing the sample.  Without it, a cached
    ``original.exe`` would silently become the wrong baseline.
    """
    return {
        "recipe": 2,
        "source_sha256": hashlib.sha256(
            program.source.encode("utf-8", "surrogateescape")).hexdigest(),
        "flags": list(program.build.command_flags()),
        "shared_hash": shared_fingerprint(),
        "sample_id": program.path.stem,
    }


def prepare(program: Program, op: Operator, candidate: int,
            registry: OperatorRegistry, root: Path, validate: bool = True,
            write: bool = True) -> Run:
    """Apply the edit and write the mutated source + edit metadata."""
    edits = candidates_for(program, op, registry)
    edit = pick_candidate(edits, candidate, op, program.path.stem)
    run = Run(sample=program.path.stem, op=op.id, candidate=candidate,
              directory=artifact_dir(root, program.path.stem, op.id, candidate),
              edit=edit)
    t0 = time.time()
    result: ApplyResult = apply_edit(program, edit, registry, validate=validate)
    run.ms = int((time.time() - t0) * 1000)
    run.status = result.status
    run.quality = result.quality
    run.detail = result.detail[:400]
    if not result.ok:
        return run

    run.mutated_source = result.program.source
    if not write:
        return run
    run.directory.mkdir(parents=True, exist_ok=True)
    # The file is named after the *sample* on purpose: test_dataset_and_verifier.sh derives the
    # expected SAMPLE_ID from the source filename when it runs `test`.
    source_file = run.directory / f"{run.sample}.c"
    source_file.write_text(run.mutated_source, encoding="utf-8", errors="surrogateescape")
    (run.directory / "edit.json").write_text(
        json.dumps(edit.to_dict(), indent=2) + "\n", encoding="utf-8")
    recipe = [MINGW, "-O2",
              "-I", str(SOURCES_ROOT / "dataset" / "shared"),
              "-I", str(program.path.parent),
              str(source_file),
              "-o", str(run.directory / f"{run.sample}.exe"),
              *detect_libraries(run.mutated_source),
              *result.program.build.command_flags(),
              "-Wl,--no-insert-timestamp"]
    (run.directory / "recipe.txt").write_text(
        "# Same flags as sources/test_dataset_and_verifier.sh plus the timestamp pin.\n"
        "# This command rebuilds a functionally identical binary, not a\n"
        "# byte-identical one: the measured binary went through the fixed\n"
        "# staging names in core/validate.py.  For a byte-exact check run\n"
        "#   python3 -m operators.tester rebuild --dir "
        f"{run.directory}\n"
        "# and compare against result.json (sha256).\n"
        + " ".join(recipe) + "\n", encoding="utf-8")
    return run


def build_run(run: Run, program: Program, registry: OperatorRegistry, root: Path,
              rebuild_base: bool = False) -> Run:
    """Compile the mutated source and compute PE deltas against the baseline."""
    if not run.applied:
        return run
    t0 = time.time()
    run.shared_hash = shared_fingerprint()
    base_exe, base_pe, base_bytes, err = reference_build(program, root, rebuild_base)
    if base_exe is None:
        run.status = "reference_build_fail"
        run.detail = err[:400]
        run.ms += int((time.time() - t0) * 1000)
        return run
    run.base_exe, run.base_pe, run.base_bytes = base_exe, base_pe, base_bytes

    # Build-level operators carry their effect in flags, not in source text, so
    # re-apply (without clang, the source is already validated) to recover them.
    flags: list[str] = []
    if run.edit is not None:
        again = apply_edit(program, run.edit, registry, validate=False)
        if again.ok:
            flags = again.program.build.command_flags()
    run.flags = list(flags)

    exe = run.directory / f"{run.sample}.exe"
    diagnostics: list[str] = []
    ok, err = compile_program(run.mutated_source, exe, program.path,
                              extra_flags=flags + ["-Wl,--no-insert-timestamp"],
                              warnings=diagnostics)
    run.warnings = "\n".join(diagnostics).strip()[:4000]
    if not ok:
        run.status = "build_fail"
        run.detail = err[:400]
        run.ms += int((time.time() - t0) * 1000)
        return run
    run.exe = exe
    run.pe = parse_file(exe)
    cand_bytes = read_bytes_retry(exe)
    run.changed = cand_bytes != run.base_bytes
    run.deltas = _compare(run.base_pe, run.base_bytes, run.pe, cand_bytes)
    run.deltas["imports_added"] = sorted(run.pe.import_names - run.base_pe.import_names)
    run.deltas["imports_removed"] = sorted(run.base_pe.import_names - run.pe.import_names)
    run.deltas["has_proof_strings"] = bool(
        run.pe.strings_containing("C1_Sandbox") or run.pe.strings_containing("c1_proof"))
    run.status = "ok"
    run.ms += int((time.time() - t0) * 1000)
    (run.directory / "result.json").write_text(
        json.dumps(run.to_dict(), indent=2) + "\n", encoding="utf-8")
    return run


# ---------------------------------------------------------------------------
# C1 round-trip through test_dataset_and_verifier.sh
# ---------------------------------------------------------------------------

def _runner(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(["bash", str(RUNNER), *args], capture_output=True,
                          text=True, timeout=timeout)


def c1_roundtrip(sample: str, exe: Path, proof_dir: Path,
                 timeout: int = 30) -> tuple[str, str]:
    """Push -> run -> poll proof -> verify, exactly like ``test_dataset_and_verifier.sh test``.

    Two deliberate differences: the proof polling window is configurable
    (``test_dataset_and_verifier.sh test`` uses a fixed 5 s), and the exe is supplied by the
    caller, because the build here is the pinned one from
    :mod:`operators.core.validate`.
    """
    if not RUNNER.exists():
        return C1_NO_VM, f"{RUNNER} not found"
    if not VM_ENV.exists():
        return C1_NO_VM, f"{VM_ENV} not found"

    proof_dir.mkdir(parents=True, exist_ok=True)
    proof = proof_dir / "c1_proof.txt"
    guest_exe = f"{GUEST_SANDBOX}\\{sample}.exe"
    guest_proof = f"{GUEST_SANDBOX}\\c1_proof.txt"

    def drop(path: str) -> None:
        try:
            _runner(["del", path], 60)
        except Exception:
            pass

    try:
        drop(guest_proof)
        proc = _runner(["push", str(exe), guest_exe], 180)
        if proc.returncode != 0:
            return C1_UNDETERMINED, "push failed: " + _tail(proc)
        drop(guest_proof)
        proc = _runner(["run", guest_exe], 120)
        if proc.returncode != 0:
            return C1_UNDETERMINED, "run failed: " + _tail(proc)

        deadline = time.time() + timeout
        while time.time() < deadline:
            time.sleep(0.5)
            if proof.exists():
                proof.unlink()
            try:
                proc = _runner(["pull", guest_proof, str(proof)], 120)
            except subprocess.TimeoutExpired:
                continue
            if proc.returncode == 0 and proof.exists() and proof.stat().st_size > 0:
                break
        else:
            return C1_UNDETERMINED, f"no proof marker after {timeout}s"

        proc = _runner(["verify", sample, str(proof)], 120)
        if proc.returncode == 0:
            return C1_PASS, ""
        return C1_FAIL, _tail(proc)
    except subprocess.TimeoutExpired as exc:
        return C1_UNDETERMINED, f"test_dataset_and_verifier.sh timed out: {exc}"
    finally:
        drop(guest_exe)
        drop(guest_proof)


def baseline_verdict(run: Run, root: Path, timeout: int, force: bool = False
                     ) -> tuple[str, str]:
    """C1 verdict of the *unmodified* sample, cached per sample.

    A mutated binary that fails C1 is only evidence of an operator defect if
    the original passes C1 in the same VM state.  Caching keeps that check to
    one VM run per sample per session.
    """
    cache = root / run.sample / "baseline.json"
    if cache.exists() and not force:
        try:
            doc = json.loads(cache.read_text(encoding="utf-8"))
            if doc.get("c1") in (C1_PASS, C1_FAIL):
                return doc["c1"], doc.get("detail", "") + " (cached)"
        except Exception:
            pass
    if run.base_exe is None:
        return C1_UNDETERMINED, "no reference build"
    status, detail = c1_roundtrip(run.sample, run.base_exe, root / run.sample, timeout)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps({
        "sample": run.sample, "c1": status, "detail": detail,
        "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "exe_sha256": run.base_pe.sha256 if run.base_pe else None,
    }, indent=2) + "\n", encoding="utf-8")
    return status, detail


# ---------------------------------------------------------------------------
# session log
# ---------------------------------------------------------------------------

LOG_COLUMNS = ("time", "sample", "op", "candidate", "apply", "built", "changed",
               "size_delta", "histogram_l1", "c1")


def log_row(root: Path, run: Run) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    path = root / "manual_log.csv"
    new = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(LOG_COLUMNS))
        if new:
            writer.writeheader()
        writer.writerow({
            "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "sample": run.sample,
            "op": run.op,
            "candidate": run.candidate,
            "apply": run.status,
            "built": int(run.built),
            "changed": "" if run.changed is None else int(run.changed),
            "size_delta": run.deltas.get("size_delta", "") if run.deltas else "",
            "histogram_l1": round(run.deltas["histogram_l1"], 2) if run.deltas else "",
            "c1": "" if run.c1 == C1_NOT_RUN else run.c1,
        })
    return path


# ---------------------------------------------------------------------------
# rendering
# ---------------------------------------------------------------------------

def render_edit(run: Run, program: Program, registry: OperatorRegistry) -> None:
    edit = run.edit
    op = registry.get(edit.op, edit.op_version) if edit else None
    print(f"\n{paint('sample', '1')}  {run.sample}   "
          f"{paint('operator', '1')}  {run.op}@{edit.op_version if edit else '?'}")
    if op is not None:
        print(f"        {op.level}/{op.tier}: {op.description}")
    if op is not None and op.level == "build":
        print(f"{paint('note', '1')}    build-level operator: no source edit, "
              f"only build flags (see recipe.txt / result.json)")
        return
    if edit is not None and edit.anchor is not None:
        res = resolve(program.index, edit.anchor)
        if res:
            node = res.node
            line, col = line_col(program.source, node.start)
            print(f"{paint('anchor', '1')}  {edit.anchor.key}  "
                  f"resolve={res.quality}  line {line}:{col}")
            print(f"        {paint(_one_line(program.text(node.start, node.end)), '2')}")
            if res.quality == "ordinal":
                warn("ordinal-only resolution: the anchor text changed, identity "
                     "rests on position. Prefer a candidate whose diff you have read.")
        else:
            print(f"{paint('anchor', '1')}  {edit.anchor.key}  (does not resolve)")
    if edit is not None and edit.params:
        print(f"{paint('params', '1')}  {edit.params_dict}")


def render_diff(original: str, mutated: str, full: bool = False,
                max_lines: int = 48, context: int = 2) -> None:
    diff = list(difflib.unified_diff(original.splitlines(), mutated.splitlines(),
                                     "original.c", "mutated.c", n=context, lineterm=""))
    if not diff:
        warn("the edit produced no textual change")
        return
    if not full and len(diff) > max_lines:
        head = diff[: max_lines - 8]
        tail = diff[-6:]
        hidden = len(diff) - len(head) - len(tail)
        shown = head + [paint(f"… {hidden} diff lines hidden (--full to see all) …", "2")] + tail
    else:
        shown = diff
    for line in shown:
        if line.startswith(("+++", "---")):
            print(paint(line, "1"))
        elif line.startswith("@@"):
            print(paint(line, "96"))
        elif line.startswith("+"):
            print(paint(line, "92"))
        elif line.startswith("-"):
            print(paint(line, "91"))
        else:
            print(line)


def render_result(run: Run) -> None:
    if not run.applied:
        bad(f"APPLY_{run.status.upper()}")
        if run.detail:
            print("    " + _one_line(run.detail, 300))
        return
    if not run.built:
        if run.status == "build_fail":
            bad("BUILD_FAIL (mutated source does not compile)")
        elif run.status == "reference_build_fail":
            bad("REFERENCE_BUILD_FAIL (the untouched sample does not compile)")
        else:
            warn("applied, not built yet")
        if run.detail:
            print("    " + _one_line(run.detail, 300))
        return

    assert run.pe is not None and run.base_pe is not None
    if run.quality == "ordinal":
        warn("anchor resolved by ORDINAL only: the node's text no longer matches "
             "the anchor, so identity rests on position (a previous edit may have "
             "shifted it). Check the diff before trusting this result.")
    d = run.deltas
    rows = [
        ["size", f"{run.base_pe.size:,}", f"{run.pe.size:,}", f"{d['size_delta']:+,}"],
        ["sections", str(run.base_pe.number_of_sections), str(run.pe.number_of_sections),
         f"{d['sections_delta']:+d}"],
        ["imports", str(run.base_pe.total_imports), str(run.pe.total_imports),
         f"{d['imports_delta']:+d}"],
        ["strings", str(len(run.base_pe.strings)), str(len(run.pe.strings)),
         f"{d['strings_delta']:+d}"],
        ["histogram L1", "-", "-", f"{d['histogram_l1']:.1f}"],
        ["diff bytes", "-", "-", f"{d['diff_bytes']:,}"],
    ]
    print(table(["metric", "original", "mutated", "delta"], rows, right={1, 2, 3}))
    if d.get("imports_added"):
        print(f"  imports added:   {', '.join(d['imports_added'])}")
    if d.get("imports_removed"):
        print(f"  imports removed: {', '.join(d['imports_removed'])}")
    if run.changed is False:
        if run.op in NEGATIVE_CONTROLS:
            good("negative control: binary is byte-identical to the original, "
                 "exactly as required")
        else:
            warn("binary is byte-identical to the original: the operator had no "
                 "effect at this build setting (that is a defect, see README 8.1)")
    if not d.get("has_proof_strings"):
        warn("C1 instrumentation strings not found in the mutant "
             "- check that the sample still embeds c1_proof.h")
    if run.warnings:
        warn("compiler diagnostics on a successful build "
             "(a build can succeed and still emit wrong code):")
        for line in run.warnings.splitlines()[:6]:
            print("    " + line)
        if len(run.warnings.splitlines()) > 6:
            print(f"    … {len(run.warnings.splitlines()) - 6} more lines "
                  f"in result.json")


def render_c1(baseline: str, result: str, detail: str) -> None:
    colour = {C1_PASS: "92", C1_FAIL: "91", C1_NO_VM: "93",
              C1_UNDETERMINED: "93"}.get(result, "0")
    print(f"\n  baseline C1 : {baseline}")
    print(f"  mutated  C1 : {paint(result, colour)}")
    if detail:
        print("               " + _one_line(detail, 300))
    if result == C1_FAIL and baseline != C1_PASS:
        warn("mutant failed C1 but the baseline is not PASSED_TEST in this VM "
             "state -- not attributable to the operator")
    elif result in (C1_UNDETERMINED, C1_NO_VM):
        warn("UNDETERMINED: no verdict (no VM, timeout, or guest error). "
             "This is neither a pass nor a failure.")


def summarise(runs: list[Run]) -> list[list[str]]:
    by_op: dict[str, list[Run]] = {}
    for run in runs:
        by_op.setdefault(run.op, []).append(run)
    rows = []
    for op in sorted(by_op):
        group = by_op[op]
        applied = sum(1 for r in group if r.applied)
        built = sum(1 for r in group if r.built)
        changed = sum(1 for r in group if r.changed)
        passed = sum(1 for r in group if r.c1 == C1_PASS)
        failed = sum(1 for r in group if r.c1 == C1_FAIL)
        undet = sum(1 for r in group if r.c1 in (C1_UNDETERMINED, C1_NO_VM))
        mean_size = sum(r.deltas.get("size_delta", 0) for r in group) / max(built, 1)
        mean_l1 = sum(r.deltas.get("histogram_l1", 0.0) for r in group) / max(built, 1)
        rows.append([
            f"`{op}`", str(len(group)), str(applied), str(built), str(changed),
            str(passed), str(failed), str(undet),
            f"{mean_size:+.1f}", f"{mean_l1:.1f}",
        ])
    return rows


SWEEP_HEADER = ["operator", "samples", "applied", "built", "changed",
                "c1 pass", "c1 fail", "c1 ?", "mean Δsize", "mean L1"]


# ---------------------------------------------------------------------------
# commands
# ---------------------------------------------------------------------------

def cmd_list(args, registry: OperatorRegistry) -> int:
    ops = registry.list()
    if args.what in ("ops", "both"):
        rows = []
        for op in ops:
            rows.append([f"`{op.id}`", op.level, op.tier, str(op.version),
                         _one_line(op.description, 70)])
        print(table(["operator", "level", "tier", "v", "description"], rows))
        print(f"\n{len(ops)} operators "
              f"({sum(1 for o in ops if o.level == 'source')} source, "
              f"{sum(1 for o in ops if o.level == 'build')} build); "
              f"negative controls: {', '.join(NEGATIVE_CONTROLS)}\n")

    if args.what in ("samples", "both"):
        files = dataset_files()
        coverage: dict[str, int] = {}
        if args.coverage:
            info("counting candidates over the corpus (a few seconds)...")
            for path in files:
                coverage[path.stem] = len(registry.candidates(load_program(path)))
        rows = []
        for path in files:
            line_count = len(path.read_text(encoding="utf-8",
                                            errors="surrogateescape").splitlines())
            row = [path.stem, group_of(path), str(line_count)]
            if args.coverage:
                row.append(str(coverage.get(path.stem, 0)))
            rows.append(row)
        headers = ["sample", "group", "lines"] + (["candidates"] if args.coverage else [])
        print(table(headers, rows, right={2, 3} if args.coverage else {2}))
        print(f"\n{len(files)} samples in {len({group_of(f) for f in files})} groups")
    return 0


def _select_one(ops: list[Operator], samples: list[Path], what: str) -> tuple[Operator, Path]:
    if len(ops) != 1:
        raise UsageError(f"{what} needs exactly one operator, got {len(ops)}")
    if len(samples) != 1:
        raise UsageError(f"{what} needs exactly one sample, got {len(samples)}; "
                         "use 'sweep' for several")
    return ops[0], samples[0]


def cmd_show(args, registry: OperatorRegistry) -> int:
    op, path = _select_one(resolve_ops(args.ops, registry), resolve_samples(args.samples), "show")
    program = load_program(path)
    edits = candidates_for(program, op, registry)
    if not edits:
        bad(f"{op.id} has no candidate in {path.stem}")
        available = sorted({e.op for e in registry.candidates(program)})
        print("    operators with a candidate here: " + ", ".join(available))
        return 1
    print(f"[*] {len(edits)} candidate(s); showing index {args.candidate}")
    run = prepare(program, op, args.candidate, registry, args.out,
                  validate=True, write=False)
    render_edit(run, program, registry)
    if not run.applied:
        render_result(run)
        return 1
    if op.level == "source":
        render_diff(program.source, run.mutated_source, full=args.full)
    return 0


def cmd_candidates(args, registry: OperatorRegistry) -> int:
    ops = resolve_ops(args.ops, registry)
    samples = resolve_samples(args.samples)
    for op in ops:
        print(f"\n{paint(op.id, '1')}  ({op.level}/{op.tier})  {op.description}")
        found = False
        for path in samples:
            program = load_program(path)
            edits = candidates_for(program, op, registry)
            if not edits:
                continue
            found = True
            print(f"  {path.stem}: {len(edits)} candidate(s)")
            for i, edit in enumerate(edits):
                if edit.anchor is None:
                    print(f"    [{i:>2}] (build-level, no anchor)")
                    continue
                res = resolve(program.index, edit.anchor)
                where = preview = ""
                if res:
                    line, col = line_col(program.source, res.node.start)
                    where = f"line {line}:{col}"
                    preview = _one_line(program.text(res.node.start, res.node.end), 64)
                print(f"    [{i:>2}] {edit.anchor.key}  {where}")
                if preview:
                    print(f"         {paint(preview, '2')}")
        if not found:
            print("  (no candidate in any selected sample)")
    return 0


def cmd_apply(args, registry: OperatorRegistry) -> int:
    op, path = _select_one(resolve_ops(args.ops, registry), resolve_samples(args.samples), "apply")
    program = load_program(path)
    run = prepare(program, op, args.candidate, registry, args.out, validate=True)
    render_edit(run, program, registry)
    if not run.applied:
        render_result(run)
        return 1
    good(f"source written to {run.directory / (run.sample + '.c')}")
    if op.level == "source":
        render_diff(program.source, run.mutated_source, full=args.full)
    return 0


def _build_pair(args, registry: OperatorRegistry, op: Operator, path: Path,
                quiet: bool = False) -> Run:
    program = load_program(path)
    run = prepare(program, op, args.candidate, registry, args.out, validate=True)
    if not quiet:
        render_edit(run, program, registry)
    if not run.applied:
        return run
    build_run(run, program, registry, args.out, rebuild_base=args.rebuild_base)
    if not quiet:
        if op.level == "source":
            render_diff(program.source, run.mutated_source, full=args.full, max_lines=24)
        render_result(run)
        if run.built:
            print(f"  artefact: {run.exe}")
    return run


def cmd_build(args, registry: OperatorRegistry) -> int:
    op, path = _select_one(resolve_ops(args.ops, registry), resolve_samples(args.samples), "build")
    run = _build_pair(args, registry, op, path)
    log_row(args.out, run)
    return 0 if run.built else 1


def _stored_result(directory: Path) -> dict | None:
    try:
        return json.loads((directory / "result.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _print_rebuild(sample: str, op: str, candidate: int, expected: str | None,
                   actual: str, where: Path) -> int:
    print(f"[*] {sample}/{op}  c{candidate:04d}")
    print(f"    expected sha256  {expected or '(not recorded)'}")
    print(f"    rebuilt  sha256  {actual}  ({where})")
    if expected is None:
        warn("no recorded sha256: wrote a fresh baseline, nothing to compare")
        return 0
    if actual == expected:
        good("BYTE-IDENTICAL")
        return 0
    bad("DRIFT: the pinned recipe no longer reproduces the measured binary")
    return 1


def rebuild_from_dir(directory: Path) -> int:
    """Recompile a stored artefact and compare it with its recorded sha256.

    This is the byte-level reproducibility check behind ``recipe.txt``.  The
    source is recompiled through :func:`compile_program`, so it goes through
    the same fixed staging names as the measurement; a plain ``gcc`` invocation
    from ``recipe.txt`` does not, which is why it cannot reproduce the bytes.
    """
    result = _stored_result(directory)
    if result is None:
        bad(f"{directory}: no result.json -- run 'build' first")
        return 2
    sample = str(result.get("sample", ""))
    path = next((p for p in dataset_files() if p.stem == sample), None)
    if path is None:
        bad(f"{sample!r}: sample not found in the corpus")
        return 2
    source_file = directory / f"{sample}.c"
    if not source_file.exists():
        bad(f"{source_file}: missing -- run 'build' again")
        return 2
    source = source_file.read_text(encoding="utf-8", errors="surrogateescape")
    flags = [str(f) for f in result.get("flags", [])]
    if not flags and str(result.get("op", "")).startswith("build_"):
        warn("result.json has no build flags (written before they were "
             "recorded); this rebuild cannot reproduce a build-level cell")
    stored_hash = result.get("shared_hash")
    if stored_hash and stored_hash != shared_fingerprint():
        warn("dataset/shared headers changed since this artefact was measured; "
             "a DRIFT result is expected until it is rebuilt")
    out = directory / "rebuild.exe"
    ok, err = compile_program(source, out, path,
                              extra_flags=flags + ["-Wl,--no-insert-timestamp"])
    if not ok:
        bad(f"rebuild failed: {err[:400]}")
        return 1
    return _print_rebuild(sample, str(result.get("op", "?")),
                          int(result.get("candidate", 0)),
                          result.get("sha256"), parse_file(out).sha256, out)


def cmd_rebuild(args, registry: OperatorRegistry) -> int:
    if getattr(args, "dir", None) is not None:
        return rebuild_from_dir(args.dir)
    op, path = _select_one(resolve_ops(args.ops, registry),
                           resolve_samples(args.samples), "rebuild")
    directory = artifact_dir(args.out, path.stem, op.id, args.candidate)
    previous = _stored_result(directory)
    old_source_file = directory / f"{path.stem}.c"
    old_source = (old_source_file.read_text(encoding="utf-8",
                                            errors="surrogateescape")
                  if old_source_file.exists() else None)
    run = _build_pair(args, registry, op, path, quiet=True)
    log_row(args.out, run)
    if not run.built:
        render_result(run)
        return 1
    if old_source is not None and old_source != run.mutated_source:
        bad("rendered source differs from the stored artefact; the edit is not "
            "reproducible, so the binary comparison would be meaningless")
        return 1
    return _print_rebuild(run.sample, run.op, run.candidate,
                          (previous or {}).get("sha256"), run.pe.sha256,
                          run.directory)


def cmd_test(args, registry: OperatorRegistry) -> int:
    op, path = _select_one(resolve_ops(args.ops, registry), resolve_samples(args.samples), "test")
    run = _build_pair(args, registry, op, path)
    if not run.built:
        log_row(args.out, run)
        return 1

    baseline = "skipped"
    if not args.no_baseline:
        baseline, _ = baseline_verdict(run, args.out, args.timeout,
                                       force=args.baseline_force)
    run.c1, run.c1_detail = c1_roundtrip(run.sample, run.exe, run.directory, args.timeout)
    render_c1(baseline, run.c1, run.c1_detail)
    (run.directory / "result.json").write_text(
        json.dumps(run.to_dict(), indent=2) + "\n", encoding="utf-8")
    log_row(args.out, run)
    if args.revert:
        info("reverting VM to the live snapshot...")
        proc = _runner(["revert"], 600)
        if proc.returncode != 0:
            warn("revert failed: " + _tail(proc))
    return 0 if run.c1 == C1_PASS else 1


def cmd_sweep(args, registry: OperatorRegistry) -> int:
    ops = resolve_ops(args.ops, registry)
    samples = resolve_samples(args.samples)
    print(f"[*] {len(ops)} operator(s) x {len(samples)} sample(s) = "
          f"{len(ops) * len(samples)} pair(s)")
    print("[*] sequential on purpose: the staging locks in core/validate.py make "
          "concurrent builds safe,\n    but a single stream keeps the per-pair "
          "output readable and the VM leg single-slot\n")

    runs: list[Run] = []
    for op in ops:
        for path in samples:
            try:
                run = _build_pair(args, registry, op, path, quiet=True)
            except UsageError as exc:
                run = Run(sample=path.stem, op=op.id, candidate=args.candidate,
                          directory=artifact_dir(args.out, path.stem, op.id, args.candidate),
                          status="no_candidate", detail=str(exc))
            if run.built and args.vm:
                run.c1, run.c1_detail = c1_roundtrip(run.sample, run.exe,
                                                     run.directory, args.timeout)
            log_row(args.out, run)
            runs.append(run)
            extra = ""
            if run.built:
                extra = (f"dsize {run.deltas['size_delta']:+8,}"
                         f"  L1 {run.deltas['histogram_l1']:6.1f}"
                         f"  changed {'yes' if run.changed else 'NO'}")
            line = f"  {op.id:<22} {path.stem:<30} {run.status:<16} {extra}"
            if args.vm:
                line += f"  c1 {run.c1}"
            print(line if run.built else paint(line, "91"))

    print("\n" + table(SWEEP_HEADER, summarise(runs),
                       right={1, 2, 3, 4, 5, 6, 7, 8, 9}))
    applied = sum(1 for r in runs if r.applied)
    built = sum(1 for r in runs if r.built)
    changed = sum(1 for r in runs if r.changed)
    print(f"\n  pairs {len(runs)} | applied {applied} | built {built} | "
          f"changed {changed}")
    if args.vm:
        print(f"  c1 pass {sum(1 for r in runs if r.c1 == C1_PASS)} | "
              f"fail {sum(1 for r in runs if r.c1 == C1_FAIL)} | "
              f"undetermined {sum(1 for r in runs if r.c1 in (C1_UNDETERMINED, C1_NO_VM))}")

    args.out.mkdir(parents=True, exist_ok=True)
    out = args.out / f"sweep_{time.strftime('%Y%m%d_%H%M%S')}.json"
    out.write_text(json.dumps({"runs": [r.to_dict() for r in runs]}, indent=2) + "\n",
                   encoding="utf-8")
    print(f"  results: {out}")

    problems = sweep_problems(runs, args.vm)
    for run, why in problems:
        bad(f"{run.op} x {run.sample}: {why}")
    return 1 if problems else 0


def sweep_problems(runs: list[Run], with_c1: bool) -> list[tuple[Run, str]]:
    """Pairs that violate the contract -- negative controls must be unchanged,
    every other operator must change the binary, and (with ``--vm``) pass C1."""
    problems: list[tuple[Run, str]] = []
    for run in runs:
        if run.status == "no_candidate":
            continue
        if not run.built:
            problems.append((run, run.status))
            continue
        expected_change = run.op not in NEGATIVE_CONTROLS
        if bool(run.changed) != expected_change:
            problems.append((run, "byte-identical" if expected_change
                             else "negative control changed the binary"))
            continue
        if with_c1 and run.c1 != C1_PASS:
            problems.append((run, f"c1 {run.c1}"))
    return problems


REPL_HELP = """  a       apply + write mutated source and edit metadata
  b       build the mutant and compare it with original.exe
  t       build + C1 round-trip through test_dataset_and_verifier.sh
  c<N>    select candidate N ('c' alone lists the available indices)
  n / p   next / previous pair
  ?       this help
  q       quit"""


def cmd_repl(args, registry: OperatorRegistry) -> int:
    # Line buffering keeps the diff and the prompt in the right order when
    # stdin/stdout are piped (e.g. a recorded session).
    try:
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):  # pragma: no cover - exotic streams
        pass
    ops = resolve_ops(args.ops, registry)
    samples = resolve_samples(args.samples)
    pairs = [(op, path) for op in ops for path in samples]
    if not pairs:
        raise UsageError("nothing to walk")

    print("[*] interactive walk: a=apply, b=build, t=test(C1), n=next, p=prev, "
          "c<N>=candidate, ?=help, q=quit")
    print(f"[*] {len(pairs)} pair(s), artefacts in {args.out}\n")

    i = 0
    candidate = args.candidate
    while 0 <= i < len(pairs):
        op, path = pairs[i]
        program = load_program(path)
        edits = candidates_for(program, op, registry)
        run = None
        header = f"[{i + 1}/{len(pairs)}] {op.id}  x  {path.stem}"
        print(paint(header, "1;36"))
        print("-" * min(len(header) + 6, 78))
        if not edits:
            warn(f"{op.id} has no candidate in {path.stem} (nothing to test, 'n' to skip)")
        else:
            if not 0 <= candidate < len(edits):
                candidate = 0
            try:
                run = prepare(program, op, candidate, registry, args.out, validate=True)
            except UsageError as exc:
                bad(str(exc))
                run = None
            if run is not None:
                render_edit(run, program, registry)
                if run.applied:
                    if op.level == "source":
                        render_diff(program.source, run.mutated_source, full=args.full)
                else:
                    render_result(run)
        try:
            raw = input(paint("  [a/b/t/n/p/c<N>/?/q] > ", "93")).strip()
        except EOFError:
            break
        if not raw:
            i += 1
            candidate = 0
            continue
        key, _, rest = raw.partition(" ")
        if key == "q":
            break
        elif key == "n":
            i += 1
            candidate = 0
        elif key == "p":
            i -= 1
            candidate = 0
        elif key == "?":
            print(REPL_HELP)
        elif key.startswith("c"):
            if not edits:
                warn("no candidates here")
                continue
            arg = key[1:] or rest
            if not arg:
                print("  candidates: " + ", ".join(str(n) for n in range(len(edits))))
                continue
            try:
                candidate = int(arg)
            except ValueError:
                warn(f"not a candidate index: {arg!r}")
        elif key in ("a", "b", "t"):
            if not edits:
                warn("no candidates here")
                continue
            try:
                run = prepare(program, op, candidate, registry, args.out, validate=True)
            except UsageError as exc:
                bad(str(exc))
                continue
            if not run.applied:
                render_result(run)
                continue
            if key == "a":
                good(f"source written to {run.directory / (run.sample + '.c')}")
                continue
            build_run(run, program, registry, args.out, rebuild_base=args.rebuild_base)
            render_result(run)
            if key == "t" and run.built:
                baseline, _ = baseline_verdict(run, args.out, args.timeout)
                run.c1, run.c1_detail = c1_roundtrip(run.sample, run.exe,
                                                     run.directory, args.timeout)
                render_c1(baseline, run.c1, run.c1_detail)
            if run.built:
                good(f"artefact: {run.directory}")
                log_row(args.out, run)
                i += 1
                candidate = 0
        else:
            warn(f"unknown command {raw!r}; press ? for help")
    print("\n[+] walk finished")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m operators.tester",
        description=__doc__.split("\n\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Artefacts: sources/build/operators/manual/ (gitignored).\n"
               "See 'python3 -m operators.tester list' for the operator ids.",
    )
    parser.add_argument("--out", type=Path, default=BUILD_DIR / "manual",
                        help="artefact root (default: sources/build/operators/manual)")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("ops", nargs="?", default=None,
                       help="operator id, unique substring, comma list, or 'all'")
        p.add_argument("samples", nargs="?", default=None,
                       help="sample id, group (g1..g7), comma list, or 'all'")
        p.add_argument("--ops", dest="ops_flag", default=None, metavar="OPS",
                       help="same as the positional operator argument")
        p.add_argument("--samples", dest="samples_flag", default=None,
                       metavar="SAMPLES",
                       help="same as the positional sample argument")
        p.add_argument("--candidate", type=int, default=0,
                       help="candidate index within the sample (default 0)")
        p.add_argument("--full", action="store_true", help="do not clip the diff")
        p.add_argument("--rebuild-base", action="store_true",
                       help="rebuild the cached original.exe")

    p = sub.add_parser("list", help="show the operator pool and the corpus")
    p.add_argument("--what", choices=("ops", "samples", "both"), default="both")
    p.add_argument("--coverage", action="store_true",
                   help="count candidates per sample (slower)")

    p = sub.add_parser("candidates", help="list applicable anchors for an operator")
    common(p)

    p = sub.add_parser("show", help="print the edit and the source diff, no build")
    common(p)

    p = sub.add_parser("apply", help="write the mutated source, no build")
    common(p)

    p = sub.add_parser("build", help="apply + cross-compile + compare with the original")
    common(p)

    p = sub.add_parser("rebuild",
                       help="recompile a measured artefact and check its sha256")
    common(p)
    p.add_argument("--dir", type=Path, default=None,
                   help="artefact directory to rebuild instead of op/sample "
                        "(e.g. build/operators/manual/<sample>/<op>/c0000)")

    p = sub.add_parser("test", help="build + C1 round-trip in the Windows guest")
    common(p)
    p.add_argument("--timeout", type=int, default=30,
                   help="seconds to wait for the C1 proof marker (default 30)")
    p.add_argument("--no-baseline", action="store_true",
                   help="skip the original.exe control run (weakens attribution)")
    p.add_argument("--baseline-force", action="store_true",
                   help="re-test the original even if a cached verdict exists")
    p.add_argument("--revert", action="store_true",
                   help="revert the VM snapshot after the run")

    p = sub.add_parser("sweep", help="run build (optionally C1) over many pairs")
    common(p)
    p.add_argument("--vm", action="store_true", help="also run the C1 round-trip")
    p.add_argument("--timeout", type=int, default=30,
                   help="seconds to wait for the C1 proof marker (default 30)")

    p = sub.add_parser("repl", help="interactive walk over (operator, sample) pairs")
    common(p)
    p.add_argument("--timeout", type=int, default=30,
                   help="seconds to wait for the C1 proof marker (default 30)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # ``--ops``/``--samples`` are accepted as aliases of the positional form so
    # that one can write `sweep g3_02 --ops all` or `sweep --ops all --samples g3`.
    for name in ("ops", "samples"):
        flag = getattr(args, f"{name}_flag", None)
        if flag:
            setattr(args, name, flag)
    registry = default_registry()
    handler = {
        "list": cmd_list,
        "candidates": cmd_candidates,
        "show": cmd_show,
        "apply": cmd_apply,
        "build": cmd_build,
        "rebuild": cmd_rebuild,
        "test": cmd_test,
        "sweep": cmd_sweep,
        "repl": cmd_repl,
    }[args.command]
    try:
        return handler(args, registry)
    except UsageError as exc:
        bad(str(exc))
        return 2
    except KeyboardInterrupt:
        print()
        warn("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
