"""Validation gates: clang syntax check and MinGW cross-compilation.

The pipeline has three gates, cheapest first:

1. ``clang -fsyntax-only``  -- ~0.5 s, rejects malformed source at mutation time;
2. ``x86_64-w64-mingw32-gcc`` -- ~0.7 s, produces the candidate PE;
3. C1 verification in the Windows guest -- requires a VM, *not* part of v1.

Only gates 1 and 2 are implemented here; gate 3 lives in ``sources/test_dataset_and_verifier.sh``.

Reproducibility note (important for measurement validity)
---------------------------------------------------------
GCC seeds ``-frandom-seed`` from the **output file name**, and embeds the
**source file name** in the object's ``.file`` symbol.  Compiling the same
source to ``a.exe`` and ``b.exe`` therefore produces two different binaries.
If the operator matrix compiled each variant under its own name, every
operator would appear to "change the binary" and the yield metric would be
100% by construction.

To avoid that confound, every compilation here goes through a *fixed* staging
source name and a *fixed* staging output name, and the result is moved into
place afterwards.  Variants of the same sample are therefore comparable byte
for byte.

A second, independent source of noise is the PE header: ``ld`` stamps
``TimeDateStamp`` with the current time and recomputes ``CheckSum``, so two
builds of *identical* source differ in 2 bytes (measured: offsets 0x89 and
0xD9 of ``g1_01_local_thread.exe``).  ``-Wl,--no-insert-timestamp`` pins the
stamp to zero and makes the whole binary deterministic.

Together these two pins are the experiment contract: **if a variant's binary
differs from the reference build, the difference is caused by the operator and
nothing else.**  Without them ``yield`` would be 100% by construction and the
negative controls could never pass.
"""

from __future__ import annotations

import contextlib
import re
import shutil
import subprocess
from pathlib import Path

from ..paths import SHARED_INC

CLANG = "clang"
MINGW = "x86_64-w64-mingw32-gcc"
TARGET = "x86_64-w64-mingw32"

#: Fixed staging names.  Changing these changes every measured binary, so they
#: are part of the experiment contract, not an implementation detail.
STAGE_SOURCE = ".__c1_stage.c"
STAGE_OUTPUT = ".__c1_stage.exe"

#: Pins ``TimeDateStamp``/``CheckSum`` so identical source yields identical bytes.
REPRODUCIBLE_FLAGS: tuple[str, ...] = ("-s", "-Wl,--strip-all", "-Wl,--no-insert-timestamp")

#: Ported verbatim from ``sources/test_dataset_and_verifier.sh::detect_libraries`` so that the
#: operator pipeline links exactly like the reference runner.
_LIB_RULES: list[tuple[str, str]] = [
    (r"InternetOpen|wininet\.h", "-lwininet"),
    (r"WinHttpOpen|winhttp\.h", "-lwinhttp"),
    (r"WSAStartup|socket\(|winsock2\.h", "-lws2_32"),
    (r"GetAdaptersInfo|iphlpapi\.h", "-liphlpapi"),
    (r"EnumProcesses|psapi\.h", "-lpsapi"),
    (r"NetUserEnum|NetLocalGroup|lm\.h", "-lnetapi32"),
    (r"CryptAcquireContext|RegOpenKey|RegCreateKey|RegSetValue|advapi32",
     "-ladvapi32"),
    (r"CoCreateInstance|CLSID", "-lole32 -loleaut32"),
    (r"ShellExecute", "-lshell32"),
]


def _local_include_text(source: str, path: Path | None) -> str:
    """Concatenate text of recursively resolved ``#include "..."`` headers.

    Mirrors ``test_dataset_and_verifier.sh::local_includes`` so library
    autodetection also sees headers carried by shared headers such as
    ``effect.h`` / ``effect_net.h`` (e.g. wininet usage in effect_net.h).
    """
    chunks: list[str] = []
    seen: set[Path] = set()
    queue: list[tuple[str, Path]] = []
    if path is not None:
        queue.append((source, path.parent))
    else:
        queue.append((source, SHARED_INC))
    while queue:
        text, base = queue.pop(0)
        for match in re.finditer(r'#include\s*"([^"]+)"', text):
            name = match.group(1)
            resolved: Path | None = None
            for root in (base, SHARED_INC):
                candidate = root / name
                if candidate.is_file():
                    # Canonicalize so self-references reached through
                    # ``../shared/...`` from another header collapse into one
                    # entry instead of growing the path without bound.
                    resolved = candidate.resolve()
                    break
            if resolved is None or resolved in seen:
                continue
            seen.add(resolved)
            try:
                content = resolved.read_text(encoding="utf-8",
                                             errors="surrogateescape")
            except OSError:
                continue
            chunks.append(content)
            queue.append((content, resolved.parent))
    return "\n".join(chunks)


def detect_libraries(source: str, path: Path | None = None) -> list[str]:
    text = source + "\n" + _local_include_text(source, path)
    libs = ["-lkernel32"]
    for pattern, flags in _LIB_RULES:
        if re.search(pattern, text):
            libs.extend(flags.split())
    return libs


def _include_args(path: Path | None) -> list[str]:
    args = ["-I", str(SHARED_INC)]
    if path is not None:
        args += ["-I", str(path.parent)]
    return args


# ---------------------------------------------------------------------------
# staging serialisation
# ---------------------------------------------------------------------------
#
# The staging names must stay *fixed* (see module docstring): both the source
# leaf name and the output leaf name are embedded in the PE, so making them
# unique would change every measured binary.  Fixed names, however, mean that
# two processes compiling the same sample -- or two processes sharing an output
# directory -- write the same two files.  A matrix run and a test run in
# parallel then race: one overwrites `.__c1_stage.c` between the other's clang
# check and its gcc invocation, producing a bogus `syntax_error`.
#
# The fix is to serialise access with advisory file locks, one per staging
# directory, acquired in a fixed (sorted) order so that two callers needing the
# same pair of directories cannot deadlock.  Byte-for-byte output is unchanged.

try:  # POSIX (the control plane); Windows is not a supported build host here
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


def _lock_path(directory: Path) -> Path:
    import hashlib
    import tempfile
    key = hashlib.sha1(str(directory.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"c1_ops_stage_{key}.lock"


@contextlib.contextmanager
def _staging_locks(directories: list[Path]):
    handles = []
    try:
        if fcntl is not None:
            for lock in sorted({_lock_path(d) for d in directories}, key=str):
                fh = open(lock, "a+")
                fcntl.flock(fh, fcntl.LOCK_EX)
                handles.append(fh)
        yield
    finally:
        for fh in reversed(handles):
            try:
                fcntl.flock(fh, fcntl.LOCK_UN)
            finally:
                fh.close()


def _stage_path(path: Path | None) -> Path:
    if path is not None:
        return path.parent / STAGE_SOURCE
    return Path("/tmp") / STAGE_SOURCE


def _write_staged(source: str, path: Path | None) -> Path:
    tmp = _stage_path(path)
    tmp.write_text(source, encoding="utf-8", errors="surrogateescape")
    return tmp


def _cleanup(tmp: Path) -> None:
    try:
        tmp.unlink()
    except OSError:
        pass


def clang_syntax(source: str, path: Path | None = None, timeout: int = 60) -> tuple[bool, str]:
    lock_dirs = [path.parent] if path is not None else [Path("/tmp")]
    with _staging_locks(lock_dirs):
        tmp = _write_staged(source, path)
        try:
            cmd = [CLANG, f"--target={TARGET}", "-fsyntax-only",
                   *_include_args(path), str(tmp)]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
                return False, str(exc)
            return proc.returncode == 0, (proc.stderr or "").strip()
        finally:
            _cleanup(tmp)


def compile_program(source: str, out_exe: Path, path: Path | None = None,
                    extra_flags: list[str] | None = None,
                    timeout: int = 120,
                    warnings: list[str] | None = None) -> tuple[bool, str]:
    """Compile ``source`` to ``out_exe`` with the canonical base recipe.

    When ``warnings`` is given, the compiler's stderr is appended to it even on
    success.  A build that emits diagnostics is not a *failed* build, but an
    operator that triggers ``-Wstringop-overflow`` (for example) is still
    producing incorrect code, so the manual tester surfaces them.
    """
    out_exe.parent.mkdir(parents=True, exist_ok=True)
    source_dir = path.parent if path is not None else Path("/tmp")
    with _staging_locks([source_dir, out_exe.parent]):
        tmp = _write_staged(source, path)
        stage_out = out_exe.parent / STAGE_OUTPUT
        flags = list(extra_flags or [])
        cmd = [MINGW, "-O2", *_include_args(path), str(tmp), "-o", str(stage_out),
               *detect_libraries(source, path), *REPRODUCIBLE_FLAGS, *flags]
        try:
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
                return False, str(exc)
            if proc.returncode != 0:
                return False, (proc.stderr or "").strip()
            if warnings is not None and proc.stderr:
                warnings.append(proc.stderr.strip())
            shutil.move(str(stage_out), str(out_exe))
            return True, ""
        finally:
            _cleanup(tmp)
            _cleanup(stage_out)
