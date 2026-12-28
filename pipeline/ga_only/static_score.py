from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from pipeline.detectors.core import ROOT, digest, load_config
from pipeline.detectors.static import StaticScanner


BALANCED_STATIC_WEIGHTS = {"ember": 0.65, "clamav": 0.20, "malconv": 0.15}
BALANCED_HYBRID_WEIGHTS = {"ember": 0.40, "cape": 0.40, "clamav": 0.15, "malconv": 0.05}
BALANCED_FULL_WEIGHTS = {"ember": 0.35, "cape": 0.35, "hybrid_analysis": 0.20, "clamav": 0.05, "malconv": 0.05}


def score_source(
    source: Path,
    engines=("clamav", "ember"),
    compiler="x86_64-w64-mingw32-gcc",
    weighted: bool = False,
):
    source = Path(source).resolve()
    if not source.is_file() or source.suffix.lower() != ".c":
        raise ValueError(f"Expected an existing .c source: {source}")
    resolved_compiler = shutil.which(compiler)
    if not resolved_compiler:
        raise FileNotFoundError(f"Compiler not found: {compiler}")

    with tempfile.TemporaryDirectory(prefix="ga-static-score-") as temporary:
        target = source.stem
        for t in ("local_exec_xor", "unhook_exec_xor", "classic_dll_injection", "process_hollow", "map_view_xor", "local_exec", "map_view"):
            if t in str(source):
                target = t
                break
        executable = Path(temporary) / f"{target}.exe"
        # Use -O1 for large Tigress outputs to prevent GCC compilation timeouts while still producing valid binaries
        opt_flag = "-O1" if source.stat().st_size > 2_000_000 else "-O2"
        inc_args = []
        default_inc = ROOT / "dataset/advanced/sources/baseline"
        if default_inc.is_dir():
            inc_args.extend(["-I", str(default_inc)])
        c1_dataset = ROOT / "sources/dataset"
        if c1_dataset.is_dir():
            inc_args.extend([
                "-I", str(c1_dataset / "g1_process_injection"),
                "-I", str(c1_dataset / "shared"),
                "-I", str(c1_dataset)
            ])
        if source.parent.is_dir():
            inc_args.extend(["-I", str(source.parent)])

        # Auto-detect necessary Windows libraries for linking
        libs = ["-lkernel32"]
        content = source.read_text(encoding="utf-8", errors="ignore")
        extra_flags = []
        import re as _re
        bf_match = _re.search(r"/\*\s*VAST_BUILD_FLAGS:\s*(.*?)\s*\*/", content)
        if bf_match:
            extra_flags = [tok for tok in bf_match.group(1).split() if tok.startswith("-")]
        if any(k in content for k in ("InternetOpen", "wininet.h")): libs.append("-lwininet")
        if any(k in content for k in ("WinHttpOpen", "winhttp.h")): libs.append("-lwinhttp")
        if any(k in content for k in ("WSAStartup", "socket(", "winsock2.h")): libs.append("-lws2_32")
        if any(k in content for k in ("GetAdaptersInfo", "iphlpapi.h")): libs.append("-liphlpapi")
        if any(k in content for k in ("EnumProcesses", "psapi.h")): libs.append("-lpsapi")
        if any(k in content for k in ("NetUserEnum", "NetLocalGroup", "lm.h")): libs.append("-lnetapi32")
        if any(k in content for k in ("CryptAcquireContext", "RegOpenKey", "advapi32")): libs.append("-ladvapi32")
        if any(k in content for k in ("CoCreateInstance", "CLSID")): libs.extend(["-lole32", "-loleaut32"])
        if "ShellExecute" in content: libs.append("-lshell32")

        built = subprocess.run(
            [
                resolved_compiler,
                opt_flag,
                *inc_args,
                "-s",
                "-fno-ident",
                "-Wl,--strip-all",
                "-Wl,--no-insert-timestamp",
                *extra_flags,
                str(source),
                *libs,
                "-o",
                str(executable),
            ],
            capture_output=True,
            text=True,
            timeout=180,
        )
        if built.returncode or not executable.is_file():
            return {
                "fitness": 0.0,
                "build": "BUILD_FAIL",
                "compiler_stderr": built.stderr[-1500:],
            }

        # C1 Behavior Verification Gate (using sources/pipeline/vmrun_verifier.py)
        default_c1_env = Path(__file__).resolve().parent.parent.parent / "sources" / "pipeline" / "vmrun.env"
        c1_env_file = Path(os.environ.get("C1_ENV_FILE", str(default_c1_env)))
        if c1_env_file.is_file():
            try:
                from sources.pipeline.vmrun_verifier import load_env, verify_single_sample
                c1_cfg = load_env(c1_env_file)
                # If source is from C1 dataset or has c1_proof marker included
                src_text = source.read_text(encoding="utf-8", errors="ignore")
                if "c1_proof.h" in src_text or "write_c1_proof" in src_text:
                    c1_res = verify_single_sample(c1_cfg, source, prebuilt_exe=executable)
                    if c1_res.get("status") != "PASSED_TEST":
                        return {
                            "fitness": 0.0,
                            "build": c1_res.get("status", "UNDETERMINED"),
                            "c1_verifier": c1_res,
                        }
            except Exception as verif_err:
                # A marked C1 sample is invalid when proof acquisition itself
                # failed. Continuing would mix an unverified behavior result
                # with static measurements and make the row look complete.
                return {
                    "fitness": 0.0,
                    "build": "UNDETERMINED",
                    "c1_verifier": {
                        "status": "UNDETERMINED",
                        "details": f"Verifier exception: {type(verif_err).__name__}: {verif_err}",
                    },
                }

        config = load_config()
        scanner = StaticScanner(config)
        artifact = {"path": str(executable)}
        reports = {}
        for engine in engines:
            if engine == "cape":
                from pipeline.detectors.cape import CapeScanner
                from pipeline.detectors.core import json_hash
                cape_scanner = CapeScanner(config)
                sha = digest(executable)
                artifacts = [{"name": executable.name, "role": "primary", "path": str(executable), "sha256": sha}]
                for dll in source.parent.glob("*.dll"):
                    dll_target = Path(temporary) / dll.name
                    if not dll_target.exists():
                        shutil.copyfile(dll, dll_target)
                    artifacts.append({
                        "name": dll.name,
                        "role": "companion",
                        "path": str(dll_target),
                        "sha256": digest(dll_target),
                    })
                sample = {
                    "name": executable.name,
                    "artifacts": artifacts,
                    "package_sha256": json_hash([{k: a[k] for k in ("name", "role", "sha256")} for a in artifacts]),
                }
                reports["cape"] = cape_scanner.scan(sample, Path(temporary) / "cape")
            elif engine == "defender":
                from pipeline.detectors.defender import DefenderScanner
                defender_scanner = DefenderScanner(config)
                reports["defender"] = defender_scanner.scan(artifact)
            elif engine == "hybrid_analysis":
                from pipeline.detectors.hybrid_analysis import HybridAnalysisScanner
                ha_scanner = HybridAnalysisScanner(config)
                ha_artifact = {"name": executable.name, "role": "primary", "path": str(executable), "sha256": digest(executable)}
                reports["hybrid_analysis"] = ha_scanner.scan(ha_artifact)
            else:
                reports[engine] = scanner.scan(engine, artifact)
        failures = {engine: report for engine, report in reports.items() if report["status"] != "COMPLETED"}
        if failures:
            raise RuntimeError("Scanner failure: " + "; ".join(f"{engine}={report.get('error', report['status'])}" for engine, report in failures.items()))

        components = []
        engine_weights = []
        weight_map = (
            BALANCED_FULL_WEIGHTS if ("hybrid_analysis" in reports or "defender" in reports)
            else BALANCED_HYBRID_WEIGHTS if "cape" in reports
            else BALANCED_STATIC_WEIGHTS
        ) if weighted else None
        for engine, report in reports.items():
            if engine == "cape":
                comp = 1.0 - (report["score"] / 10.0) if "score" in report else float(not report["detected"])
            else:
                comp = 1.0 - report["score"] if "score" in report else float(not report["detected"])
            components.append(comp)
            engine_weights.append(weight_map.get(engine, 0.0) if weight_map else 1.0)

        total_w = sum(engine_weights) or 1.0
        fitness = sum(c * w for c, w in zip(components, engine_weights)) / total_w
        evidence_keys = ("status", "verdict", "detected", "score", "threshold", "threat_names", "behavior")
        evidence = {engine: {key: report[key] for key in evidence_keys if key in report} for engine, report in reports.items()}
        result = {
            "fitness": fitness,
            "build": "PASSED",
            "pe_sha256": digest(executable),
            "detectors": evidence,
        }
        if weight_map:
            result["weights"] = {eng: w for eng, w in zip(reports.keys(), engine_weights)}
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compile one C candidate and score it with local static detectors")
    parser.add_argument("source", type=Path)
    parser.add_argument("--engines", default="clamav,ember,malconv")
    parser.add_argument("--compiler", default="x86_64-w64-mingw32-gcc")
    parser.add_argument("--weighted", action="store_true", help="Use balanced weights (EMBER+CAPE prioritized over MalConv)")
    args = parser.parse_args(argv)
    engines = tuple(item.strip() for item in args.engines.split(",") if item.strip())
    valid_engines = {"clamav", "ember", "malconv", "defender", "cape", "hybrid_analysis"}
    if not engines or set(engines) - valid_engines:
        parser.error(f"--engines must contain only {', '.join(sorted(valid_engines))}")
    try:
        print(json.dumps(score_source(args.source, engines, args.compiler, weighted=args.weighted), allow_nan=False), flush=True)
        return 0
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr, flush=True)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
