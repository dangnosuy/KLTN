#!/usr/bin/env python3
"""Full 5-engine score daemon: clamav, ember, malconv (subprocess) + defender, cape (persistent scanners).
Keeps one Defender VM session + CAPE connection alive across evaluations.
Protocol: POST /score {"source": "/abs/path.c"} -> {"fitness": ..., "build": ..., "detectors": {...}}"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path("/home/dangnosuy/Documents/UIT/KLTN")


def _load_env_file(path: Path) -> None:
    for line in path.read_text().splitlines():
        line = line.strip()
        if line.startswith("export ") and "=" in line:
            key, _, val = line[len("export "):].partition("=")
            os.environ.setdefault(key.strip(), val.strip().strip("'\""))


_load_env_file(ROOT / "pipeline/vmrun.env")
os.environ.setdefault("VMRUN_GUEST_HEALTH_TIMEOUT_SECONDS", "300")
VENV_PY = Path.home() / "Documents/venv/bin/python3"
LOCK = threading.Lock()
STATE: dict = {}


def log(msg: str) -> None:
    print(f"[daemon {__import__('time').strftime('%H:%M:%S')}] {msg}", flush=True)


def compile_exe(source: Path, workdir: Path) -> Path:
    content = source.read_text(errors="replace")
    libs = ["-lkernel32"]
    if any(k in content for k in ("InternetOpen", "wininet.h")): libs.append("-lwininet")
    if any(k in content for k in ("WinHttpOpen", "winhttp.h")): libs.append("-lwinhttp")
    if any(k in content for k in ("WSAStartup", "socket(", "winsock2.h")): libs.append("-lws2_32")
    if any(k in content for k in ("GetAdaptersInfo", "iphlpapi.h")): libs.append("-liphlpapi")
    if any(k in content for k in ("EnumProcesses", "psapi.h")): libs.append("-lpsapi")
    if any(k in content for k in ("NetUserEnum", "NetLocalGroup", "lm.h")): libs.append("-lnetapi32")
    inc = ["-I", str(ROOT / "sources/dataset/shared"), "-I", str(ROOT / "sources/dataset"),
           "-I", str(source.parent)]
    exe = workdir / (source.stem + ".exe")
    r = subprocess.run(
        ["x86_64-w64-mingw32-gcc", "-o", str(exe), str(source), "-static", "-mwindows", "-Wl,--kill-at"]
        + inc + libs,
        capture_output=True, text=True, timeout=120,
    )
    if r.returncode != 0 or not exe.exists():
        raise RuntimeError("compile failed: " + (r.stderr or "")[-300:])
    return exe


def static_part(source: Path) -> dict:
    cmd = [str(VENV_PY), "-m", "pipeline.ga_only.static_score", str(source),
           "--engines", "clamav,ember,malconv", "--weighted"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300, cwd=str(ROOT))
    if p.returncode == 0:
        try:
            return json.loads(p.stdout)
        except Exception:
            pass
    return {"fitness": 0.0, "build": "BUILD_FAIL", "error": (p.stderr or p.stdout)[-300:]}


def get_scanners():
    if STATE.get("scanners"):
        return STATE["scanners"]
    sys.path.insert(0, str(ROOT))
    from pipeline.detectors.core import load_config
    from pipeline.detectors.defender import DefenderScanner
    from pipeline.detectors.cape import CapeScanner

    cfg = load_config(ROOT / "pipeline/detectors/config.e4.json")
    defender = DefenderScanner(cfg)
    cape = CapeScanner(cfg)
    STATE["scanners"] = (defender, cape)
    log("scanners created (defender session will revert on first scan)")
    return STATE["scanners"]


def ensure_cape_machine() -> None:
    import time as _t
    import urllib.request as _u
    try:
        st = json.loads(_u.urlopen("http://localhost:8000/apiv2/cuckoo/status/", timeout=10).read())
        machines = st.get("data", {}).get("machines", {}).get("total", 0)
        if machines == 0:
            log("cape machines=0 -> restarting cape.service")
            subprocess.run(["sudo", "-n", "systemctl", "restart", "cape.service"], timeout=60)
            _t.sleep(20)
            st = json.loads(_u.urlopen("http://localhost:8000/apiv2/cuckoo/status/", timeout=10).read())
            log(f"cape machines after restart: {st.get('data', {}).get('machines')}")
    except Exception as err:
        log(f"ensure_cape_machine: {err}")


def cape_scan_with_heal(cape, sample, workdir) -> dict:
    import time
    last = None
    for attempt in range(3):
        ensure_cape_machine()
        try:
            r = cape.scan(sample, workdir / f"cape_try{attempt}")
            if r.get("status") == "COMPLETED":
                return r
            last = r
            log(f"cape attempt {attempt+1}: {str(r.get('error'))[:90]}")
        except Exception as e:
            last = {"status": "INFRA_FAILURE", "error": f"{type(e).__name__}: {str(e)[:120]}"}
            log(f"cape attempt {attempt+1} exc: {str(e)[:90]}")
        log("restarting cape.service to recover machine registration")
        subprocess.run(["sudo", "-n", "systemctl", "restart", "cape.service"], timeout=90)
        time.sleep(25)
    return last or {"status": "INFRA_FAILURE", "verdict": None, "detected": False, "error": "cape failed after retries"}


def dynamic_part(exe: Path, workdir: Path) -> dict:
    import time
    defender, cape = get_scanners()
    ensure_cape_machine()
    sha = __import__("hashlib").sha256(exe.read_bytes()).hexdigest()
    artifact = {"name": exe.name, "role": "primary", "path": str(exe), "sha256": sha}
    out = {}
    d = None
    for attempt in range(12):
        try:
            d = defender.scan(artifact)
            if d.get("status") == "COMPLETED":
                break
            last_err = str(d.get("error"))[:80]
        except Exception as derr:
            d = None
            last_err = f"{type(derr).__name__}: {str(derr)[:80]}"
        # Only force a full re-revert when the VM itself died; a missing Defender
        # service after boot just needs wait time (re-reverting re-boots forever).
        if ("not powered on" in last_err) or ("start nogui failed" in last_err):
            try:
                defender.ready = False
            except Exception:
                pass
        log(f"defender not ready (attempt {attempt+1}): {last_err}; sleeping 45s")
        time.sleep(45)
    if d is None or d.get("status") != "COMPLETED":
        raise RuntimeError(f"defender failed after retries: {last_err}")
    out["defender"] = d
    artifacts = [{"name": exe.name, "role": "primary", "path": str(exe), "sha256": sha}]
    for dll in exe.parent.glob("*.dll"):
        artifacts.append({"name": dll.name, "role": "companion", "path": str(dll), "sha256": sha})
    sample = {"name": exe.name, "artifacts": artifacts, "package_sha256": sha}
    # Pre-stop VM so cuckoo machinery does not fight a live session (revert race)
    try:
        vmx = os.environ["VMRUN_VMX"]
        subprocess.run(["/usr/bin/vmrun", "-T", "ws", "-vp", os.environ["VMRUN_VM_PASSWORD"],
                        "stop", vmx, "hard"], capture_output=True, timeout=60)
        log("pre-stopped VM for clean cape revert")
    except Exception as err:
        log(f"pre-stop skipped: {err}")
    time.sleep(5)
    c = cape_scan_with_heal(cape, sample, workdir)
    out["cape"] = c
    return out


def merge(static: dict, dynamic: dict) -> dict:
    from pipeline.ga_only.static_score import BALANCED_FULL_WEIGHTS
    detectors = {}
    for name in ("clamav", "ember", "malconv"):
        info = (static.get("detectors") or {}).get(name)
        if info: detectors[name] = info
    for name, report in dynamic.items():
        detectors[name] = {
            "status": report.get("status"),
            "verdict": report.get("verdict"),
            "detected": bool(report.get("detected")),
            "score": report.get("score"),
            "threat_names": report.get("threat_names") or [],
            **({"error": report.get("error")} if report.get("error") else {}),
        }
    build = static.get("build", "BUILD_FAIL")
    dstatus = {k: v.get("status") for k, v in detectors.items()}
    if any(v != "COMPLETED" for k, v in dstatus.items() if k in ("cape", "defender")):
        build = "UNDETERMINED" if build == "PASSED" else build
    # Match static_score.py aggregation EXACTLY:
    #   cape:  comp = 1 - malscore/10 ; others: comp = 1 - score ; fallback float(not detected)
    used = {k: w for k, w in BALANCED_FULL_WEIGHTS.items() if k in detectors}
    total_w = sum(used.values()) or 1.0
    fitness = 0.0
    if build == "PASSED":
        for name, w in used.items():
            info = detectors[name]
            score = info.get("score")
            if name == "cape":
                comp = (1.0 - float(score) / 10.0) if score is not None else float(not info.get("detected"))
            else:
                comp = (1.0 - float(score)) if score is not None else float(not info.get("detected"))
            comp = max(0.0, min(1.0, comp))
            fitness += comp * w
        fitness /= total_w
    return {"fitness": round(fitness, 6), "build": build, "detectors": detectors,
            "weights_used": used}


def score(source: Path) -> dict:
    with LOCK:
        workdir = Path(tempfile.mkdtemp(prefix="full5_"))
        try:
            st = static_part(source)
            if st.get("build") != "PASSED":
                log(f"{source.name}: static/C1 fail -> {st.get('build')}")
                return {"fitness": 0.0, "build": st.get("build", "BUILD_FAIL"),
                        "detectors": st.get("detectors", {}), "error": st.get("error", "")}
            exe = compile_exe(source, workdir)
            dyn = dynamic_part(exe, workdir)
            res = merge(st, dyn)
            log(f"{source.name}: fitness={res['fitness']:.4f} build={res['build']} "
                f"defender={res['detectors'].get('defender',{}).get('verdict')} "
                f"cape={res['detectors'].get('cape',{}).get('verdict')}")
            return res
        except Exception as err:
            log(f"{source.name}: ERROR {type(err).__name__}: {str(err)[:200]}")
            return {"fitness": 0.0, "build": "UNDETERMINED", "error": str(err)[:300]}
        finally:
            shutil.rmtree(workdir, ignore_errors=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def do_POST(self):
        if self.path != "/score":
            self.send_response(404); self.end_headers(); return
        try:
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length) or b"{}")
            src = Path(payload["source"])
            if not src.is_file():
                raise FileNotFoundError(str(src))
            res = score(src)
            body = json.dumps(res, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except Exception as err:
            body = json.dumps({"fitness": 0.0, "build": "ERROR", "error": str(err)[:300]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8010
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    log(f"full-5-engine score daemon on :{port}")
    srv.serve_forever()
