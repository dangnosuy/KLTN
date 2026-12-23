#!/usr/bin/env python3
"""Triage (tria.ge) PoC: upload -> poll -> overview score + dynamic signatures.
Dung: TRIAGE_API_KEY=... python3 triage_poc.py <file.exe> [file2.exe ...]
Researcher key FREE: apply tai https://tria.ge/signup/researcher (motivation = academic thesis).
API docs chinh chu: https://tria.ge/docs/cloud-api/"""
import json
import os
import sys
import time
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("pip install requests")

BASE = "https://tria.ge/api/v0"


def hdr():
    return {"Authorization": f"Bearer {os.environ['TRIAGE_API_KEY']}"}


def upload(path: Path, network: str = "drop", timeout_s: str = "60"):
    with path.open("rb") as f:
        r = requests.post(f"{BASE}/samples", headers=hdr(),
                          files={"file": (path.name, f)},
                          data={"kind": "file",
                                "defaults.timeout": timeout_s,
                                "defaults.network": network},  # drop: no egress; free: full internet
                          timeout=120)
    r.raise_for_status()
    return r.json()  # {"id": "250320-xxxx", "status": "pending|running|reported"}


def wait_ready(sid: str, deadline=900):
    t0 = time.time()
    while time.time() - t0 < deadline:
        r = requests.get(f"{BASE}/samples/{sid}", headers=hdr(), timeout=60)
        r.raise_for_status()
        st = r.json().get("status")
        if st == "reported":
            return True
        time.sleep(15)
    return False


def fetch(sid: str):
    out = {}
    r = requests.get(f"{BASE}/samples/{sid}/overview.jsonv2", headers=hdr(), timeout=60)
    if r.ok:
        out["overview"] = r.json()
    r = requests.get(f"{BASE}/samples/{sid}/dynamic.jsonl", headers=hdr(), timeout=120)
    if r.ok:
        lines = [json.loads(l) for l in r.text.splitlines() if l.strip()]
        out["dynamic"] = lines
    return out


def summarize(ov: dict, dyn: list):
    """analysis.score (0-10) + tags + TTP + signatures."""
    analysis = (ov or {}).get("analysis", {})
    sigs = [(s.get("name"), s.get("score"), s.get("ttp")) for s in (ov or {}).get("signatures", [])]
    procs = []
    for d in dyn or []:
        for p in d.get("processes", []):
            procs.append({"pid": p.get("pid"), "ppid": p.get("ppid"), "image": p.get("image")})
    return {
        "score_0_10": analysis.get("score"),
        "tags": analysis.get("tags"),
        "ttp": analysis.get("ttp"),
        "signatures": sigs[:20],
        "process_tree": procs[:15],
    }


def main():
    if "TRIAGE_API_KEY" not in os.environ:
        sys.exit("thieu TRIAGE_API_KEY (export TRIAGE_API_KEY=...)")
    out_root = Path(__file__).parent / "results" / "triage"
    out_root.mkdir(parents=True, exist_ok=True)
    # g6/g8 samples need egress to their lab C2; longrunners need more time
    name = Path(sys.argv[1]).name if len(sys.argv) > 1 else ""
    network = "free" if ("g6_" in name or "g8_03" in name) else "drop"
    timeout_s = "180" if ("g8_05" in name or "longrunner" in name) else "60"
    for arg in sys.argv[1:]:
        p = Path(arg)
        if not p.is_file():
            print(f"[skip] {p}"); continue
        print(f"[*] submit {p.name} (network={network}, timeout={timeout_s}s) ...")
        sub = upload(p, network=network, timeout_s=timeout_s)
        sid = sub.get("id")
        print(f"    sample={sid} status={sub.get('status')}")
        if not wait_ready(sid):
            print("    [!] timeout — quay lai sau voi sample id tren"); continue
        data = fetch(sid)
        (out_root / f"{p.stem}.json").write_text(json.dumps(data, indent=2))
        s = summarize(data.get("overview"), data.get("dynamic"))
        print(json.dumps(s, indent=2, ensure_ascii=False)[:1500])
        print(f"    [saved] {out_root / (p.stem + '.json')}")


if __name__ == "__main__":
    main()
