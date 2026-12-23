#!/usr/bin/env python3
"""FileScan.io PoC: upload 1 file -> poll -> trich verdict + score.
Dung: FILESCAN_API_KEY=... python3 filescan_poc.py <file.exe> [file2.exe ...]
API key mien phi: dang ky tai https://www.filescan.io/ (community).
Endpoints tu openapi.json chinh chu: POST /api/scan/file, GET /api/scan/{flow_id}/report."""
import json
import os
import sys
import time
from pathlib import Path

try:
    import requests
except ImportError:
    sys.exit("pip install requests")

BASE = "https://www.filescan.io/api"


def upload(path: Path):
    headers = {"apikey": os.environ["FILESCAN_API_KEY"]}
    with path.open("rb") as f:
        r = requests.post(f"{BASE}/scan/file", headers=headers,
                          files={"file": (path.name, f)}, timeout=60)
    r.raise_for_status()
    return r.json()


def poll(flow_id: str, deadline=600):
    headers = {"apikey": os.environ["FILESCAN_API_KEY"]}
    t0 = time.time()
    while time.time() - t0 < deadline:
        r = requests.get(f"{BASE}/scan/{flow_id}/report", headers=headers, timeout=60)
        r.raise_for_status()
        data = r.json()
        state = data.get("overallState")
        if state == "done":
            return data
        if state in ("error", "failed"):
            sys.exit(f"scan error: {data}")
        time.sleep(10)
    sys.exit("timeout waiting for report")


def summarize(rep: dict):
    """FileScan report: verdict + overall scores + sections."""
    out = {}
    resources = rep.get("resources", []) or []
    # report body: data.children tree — first node = main file
    def walk(nodes, acc):
        for n in nodes or []:
            if isinstance(n, dict):
                acc.append(n)
                walk(n.get("children"), acc)
    nodes = []
    walk(rep.get("data", {}).get("children"), nodes) if isinstance(rep.get("data"), dict) else None
    if not nodes and isinstance(rep.get("data"), dict):
        nodes = [rep["data"]]
    for n in nodes[:3]:
        vt = n.get("verdict") or {}
        out.setdefault("verdicts", []).append({
            "name": n.get("file", {}).get("name") if isinstance(n.get("file"), dict) else None,
            "verdict": vt.get("name"),
            "threat_level": vt.get("threat_level"),
            "overall": n.get("overall", {}),
        })
    return out


def main():
    if "FILESCAN_API_KEY" not in os.environ:
        sys.exit("thieu FILESCAN_API_KEY (export FILESCAN_API_KEY=...)")
    out_root = Path(__file__).parent / "results" / "filescan"
    out_root.mkdir(parents=True, exist_ok=True)
    for arg in sys.argv[1:]:
        p = Path(arg)
        if not p.is_file():
            print(f"[skip] {p} khong ton tai"); continue
        print(f"[*] upload {p.name} ...")
        sub = upload(p)
        fid = sub.get("flow_id") or sub.get("id") or sub.get("flowId")
        print(f"    flow_id={fid}")
        rep = poll(fid)
        s = summarize(rep)
        (out_root / f"{p.stem}.json").write_text(json.dumps(rep, indent=2))
        print(json.dumps(s, indent=2, ensure_ascii=False)[:1200])
        print(f"    [saved] {out_root / (p.stem + '.json')}")


if __name__ == "__main__":
    main()
