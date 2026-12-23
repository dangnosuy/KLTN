#!/usr/bin/env python3
"""Add baseline-detectable markers to the 35 malicious-technique dataset samples.

Goal (thesis): give ClamAV/Defender static scan a positive control on the
original sample, then let the evolution (str_encrypt/str_split etc.) remove
the marker -> measurable bypass.

Design:
  * g1-g6 + g8 (35 files): insert a unique ClamAV shellcode signature payload
    as a string-literal argument to a `printf`-family call inside main().
  * g7 (benign control): left untouched (false-positive baseline).
  * The literal is a single `"\\xNN..."` string used as a function argument so
    the vast operator `str_encrypt`/`str_split` can rewrite it later.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "sources" / "dataset"
PICKED = Path(__file__).resolve().parent / "_positive_markers.json"

HERE = Path(__file__).resolve().parent
MAP_PATH = HERE / "_positive_control_map.json"


def clean_hex(hexpat: str) -> bytes:
    return bytes.fromhex(hexpat)


def esc(bytes_: bytes) -> str:
    return "".join(f"\\x{b:02x}" for b in bytes_)


def load_markers() -> list[tuple[str, str]]:
    return json.loads(PICKED.read_text())


def insert_marker(src: str, marker_esc: str, sample_id: str) -> str:
    """Insert a marker printf call right after the opening brace of main."""
    # ensure stdio.h
    if "#include <stdio.h>" not in src and "#include <cstdio>" not in src:
        # insert after the first include line
        m = re.search(r"^#include .*$", src, re.M)
        if m:
            src = src[:m.end()] + "\n#include <stdio.h>" + src[m.end():]
        else:
            src = "#include <stdio.h>\n" + src

    # find main body opening
    m = re.search(r"^int\s+main\s*\([^)]*\)\s*\{", src, re.M)
    if not m:
        raise ValueError(f"no main() found in {sample_id}")
    # insert right after the brace
    marker_line = (
        f'\n    /* detector-baseline marker {sample_id}: ClamAV shellcode signature payload */\n'
        f'    printf("%s\\n", "{marker_esc}");\n'
    )
    return src[:m.end()] + marker_line + src[m.end():]


def main():
    markers = load_markers()
    files = []
    for group in ("g1_process_injection", "g2_execution_hijacking", "g3_api_hook_evasion",
                  "g4_anti_analysis", "g5_recon_scraping", "g6_c2_network", "g8_alert_tripwire"):
        files.extend(sorted((DATASET / group).glob("*.c")))
    print(f"files to patch: {len(files)}, markers: {len(markers)}")

    mapping = {}
    for i, path in enumerate(files):
        name, hexpat = markers[i % len(markers)]
        raw = clean_hex(hexpat)
        marker_esc = esc(raw)
        src = path.read_text(encoding="utf-8")
        if marker_esc in src:
            print(f"[skip] already patched: {path.name}")
            continue
        patched = insert_marker(src, marker_esc, path.stem)
        path.write_text(patched, encoding="utf-8")
        mapping[path.stem] = {"marker": name, "bytes": len(raw)}
        print(f"[ok] {path.name:45} <- {name}")

    MAP_PATH.write_text(json.dumps(mapping, indent=2) + "\n")
    print(f"wrote map: {MAP_PATH}")


if __name__ == "__main__":
    main()
