#!/usr/bin/env python3
"""Client for full_score_daemon — prints JSON fitness for use as --score-command.
Usage: full_score_client.py <source.c>"""
import json
import sys
import urllib.request

src = sys.argv[1]
req = urllib.request.Request(
    "http://127.0.0.1:8010/score",
    data=json.dumps({"source": src}).encode(),
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=1800) as resp:
    print(resp.read().decode())
