"""Detector layer.

Queries the in-domain (ClamAV, EMBER, MalConv, Defender CLI, Sysmon) and
held-out (MalConv2, YARA, VirusTotal) detectors, then normalises each raw
output into a canonical ``{status, verdict, detected, risk, raw_score,
threshold, evidence, version}`` record via ``detectors.normalize``.
"""
