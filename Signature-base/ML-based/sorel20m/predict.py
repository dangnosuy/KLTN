#!/usr/bin/env python3
import os
import sys
import argparse
import json
import torch
import numpy as np

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from model import load_sorel_model, postproc_features, TAGS
from features import PEFeatureExtractor

THRESHOLD_MALWARE = 0.5
TAG_THRESHOLD = 0.15

def scan_pe_bytes(bytez, model, extractor, device):
    """Scan raw PE bytes and return result dict"""
    raw_vec = extractor.feature_vector(bytez)
    proc_vec = postproc_features(raw_vec)
    tensor = torch.from_numpy(proc_vec).unsqueeze(0).to(device)

    with torch.no_grad():
        out = model(tensor)

    malware_score = float(out['malware'].item())
    count_score = max(0.0, float(out['count'].item()))
    
    tag_probs = out['tags'][0].cpu().numpy().tolist()
    detected_tags = {
        tag: round(float(p), 4)
        for tag, p in zip(TAGS, tag_probs)
        if p >= TAG_THRESHOLD
    }
    # Sort tags descending
    detected_tags = dict(sorted(detected_tags.items(), key=lambda item: item[1], reverse=True))

    verdict = "MALWARE" if malware_score >= THRESHOLD_MALWARE else "BENIGN"

    return {
        "verdict": verdict,
        "malware_score": round(malware_score, 4),
        "vendor_count_est": round(count_score, 1),
        "detected_tags": detected_tags
    }

def scan_file(file_path, model, extractor, device):
    if not os.path.isfile(file_path):
        return {"error": f"File not found: {file_path}"}
    
    with open(file_path, "rb") as f:
        bytez = f.read()

    res = scan_pe_bytes(bytez, model, extractor, device)
    res["file"] = os.path.abspath(file_path)
    res["size_bytes"] = len(bytez)
    return res

def main():
    parser = argparse.ArgumentParser(description="SOREL-20M PE Malware Detector (Sophos-ReversingLabs)")
    parser.add_argument("target", nargs="?", help="PE file or directory to scan")
    parser.add_argument("--model", default=None, help="Path to SOREL checkpoint (.pt)")
    parser.add_argument("--json", action="store_true", help="Output JSON format")
    parser.add_argument("--device", default=None, help="Inference device (cpu or cuda:0)")
    args = parser.parse_args()

    if not args.target:
        parser.print_help()
        sys.exit(1)

    model, device = load_sorel_model(args.model, args.device)
    extractor = PEFeatureExtractor(feature_version=2)

    targets = []
    if os.path.isdir(args.target):
        for root, _, files in os.walk(args.target):
            for file in files:
                if file.lower().endswith(('.exe', '.dll', '.sys', '.bin')):
                    targets.append(os.path.join(root, file))
    elif os.path.isfile(args.target):
        targets.append(args.target)
    else:
        print(f"Error: Target not found: {args.target}")
        sys.exit(1)

    results = []
    for fp in sorted(targets):
        res = scan_file(fp, model, extractor, device)
        results.append(res)
        if not args.json:
            status_icon = "🔴" if res["verdict"] == "MALWARE" else "🟢"
            print(f"[{status_icon} {res['verdict']}] {res['file']}")
            print(f"   Score   : {res['malware_score']:.4f} (Threshold: {THRESHOLD_MALWARE})")
            print(f"   Est. AV : {res['vendor_count_est']} detections")
            if res["detected_tags"]:
                tags_str = ", ".join([f"{k} ({v*100:.1f}%)" for k, v in res["detected_tags"].items()])
                print(f"   Tags    : {tags_str}")
            print()

    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))

if __name__ == "__main__":
    main()
