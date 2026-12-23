#!/usr/bin/env python3
"""
Unified Static Malware Detection Benchmark Suite
Thesis: Malware Generation & Evasion Evaluation

Supported Engines:
1. ClamAV       : Open-Source Signature-based AV
2. EMBER 2024   : PE Feature Tree (LightGBM)
3. SOREL-20M    : PE Feature Deep Neural Network (PyTorch / Sophos-ReversingLabs)
4. MalConv      : Raw-Byte Convolutional Neural Network (TensorFlow/Keras)
5. WinDefender  : Optional trigger via shared_payloads drop
"""

import os
import sys
import argparse
import json
import shutil
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SOREL_DIR = os.path.join(BASE_DIR, "ML-based", "sorel20m")
EMBER_DIR = os.path.join(BASE_DIR, "ML-based", "EMBER2024")
CLAMAV_DIR = os.path.join(BASE_DIR, "ClamAV")
SHARED_PAYLOADS = os.path.join(os.path.dirname(BASE_DIR), "shared_payloads")

# Load ClamAV module
sys.path.insert(0, CLAMAV_DIR)
from clamav_scan import scan_file_clamav

# Load SOREL module
sys.path.insert(0, SOREL_DIR)
from model import load_sorel_model, postproc_features, TAGS as SOREL_TAGS
from features import PEFeatureExtractor as SorelExtractor
import torch

# Load EMBER module
sys.path.insert(0, os.path.join(EMBER_DIR, "src"))
import thrember
import lightgbm as lgb

from malconv_official import DEFAULT_MODEL_PATH as MALCONV_MODEL_PATH
from malconv_official import scan_file as scan_malconv_official


class StaticBenchmarkSuite:
    def __init__(self, device=None):
        print("[*] Initializing Static Benchmark Engines...")
        
        # 1. SOREL-20M
        self.sorel_model, self.sorel_device = load_sorel_model(device=device)
        self.sorel_extractor = SorelExtractor(feature_version=2)
        print("  [+] SOREL-20M loaded.")

        # 2. EMBER 2024
        ember_model_path = os.path.join(EMBER_DIR, "ember2024_models", "EMBER2024_PE.model")
        if not os.path.exists(ember_model_path):
            ember_model_path = os.path.join(EMBER_DIR, "ember2024_models", "EMBER2024_Win32.model")
        self.ember_model = lgb.Booster(model_file=ember_model_path)
        self.ember_extractor = thrember.PEFeatureExtractor()
        print(f"  [+] EMBER 2024 loaded ({os.path.basename(ember_model_path)}).")

        # 3. MalConv
        self.malconv_model_path = str(MALCONV_MODEL_PATH)
        self.malconv_python = "/home/dangnosuy/Documents/venv/bin/python3"
        if not os.path.exists(self.malconv_python):
            self.malconv_python = sys.executable
        print("  [+] MalConv loaded (official Elastic EMBER checkpoint).")

    def scan_sample(self, file_path, trigger_defender=False):
        if not os.path.isfile(file_path):
            return {"error": f"File not found: {file_path}"}

        abs_path = os.path.abspath(file_path)
        with open(abs_path, "rb") as f:
            raw_bytes = f.read()

        results = {
            "file": abs_path,
            "filename": os.path.basename(abs_path),
            "size_bytes": len(raw_bytes),
            "engines": {}
        }

        # 1. ClamAV
        try:
            clam_res = scan_file_clamav(abs_path)
            results["engines"]["clamav"] = {
                "detected": clam_res["detected"],
                "verdict": clam_res["verdict"],
                "threat": clam_res.get("threat_name")
            }
        except Exception as e:
            results["engines"]["clamav"] = {"error": str(e), "detected": False}

        # 2. SOREL-20M (Sophos PyTorch)
        try:
            raw_vec = self.sorel_extractor.feature_vector(raw_bytes)
            proc_vec = postproc_features(raw_vec)
            tensor = torch.from_numpy(proc_vec).unsqueeze(0).to(self.sorel_device)
            with torch.no_grad():
                out = self.sorel_model(tensor)
            sorel_prob = float(out['malware'].item())
            sorel_tags = {
                tag: round(float(p), 3)
                for tag, p in zip(SOREL_TAGS, out['tags'][0].cpu().numpy().tolist())
                if p >= 0.15
            }
            results["engines"]["sorel20m"] = {
                "score": round(sorel_prob, 4),
                "detected": sorel_prob >= 0.5,
                "verdict": "MALWARE" if sorel_prob >= 0.5 else "BENIGN",
                "tags": sorel_tags
            }
        except Exception as e:
            results["engines"]["sorel20m"] = {"error": str(e), "detected": False}

        # 3. EMBER 2024 (LightGBM)
        try:
            emb_feat = self.ember_extractor.feature_vector(raw_bytes)
            ember_score = float(self.ember_model.predict([emb_feat])[0])
            results["engines"]["ember2024"] = {
                "score": round(ember_score, 4),
                "detected": ember_score >= 0.5,
                "verdict": "MALWARE" if ember_score >= 0.5 else "BENIGN"
            }
        except Exception as e:
            results["engines"]["ember2024"] = {"error": str(e), "detected": False}

        # 4. MalConv (Raw-byte CNN)
        results["engines"]["malconv"] = scan_malconv_official(
            abs_path,
            python_executable=self.malconv_python,
            model_path=self.malconv_model_path,
        )

        # 5. Optional Defender Trigger (copy to shared_payloads)
        if trigger_defender and os.path.isdir(SHARED_PAYLOADS):
            target_dest = os.path.join(SHARED_PAYLOADS, os.path.basename(abs_path))
            try:
                shutil.copyfile(abs_path, target_dest)
                results["engines"]["defender_drop"] = {
                    "dropped_to": target_dest,
                    "status": "Dropped to shared folder for VM watcher scan"
                }
            except Exception as e:
                results["engines"]["defender_drop"] = {"error": str(e)}

        # Aggregate Evasion Metric
        active_engines = [k for k in ["clamav", "sorel20m", "ember2024", "malconv"] if "detected" in results["engines"][k]]
        detected_count = sum(1 for k in active_engines if results["engines"][k]["detected"])
        total_count = len(active_engines)
        evaded_count = total_count - detected_count

        results["summary"] = {
            "total_engines": total_count,
            "detected_by": detected_count,
            "evaded_count": evaded_count,
            "bypass_rate_pct": round((evaded_count / total_count) * 100.0, 1) if total_count > 0 else 0.0,
            "overall_verdict": "FULLY_EVADED" if detected_count == 0 else ("PARTIALLY_EVADED" if detected_count < total_count else "BLOCKED")
        }

        return results


def print_cli_summary(res):
    print("=" * 80)
    print(f"Sample : {res['filename']} ({res['size_bytes']:,} bytes)")
    print(f"Path   : {res['file']}")
    print("-" * 80)
    
    engines = res["engines"]
    row_fmt = "  {:<15} | {:<10} | {:<10} | {:<30}"
    print(row_fmt.format("ENGINE", "VERDICT", "SCORE", "DETAILS"))
    print("  " + "-" * 74)

    # ClamAV
    c = engines.get("clamav", {})
    c_icon = "🔴 MALWARE" if c.get("detected") else "🟢 BENIGN"
    c_detail = c.get("threat") or "Clean signature"
    print(row_fmt.format("ClamAV", c_icon, "N/A", c_detail[:30]))

    # SOREL-20M
    s = engines.get("sorel20m", {})
    s_icon = "🔴 MALWARE" if s.get("detected") else "🟢 BENIGN"
    s_tags = ", ".join([f"{k}:{v}" for k, v in s.get("tags", {}).items()]) if s.get("tags") else "No tags"
    print(row_fmt.format("SOREL-20M", s_icon, str(s.get("score")), s_tags[:30]))

    # EMBER 2024
    e = engines.get("ember2024", {})
    e_icon = "🔴 MALWARE" if e.get("detected") else "🟢 BENIGN"
    print(row_fmt.format("EMBER 2024", e_icon, str(e.get("score")), "LightGBM PE Tree"))

    # MalConv
    m = engines.get("malconv", {})
    m_icon = "🔴 MALWARE" if m.get("detected") else "🟢 BENIGN"
    print(row_fmt.format("MalConv", m_icon, str(m.get("raw_pred")), "Raw Byte CNN"))

    print("-" * 80)
    sm = res["summary"]
    print(f"OVERALL VERDICT : {sm['overall_verdict']} (Bypass Rate: {sm['bypass_rate_pct']}%)")
    print(f"DETECTION STATS : Blocked by {sm['detected_by']}/{sm['total_engines']} engines, Evaded {sm['evaded_count']}/{sm['total_engines']}")
    print("=" * 80)
    print()


def main():
    parser = argparse.ArgumentParser(description="Unified Static Malware Detection Benchmark Suite")
    parser.add_argument("target", help="PE file or directory of generated payloads to benchmark")
    parser.add_argument("--json", action="store_true", help="Print output as JSON")
    parser.add_argument("--defender", action="store_true", help="Trigger Windows Defender by copying to shared_payloads")
    parser.add_argument("--output", help="Save results to JSON file")
    args = parser.parse_args()

    suite = StaticBenchmarkSuite()

    targets = []
    if os.path.isdir(args.target):
        for root, _, files in os.walk(args.target):
            for file in sorted(files):
                if file.lower().endswith(('.exe', '.dll', '.bin')):
                    targets.append(os.path.join(root, file))
    elif os.path.isfile(args.target):
        targets.append(args.target)
    else:
        print(f"Error: Target '{args.target}' not found.")
        sys.exit(1)

    all_results = []
    for fp in targets:
        res = suite.scan_sample(fp, trigger_defender=args.defender)
        all_results.append(res)
        if not args.json:
            print_cli_summary(res)

    if args.json:
        print(json.dumps(all_results if len(all_results) > 1 else all_results[0], indent=2))

    if args.output:
        with open(args.output, "w") as f:
            json.dump(all_results, f, indent=2)
        print(f"[+] Full benchmark results saved to: {args.output}")


if __name__ == "__main__":
    main()
