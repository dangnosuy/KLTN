"""Fine-tune EMBER2024_PE.model with MinGW-built benign corpus added.

Approach: continue LightGBM training from the released booster with additional
boosted rounds on a balanced set:
  - benign: MinGW-built corpus (g7 controls, extended corpus, audit loaders)
  - malware: existing MinGW-built dataset EXEs (24) + optionally EMBER2024 train
    malware subset if data dir available (not required; the point is to teach
    the model that MinGW-build artifacts are not malware per se).

Outputs a new model file; the live pipeline config is NOT touched here.
Validation reports FP/TP on held-out split before promotion.
"""
from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "Signature-base/ML-based/EMBER2024/src"))

import lightgbm as lgb
import numpy as np
import thrember

BASE_MODEL = ROOT / "Signature-base/ML-based/EMBER2024/ember2024_models/EMBER2024_PE.model"
OUT_MODEL = ROOT / "Signature-base/ML-based/EMBER2024/ember2024_models/EMBER2024_PE_mingw_finetuned.model"


def collect_paths() -> tuple[list[Path], list[Path]]:
    """(benign_paths, malware_paths) — MinGW-built, present on disk."""
    benign: list[Path] = []
    for pattern in (
        "ember_finetune/benign_corpus/build",
        "cape_score_audit/build",
    ):
        base = ROOT / pattern
        if not base.is_dir():
            continue
        if "loader_benign" in pattern:
            benign.extend(sorted(base.glob("loader_benign_*.exe")))
        else:
            benign.extend(sorted(base.glob("*.exe")))
    # g7 controls compiled by the calibration builder if present
    calib_src = ROOT / "sources/dataset/g7_benign_controls"
    malware = sorted((ROOT / "dataset/advanced/build").glob("*.exe"))
    # Exclude companions (DLL) from malware — they are payload artifacts
    malware = [p for p in malware if p.suffix == ".exe"]
    return benign, malware


def compile_g7(tmp: Path) -> list[Path]:
    built = []
    inc = ROOT / "sources/dataset/shared"
    for src in sorted((ROOT / "sources/dataset/g7_benign_controls").glob("*.c")):
        exe = tmp / f"g7_{src.stem}.exe"
        r = subprocess.run(
            ["x86_64-w64-mingw32-gcc", "-O2", "-I", str(inc), "-s",
             "-Wl,--strip-all", "-Wl,--no-insert-timestamp",
             str(src), "-lkernel32", "-o", str(exe)],
            capture_output=True, text=True, timeout=180,
        )
        if r.returncode == 0 and exe.is_file():
            built.append(exe)
    return built


def feature_matrix(paths: list[Path], ext) -> tuple[np.ndarray, list[Path]]:
    xs, keep = [], []
    for p in paths:
        try:
            xs.append(ext.feature_vector(p.read_bytes()))
            keep.append(p)
        except Exception:
            continue
    return np.asarray(xs, dtype=np.float32), keep


def main():
    parser = argparse.ArgumentParser(description="Fine-tune EMBER2024_PE with MinGW benign corpus")
    parser.add_argument("--extra-rounds", type=int, default=100)
    parser.add_argument("--learning-rate", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--holdout", type=float, default=0.25, help="fraction held out for validation")
    parser.add_argument("--output", type=Path, default=OUT_MODEL)
    parser.add_argument("--dry-run", action="store_true", help="only report dataset stats")
    args = parser.parse_args()

    ext = thrember.PEFeatureExtractor()
    benign, malware = collect_paths()
    with tempfile.TemporaryDirectory(prefix="ember-ft-") as tmp:
        tmp = Path(tmp)
        benign.extend(compile_g7(tmp))

        print(f"benign sources: {len(benign)} | malware: {len(malware)}")
        if args.dry_run:
            return 0

        Xb, kb = feature_matrix(benign, ext)
        Xm, km = feature_matrix(malware, ext)
        print(f"feature OK: benign={len(kb)} malware={len(km)}")

        rng = random.Random(args.seed)
        idx_b = list(range(len(kb))); rng.shuffle(idx_b)
        idx_m = list(range(len(km))); rng.shuffle(idx_m)
        n_hold_b = max(1, int(len(idx_b) * args.holdout))
        n_hold_m = max(1, int(len(idx_m) * args.holdout))
        hold_b, train_b = idx_b[:n_hold_b], idx_b[n_hold_b:]
        hold_m, train_m = idx_m[:n_hold_m], idx_m[n_hold_m:]

        X_train = np.vstack([Xb[train_b], Xm[train_m]])
        y_train = np.array([0] * len(train_b) + [1] * len(train_m), dtype=np.int32)
        X_hold = np.vstack([Xb[hold_b], Xm[hold_m]])
        y_hold = np.array([0] * len(hold_b) + [1] * len(hold_m), dtype=np.int32)
        print(f"train={len(y_train)} (benign {len(train_b)}/mal {len(train_m)}), holdout={len(y_hold)} (benign {len(hold_b)}/mal {len(hold_m)})")

        booster = lgb.Booster(model_file=str(BASE_MODEL))
        base_trees = booster.num_trees()
        train_set = lgb.Dataset(X_train, label=y_train, free_raw_data=True)
        booster = lgb.train(
            {
                "objective": "binary",
                "learning_rate": args.learning_rate,
                "seed": args.seed,
                "verbosity": -1,
                # allow new trees even on small/minimal-gain splits
                "min_data_in_leaf": 1,
                "min_gain_to_split": 0.0,
            },
            train_set,
            num_boost_round=base_trees + args.extra_rounds,
            init_model=booster,
            keep_training_booster=False,
        )

        # validation
        preds = booster.predict(X_hold)
        fp = int(sum(1 for p, y in zip(preds, y_hold) if y == 0 and p >= 0.5))
        tp = int(sum(1 for p, y in zip(preds, y_hold) if y == 1 and p >= 0.5))
        benign_scores = [p for p, y in zip(preds, y_hold) if y == 0]
        mal_scores = [p for p, y in zip(preds, y_hold) if y == 1]
        report = {
            "extra_rounds": args.extra_rounds,
            "train": {"benign": len(train_b), "malware": len(train_m)},
            "holdout": {
                "benign": len(hold_b), "malware": len(hold_m),
                "fp_at_0.5": fp, "tp_at_0.5": tp,
                "benign_scores": [round(float(x), 4) for x in benign_scores],
                "malware_scores": [round(float(x), 4) for x in mal_scores],
            },
        }
        print(json.dumps(report, indent=2))
        booster.save_model(str(args.output))
        print(f"saved: {args.output}")
        (args.output.parent / "ember_finetune_report.json").write_text(json.dumps(report, indent=2) + "\n")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
