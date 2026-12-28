# Detector models

Canonical home for the pre-trained ML/DL models used by the static detectors.
The pipeline references these files **only** through `sources/config/models.json`
(paths relative to repo root) — never hardcode paths elsewhere.

Models are not tracked in Git (see `.gitignore`); re-obtain them if missing.

## Files

| File | Detector | Size | sha256 |
|------|----------|------|--------|
| `EMBER2024_PE.model` | EMBER (LightGBM booster) | 3.7 MB | `4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99` |
| `malconv.h5` | MalConv (Keras/TF 2.15 checkpoint) | 8.4 MB | `2577fb04008be554d29377e3a5178efd4333443ba8ba230350f06cd2705ee6b6` |
| `malconvGCT_nocat.checkpoint` | MalConv2 / SOREL-20M (HELD-OUT, PyTorch `MalConvn`) | 33 MB | `28ea9a22e2389abaff7559ca1e78be908b7a43fb4cd3e56148d34dbc55f29e1b` |

## Origin

- Source repo: `_references/windows-malware-adversarial-robustness/`
  (`assets/pre-trained-models/`). Copied here on 2026-12-13 to give the thesis a
  single canonical model location.
- Feature extractors / adapters (thrember for EMBER, `malconv_official.py` for
  MalConv) are code, not models, and will be ported into `sources/detectors/`
  during Phase 2 (see `adapters_to_port` in `sources/config/models.json`).

## Adding a new model (e.g. held-out MalConv2/SOREL)

1. Drop the file into this directory.
2. Add an entry under `models` in `sources/config/models.json` (threshold + note).
3. Append a row to the table above with its sha256 (`sha256sum <file>`).
4. Keep it untracked (`.gitignore` already ignores everything but this README).
