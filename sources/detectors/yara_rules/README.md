# YARA rules for the held-out detector

The YARA scanner (`sources/detectors/yara.py`) loads a single pre-compiled
bundle, `combined_rules.yarc`, via `yara-python` (`yara.load(filepath=...)`).

## Sources

The bundle is built from three public rule sets (cloned 15/12, gitignored):

- `reversinglabs-yara-rules/` — ReversingLabs YARA rules
- `signature-base/` — Neo23x0 / Florian Roth signature-base (`yara/`)
- `yara-forge/` — YARA Forge consolidated rules

## Reproduce

```bash
# from sources/detectors/yara_rules/
python compile_rule.py          # validates .yar/.yara, quarantines broken, recompiles combined_rules.yarc
```

`compile_rule.py` walks the source dirs, skips/quarantines malformed rules into
`./temp/`, and compiles the valid set into `combined_rules.yarc`.

## Notes

- `combined_rules.yarc` is a 60.8 MB build artifact and is gitignored; do not
  commit it.
- There is no `yara` CLI binary on this machine — the scanner uses the
  `yara-python` module installed in the project `.venv/` (4.5.4).
