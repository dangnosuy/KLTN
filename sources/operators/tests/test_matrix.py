"""Fast tests for the measurement-report gates (no compiler, no VM)."""

from __future__ import annotations

import unittest

from operators.core.registry import default_registry
from operators.matrix import Cell, check, header_mismatches, shared_fingerprint


def _row(op: str, *, candidate: int = 35, built: int = 35, yield_: int = 35,
         samples: int = 35) -> dict:
    return {
        "op": op, "samples": samples, "candidate": candidate, "applied": candidate,
        "built": built, "yield": yield_,
        "coverage": 1.0, "apply_rate": 1.0, "build_rate": 1.0, "yield_rate": 1.0,
        "mean_size_delta": 0.0, "mean_hist_l1": 0.0, "mean_diff_bytes": 0.0,
        "mean_ms": 0.0,
    }


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.registry = default_registry()
        self.version = self.registry.get("str_encrypt").version

    def _cell(self, version: int, sample: str = "g1_01_local_thread") -> Cell:
        return Cell(sample=sample, group="g1", op="str_encrypt",
                    op_version=version, status="ok", built=True, yield_=True)

    def test_matching_version_passes(self):
        rows = [_row("str_encrypt")]
        problems = check(rows, [self._cell(self.version)], self.registry)
        self.assertEqual(problems, [])

    def test_stale_version_fails(self):
        rows = [_row("str_encrypt")]
        problems = check(rows, [self._cell(self.version - 1)], self.registry)
        self.assertTrue(problems)
        self.assertIn("different pool version", problems[0])

    def test_unversioned_cell_fails(self):
        rows = [_row("str_encrypt")]
        problems = check(rows, [self._cell(0)], self.registry)
        self.assertTrue(problems)
        self.assertIn("unversioned", problems[0])

    def test_missing_version_metadata_is_stale(self):
        # A report written before schema 2 has no op_version field at all.
        cell = Cell.from_dict({"sample": "g1_01_local_thread", "group": "g1",
                               "op": "str_encrypt", "status": "ok"})
        problems = check([_row("str_encrypt")], [cell], self.registry)
        self.assertTrue(problems)

    def test_no_candidate_gate_is_skipped_on_partial_runs(self):
        rows = [_row("loop_form", candidate=0, built=0, yield_=0)]
        self.assertEqual(check(rows, None, self.registry, complete_run=False), [])
        self.assertTrue(check(rows, None, self.registry, complete_run=True))

    def test_negative_control_must_not_yield(self):
        self.assertTrue(check([_row("whitespace_rand", yield_=1)]))
        self.assertEqual(check([_row("whitespace_rand", yield_=0)]), [])

    def test_no_candidate_cells_are_not_stale(self):
        cell = Cell(sample="g7_01", group="g7", op="loop_form",
                    status="no_candidate")
        problems = check([_row("loop_form", candidate=34, built=34, yield_=34)],
                         [cell, self._cell(self.version)], self.registry)
        self.assertEqual(problems, [])

    def test_stale_header_fails_the_gate(self):
        current = {"toolchain": "gcc-16", "shared_hash": "a" * 64}
        stored = {"toolchain": "gcc-15", "shared_hash": "a" * 64}
        problems = check([_row("str_encrypt")], None, self.registry,
                         stored_header=stored, current_header=current)
        self.assertTrue(any("toolchain changed" in p for p in problems))

    def test_header_mismatches_tolerates_a_legacy_report(self):
        current = {"toolchain": "gcc-16", "shared_hash": "b" * 64}
        stored = {"toolchain": "gcc-16"}
        self.assertEqual(header_mismatches(stored, current), [])
        stored["shared_hash"] = "c" * 64
        self.assertTrue(header_mismatches(stored, current))


class HeaderTests(unittest.TestCase):
    def test_shared_fingerprint_is_stable_and_hex(self):
        first = shared_fingerprint()
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(first, shared_fingerprint())


if __name__ == "__main__":
    unittest.main()
