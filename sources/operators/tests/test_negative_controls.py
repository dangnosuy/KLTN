"""Negative-control test.

``comment_inject``, ``whitespace_rand`` and ``ident_rename`` must produce a
**byte-identical** PE on every sample.  If this test ever fails, the matrix is
measuring textual noise rather than semantics and no result from it can be
trusted.
"""

from __future__ import annotations

import hashlib
import unittest

from operators.core.edit import apply_edit
from operators.core.program import load_program
from operators.core.registry import default_registry
from operators.core.validate import compile_program
from operators.paths import BUILD_DIR, dataset_files

CONTROLS = ("comment_inject", "whitespace_rand", "ident_rename")


def _sha(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class NegativeControlTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = default_registry()
        cls.work = BUILD_DIR / "negative_controls"
        cls.work.mkdir(parents=True, exist_ok=True)

    def test_controls_are_byte_identical(self):
        checked = 0
        for path in dataset_files():
            program = load_program(path)
            base = self.work / f"{path.stem}__base.exe"
            ok, err = compile_program(program.source, base, program.path)
            self.assertTrue(ok, f"{path.name}: {err[:200]}")
            base_hash = _sha(base)

            candidates = {c.op: c for c in self.registry.candidates(program)}
            for control in CONTROLS:
                edit = candidates.get(control)
                if edit is None:
                    continue
                result = apply_edit(program, edit, self.registry, validate=True)
                self.assertTrue(result.ok, f"{path.name}/{control}: {result.status}")
                out = self.work / f"{path.stem}__{control}.exe"
                ok, err = compile_program(result.program.source, out, program.path)
                self.assertTrue(ok, f"{path.name}/{control}: {err[:200]}")
                self.assertEqual(_sha(out), base_hash,
                                 f"{path.name}/{control}: binary changed")
                checked += 1
        self.assertGreater(checked, 0)


if __name__ == "__main__":
    unittest.main()
