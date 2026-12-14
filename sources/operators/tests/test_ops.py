"""Integration tests: every operator must apply and compile.

These invoke ``clang -fsyntax-only`` and ``x86_64-w64-mingw32-gcc``, so they are
slower than ``test_core`` but still need no VM and no model weights.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from operators.core.edit import Edit, apply_edit, render
from operators.core.anchor import Anchor
from operators.core.program import load_program
from operators.core.registry import default_registry
from operators.core.validate import compile_program
from operators.paths import BUILD_DIR, dataset_files
from operators.tester import build_run, prepare, rebuild_from_dir

#: One sample from every group family, chosen to exercise different syntax.
SPREAD = [
    "g1_01_local_thread",
    "g2_06_inline_hook_detour",
    "g3_01_peb_api_resolve",
    "g4_01_peb_debugger",
    "g5_01_proc_enum_th32",
    "g6_01_http_get_wininet",
    "g7_02_matrix_bench",
]


def _sample(name: str) -> Path:
    for path in dataset_files():
        if path.stem == name:
            return path
    raise unittest.SkipTest(f"sample not found: {name}")


class OperatorCompileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = default_registry()
        cls.work = BUILD_DIR / "tests"
        cls.work.mkdir(parents=True, exist_ok=True)
        cls.programs = {name: load_program(_sample(name)) for name in SPREAD}
        # First applicable candidate for every operator.  The spread above is a
        # preference, not a guarantee: ``outline_fn`` only has candidates in
        # samples with a file-scope-only expression statement, so the search
        # falls back to the rest of the corpus until every operator is covered.
        cls.first_edit: dict[str, tuple[str, Edit]] = {}
        wanted = {op.id for op in cls.registry.list()}

        def harvest(name: str, program) -> None:
            for edit in cls.registry.candidates(program):
                if edit.op in wanted and edit.op not in cls.first_edit:
                    cls.first_edit[edit.op] = (name, edit)

        for name, program in cls.programs.items():
            harvest(name, program)
        for path in dataset_files():
            if not (wanted - set(cls.first_edit)):
                break
            if path.stem in cls.programs:
                continue
            program = load_program(path)
            cls.programs[path.stem] = program
            harvest(path.stem, program)

    def test_every_operator_has_a_candidate(self):
        missing = {op.id for op in self.registry.list()} - set(self.first_edit)
        self.assertFalse(missing, f"operators with no candidate: {sorted(missing)}")

    def test_every_operator_applies(self):
        for op in self.registry.list():
            name, edit = self.first_edit[op.id]
            result = apply_edit(self.programs[name], edit, self.registry, validate=True)
            self.assertTrue(result.ok, f"{op.id}: {result.status} {result.detail[:200]}")

    def test_applied_edits_compile(self):
        for op in self.registry.list():
            name, edit = self.first_edit[op.id]
            program = self.programs[name]
            result = apply_edit(program, edit, self.registry, validate=True)
            self.assertTrue(result.ok, f"{op.id}: {result.status}")
            out = self.work / f"{name}__{op.id}.exe"
            ok, err = compile_program(result.program.source, out, program.path,
                                      extra_flags=result.program.build.command_flags())
            self.assertTrue(ok, f"{name}/{op.id}: {err[:300]}")

    def test_render_is_deterministic(self):
        program = self.programs["g1_01_local_thread"]
        edits = self.registry.candidates(program)[:10]
        a, _ = render(program, edits, self.registry, validate=True)
        b, _ = render(program, edits, self.registry, validate=True)
        self.assertEqual(a.source, b.source)

    def test_render_drops_unresolvable_edits(self):
        program = self.programs["g1_01_local_thread"]
        bad = Edit.current(self.registry, "str_encrypt",
                           Anchor("main", "StringLiteral", 9999, "ffffffffffff"))
        result = render(program, [bad], self.registry, validate=True)
        self.assertEqual(result.program.source, program.source)
        self.assertEqual(result.log[0]["status"], "unresolved")
        self.assertEqual(result.dropped, 1)
        self.assertFalse(result.complete)


class ReproducibilityTests(unittest.TestCase):
    """The pins in ``core/validate.py`` must make bytes independent of names."""

    @classmethod
    def setUpClass(cls):
        cls.path = _sample("g1_01_local_thread")
        cls.program = load_program(cls.path)
        cls.registry = default_registry()

    def test_same_source_same_bytes_under_different_output_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.exe", Path(tmp) / "b.exe"
            ok, err = compile_program(self.program.source, first, self.program.path)
            self.assertTrue(ok, err)
            ok, err = compile_program(self.program.source, second, self.program.path)
            self.assertTrue(ok, err)
            self.assertEqual(first.read_bytes(), second.read_bytes())

    def test_tester_rebuild_reproduces_the_measured_sha256(self):
        op = self.registry.get("str_encrypt")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = prepare(self.program, op, 0, self.registry, root)
            self.assertTrue(run.applied, run.detail)
            build_run(run, self.program, self.registry, root)
            self.assertTrue(run.built, run.detail)
            before = run.pe.sha256
            self.assertEqual(rebuild_from_dir(run.directory), 0)
            result = json.loads((run.directory / "result.json").read_text())
            self.assertEqual(result["sha256"], before)


if __name__ == "__main__":
    unittest.main()
