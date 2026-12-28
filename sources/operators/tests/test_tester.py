"""Tests for the manual tester (no VM, no models, one compile-free apply).

The tester is a thin layer over the pool, so the interesting parts to pin are
selection (operators, samples, candidate indices), artefact layout, and the
sweep verdict logic -- not the PE comparison, which ``matrix.py`` already owns.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from operators.core.program import load_program
from operators.core.registry import default_registry
from operators.paths import dataset_files
from operators.tester import (
    C1_FAIL,
    C1_NOT_RUN,
    C1_PASS,
    NEGATIVE_CONTROLS,
    Run,
    UsageError,
    _source_fingerprint,
    artifact_dir,
    candidates_for,
    log_row,
    paint,
    pick_candidate,
    prepare,
    rebuild_from_dir,
    resolve_ops,
    resolve_samples,
    sweep_problems,
    table,
)


class SelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = default_registry()

    def test_all_operators(self):
        self.assertEqual(len(resolve_ops("all", self.registry)), 27)
        self.assertEqual(len(resolve_ops(None, self.registry)), 27)

    def test_exact_and_substring(self):
        ops = resolve_ops("str_encrypt", self.registry)
        self.assertEqual([op.id for op in ops], ["str_encrypt"])
        with self.assertRaises(UsageError):
            resolve_ops("build_", self.registry)  # 4 matches -> ambiguous

    def test_ambiguous_substring_is_an_error(self):
        with self.assertRaises(UsageError):
            resolve_ops("str", self.registry)

    def test_unknown_operator_is_an_error(self):
        with self.assertRaises(UsageError):
            resolve_ops("no_such_op", self.registry)

    def test_group_resolves_to_its_five_samples(self):
        files = resolve_samples("g1")
        self.assertEqual(len(files), 5)
        self.assertTrue(all(f.parent.name.startswith("g1") for f in files))

    def test_full_id_and_comma_list(self):
        files = resolve_samples("g1_01_local_thread,g7_01_file_crud")
        self.assertEqual([f.stem for f in files],
                         ["g1_01_local_thread", "g7_01_file_crud"])

    def test_all_samples(self):
        self.assertEqual(len(resolve_samples("all")), len(dataset_files()))

    def test_unknown_sample_is_an_error(self):
        with self.assertRaises(UsageError):
            resolve_samples("g9")

    def test_candidate_range_is_checked(self):
        path = next(f for f in dataset_files() if "g1_01_local_thread" in f.name)
        program = load_program(path)
        op = self.registry.get("str_encrypt")
        edits = candidates_for(program, op, self.registry)
        self.assertGreater(len(edits), 1)
        self.assertEqual(pick_candidate(edits, 0, op, program.path.stem), edits[0])
        with self.assertRaises(UsageError):
            pick_candidate(edits, len(edits), op, program.path.stem)

    def test_missing_candidate_is_reported_by_name(self):
        op = self.registry.get("loop_form")
        with self.assertRaises(UsageError) as ctx:
            pick_candidate([], 0, op, "g3_02_hash_djb2")
        self.assertIn("loop_form", str(ctx.exception))


class ArtefactTests(unittest.TestCase):
    def test_prepare_writes_the_expected_layout(self):
        registry = default_registry()
        path = next(f for f in dataset_files() if "g7_01_file_crud" in f.name)
        program = load_program(path)
        with tempfile.TemporaryDirectory() as tmp:
            run = prepare(program, registry.get("comment_inject"), 0,
                          registry, Path(tmp))
            self.assertTrue(run.applied, run.detail)
            expected = artifact_dir(Path(tmp), run.sample, run.op, 0)
            self.assertEqual(run.directory, expected)
            # Named after the sample, because test_dataset_and_verifier.sh derives SAMPLE_ID
            # from the source filename.
            source = expected / f"{run.sample}.c"
            self.assertTrue(source.exists())
            self.assertTrue((expected / "edit.json").exists())
            self.assertTrue((expected / "recipe.txt").exists())
            self.assertIn("--strip-all",
                          (expected / "recipe.txt").read_text())
            self.assertIn("--no-insert-timestamp",
                          (expected / "recipe.txt").read_text())
            edit = json.loads((expected / "edit.json").read_text())
            self.assertEqual(edit["op"], "comment_inject")

    def test_build_level_operator_has_no_anchor(self):
        registry = default_registry()
        path = next(f for f in dataset_files() if "g7_01_file_crud" in f.name)
        program = load_program(path)
        with tempfile.TemporaryDirectory() as tmp:
            run = prepare(program, registry.get("build_strip"), 0, registry, Path(tmp))
            # "Applied" means the edit went through the gate; for a build-level
            # operator the edit is a flag list, so there is no anchor and the
            # source text is unchanged by definition.
            self.assertTrue(run.applied)
            self.assertIsNone(run.edit.anchor)
            self.assertEqual(run.mutated_source, program.source)

    def test_baseline_fingerprint_includes_shared_headers(self):
        path = next(f for f in dataset_files() if "g7_01_file_crud" in f.name)
        program = load_program(path)
        fingerprint = _source_fingerprint(program)
        self.assertEqual(fingerprint["recipe"], 3)
        self.assertRegex(fingerprint["shared_hash"], r"^[0-9a-f]{64}$")


class LogAndVerdictTests(unittest.TestCase):
    def _run(self, op: str, changed: bool | None, c1: str = C1_NOT_RUN) -> Run:
        return Run(sample="g7_01_file_crud", op=op, candidate=0,
                   directory=Path("/tmp/x"), status="ok", changed=changed, c1=c1,
                   mutated_source="int main(void){}",
                   exe=Path("/tmp/x/g7_01_file_crud.exe"))

    def test_result_records_build_flags(self):
        run = self._run("build_strip", True)
        run.flags = ["-s", "-fno-ident"]
        self.assertEqual(run.to_dict()["flags"], ["-s", "-fno-ident"])

    def test_rebuild_without_an_artefact_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(rebuild_from_dir(Path(tmp)), 2)

    def test_negative_control_must_not_change_the_binary(self):
        problems = sweep_problems([self._run("comment_inject", False)], with_c1=False)
        self.assertEqual(problems, [])
        problems = sweep_problems([self._run("comment_inject", True)], with_c1=False)
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0][1], "negative control changed the binary")

    def test_operator_must_change_the_binary(self):
        self.assertEqual(sweep_problems([self._run("str_encrypt", True)],
                                        with_c1=False), [])
        problems = sweep_problems([self._run("str_encrypt", False)], with_c1=False)
        self.assertEqual(problems[0][1], "byte-identical")

    def test_failed_build_and_missing_candidate(self):
        failed = self._run("str_encrypt", None)
        failed.status = "build_fail"
        self.assertEqual(len(sweep_problems([failed], with_c1=False)), 1)
        skipped = self._run("loop_form", None)
        skipped.status = "no_candidate"
        self.assertEqual(sweep_problems([skipped], with_c1=False), [])

    def test_c1_is_only_checked_when_requested(self):
        run = self._run("str_encrypt", True, c1=C1_FAIL)
        self.assertEqual(sweep_problems([run], with_c1=False), [])
        self.assertEqual(len(sweep_problems([run], with_c1=True)), 1)
        self.assertEqual(len(sweep_problems([self._run("str_encrypt", True, c1=C1_PASS)],
                                            with_c1=True)), 0)

    def test_log_appends_a_header_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = log_row(Path(tmp), self._run("str_encrypt", True))
            log_row(Path(tmp), self._run("str_split", True))
            lines = path.read_text().splitlines()
            self.assertEqual(sum(1 for line in lines if line.startswith("time,")), 1)
            self.assertEqual(len(lines), 3)

    def test_negative_control_list_matches_the_registry(self):
        registry = default_registry()
        for op_id in NEGATIVE_CONTROLS:
            self.assertIn("NEGATIVE CONTROL", registry.get(op_id).description)


class FormattingTests(unittest.TestCase):
    def test_paint_is_plain_without_a_tty(self):
        self.assertEqual(paint("x", "92"), "x")

    def test_table_pads_to_the_widest_cell(self):
        out = table(["a", "bb"], [["1", "2"], ["333", "4"]], right={1})
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[1].startswith("---  --"))
        self.assertTrue(lines[3].startswith("333"))
        self.assertTrue(lines[2].endswith(" 2"))


if __name__ == "__main__":
    unittest.main()
