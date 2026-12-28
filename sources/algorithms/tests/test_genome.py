"""Unit tests for the search genome layer (`algorithms.genome`).

The render/determinism and algebra tests are hermetic; the compile test is
skipped unless the MinGW/clang toolchain is present.
"""

import random
import shutil
import tempfile
import unittest
from pathlib import Path

from operators import DATASET_DIR, Edit, Genome, GenomeError, default_registry, load_program

from algorithms.genome import (
    MAX_EDITS,
    Individual,
    compile_genome,
    crossover,
    file_sha256,
    genome_key,
    mutate,
    random_genome,
    render_source,
)

SAMPLE = Path(DATASET_DIR) / "g7_benign_controls" / "g7_01_file_crud.c"


def _load():
    return load_program(SAMPLE)


def _registry():
    return default_registry()


class RandomGenomeTest(unittest.TestCase):
    def test_within_max_edits_and_in_pool(self):
        program, registry = _load(), _registry()
        candidates = {e.identity for e in registry.candidates(program)}
        rng = random.Random(42)
        for _ in range(20):
            g = random_genome(program, registry, rng)
            self.assertLessEqual(len(g.edits), MAX_EDITS)
            for e in g.edits:
                self.assertIn(e.identity, candidates)

    def test_seeded_deterministic(self):
        program, registry = _load(), _registry()
        a = random_genome(program, registry, random.Random(7))
        b = random_genome(program, registry, random.Random(7))
        self.assertEqual(genome_key(a), genome_key(b))


class RenderTest(unittest.TestCase):
    def test_deterministic(self):
        program, registry = _load(), _registry()
        g = random_genome(program, registry, random.Random(42))
        a = render_source(program, registry, g, validate=False)
        b = render_source(program, registry, g, validate=False)
        self.assertEqual(a, b)

    def test_empty_genome_is_original(self):
        program, registry = _load(), _registry()
        self.assertEqual(
            render_source(program, registry, Genome(), validate=False),
            program.source,
        )


class RenderCheckedTest(unittest.TestCase):
    def test_unknown_operator_raises(self):
        program, registry = _load(), _registry()
        bad = Genome(edits=(Edit.make("no_such_op", None, version=999),))
        with self.assertRaises(GenomeError):
            compile_genome(program, registry, bad, Path("/tmp/unused.exe"))


class AlgebraTest(unittest.TestCase):
    def test_mutate_respects_max_edits(self):
        program, registry = _load(), _registry()
        rng = random.Random(3)
        g = random_genome(program, registry, rng)
        for _ in range(10):
            g = mutate(g, program, registry, rng, max_edits=MAX_EDITS)
            self.assertLessEqual(len(g.edits), MAX_EDITS)

    def test_crossover_bounded_and_deduped(self):
        program, registry = _load(), _registry()
        a = random_genome(program, registry, random.Random(1))
        b = random_genome(program, registry, random.Random(2))
        c = crossover(a, b, random.Random(3))
        self.assertLessEqual(len(c.edits), len(a.edits) + len(b.edits))


class IndividualProtocolTest(unittest.TestCase):
    def test_satisfies_nsga2_protocol(self):
        ind = Individual(genome=Genome())
        ind.rank = 1
        ind.crowding_distance = 0.5
        self.assertEqual(ind.origin, "ea")
        self.assertIsInstance(ind.key, frozenset)


@unittest.skipUnless(
    shutil.which("x86_64-w64-mingw32-gcc") and shutil.which("clang"),
    "MinGW/clang toolchain not available",
)
class CompileTest(unittest.TestCase):
    def test_render_compile_deterministic(self):
        program, registry = _load(), _registry()
        g = random_genome(program, registry, random.Random(42))
        with tempfile.TemporaryDirectory() as td:
            a = Path(td) / "a.exe"
            b = Path(td) / "b.exe"
            ok1, err1 = compile_genome(program, registry, g, a)
            ok2, err2 = compile_genome(program, registry, g, b)
            self.assertTrue(ok1, err1)
            self.assertTrue(ok2, err2)
            self.assertTrue(a.is_file() and b.is_file())
            self.assertEqual(file_sha256(a), file_sha256(b))


if __name__ == "__main__":
    unittest.main()
