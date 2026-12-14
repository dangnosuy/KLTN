"""Fast unit tests: lexer, index, anchor, edit, registry, genome.

No clang, no compiler, no VM -- these run in well under a second.
"""

from __future__ import annotations

import random
import unittest

from operators.core.anchor import Anchor, anchor_for, resolve
from operators.core.edit import Edit, apply_text_edits, canonical_order, render
from operators.core.genome import Genome
from operators.core.index import build_index
from operators.core.lexer import tokenize
from operators.core.program import BuildConfig, Program, load_program
from operators.core.registry import default_registry
from operators.paths import dataset_files

SAMPLE_C = r'''
#include <stdio.h>
#define SAMPLE_ID "unit_test"
static int helper(int a) { return a + 1; }
int main(void)
{
    int x = helper(41);
    const char *s = "hello world";
    if (x > 0) {
        printf("%s %d\n", s, x);
    } else {
        printf("neg\n");
    }
    for (int i = 0; i < 3; i++) {
        x = x + i;
    }
    return 0;
}
'''


class LexerTests(unittest.TestCase):
    def test_comments_and_preprocessor_are_skipped(self):
        toks, spans = tokenize(SAMPLE_C)
        kinds = {s.kind for s in spans}
        self.assertIn("preproc", kinds)
        self.assertNotIn("#define", [t.text for t in toks])
        # The SAMPLE_ID macro value must not appear as a code token.
        self.assertNotIn('"unit_test"', [t.text for t in toks])

    def test_string_literal_offsets(self):
        toks, _ = tokenize(SAMPLE_C)
        strings = [t for t in toks if t.kind == "string"]
        self.assertEqual(len(strings), 3)
        for tok in strings:
            self.assertEqual(SAMPLE_C[tok.start:tok.end], tok.text)

    def test_wide_literal_is_flagged(self):
        toks, _ = tokenize('const wchar_t *p = L"abc";')
        wide = [t for t in toks if t.kind == "string"]
        self.assertTrue(wide[0].wide)


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.index = build_index(SAMPLE_C)

    def test_functions(self):
        self.assertEqual(self.index.function_order, ["helper", "main"])
        self.assertTrue(self.index.functions["helper"].is_static)
        self.assertFalse(self.index.functions["main"].is_static)

    def test_statement_kinds(self):
        kinds = {n.meta.get("stmt_kind") for n in self.index.nodes_of("Stmt", "main")}
        self.assertIn("decl", kinds)
        self.assertIn("expr", kinds)
        self.assertIn("if", kinds)
        self.assertIn("for", kinds)
        self.assertIn("return", kinds)

    def test_declaration_without_initialiser_is_a_decl(self):
        src = "int main(void){ SYSTEMTIME st; st.wYear = 1; return 0; }"
        idx = build_index(src)
        kinds = [n.meta.get("stmt_kind") for n in idx.nodes_of("Stmt", "main")]
        self.assertEqual(kinds[0], "decl")

    def test_for_parts(self):
        fors = self.index.by_kind["For"]
        parts = fors[0].meta["for_parts"]
        self.assertEqual(SAMPLE_C[parts["init"][0]:parts["init"][1]], "int i = 0")
        self.assertEqual(SAMPLE_C[parts["cond"][0]:parts["cond"][1]], "i < 3")
        self.assertEqual(SAMPLE_C[parts["inc"][0]:parts["inc"][1]], "i++")

    def test_if_else_ranges(self):
        ifs = self.index.by_kind["If"]
        self.assertIn("else", ifs[0].meta)

    def test_call_expr_skips_function_definitions(self):
        calls = {n.name for n in self.index.by_kind["CallExpr"]}
        self.assertIn("helper", calls)
        self.assertIn("printf", calls)

    def test_decl_shape_uses_declared_name(self):
        from operators.core.index import node_shape
        src = ("int main(void){ int x = 0; DWORD pid = 0; char *p = 0; "
               "unsigned int n; int *q; int a[4]; return 0; }")
        idx = build_index(src)
        shapes = {node_shape(n) for n in idx.by_kind["Decl"]}
        self.assertEqual(shapes, {"decl:x", "decl:pid", "decl:p", "decl:n",
                                 "decl:q", "decl:a"})

    def test_all_dataset_samples_index(self):
        for path in dataset_files():
            src = path.read_text(encoding="utf-8", errors="surrogateescape")
            idx = build_index(src)
            self.assertTrue(idx.function_order, path.name)
            self.assertIn("main", idx.function_order, path.name)


class AnchorTests(unittest.TestCase):
    def setUp(self):
        self.index = build_index(SAMPLE_C)

    def test_exact_resolution(self):
        node = self.index.nodes_of("StringLiteral", "main")[0]
        res = resolve(self.index, anchor_for(node))
        self.assertEqual(res.quality, "exact")
        self.assertEqual(res.node.start, node.start)

    def test_hash_resolution_after_insertion(self):
        node = self.index.nodes_of("StringLiteral", "main")[0]
        anchor = anchor_for(node)
        # Insert a *new* string literal before the target: the ordinal shifts,
        # the content hash does not.
        shifted_src = SAMPLE_C.replace(
            "int x = helper(41);",
            'int x = helper(41);\n    const char *pad = "pad";', 1)
        shifted = build_index(shifted_src)
        res = resolve(shifted, anchor)
        self.assertEqual(res.quality, "hash")
        self.assertEqual(shifted_src[res.node.start:res.node.end], '"hello world"')

    def test_ordinal_fallback_when_text_changes(self):
        node = self.index.nodes_of("StringLiteral", "main")[0]
        anchor = Anchor(node.func, node.kind, node.ordinal, "deadbeefdead")
        res = resolve(self.index, anchor)
        self.assertEqual(res.quality, "ordinal")

    def test_missing_node_is_dropped(self):
        anchor = Anchor("main", "For", 99, "deadbeefdead")
        self.assertFalse(resolve(self.index, anchor))


class EditTests(unittest.TestCase):
    def test_overlap_detection(self):
        self.assertIsNone(apply_text_edits("abcdef", [(0, 3, "x"), (2, 5, "y")]))
        self.assertEqual(apply_text_edits("abcdef", [(0, 3, "x"), (3, 6, "y")]), "xy")

    def test_insertions_at_same_offset_are_allowed(self):
        out = apply_text_edits("abc", [(1, 1, "X"), (1, 1, "Y")])
        self.assertEqual(sorted(out), sorted("abcXY"))

    def test_empty_genome_is_identity(self):
        program = Program(SAMPLE_C)
        registry = default_registry()
        out, log = Genome().render(program, registry, validate=False)
        self.assertEqual(out.source, SAMPLE_C)
        self.assertEqual(log, [])

    def test_empty_genome_is_identity_on_the_whole_corpus(self):
        registry = default_registry()
        for path in dataset_files():
            program = load_program(path)
            out, log = Genome().render(program, registry, validate=False)
            self.assertEqual(out.source, program.source, path.name)
            self.assertEqual(log, [], path.name)

    def test_edit_roundtrip(self):
        edit = Edit.current(default_registry(),
                            "str_encrypt", Anchor("main", "StringLiteral", 0, "abcd"),
                            key=7)
        self.assertEqual(Edit.from_dict(edit.to_dict()), edit)

    def test_op_version_is_required(self):
        with self.assertRaises(TypeError):
            Edit.make("str_encrypt", Anchor("main", "StringLiteral", 0, "abcd"))

    def test_from_dict_without_version_is_an_error(self):
        payload = {"op": "str_encrypt", "anchor": None, "params": {}}
        with self.assertRaises(ValueError):
            Edit.from_dict(payload)

    def test_canonical_order_is_by_tier(self):
        registry = default_registry()
        edits = [
            Edit.current(registry, "build_strip", None),
            Edit.current(registry, "str_encrypt", Anchor("main", "StringLiteral", 0, "a")),
            Edit.current(registry, "opaque_pred", Anchor("main", "Stmt", 0, "b")),
            Edit.current(registry, "outline_fn", Anchor("main", "Stmt", 1, "c")),
        ]
        ordered = [e.op for e in canonical_order(edits, registry)]
        self.assertEqual(ordered, ["str_encrypt", "opaque_pred", "outline_fn", "build_strip"])

    def test_canonical_order_is_total_for_reparameterisations(self):
        """Same anchor + same op + different params must not depend on insertion order."""
        registry = default_registry()
        anchor = Anchor("main", "StringLiteral", 0, "a")
        a = Edit.current(registry, "str_encrypt", anchor, key=0x11)
        b = Edit.current(registry, "str_encrypt", anchor, key=0x22)
        self.assertEqual([e.params for e in canonical_order([a, b], registry)],
                         [e.params for e in canonical_order([b, a], registry)])


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = default_registry()

    def test_pool_size(self):
        self.assertEqual(len(self.registry), 27)
        self.assertEqual(len(self.registry.list(level="source")), 23)
        self.assertEqual(len(self.registry.list(level="build")), 4)

    def test_negative_controls_present(self):
        ids = {o.id for o in self.registry.list()}
        for control in ("comment_inject", "whitespace_rand", "ident_rename"):
            self.assertIn(control, ids)

    def test_snapshot_is_json_safe(self):
        import json
        json.dumps(self.registry.snapshot())

    def test_candidates_are_stable(self):
        path = dataset_files()[0]
        program = load_program(path)
        a = [e.key for e in self.registry.candidates(program)]
        b = [e.key for e in self.registry.candidates(program)]
        self.assertEqual(a, b)
        self.assertTrue(a)

    def test_every_dataset_sample_has_candidates(self):
        for path in dataset_files():
            program = load_program(path)
            self.assertTrue(self.registry.candidates(program), path.name)


class GenomeTests(unittest.TestCase):
    def setUp(self):
        self.registry = default_registry()
        self.program = load_program(dataset_files()[0])

    def test_mutation_is_deterministic_for_a_seed(self):
        g1 = Genome().mutate(self.registry, self.program, random.Random(7))
        g2 = Genome().mutate(self.registry, self.program, random.Random(7))
        self.assertEqual(g1.to_dict(), g2.to_dict())

    def test_mutation_can_delete(self):
        cands = self.registry.candidates(self.program)
        genome = Genome(edits=tuple(cands[:5]))
        seen_delete = False
        for seed in range(200):
            child = genome.mutate(self.registry, self.program, random.Random(seed))
            if len(child.edits) < len(genome.edits):
                seen_delete = True
                break
        self.assertTrue(seen_delete)

    def test_crossover_splices(self):
        cands = self.registry.candidates(self.program)
        a = Genome(edits=tuple(cands[:4]))
        b = Genome(edits=tuple(cands[4:8]))
        child = a.crossover(b, random.Random(3))
        keys = {e.key for e in child.edits}
        self.assertTrue(keys <= {e.key for e in a.edits} | {e.key for e in b.edits})
        self.assertLessEqual(len(child.edits), 8)

    def test_genome_roundtrip(self):
        cands = self.registry.candidates(self.program)
        g = Genome(BuildConfig(("-s",)), tuple(cands[:3]))
        self.assertEqual(Genome.from_dict(g.to_dict()), g)

    def test_reparameterisation_replaces_instead_of_appending(self):
        """``with_edit`` must not turn one edit into two (audit finding)."""
        cands = [c for c in self.registry.candidates(self.program)
                 if c.op == "str_encrypt" and c.anchor is not None]
        self.assertTrue(cands, "str_encrypt needs at least one string in the sample")
        original = cands[0]
        genome = Genome().with_edit(original)
        first = original.params_dict.get("key", 0)
        changed = Genome().with_edit(
            Edit.make(original.op, original.anchor, version=original.op_version,
                      **{**original.params_dict, "key": (int(first) % 255) + 1}))
        # The reparameterised copy must replace, not coexist.
        self.assertEqual(len(genome.with_edit(
            Edit.make(original.op, original.anchor, version=original.op_version,
                      **{**original.params_dict, "key": (int(first) % 255) + 1})).edits), 1)
        self.assertEqual(len(changed.edits), 1)

    def test_same_anchor_different_params_renders_the_same_either_way(self):
        """Two reparameterisations of one site are one edit, and order-free."""
        cands = [c for c in self.registry.candidates(self.program)
                 if c.op == "str_encrypt" and c.anchor is not None]
        self.assertGreaterEqual(len(cands), 2)
        first, second = cands[0], cands[1]
        a = Edit.make(first.op, first.anchor, version=first.op_version, key=0x11)
        b = Edit.make(second.op, second.anchor, version=second.op_version, key=0x22)
        # Different anchors: a genuine two-edit genome, whose render must not
        # depend on the order the edits were inserted in.
        out_ab = Genome(edits=(a, b)).render(self.program, self.registry,
                                             validate=False)
        out_ba = Genome(edits=(b, a)).render(self.program, self.registry,
                                             validate=False)
        self.assertEqual(out_ab.program.source, out_ba.program.source)
        self.assertTrue(out_ab.complete and out_ba.complete)
        # Same anchor: normalising keeps exactly one edit (the later one).
        a2 = Edit.make(first.op, first.anchor, version=first.op_version, key=0x22)
        g = Genome().with_edit(a).with_edit(a2)
        self.assertEqual(len(g.edits), 1)
        self.assertEqual(g.edits[0].params, a2.params)

    def test_render_reports_dropped_edits(self):
        """A version-skewed genome must be visibly incomplete, not silently identity."""
        cands = [c for c in self.registry.candidates(self.program)
                 if c.anchor is not None]
        stale = Edit.make(cands[0].op, cands[0].anchor, version=999)
        result = Genome(edits=(stale,)).render(self.program, self.registry,
                                               validate=False)
        self.assertEqual(result.applied, 0)
        self.assertEqual(result.dropped, 1)
        self.assertFalse(result.complete)
        self.assertEqual(result.program.source, self.program.source)

    def test_render_checked_refuses_dropped_edits(self):
        from operators.core.genome import GenomeError
        cands = [c for c in self.registry.candidates(self.program)
                 if c.anchor is not None]
        stale = Edit.make(cands[0].op, cands[0].anchor, version=999)
        with self.assertRaises(GenomeError):
            Genome(edits=(stale,)).render_checked(self.program, self.registry,
                                                  validate=False)

    def test_problems_reports_version_skew_with_hint(self):
        cands = [c for c in self.registry.candidates(self.program)
                 if c.anchor is not None]
        stale = Edit.make(cands[0].op, cands[0].anchor, version=999)
        problems = Genome(edits=(stale,)).problems(self.registry)
        self.assertTrue(problems)
        self.assertIn("not in pool", problems[0])

    def test_ordinal_is_refused_after_population_change(self):
        """After a structural rewrite, an ordinal may point at a different node."""
        from operators.core.anchor import anchor_for
        for path in dataset_files():
            program = load_program(path)
            for loop in [c for c in self.registry.candidates(program)
                         if c.op == "loop_form"]:
                node = program.index.node("For", loop.anchor.func,
                                          loop.anchor.ordinal)
                if node is None:
                    continue
                follow = Edit.current(self.registry, "opaque_pred",
                                      anchor_for(node))
                result = render(program, [loop, follow], self.registry,
                                validate=False)
                row = result.log[1]
                if row["status"] == "ok":
                    self.assertNotEqual(row["quality"], "ordinal", path.name)
                else:
                    self.assertIn(row["status"],
                                  ("anchor_shifted", "unresolved"), path.name)


if __name__ == "__main__":
    unittest.main()
