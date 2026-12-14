"""Negative controls.

These three operators are *required* to produce byte-identical binaries on all
35 samples.  They exist to prove that the measurement apparatus attributes
effects to semantics and not to textual noise:

* ``comment_inject``  -- adds comments, which the preprocessor deletes;
* ``whitespace_rand`` -- adds blank lines, which the lexer deletes;
* ``ident_rename``    -- renames a local, which never reaches the symbol table
  because the canonical build does not emit debug information.

If any of them changes a single byte of output, the whole matrix is suspect.
"""

from __future__ import annotations

import re

from ..core.program import Program
from ..core.registry import Operator, OperatorRegistry
from . import util


# ---------------------------------------------------------------------------
# comment_inject
# ---------------------------------------------------------------------------

def _any_function(program: Program, node) -> bool:
    return node.func is not None


def _comment_apply(program: Program, node, params: dict):
    end = len(program.source)
    return [(end, end, "\n/* c1 negative control: comments only */\n")]


# ---------------------------------------------------------------------------
# whitespace_rand
# ---------------------------------------------------------------------------

def _whitespace_apply(program: Program, node, params: dict):
    end = len(program.source)
    return [(end, end, "\n\n\n")]


# ---------------------------------------------------------------------------
# ident_rename
# ---------------------------------------------------------------------------

_NAME_RE = re.compile(r"^\s*(?:static\s+)?(?:const\s+)?[A-Za-z_][\w\s]*?\s+([A-Za-z_]\w*)\s*(?:=[^;]*)?;\s*$", re.S)


def _rename_accepts(program: Program, node) -> bool:
    if node.func is None:
        return False
    text = program.text(node.start, node.end)
    m = _NAME_RE.match(text)
    if not m:
        return False
    name = m.group(1)
    if util.is_protected(name) or name in ("main",):
        return False
    if not re.match(r"^[a-z_][A-Za-z0-9_]*$", name):
        return False
    # The name must not be a struct field used anywhere in the file.
    if re.search(rf"(\.|->)\s*{re.escape(name)}\b", program.source):
        return False
    # And it must be declared exactly once in this function.
    count = sum(1 for d in program.index.nodes_of("Decl", node.func)
                if name in util.declared_names(program.text(d.start, d.end)))
    return count == 1


def _rename_apply(program: Program, node, params: dict):
    text = program.text(node.start, node.end)
    m = _NAME_RE.match(text)
    if not m:
        return None
    name = m.group(1)
    f = program.index.functions[node.func]
    new = f"{name}_c1"
    edits = []
    toks = program.index.tokens
    for i, tok in enumerate(toks):
        if tok.kind != "ident" or tok.text != name:
            continue
        if not (f.start <= tok.start < f.end):
            continue
        if i > 0 and toks[i - 1].kind == "punct" and toks[i - 1].text in (".", "->"):
            continue
        edits.append((tok.start, tok.end, new))
    return edits or None


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register(registry: OperatorRegistry) -> None:
    registry.register(Operator(
        id="comment_inject", version=1, level="source", tier="metadata",
        description="NEGATIVE CONTROL: append comments only.",
        targets=("none",), anchor_kinds=("Function",),
        preconditions=("always applicable",),
        params_schema={},
        apply_fn=_comment_apply, accepts_fn=_any_function,
    ))
    registry.register(Operator(
        id="whitespace_rand", version=1, level="source", tier="metadata",
        description="NEGATIVE CONTROL: append whitespace only.",
        targets=("none",), anchor_kinds=("Function",),
        preconditions=("always applicable",),
        params_schema={},
        apply_fn=_whitespace_apply, accepts_fn=_any_function,
    ))
    registry.register(Operator(
        id="ident_rename", version=1, level="source", tier="metadata",
        description="NEGATIVE CONTROL: rename one local variable.",
        targets=("none",), anchor_kinds=("Decl",),
        preconditions=("declaration has a single identifier",),
        params_schema={},
        apply_fn=_rename_apply, accepts_fn=_rename_accepts,
    ))
