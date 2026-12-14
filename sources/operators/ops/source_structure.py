"""T4 -- structural operators.

They move code between functions and add or remove call frames.  All of them
preserve the executed statement sequence; what changes is the call graph and
the amount of code in each function.
"""

from __future__ import annotations

import re

from ..core.program import Program
from ..core.registry import Operator, OperatorRegistry
from . import util
from .helpers import helper_edits

TARGETS_STRUCT = ("size", "cfg", "byte_histogram")


# ---------------------------------------------------------------------------
# outline_stmt
# ---------------------------------------------------------------------------

def _outline_accepts(program: Program, node) -> bool:
    if node.meta.get("stmt_kind") != "expr":
        return False
    if not util.parent_is_block(program, node):
        return False
    text = program.text(node.start, node.end)
    # A *declaration* (including one led by ``__attribute__((...))``, which the
    # statement classifier reports as ``expr``) cannot be moved out: the
    # declared name would disappear from the original function.
    if text.lstrip().startswith("__attribute__") or util.looks_like_declaration(program, node):
        return False
    return util.statement_is_file_scope_only(program, node)


def _outline_apply(program: Program, node, params: dict):
    f = program.index.functions.get(node.func)
    if f is None:
        return None
    name = f"c1_out_{node.func}_{node.ordinal}"
    body = program.text(node.start, node.end)
    # ``noinline`` is not cosmetic: a static function with a single call site is
    # inlined back by ``-O2`` and the binary becomes byte-identical to the
    # original (measured: yield 0/33 before this attribute was added).
    code = f"static __attribute__((noinline)) void {name}(void)\n{{\n    {body}\n}}\n\n"
    return [(f.start, f.start, code), (node.start, node.end, f"{name}();")]


# ---------------------------------------------------------------------------
# split_main
# ---------------------------------------------------------------------------

def _main_only(program: Program, node) -> bool:
    return node.name == "main"


def _split_main_apply(program: Program, node, params: dict):
    f = program.index.functions.get("main")
    if f is None:
        return None
    code = (
        "static volatile unsigned int c1_pv = 0u;\n"
        "static __attribute__((noinline)) void c1_main_prelude(void)\n"
        "{\n"
        "    c1_pv = c1_pv + 1u;\n"
        "}\n\n"
    )
    call = "\n    c1_main_prelude();"
    return [(f.start, f.start, code), (f.lbrace + 1, f.lbrace + 1, call)]


# ---------------------------------------------------------------------------
# wrap_function / fn_dispatch
# ---------------------------------------------------------------------------

def _wrap_accepts(program: Program, node) -> bool:
    if node.func is None or not node.meta.get("is_static"):
        return False
    if node.func == "main":
        return False
    return util.param_names(node.meta.get("params_text", "")) is not None


def _is_void(return_text: str) -> bool:
    return bool(re.search(r"\bvoid\s*$", return_text.strip()))


def _wrap_apply(program: Program, node, params: dict):
    f = program.index.functions[node.func]
    name_tok = util.function_name_token(program, node.func)
    if name_tok is None:
        return None
    names = util.param_names(f.params_text)
    if names is None:
        return None
    impl = f"{node.func}__impl"
    args = ", ".join(names)
    ret = f.return_text.strip()
    void = _is_void(ret)
    params_text = f.params_text.strip() or "void"
    call = f"{impl}({args})"
    if void:
        body = f"    {call};\n"
    else:
        body = f"    return {call};\n"
    # Both frames must survive ``-O2``: if either the trampoline or the renamed
    # body is inlined, the call graph collapses back to the original and the
    # binary is byte-identical (measured: yield 8/16 without these).
    proto = f"{ret} __attribute__((noinline)) {impl}({params_text});\n"
    code = (f"{proto}{ret} __attribute__((noinline)) {node.func}({params_text})\n"
            f"{{\n{body}}}\n\n")
    return [(f.start, f.start, code), (name_tok.start, name_tok.end, impl)]


def _dispatch_apply(program: Program, node, params: dict):
    f = program.index.functions[node.func]
    name_tok = util.function_name_token(program, node.func)
    if name_tok is None:
        return None
    names = util.param_names(f.params_text)
    if names is None:
        return None
    impl = f"{node.func}__impl"
    args = ", ".join(names)
    ret = f.return_text.strip()
    void = _is_void(ret)
    params_text = f.params_text.strip() or "void"
    call = f"{impl}({args})"
    if void:
        body = (f"    if (c1_opq()) {{ {call}; return; }}\n"
                f"    {call};\n")
    else:
        body = (f"    if (c1_opq()) {{ return {call}; }}\n"
                f"    return {call};\n")
    proto = f"{ret} __attribute__((noinline)) {impl}({params_text});\n"
    code = (f"{proto}{ret} __attribute__((noinline)) {node.func}({params_text})\n"
            f"{{\n{body}}}\n\n")
    return ([(f.start, f.start, code), (name_tok.start, name_tok.end, impl)]
            + helper_edits(program, ("volatile",)))


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register(registry: OperatorRegistry) -> None:
    registry.register(Operator(
        id="outline_fn", version=1, level="source", tier="structure",
        description="Extract a file-scope-only statement into a new static function.",
        targets=TARGETS_STRUCT, anchor_kinds=("Stmt",),
        preconditions=("statement references no local variables",),
        params_schema={},
        apply_fn=_outline_apply, accepts_fn=_outline_accepts,
    ))
    registry.register(Operator(
        id="split_main", version=1, level="source", tier="structure",
        description="Insert a noinline prelude call at the top of main.",
        targets=TARGETS_STRUCT, anchor_kinds=("Function",),
        preconditions=("translation unit defines main",),
        params_schema={},
        apply_fn=_split_main_apply, accepts_fn=_main_only,
    ))
    registry.register(Operator(
        id="wrap_function", version=1, level="source", tier="structure",
        description="Rename a static function to _impl and add a trampoline.",
        targets=TARGETS_STRUCT, anchor_kinds=("Function",),
        preconditions=("function is static and not main", "parameters are named"),
        params_schema={},
        apply_fn=_wrap_apply, accepts_fn=_wrap_accepts,
    ))
    registry.register(Operator(
        id="fn_merge", version=1, level="source", tier="structure",
        description="Add an opaque two-way dispatcher in front of a static function.",
        targets=TARGETS_STRUCT, anchor_kinds=("Function",),
        preconditions=("function is static and not main", "parameters are named"),
        params_schema={},
        needs_helpers=("volatile",),
        apply_fn=_dispatch_apply, accepts_fn=_wrap_accepts,
    ))
