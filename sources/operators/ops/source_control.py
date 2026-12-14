"""T2 -- control-flow operators.

They change the shape of the CFG while preserving the executed path.  Every
one of them is built on a ``static volatile`` read so that ``-O2`` cannot fold
the transformation away: an edit that is provably a no-op after optimisation is
not a transformation.
"""

from __future__ import annotations

import re

from ..core.lexer import PUNCT, tokenize
from ..core.program import Program
from ..core.registry import Operator, OperatorRegistry
from . import util
from .helpers import helper_edits

TARGETS_CFG = ("cfg", "byte_histogram", "size")
TARGETS_EXPR = ("byte_histogram", "byte_entropy")


# ---------------------------------------------------------------------------
# const_split
# ---------------------------------------------------------------------------

def _const_accepts(program: Program, node) -> bool:
    if node.func is None:
        return False
    raw = node.meta.get("raw", "")
    if node.value is None or not (0 < node.value <= 0x7FFFFF):
        return False
    if re.search(r"[uUlL]", raw):
        return False
    if util.in_switch_case(program, node):
        return False
    if util.inside_brackets(program, node):
        return False
    # ``sizeof(...)`` operand and case labels already excluded above.
    return True


def _const_split_apply(program: Program, node, params: dict):
    value = node.value
    return [(node.start, node.end, f"({value} + (int)c1_vz)")] + \
        helper_edits(program, ("volatile",))


# ---------------------------------------------------------------------------
# expr_rewrite
# ---------------------------------------------------------------------------

_INVERT = {
    "==": "!({l} != {r})",
    "!=": "!({l} == {r})",
    "<": "!({l} >= {r})",
    ">": "!({l} <= {r})",
    "<=": "!({l} > {r})",
    ">=": "!({l} < {r})",
    "&&": "!(!({l}) || !({r}))",
    "||": "!(!({l}) && !({r}))",
}


def _condition_range(program: Program, node):
    if node.kind == "For":
        return node.meta.get("for_parts", {}).get("cond")
    return node.meta.get("cond")


def _split_top_operator(cond: str):
    toks, _ = tokenize(cond)
    depth = 0
    positions: dict[str, list[tuple[int, int, int]]] = {}
    for i, t in enumerate(toks[:-1]):
        if t.kind == PUNCT:
            if t.text in "([{":
                depth += 1
            elif t.text in ")]}":
                depth -= 1
            elif depth == 0 and t.text in _INVERT:
                positions.setdefault(t.text, []).append((i, t.start, t.end))
    for op in ("||", "&&", "==", "!=", "<=", ">=", "<", ">"):
        if positions.get(op):
            return op, positions[op][0]
    return None, None


def _expr_accepts(program: Program, node) -> bool:
    rng = _condition_range(program, node)
    if rng is None:
        return False
    cond = program.text(*rng)
    if not cond.strip():
        return False
    op, _ = _split_top_operator(cond)
    return op is not None


def _expr_rewrite_apply(program: Program, node, params: dict):
    rng = _condition_range(program, node)
    if rng is None:
        return None
    start, end = rng
    cond = program.text(start, end)
    op, pos = _split_top_operator(cond)
    if op is None or pos is None:
        return None
    _, op_start, op_end = pos
    left = cond[:op_start].strip()
    right = cond[op_end:].strip()
    if not left or not right:
        return None
    inverted = _INVERT[op].format(l=left, r=right)
    repl = f"(({inverted}) != (int)c1_vz)"
    return [(start, end, repl)] + helper_edits(program, ("volatile",))


# ---------------------------------------------------------------------------
# opaque_pred / dead_branch
# ---------------------------------------------------------------------------

_WRAPPABLE = {"expr", "if", "for", "while", "do", "switch"}


def _stmt_accepts(program: Program, node) -> bool:
    return (node.meta.get("stmt_kind") in _WRAPPABLE
            and util.parent_is_block(program, node)
            and node.func is not None)


def _opaque_apply(program: Program, node, params: dict):
    body = program.text(node.start, node.end)
    repl = f"if (c1_opq()) {{\n{body}\n}}"
    return [(node.start, node.end, repl)] + helper_edits(program, ("volatile",))


def _dead_apply(program: Program, node, params: dict):
    body = program.text(node.start, node.end)
    repl = f"if (c1_opq_false()) {{ c1_dead(); }}\n{body}"
    return [(node.start, node.end, repl)] + helper_edits(program, ("volatile", "dead"))


# ---------------------------------------------------------------------------
# stmt_reorder
# ---------------------------------------------------------------------------

_DANGEROUS = re.compile(r"\b(return|break|continue|goto)\b")


def _reorder_accepts(program: Program, node) -> bool:
    if node.meta.get("stmt_kind") != "expr" or not util.parent_is_block(program, node):
        return False
    nxt = util.next_sibling(program, node)
    if nxt is None or nxt.meta.get("stmt_kind") != "expr":
        return False
    a = program.text(node.start, node.end)
    b = program.text(nxt.start, nxt.end)
    if _DANGEROUS.search(a) or _DANGEROUS.search(b):
        return False
    # Conservative: statements must not share any identifier.
    return not (util.used_identifiers(a) & util.used_identifiers(b))


def _reorder_apply(program: Program, node, params: dict):
    nxt = util.next_sibling(program, node)
    if nxt is None:
        return None
    a = program.text(node.start, node.end)
    b = program.text(nxt.start, nxt.end)
    between = program.text(node.end, nxt.start)
    return [(node.start, nxt.end, b + between + a)]


# ---------------------------------------------------------------------------
# loop_form
# ---------------------------------------------------------------------------

def _loop_accepts(program: Program, node) -> bool:
    parts = node.meta.get("for_parts") or {}
    if parts.get("cond") is None:
        return False
    then = node.meta.get("then")
    if then is None:
        return False
    body = program.text(*then)
    return not re.search(r"\bcontinue\b", body)


def _loop_form_apply(program: Program, node, params: dict):
    parts = node.meta["for_parts"]
    then = node.meta["then"]
    body = program.text(*then)

    def txt(key):
        rng = parts.get(key)
        return program.text(*rng).strip() if rng else ""

    init, cond, inc = txt("init"), txt("cond"), txt("inc")
    inner = body
    if inc:
        inner = f"{body}\n{inc};"
    # A plain ``for -> while`` lowering is canonicalised by ``-O2`` back to the
    # identical CFG (measured: yield 0/13, Δsize 0).  The opaque guard is what
    # makes the lowering observable: it adds one real, never-taken edge per
    # iteration and cannot be folded because ``c1_opq_false()`` reads volatile.
    guard = "if (c1_opq_false()) break;"
    if init:
        repl = f"{{ {init}; while ({cond}) {{ {guard} {inner} }} }}"
    else:
        repl = f"while ({cond}) {{ {guard} {inner} }}"
    return ([(node.start, node.end, repl)]
            + helper_edits(program, ("volatile",)))


# ---------------------------------------------------------------------------
# branch_invert
# ---------------------------------------------------------------------------

def _branch_accepts(program: Program, node) -> bool:
    cond = node.meta.get("cond")
    then = node.meta.get("then")
    return cond is not None and then is not None


def _branch_invert_apply(program: Program, node, params: dict):
    cond = program.text(*node.meta["cond"]).strip()
    then_text = program.text(*node.meta["then"])
    if "else" in node.meta:
        else_text = program.text(*node.meta["else"])
        repl = (f"if (!({cond})) {{\n{else_text}\n}} else {{\n{then_text}\n}}")
        return [(node.start, node.end, repl)]
    repl = (f"if (!({cond})) {{ c1_dead(); }} else {{\n{then_text}\n}}")
    return [(node.start, node.end, repl)] + helper_edits(program, ("dead",))


# ---------------------------------------------------------------------------
# call_via_pointer
# ---------------------------------------------------------------------------

def _call_accepts(program: Program, node) -> bool:
    if node.func is None:
        return False
    name = node.name
    if name not in program.index.functions or name == "main":
        return False
    return util.neighbour_text(program, node, -1) not in (".", "->")


def _call_via_pointer_apply(program: Program, node, params: dict):
    start, end = node.meta["callee"]
    repl = f"((__typeof__(&{node.name}))c1_fpid((void *)&{node.name}))"
    return [(start, end, repl)] + helper_edits(program, ("fpid",))


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register(registry: OperatorRegistry) -> None:
    registry.register(Operator(
        id="const_split", version=1, level="source", tier="control",
        description="Rewrite an integer literal as (literal + opaque-zero).",
        targets=TARGETS_EXPR, anchor_kinds=("IntegerLiteral",),
        preconditions=("value is positive and below 2^23", "no integer suffix",
                       "not a case label or array size"),
        params_schema={},
        needs_helpers=("volatile",),
        apply_fn=_const_split_apply, accepts_fn=_const_accepts,
    ))
    registry.register(Operator(
        id="expr_rewrite", version=1, level="source", tier="control",
        description="Invert the top-level operator of an if/while/for condition.",
        targets=TARGETS_EXPR, anchor_kinds=("If", "While", "For"),
        preconditions=("condition has a top-level comparison or logical operator",),
        params_schema={},
        needs_helpers=("volatile",),
        apply_fn=_expr_rewrite_apply, accepts_fn=_expr_accepts,
    ))
    registry.register(Operator(
        id="opaque_pred", version=1, level="source", tier="control",
        description="Guard a statement with an opaque predicate that is always true.",
        targets=TARGETS_CFG, anchor_kinds=("Stmt",),
        preconditions=("statement is not a declaration, return or jump",),
        params_schema={},
        needs_helpers=("volatile",),
        apply_fn=_opaque_apply, accepts_fn=_stmt_accepts,
    ))
    registry.register(Operator(
        id="dead_branch", version=1, level="source", tier="control",
        description="Insert a never-taken branch before a statement.",
        targets=TARGETS_CFG, anchor_kinds=("Stmt",),
        preconditions=("statement is not a declaration, return or jump",),
        params_schema={},
        needs_helpers=("volatile", "dead"),
        apply_fn=_dead_apply, accepts_fn=_stmt_accepts,
    ))
    registry.register(Operator(
        id="stmt_reorder", version=1, level="source", tier="control",
        description="Swap two adjacent independent expression statements.",
        targets=("cfg", "byte_histogram"), anchor_kinds=("Stmt",),
        preconditions=("both statements are expressions with disjoint identifiers",),
        params_schema={},
        apply_fn=_reorder_apply, accepts_fn=_reorder_accepts,
    ))
    registry.register(Operator(
        id="loop_form", version=2, level="source", tier="control",
        description="Lower a for loop to a while loop with an opaque iteration guard.",
        targets=TARGETS_CFG, anchor_kinds=("For",),
        preconditions=("loop has a condition", "body contains no continue"),
        params_schema={},
        needs_helpers=("volatile",),
        apply_fn=_loop_form_apply, accepts_fn=_loop_accepts,
    ))
    registry.register(Operator(
        id="branch_invert", version=1, level="source", tier="control",
        description="Invert an if/else by negating the condition and swapping arms.",
        targets=TARGETS_CFG, anchor_kinds=("If",),
        preconditions=("if statement has a condition and a then-branch",),
        params_schema={},
        needs_helpers=("dead",),
        apply_fn=_branch_invert_apply, accepts_fn=_branch_accepts,
    ))
    registry.register(Operator(
        id="call_via_pointer", version=1, level="source", tier="control",
        description="Call a user-defined function through a noinline identity pointer.",
        targets=("cfg", "byte_histogram"), anchor_kinds=("CallExpr",),
        preconditions=("callee is defined in the same translation unit",),
        params_schema={},
        needs_helpers=("fpid",),
        apply_fn=_call_via_pointer_apply, accepts_fn=_call_accepts,
    ))
