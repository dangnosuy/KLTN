"""Shared predicates and text utilities for the operator implementations."""

from __future__ import annotations

import re

from ..core.index import C_KEYWORDS, TYPE_WORDS, Index, Node
from ..core.program import Program
from ..paths import PROTECTED_LITERALS


# ---------------------------------------------------------------------------
# C literal handling
# ---------------------------------------------------------------------------

_SIMPLE_ESCAPES = {
    "n": 0x0A, "t": 0x09, "r": 0x0D, "0": 0x00, "\\": 0x5C, "'": 0x27,
    '"': 0x22, "a": 0x07, "b": 0x08, "f": 0x0C, "v": 0x0B, "?": 0x3F,
}


def c_unescape(body: str) -> bytes | None:
    """Decode the *inside* of a C string literal.  ``None`` if not simple."""
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch != "\\":
            code = ord(ch)
            if code > 0x7E:
                return None
            out.append(code)
            i += 1
            continue
        i += 1
        if i >= n:
            return None
        esc = body[i]
        if esc in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[esc])
            i += 1
        elif esc == "x":
            j = i + 1
            while j < n and body[j] in "0123456789abcdefABCDEF":
                j += 1
            if j == i + 1:
                return None
            out.append(int(body[i + 1:j], 16) & 0xFF)
            i = j
        elif esc in "01234567":
            j = i
            while j < n and j < i + 3 and body[j] in "01234567":
                j += 1
            out.append(int(body[i:j], 8) & 0xFF)
            i = j
        else:
            return None
    return bytes(out)


def c_escape_bytes(data: bytes) -> str:
    out = []
    for b in data:
        if b == 0x22:
            out.append('\\"')
        elif b == 0x5C:
            out.append("\\\\")
        elif 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def is_protected(text: str) -> bool:
    return any(p in text for p in PROTECTED_LITERALS)


def xor_stream(data: bytes, key: int) -> bytes:
    return bytes(b ^ ((key + i * 7) & 0xFF) for i, b in enumerate(data))


def byte_array_c(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


# ---------------------------------------------------------------------------
# structural predicates
# ---------------------------------------------------------------------------

def token_index(program: Program, offset: int) -> int | None:
    return program.index.token_by_start.get(offset)


#: Words that can start a declaration.
_TYPE_STARTERS = {
    "int", "unsigned", "signed", "long", "short", "char", "float", "double",
    "void", "const", "static", "volatile", "struct", "union", "enum",
    "typedef", "register", "extern", "bool", "size_t", "wchar_t",
}


def looks_like_declaration(program: Program, node: Node) -> bool:
    """True when a *statement* begins like a declaration.

    ``Stmt.meta["stmt_kind"]`` already separates declarations from
    expressions, but it leaks on declarations led by ``__attribute__((...))``
    (``__attribute__((aligned(16))) CONTEXT ctx;`` is classified ``expr``).
    This is the second line of defence: two adjacent identifiers, or a type
    keyword first, cannot start an expression statement.
    """
    idx = token_index(program, node.start)
    if idx is None:
        return False
    toks = program.index.tokens
    first = toks[idx]
    if first.kind == "ident" and first.text in _TYPE_STARTERS:
        return True
    if first.kind != "ident":
        return False
    nxt = idx + 1
    if nxt >= len(toks) or toks[nxt].start >= node.end:
        return False
    second = toks[nxt]
    return second.kind == "ident" or (second.kind == "punct" and second.text == "*")


def neighbour_text(program: Program, node: Node, delta: int) -> str | None:
    idx = token_index(program, node.start)
    if idx is None:
        return None
    j = idx + delta
    toks = program.index.tokens
    if 0 <= j < len(toks):
        return toks[j].text
    return None


def neighbour_token(program: Program, node: Node, delta: int):
    idx = token_index(program, node.start)
    if idx is None:
        return None
    j = idx + delta
    toks = program.index.tokens
    if 0 <= j < len(toks):
        return toks[j]
    return None


def enclosing_statement(program: Program, node: Node) -> Node | None:
    """Smallest statement node of the same function that contains ``node``."""
    best: Node | None = None
    for stmt in program.index.nodes_of("Stmt", node.func):
        if stmt.start <= node.start and node.end <= stmt.end:
            if best is None or (stmt.end - stmt.start) < (best.end - best.start):
                best = stmt
    return best


def in_array_initializer(program: Program, node: Node) -> bool:
    stmt = enclosing_statement(program, node)
    if stmt is None:
        return False
    text = program.text(stmt.start, node.start)
    return bool(re.search(r"\[[^\]]*\]\s*(=\s*)?$", text)) or bool(
        re.search(r"\[[^\]]*\]\s*=\s*\{[^}]*$", text)
    )


def in_switch_case(program: Program, node: Node) -> bool:
    stmt = enclosing_statement(program, node)
    if stmt is None:
        return False
    return bool(re.match(r"\s*(case\b|default\s*:)", program.text(stmt.start, stmt.end)))


def declared_names(decl_text: str) -> set[str]:
    """Identifiers introduced by a declaration statement."""
    text = decl_text.split("=", 1)[0]
    text = text.rstrip(";")
    names: set[str] = set()
    depth = 0
    chunk: list[str] = []
    chunks: list[list[str]] = [[]]
    for tok in re.findall(r"[A-Za-z_]\w*|[(),\[\]{}*&]", text):
        if tok in "([{":
            depth += 1
        elif tok in ")]}":
            depth -= 1
        elif tok == "," and depth == 0:
            chunks.append([])
            continue
        if depth == 0:
            chunks[-1].append(tok)
    for chunk in chunks:
        idents = [t for t in chunk if re.match(r"^[A-Za-z_]\w*$", t)]
        idents = [t for t in idents if t not in C_KEYWORDS and t not in TYPE_WORDS]
        if idents:
            names.add(idents[-1])
    return names


def local_names(program: Program, func: str) -> set[str]:
    names: set[str] = set()
    for decl in program.index.nodes_of("Decl", func):
        names |= declared_names(program.text(decl.start, decl.end))
    # Function parameters are locals too.
    f = program.index.functions.get(func)
    if f:
        for chunk in split_params(f.params_text):
            ids = [t for t in re.findall(r"[A-Za-z_]\w*", chunk)
                   if t not in C_KEYWORDS and t not in TYPE_WORDS]
            if ids:
                names.add(ids[-1])
    return names


def used_identifiers(text: str) -> set[str]:
    return {t for t in re.findall(r"[A-Za-z_]\w*", text)
            if t not in C_KEYWORDS and t not in TYPE_WORDS}


def split_params(params_text: str) -> list[str]:
    """Split a C parameter list on depth-0 commas."""
    if not params_text.strip() or params_text.strip() == "void":
        return []
    out: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in params_text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return out


def param_names(params_text: str) -> list[str] | None:
    """Extract parameter identifiers in order; ``None`` if any is unnamed."""
    names: list[str] = []
    for chunk in split_params(params_text):
        if "..." in chunk:
            return None
        ids = [t for t in re.findall(r"[A-Za-z_]\w*", chunk)
               if t not in C_KEYWORDS and t not in TYPE_WORDS]
        if not ids:
            return None
        names.append(ids[-1])
    return names


def function_body_text(program: Program, func: str) -> str:
    f = program.index.functions[func]
    return program.text(f.lbrace, f.rbrace + 1)


def statement_is_file_scope_only(program: Program, node: Node) -> bool:
    """True when a statement references no locals of its function."""
    if node.func is None:
        return False
    text = program.text(node.start, node.end)
    if re.search(r"\b(return|break|continue|goto)\b", text):
        return False
    locals_ = local_names(program, node.func)
    used = used_identifiers(text)
    # A *declaration* introduces its own names; an expression does not.
    if node.meta.get("stmt_kind") == "decl":
        used -= declared_names(text)
    return not (used & locals_)


def parent_is_block(program: Program, node: Node) -> bool:
    parent = node.meta.get("parent")
    if parent is None:
        return False
    toks = program.index.tokens
    if not (0 <= parent < len(toks)):
        return False
    return toks[parent].kind == "punct" and toks[parent].text == "{"


def next_sibling(program: Program, node: Node) -> Node | None:
    stmts = program.index.nodes_of("Stmt", node.func)
    parent = node.meta.get("parent")
    idx = node.meta.get("index")
    if parent is None or idx is None:
        return None
    for s in stmts:
        if s.meta.get("parent") == parent and s.meta.get("index") == idx + 1:
            return s
    return None


def identifier_occurrences(text: str) -> list[tuple[str, int]]:
    return [(m.group(0), m.start()) for m in re.finditer(r"[A-Za-z_]\w*", text)]


def inside_brackets(program: Program, node: Node) -> bool:
    """True when ``node`` sits inside an unmatched ``[ ... ]`` (array size/index)."""
    idx = token_index(program, node.start)
    if idx is None:
        return False
    toks = program.index.tokens
    depth = 0
    j = idx - 1
    while j >= 0:
        t = toks[j]
        if t.kind == "punct":
            if t.text == "]":
                depth += 1
            elif t.text == "[":
                if depth == 0:
                    return True
                depth -= 1
            elif t.text in (";", "{", "}") and depth == 0:
                return False
        j -= 1
    return False


def function_name_token(program: Program, func: str):
    """Locate the ``IDENT`` token that carries a function's name."""
    f = program.index.functions[func]
    best = None
    for tok in program.index.tokens:
        if tok.kind == "ident" and tok.text == func and tok.end <= f.params_start:
            best = tok
    return best

