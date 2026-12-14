"""Structural index built from the token stream.

The index answers one question: *where can an operator legally edit?*

It exposes a flat, addressable set of **nodes**.  A node is identified by
``(function, kind, ordinal)`` plus a content hash, which is exactly the
``Anchor`` used by the genome.  Nothing here is a real C parser -- it is a
bracket-matching scanner that understands just enough of the grammar
(blocks, statements, function definitions) for the operator set.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .lexer import CHARLIT, EOF, IDENT, NUMBER, PUNCT, STRING, Span, Token, tokenize

C_KEYWORDS = {
    "auto", "break", "case", "char", "const", "continue", "default", "do",
    "double", "else", "enum", "extern", "float", "for", "goto", "if",
    "inline", "int", "long", "register", "restrict", "return", "short",
    "signed", "sizeof", "static", "struct", "switch", "typedef", "union",
    "unsigned", "void", "volatile", "while", "_Bool", "_Complex",
    "_Imaginary", "_Alignas", "_Alignof", "_Atomic", "_Generic",
    "_Noreturn", "_Static_assert", "_Thread_local", "__attribute__",
    "__declspec", "__asm__", "asm", "__typeof__", "typeof", "__inline",
    "__restrict", "__extension__", "__volatile__", "defined",
}

TYPE_WORDS = {
    "void", "char", "short", "int", "long", "float", "double", "signed",
    "unsigned", "const", "volatile", "struct", "union", "enum", "static",
    "extern", "register", "inline", "_Bool",
}

STATEMENT_KEYWORDS = {
    "if": "If", "for": "For", "while": "While", "do": "Do", "switch": "Switch",
    "return": "Return", "break": "Break", "continue": "Continue", "goto": "Goto",
}

_OPEN = {"(": ")", "[": "]", "{": "}"}
_CLOSE = {")": "(", "]": "[", "}": "{"}


def text_hash(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "surrogateescape")).hexdigest()[:12]


def node_shape(node: "Node") -> str:
    """A *structural* signature of a node, independent of its full text.

    ``Node.hash`` covers the node's whole text, so it changes whenever an
    earlier edit rewrites anything inside the node -- even though it is still
    the same statement.  That is what forces anchor resolution onto the
    ``ordinal`` fallback, and the ordinal is only meaningful if the node is
    still the *same* node.

    ``node_shape`` answers the weaker question "is this still the same kind of
    statement / the same called function / the same declared variable?".  It is
    deliberately text-independent, so an operator may rewrite the body of a
    statement without invalidating its shape, while an ordinal that slid onto a
    different statement is rejected.
    """
    meta = node.meta
    if node.kind == "CallExpr":
        return f"call:{node.name}"
    if node.kind == "Function":
        return f"fn:{node.name}"
    if node.kind == "StringLiteral":
        return "str"
    if node.kind == "IntegerLiteral":
        return "int"
    if node.kind == "Block":
        return "block"
    decl_name = meta.get("decl_name")
    if decl_name:
        return f"decl:{decl_name}"
    return f"{node.kind}:{meta.get('lead', '')}"


@dataclass
class Node:
    kind: str
    start: int
    end: int
    func: str | None
    ordinal: int
    hash: str
    name: str = ""
    value: int | None = None
    meta: dict = field(default_factory=dict)

    @property
    def key(self) -> tuple[str | None, str, int]:
        return (self.func, self.kind, self.ordinal)


@dataclass
class FunctionInfo:
    name: str
    start: int            # first token of the declaration (incl. ``static``)
    end: int              # one past the closing brace
    lbrace: int           # byte offset of ``{``
    rbrace: int           # byte offset of ``}``
    params_start: int     # byte offset just after ``(``
    params_end: int       # byte offset of ``)``
    is_static: bool
    return_text: str
    params_text: str


class Index:
    """Immutable structural view of one C source file."""

    def __init__(self, source: str):
        self.source = source
        self.tokens, self.spans = tokenize(source)
        self.match = _match_brackets(self.tokens)
        self.token_by_start = {t.start: i for i, t in enumerate(self.tokens)}
        self.functions: dict[str, FunctionInfo] = {}
        self.function_order: list[str] = []
        self.nodes: dict[tuple[str | None, str], list[Node]] = {}
        self.by_kind: dict[str, list[Node]] = {}
        self._build()

    # ------------------------------------------------------------------ helpers
    def text(self, start: int, end: int) -> str:
        return self.source[start:end]

    def node(self, kind: str, func: str | None, ordinal: int) -> Node | None:
        bucket = self.nodes.get((func, kind))
        if bucket and 0 <= ordinal < len(bucket):
            return bucket[ordinal]
        return None

    def nodes_of(self, kind: str, func: str | None = None) -> list[Node]:
        if func is None:
            return list(self.by_kind.get(kind, []))
        return list(self.nodes.get((func, kind), []))

    def find_by_hash(self, kind: str, func: str | None, h: str) -> Node | None:
        for n in self.nodes_of(kind, func):
            if n.hash == h:
                return n
        return None

    def statements(self, func: str) -> list[Node]:
        return self.nodes_of("Stmt", func)

    def siblings(self, node: Node) -> list[Node]:
        parent = node.meta.get("parent")
        if parent is None:
            return []
        return [n for n in self.nodes_of("Stmt", node.func) if n.meta.get("parent") == parent]

    # ------------------------------------------------------------------- build
    def _build(self) -> None:
        self._find_functions()
        for fname in self.function_order:
            f = self.functions[fname]
            self._push(Node(
                kind="Function", start=f.start, end=f.end, func=fname, ordinal=-1,
                hash=text_hash(self.source[f.start:f.end]), name=fname,
                meta={"is_static": f.is_static, "return_text": f.return_text,
                      "params_text": f.params_text,
                      "params_start": f.params_start, "params_end": f.params_end,
                      "lbrace": f.lbrace, "rbrace": f.rbrace},
            ))
            self._parse_body(f)
        self._collect_literals()
        self._collect_calls()

    # -- functions -----------------------------------------------------------
    def _find_functions(self) -> None:
        toks = self.tokens
        depth = 0
        for i, t in enumerate(toks):
            if t.kind != PUNCT:
                continue
            if t.text == "{":
                if depth == 0 and i > 0 and toks[i - 1].text == ")":
                    close_paren = i - 1
                    open_paren = self.match.get(close_paren)
                    if open_paren is not None and open_paren > 0 and toks[open_paren - 1].kind == IDENT:
                        name_tok = toks[open_paren - 1]
                        if name_tok.text not in C_KEYWORDS:
                            rbrace_idx = self.match.get(i)
                            if rbrace_idx is not None:
                                self._add_function(name_tok, open_paren, close_paren, i, rbrace_idx)
                depth += 1
            elif t.text == "}":
                depth = max(0, depth - 1)

    def _add_function(self, name_tok: Token, open_paren: int, close_paren: int,
                      lbrace_idx: int, rbrace_idx: int) -> None:
        toks = self.tokens
        # Walk back to the start of the declaration: previous ``;``/``}`` at depth 0.
        j = open_paren - 2
        depth = 0
        while j >= 0:
            t = toks[j]
            if t.kind == PUNCT:
                if t.text in _CLOSE:
                    if t.text == "}" and depth == 0:
                        break
                    depth += 1
                elif t.text in _OPEN:
                    depth = max(0, depth - 1)
                elif t.text == ";" and depth == 0:
                    break
            j -= 1
        start_idx = j + 1
        while start_idx < open_paren - 1 and toks[start_idx].kind == PUNCT and toks[start_idx].text in ("*", "&"):
            start_idx += 1
        decl_tokens = [toks[k].text for k in range(start_idx, open_paren - 1)]
        is_static = "static" in decl_tokens
        return_text = self.source[toks[start_idx].start:name_tok.start].strip()
        params_text = self.source[toks[open_paren].end:toks[close_paren].start]
        name = name_tok.text
        if name in self.functions:
            # Overload impossible in C; keep the first definition, suffix later ones.
            k = 2
            while f"{name}__{k}" in self.functions:
                k += 1
            name = f"{name}__{k}"
        self.functions[name] = FunctionInfo(
            name=name,
            start=toks[start_idx].start,
            end=toks[rbrace_idx].end,
            lbrace=toks[lbrace_idx].start,
            rbrace=toks[rbrace_idx].start,
            params_start=toks[open_paren].end,
            params_end=toks[close_paren].start,
            is_static=is_static,
            return_text=return_text,
            params_text=params_text,
        )
        self.function_order.append(name)

    # -- statements ----------------------------------------------------------
    def _parse_body(self, f: FunctionInfo) -> None:
        lbrace_idx = self._token_index_at(f.lbrace)
        rbrace_idx = self._token_index_at(f.rbrace)
        stmts, _ = self._parse_stmt_list(lbrace_idx + 1, rbrace_idx, f.name, parent=lbrace_idx)
        self._register_statements(stmts, f.name)
        # register the body block itself
        body = Node(
            kind="Block", start=f.lbrace, end=f.rbrace + 1, func=f.name, ordinal=0,
            hash=text_hash(self.source[f.lbrace:f.rbrace + 1]),
            meta={"parent": None, "index": 0, "stmt_kind": "FunctionBody"},
        )
        self._push(body)

    def _token_index_at(self, offset: int) -> int:
        # Tokens are sorted; binary search keeps this O(log n).
        lo, hi = 0, len(self.tokens) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            t = self.tokens[mid]
            if t.start < offset:
                lo = mid + 1
            elif t.start > offset:
                hi = mid - 1
            else:
                return mid
        raise KeyError(offset)

    def _parse_stmt_list(self, i: int, limit: int, func: str, parent: int) -> tuple[list[Node], int]:
        out: list[Node] = []
        while i < limit:
            t = self.tokens[i]
            if t.kind == PUNCT and t.text == ";":
                i += 1
                continue
            if t.kind == EOF:
                break
            node, i2 = self._parse_stmt(i, limit, func, parent)
            if node is None or i2 <= i:
                i += 1
                continue
            out.append(node)
            i = i2
        return out, i

    def _parse_stmt(self, i: int, limit: int, func: str, parent: int) -> tuple[Node | None, int]:
        toks = self.tokens
        t = toks[i]

        # Compound block
        if t.kind == PUNCT and t.text == "{":
            close = self.match.get(i)
            if close is None or close > limit:
                return None, i + 1
            inner, _ = self._parse_stmt_list(i + 1, close, func, parent=i)
            node = self._mk("Block", i, close, func, parent, i, stmt_kind="Block")
            node.meta["children"] = inner
            self._register_statements(inner, func)
            return node, close + 1

        # Keyword statements
        if t.kind == IDENT and t.text in STATEMENT_KEYWORDS:
            kw = t.text
            if kw in ("if", "for", "while", "switch"):
                if i + 1 >= limit or toks[i + 1].text != "(":
                    return None, i + 1
                open_p = i + 1
                close_p = self.match.get(open_p)
                if close_p is None:
                    return None, i + 1
                body, after = self._parse_stmt(close_p + 1, limit, func, parent)
                if body is None:
                    return None, close_p + 1
                end_idx = self._token_index_of_end(body.end)
                kind = {"if": "If", "for": "For", "while": "While", "switch": "Switch"}[kw]
                node = self._mk(kind, i, end_idx, func, parent, i, stmt_kind=kw)
                node.meta["cond"] = (toks[open_p].end, toks[close_p].start)
                node.meta["then"] = (body.start, body.end)
                node.meta["children"] = [body]
                if kw == "for":
                    parts = self._split_for_header(open_p, close_p)
                    node.meta["for_parts"] = parts
                if kw == "if" and after < limit and toks[after].kind == IDENT and toks[after].text == "else":
                    else_stmt, after2 = self._parse_stmt(after + 1, limit, func, parent)
                    if else_stmt is not None:
                        node.meta["else"] = (else_stmt.start, else_stmt.end)
                        node.meta["children"].append(else_stmt)
                        node.end = else_stmt.end
                        node.hash = text_hash(self.source[node.start:node.end])
                        after = after2
                self._register_statements([body], func, parent=i)
                if "else" in node.meta:
                    self._register_statements([node.meta["children"][-1]], func, parent=i)
                return node, after
            if kw == "do":
                body, after = self._parse_stmt(i + 1, limit, func, parent)
                if body is None:
                    return None, i + 1
                # consume ``while ( ... ) ;``
                j = after
                if j < limit and toks[j].kind == IDENT and toks[j].text == "while":
                    if j + 1 < limit and toks[j + 1].text == "(":
                        cp = self.match.get(j + 1)
                        if cp is not None:
                            j = cp + 1
                            if j < limit and toks[j].text == ";":
                                j += 1
                end_idx = max(j - 1, i)
                node = self._mk("Do", i, end_idx, func, parent, i, stmt_kind="do")
                node.meta["then"] = (body.start, body.end)
                self._register_statements([body], func, parent=i)
                return node, j
            if kw == "return":
                end_idx = self._scan_to_semicolon(i, limit)
                node = self._mk("Return", i, end_idx, func, parent, i, stmt_kind="return")
                return node, end_idx + 1
            if kw in ("break", "continue", "goto"):
                end_idx = self._scan_to_semicolon(i, limit)
                node = self._mk("Jump", i, end_idx, func, parent, i, stmt_kind=kw)
                return node, end_idx + 1

        # Label
        if t.kind == IDENT and t.text in ("case", "default"):
            j = i + 1
            depth = 0
            while j < limit:
                tj = toks[j]
                if tj.kind == PUNCT:
                    if tj.text in _OPEN:
                        depth += 1
                    elif tj.text in _CLOSE:
                        depth -= 1
                    elif tj.text == ":" and depth == 0:
                        break
                j += 1
            return self._parse_stmt(j + 1, limit, func, parent)

        # Simple statement (declaration or expression)
        end_idx = self._scan_to_semicolon(i, limit)
        if end_idx >= limit:
            return None, i + 1
        head = toks[i]
        is_decl = head.kind == IDENT and (head.text in TYPE_WORDS or _looks_like_type_decl(toks, i))
        kind = "Decl" if is_decl else "Expr"
        node = self._mk(kind, i, end_idx, func, parent, i, stmt_kind=kind.lower())
        if is_decl:
            # The *declared name* is a far stronger identity than the leading
            # type keyword: ``int a`` and ``int b`` share the lead ``int``.
            node.meta["decl_name"] = _declared_name(toks, i, end_idx + 1)
        return node, end_idx + 1

    def _scan_to_semicolon(self, i: int, limit: int) -> int:
        toks = self.tokens
        depth = 0
        j = i
        while j < limit:
            t = toks[j]
            if t.kind == PUNCT:
                if t.text in _OPEN:
                    depth += 1
                elif t.text in _CLOSE:
                    depth -= 1
                elif t.text == ";" and depth == 0:
                    return j
            j += 1
        return limit

    def _token_index_of_end(self, end_offset: int) -> int:
        for k, t in enumerate(self.tokens):
            if t.end >= end_offset:
                return k
        return len(self.tokens) - 1

    def _split_for_header(self, open_p: int, close_p: int) -> dict:
        toks = self.tokens
        parts: list[list[int]] = [[]]
        depth = 0
        for k in range(open_p + 1, close_p):
            t = toks[k]
            if t.kind == PUNCT:
                if t.text in _OPEN:
                    depth += 1
                elif t.text in _CLOSE:
                    depth -= 1
                elif t.text == ";" and depth == 0:
                    parts.append([])
                    continue
            parts[-1].append(k)
        out = {}
        names = ["init", "cond", "inc"]
        for name, idxs in zip(names, parts):
            if idxs:
                out[name] = (toks[idxs[0]].start, toks[idxs[-1]].end)
            else:
                out[name] = None
        return out

    def _mk(self, kind: str, start_idx: int, end_idx: int, func: str,
            parent: int, ordinal_hint: int, stmt_kind: str = "") -> Node:
        start = self.tokens[start_idx].start
        end = self.tokens[end_idx].end
        node = Node(kind=kind, start=start, end=end, func=func, ordinal=-1,
                    hash=text_hash(self.source[start:end]),
                    meta={"parent": parent, "stmt_kind": stmt_kind,
                          "lead": self.tokens[start_idx].text})
        return node

    def _register_statements(self, stmts: list[Node], func: str, parent: int | None = None) -> None:
        for idx, s in enumerate(stmts):
            if parent is not None:
                s.meta["parent"] = parent
            s.meta["index"] = idx
            self._push(s)
            self._push_kind_alias(s)

    def _push(self, node: Node) -> None:
        bucket = self.nodes.setdefault((node.func, node.kind), [])
        node.ordinal = len(bucket)
        bucket.append(node)
        self.by_kind.setdefault(node.kind, []).append(node)

    def _push_kind_alias(self, node: Node) -> None:
        # ``Stmt`` is the union of every statement kind.  The alias order is
        # the *registration* order, not document order: a nested body is
        # registered before the statement that contains it (see `_parse_stmt`).
        # That is fine for correctness -- both the anchor and the resolver use
        # the same builder -- but it is why an ordinal is not a position in
        # the file.
        if node.kind in ("Block",):
            return
        alias = Node(kind="Stmt", start=node.start, end=node.end, func=node.func,
                     ordinal=-1, hash=node.hash, meta=node.meta)
        self._push(alias)

    # -- literals ------------------------------------------------------------
    def _collect_literals(self) -> None:
        for t in self.tokens:
            if t.kind == STRING:
                func = self._function_at(t.start)
                node = Node(kind="StringLiteral", start=t.start, end=t.end, func=func,
                            ordinal=-1, hash=text_hash(t.text),
                            meta={"wide": t.wide, "raw": t.text, "lead": t.text})
                self._push(node)
            elif t.kind == NUMBER:
                val, ok = _parse_int(t.text)
                if not ok:
                    continue
                func = self._function_at(t.start)
                node = Node(kind="IntegerLiteral", start=t.start, end=t.end, func=func,
                            ordinal=-1, hash=text_hash(t.text), value=val,
                            meta={"raw": t.text, "lead": t.text})
                self._push(node)

    def _function_at(self, offset: int) -> str | None:
        for name in self.function_order:
            f = self.functions[name]
            if f.start <= offset < f.end:
                return name
        return None

    # -- calls ---------------------------------------------------------------
    def _collect_calls(self) -> None:
        toks = self.tokens
        for i, t in enumerate(toks[:-1]):
            if t.kind != IDENT or t.text in C_KEYWORDS or t.text.startswith("__"):
                continue
            nxt = toks[i + 1]
            if nxt.kind != PUNCT or nxt.text != "(":
                continue
            close = self.match.get(i + 1)
            if close is None:
                continue
            # Skip function *definitions* (``name(...) {``), which are not calls.
            if close + 1 < len(toks) and toks[close + 1].kind == PUNCT and toks[close + 1].text == "{":
                continue
            func = self._function_at(t.start)
            node = Node(kind="CallExpr", start=t.start, end=toks[close].end, func=func,
                        ordinal=-1, hash=text_hash(self.source[t.start:toks[close].end]),
                        name=t.text,
                        meta={"callee": (t.start, t.end),
                              "args": (nxt.end, toks[close].start),
                              "lead": t.text})
            self._push(node)


def _declared_name(toks: list[Token], start: int, end: int) -> str:
    """Name of the variable declared by ``toks[start:end]``.

    Scan to the first declarator separator (``=``, ``;``, ``[``, ``,``) and take
    the identifier just before it.  This skips typedef-like type names
    (``DWORD pid`` -> ``pid``, not ``DWORD``) and pointers (``int *p`` -> ``p``).
    """
    for k in range(start, end):
        tok = toks[k]
        if tok.kind == PUNCT and tok.text in ("=", ";", "[", ","):
            for j in range(k - 1, start - 1, -1):
                prev = toks[j]
                if prev.kind == IDENT and prev.text not in TYPE_WORDS:
                    return prev.text
            return ""
    return ""


def _looks_like_type_decl(toks: list[Token], i: int) -> bool:
    """Heuristic for ``MyType x;`` / ``MyType *x = ...;`` declarations."""
    if toks[i].kind != IDENT:
        return False
    j = i + 1
    while j < len(toks) and toks[j].kind == IDENT and toks[j].text in TYPE_WORDS:
        j += 1
    if j >= len(toks):
        return False
    if toks[j].kind == IDENT:
        return True
    return toks[j].kind == PUNCT and toks[j].text in ("*", "&")


def _parse_int(text: str) -> tuple[int, bool]:
    t = text.replace("'", "")
    if any(c in t for c in ".eEfF") and not t.lower().startswith("0x"):
        return 0, False
    low = t.lower()
    try:
        if low.startswith("0x"):
            body = t[2:]
            suffix = ""
            while body and body[-1] in "uUlL":
                suffix = body[-1] + suffix
                body = body[:-1]
            return int(body, 16), True
        if low.startswith("0b"):
            body = t[2:]
            while body and body[-1] in "uUlL":
                body = body[:-1]
            return int(body, 2), True
        body = t
        while body and body[-1] in "uUlL":
            body = body[:-1]
        if body.startswith("0") and len(body) > 1:
            return int(body, 8), True
        return int(body, 10), True
    except ValueError:
        return 0, False


def _match_brackets(tokens: list[Token]) -> dict[int, int]:
    """Map every bracket token index to its partner index."""
    match: dict[int, int] = {}
    stack: list[int] = []
    for idx, t in enumerate(tokens):
        if t.kind != PUNCT:
            continue
        if t.text in _OPEN:
            stack.append(idx)
        elif t.text in _CLOSE:
            want = _CLOSE[t.text]
            while stack and tokens[stack[-1]].text != want:
                stack.pop()
            if stack:
                j = stack.pop()
                match[j] = idx
                match[idx] = j
    return match


def build_index(source: str) -> Index:
    return Index(source)
