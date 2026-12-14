"""T1 -- data-plane operators.

They change *what bytes exist in the binary* (strings, imports, sections,
global storage) without touching the control-flow graph.
"""

from __future__ import annotations

import hashlib
import re

from ..core.index import C_KEYWORDS
from ..core.program import Program
from ..core.registry import Operator, OperatorRegistry
from . import util
from .api_names import API_NAMES
from .helpers import helper_edits

TARGETS_STRINGS = ("strings", "byte_histogram", "byte_entropy")
TARGETS_IMPORTS = ("imports", "strings", "byte_histogram")
TARGETS_SECTIONS = ("sections", "byte_histogram", "byte_entropy", "size")
TARGETS_DATA = ("sections", "byte_histogram", "size")


# ---------------------------------------------------------------------------
# string helpers
# ---------------------------------------------------------------------------

def _string_body(program: Program, node) -> bytes | None:
    raw = node.meta.get("raw", "")
    if node.meta.get("wide"):
        return None
    if not (len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"'):
        return None
    return util.c_unescape(raw[1:-1])


def _string_accepts(program: Program, node) -> bool:
    if node.func is None:
        return False
    body = _string_body(program, node)
    if body is None or not (1 <= len(body) <= 200):
        return False
    if util.is_protected(body.decode("latin-1")):
        return False
    # ``asm("nop")`` requires a real literal.
    stmt = util.enclosing_statement(program, node)
    if stmt is not None and re.search(r"\b(__asm__|asm)\b",
                                      program.text(stmt.start, stmt.end)):
        return False
    # String concatenation (including ``"a" MACRO "b"``) would be broken by
    # rewriting a single piece.
    prev = util.neighbour_token(program, node, -1)
    nxt = util.neighbour_token(program, node, 1)
    if prev is not None and (
        prev.kind == "string" or (prev.kind == "ident" and prev.text not in C_KEYWORDS)
    ):
        return False
    if nxt is not None and nxt.kind in ("string", "ident"):
        return False
    # ``sizeof("...")`` needs a real literal.
    idx = util.token_index(program, node.start)
    toks = program.index.tokens
    if idx is not None and idx >= 2 and toks[idx - 1].text == "(" and toks[idx - 2].text == "sizeof":
        return False
    # ``char buf[] = "...";`` needs a real literal.
    if util.in_array_initializer(program, node):
        return False
    return True


def _key_for(body: bytes) -> int:
    return 0x31 + (sum(body) * 37 + len(body) * 11) % 0x9F


def _str_encrypt_apply(program: Program, node, params: dict):
    body = _string_body(program, node)
    if body is None:
        return None
    key = int(params.get("key", _key_for(body))) & 0xFF
    if key == 0:
        key = 0x5A
    encoded = util.xor_stream(body, key)
    # The array needs n+1 bytes: ``c1_dec`` NUL-terminates at ``b[n]``.
    repl = (f"c1_dec((unsigned char[]){{{util.byte_array_c(encoded)}, 0x00}}, "
            f"{len(body)}, 0x{key:02x}u)")
    return [(node.start, node.end, repl)] + helper_edits(program, ("decode",))


def _str_split_apply(program: Program, node, params: dict):
    body = _string_body(program, node)
    if body is None:
        return None
    chars = ", ".join(str(b) for b in body)
    return [(node.start, node.end, f"((const char[]){{{chars}, 0}})")]


# ---------------------------------------------------------------------------
# API indirection
# ---------------------------------------------------------------------------

def _api_accepts(program: Program, node) -> bool:
    if node.func is None or node.name not in API_NAMES:
        return False
    if util.neighbour_text(program, node, -1) in (".", "->"):
        return False
    return True


def _djb2(name: str) -> int:
    h = 5381
    for ch in name.encode("ascii"):
        h = ((h << 5) + h + ch) & 0xFFFFFFFF
    return h


def _api_indirect_apply(program: Program, node, params: dict):
    start, end = node.meta["callee"]
    return [(start, end, f"C1_FN({node.name})")] + helper_edits(program, ("resolve",))


def _api_hash_apply(program: Program, node, params: dict):
    start, end = node.meta["callee"]
    raw = node.name.encode("ascii")
    key = int(params.get("key", 0x31 + (sum(raw) * 7) % 0x9F)) & 0xFF
    if key == 0:
        key = 0x5A
    encoded = util.xor_stream(raw, key)
    # n+1 bytes: ``c1_gpah`` NUL-terminates at ``b[n]``.
    repl = (f"((__typeof__(&{node.name}))c1_gpah(0x{_djb2(node.name):08x}u, "
            f"(unsigned char[]){{{util.byte_array_c(encoded)}, 0x00}}, "
            f"{len(raw)}, 0x{key:02x}u))")
    return [(start, end, repl)] + helper_edits(program, ("resolve",))


# ---------------------------------------------------------------------------
# section / data injection
# ---------------------------------------------------------------------------

def _pseudo_bytes(seed_text: str, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        digest = hashlib.sha256(f"{seed_text}:{counter}".encode()).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:n])


def _first_function(program: Program, node) -> bool:
    return node.func is not None and program.index.function_order and \
        program.index.function_order[0] == node.func


def _section_inject_apply(program: Program, node, params: dict):
    n = int(params.get("size", 512))
    data = _pseudo_bytes(program.sha256 + "datasec", n)
    code = (
        '__attribute__((used, section(".datasec")))\n'
        f"static const unsigned char c1_sec_blob[{n}] = {{ "
        f"{util.byte_array_c(data)} }};\n"
    )
    p = program.injection_point()
    return [(p, p, code)]


def _rodata_inject_apply(program: Program, node, params: dict):
    n = int(params.get("size", 512))
    data = _pseudo_bytes(program.sha256 + "rodata", n)
    code = (
        "__attribute__((used))\n"
        f"static const unsigned char c1_ro_blob[{n}] = {{ "
        f"{util.byte_array_c(data)} }};\n"
    )
    p = program.injection_point()
    return [(p, p, code)]


_BENIGN_APIS = (
    "GetSystemTime", "GetLocalTime", "GetComputerNameA", "GetUserNameA",
    "GetTickCount64", "GetNativeSystemInfo", "GlobalMemoryStatusEx",
    "GetDiskFreeSpaceExA", "GetSystemDirectoryA", "GetModuleFileNameA",
)


def _benign_iat_apply(program: Program, node, params: dict):
    seed = int(hashlib.sha256(program.sha256.encode()).hexdigest()[:8], 16)
    k = 3 + seed % 3
    start = seed % len(_BENIGN_APIS)
    picks = [_BENIGN_APIS[(start + i) % len(_BENIGN_APIS)] for i in range(k)]
    lines = ",\n".join(f"    (void (*)(void))&{name}" for name in picks)
    code = (
        "__attribute__((used))\n"
        "static void (*const c1_benign_iat[])(void) = {\n"
        f"{lines}\n"
        "};\n"
    )
    p = program.injection_point()
    return [(p, p, code)]


# ---------------------------------------------------------------------------
# local -> global promotion
# ---------------------------------------------------------------------------

_SCALAR_TYPES = {
    "int", "unsigned", "long", "short", "char", "float", "double",
    "DWORD", "UINT", "ULONG", "LONG", "BOOL", "SIZE_T", "HANDLE", "HMODULE",
    "LPVOID", "BYTE", "WORD", "UINT_PTR", "DWORD_PTR", "ULONG_PTR",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int32_t", "int64_t",
}

_DECL_RE = re.compile(
    r"^\s*(?P<type>(?:unsigned\s+|signed\s+)?[A-Za-z_]\w*)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*"
    r"(?P<init>=\s*(?P<value>.+))?;\s*$",
    re.S,
)


def _globalize_accepts(program: Program, node) -> bool:
    # Restricted to ``main``: promoting a local of a *reentrant* helper to a
    # global would introduce a data race as soon as two threads call it.
    if node.func != "main":
        return False
    text = program.text(node.start, node.end)
    m = _DECL_RE.match(text)
    if not m:
        return False
    if m.group("type") not in _SCALAR_TYPES:
        return False
    name = m.group("name")
    if util.is_protected(name) or name.startswith("c1"):
        return False
    # Reject if the same identifier is declared more than once in the function.
    count = 0
    for decl in program.index.nodes_of("Decl", node.func):
        if name in util.declared_names(program.text(decl.start, decl.end)):
            count += 1
    return count == 1


def _globalize_apply(program: Program, node, params: dict):
    text = program.text(node.start, node.end)
    m = _DECL_RE.match(text)
    if not m:
        return None
    ctype = m.group("type")
    name = m.group("name")
    gname = f"c1g_{node.func}_{name}"
    f = program.index.functions[node.func]

    edits: list[tuple[int, int, str]] = []
    p = program.injection_point()
    # ``volatile`` is what makes the promotion observable: a plain file-scope
    # scalar that only ``main`` touches is still kept in a register by ``-O2``,
    # so 5 of 29 samples produced a byte-identical binary without it.
    edits.append((p, p, f"static volatile {ctype} {gname};\n"))
    if m.group("init"):
        edits.append((node.start, node.end, f"{gname} = {m.group('value').strip()};"))
    else:
        edits.append((node.start, node.end, ";"))

    # Rename every later use of the identifier inside the function.
    toks = program.index.tokens
    for i, tok in enumerate(toks):
        if tok.kind != "ident" or tok.text != name:
            continue
        if not (node.end <= tok.start < f.end):
            continue
        if i > 0 and toks[i - 1].kind == "punct" and toks[i - 1].text in (".", "->"):
            continue
        edits.append((tok.start, tok.end, gname))
    return edits


# ---------------------------------------------------------------------------
# registration
# ---------------------------------------------------------------------------

def register(registry: OperatorRegistry) -> None:
    registry.register(Operator(
        id="str_encrypt", version=2, level="source", tier="data",
        description="Replace a string literal with an XOR-decoded compound literal.",
        targets=TARGETS_STRINGS, anchor_kinds=("StringLiteral",),
        preconditions=("literal is not wide", "literal is not an array initializer",
                       "literal does not contain C1 instrumentation"),
        params_schema={"key": {"type": "integer", "minimum": 1, "maximum": 255}},
        needs_helpers=("decode",),
        apply_fn=_str_encrypt_apply, accepts_fn=_string_accepts,
    ))
    registry.register(Operator(
        id="str_split", version=1, level="source", tier="data",
        description="Replace a string literal with an equivalent char compound literal.",
        targets=TARGETS_STRINGS, anchor_kinds=("StringLiteral",),
        preconditions=("literal is not wide", "literal is not an array initializer"),
        params_schema={},
        apply_fn=_str_split_apply, accepts_fn=_string_accepts,
    ))
    registry.register(Operator(
        id="api_indirect", version=1, level="source", tier="data",
        description="Call a Win32 API through a runtime-resolved function pointer.",
        targets=TARGETS_IMPORTS, anchor_kinds=("CallExpr",),
        preconditions=("callee is a known Win32 API", "call is not a member access"),
        params_schema={},
        needs_helpers=("resolve",),
        apply_fn=_api_indirect_apply, accepts_fn=_api_accepts,
    ))
    registry.register(Operator(
        id="api_indirect_hash", version=2, level="source", tier="data",
        description="Resolve a Win32 API by DJB2 hash over an obfuscated name.",
        targets=TARGETS_IMPORTS, anchor_kinds=("CallExpr",),
        preconditions=("callee is a known Win32 API", "call is not a member access"),
        params_schema={"key": {"type": "integer", "minimum": 1, "maximum": 255}},
        needs_helpers=("resolve",),
        apply_fn=_api_hash_apply, accepts_fn=_api_accepts,
    ))
    registry.register(Operator(
        id="data_section_inject", version=1, level="source", tier="data",
        description="Add a used constant blob in a new PE section (.datasec).",
        targets=TARGETS_SECTIONS, anchor_kinds=("Function",),
        preconditions=("program has at least one function",),
        params_schema={"size": {"type": "integer", "minimum": 64, "maximum": 4096}},
        apply_fn=_section_inject_apply, accepts_fn=_first_function,
    ))
    registry.register(Operator(
        id="rodata_inject", version=1, level="source", tier="data",
        description="Add a used constant blob to .rdata (entropy/histogram shift).",
        targets=("byte_histogram", "byte_entropy", "size"), anchor_kinds=("Function",),
        preconditions=("program has at least one function",),
        params_schema={"size": {"type": "integer", "minimum": 64, "maximum": 4096}},
        apply_fn=_rodata_inject_apply, accepts_fn=_first_function,
    ))
    registry.register(Operator(
        id="benign_iat", version=1, level="source", tier="data",
        description="Reference benign Win32 APIs so they appear in the import table.",
        targets=("imports",), anchor_kinds=("Function",),
        preconditions=("program has at least one function",),
        params_schema={},
        apply_fn=_benign_iat_apply, accepts_fn=_first_function,
    ))
    registry.register(Operator(
        id="globalize_locals", version=2, level="source", tier="data",
        description="Promote a scalar local of main to a volatile file-scope slot.",
        targets=TARGETS_DATA, anchor_kinds=("Decl",),
        preconditions=("declaration is a scalar type", "name is declared once"),
        params_schema={},
        apply_fn=_globalize_apply, accepts_fn=_globalize_accepts,
    ))
