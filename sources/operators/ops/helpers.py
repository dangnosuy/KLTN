"""Injected C helper blocks.

Every block is self-contained and idempotent (it carries its own
``#ifndef`` guard), so the order in which two operators inject their helpers
never matters.

The helpers are the only mechanism that lets a source-level edit survive
``-O2``: a read of a ``static volatile`` object cannot be constant-folded, so
a branch guarded by ``c1_opq()`` / ``c1_opq_false()`` stays in the binary while
being provably taken / not taken at run time.
"""

from __future__ import annotations

from ..core.program import Program

VOLATILE = r"""
#ifndef C1_OP_VOLATILE
#define C1_OP_VOLATILE
/* Operator helper: opaque predicates.  Both read a volatile object, so the
   compiler must emit the load and cannot fold the branch away. */
static volatile unsigned int c1_vz = 0u;
static volatile unsigned int c1_vz2 = 0u;
static __attribute__((noinline)) int c1_opq(void)      { return (int)(c1_vz) + 1; }
static __attribute__((noinline)) int c1_opq_false(void) { return (int)(c1_vz2) - (int)(c1_vz2); }
#endif
"""

DECODE = r"""
#ifndef C1_OP_DECODE
#define C1_OP_DECODE
/* Operator helper: in-place string decode.
   The buffer is a compound literal owned by the *caller's* block, so this is
   reentrant and thread-safe: no shared state, no allocation. */
static char *c1_dec(unsigned char *b, unsigned int n, unsigned int k)
{
    unsigned int i;
    for (i = 0u; i < n; ++i) b[i] = (unsigned char)(b[i] ^ (unsigned char)(k + i * 7u));
    b[n] = 0u;
    return (char *)b;
}
#endif
"""

RESOLVE = r"""
#ifndef C1_OP_RESOLVE
#define C1_OP_RESOLVE
/* Operator helper: runtime API resolution by name and by hash.
   Removing the static import is the point: the API name never appears in the
   PE import table nor in the string table. */
static __attribute__((noinline)) void *c1_gpa(const char *n)
{
    static const char *mods[] = {
        "kernel32.dll", "advapi32.dll", "user32.dll", "shell32.dll",
        "wininet.dll", "winhttp.dll", "ws2_32.dll", "iphlpapi.dll",
        "psapi.dll", "netapi32.dll", "ole32.dll", "oleaut32.dll", 0
    };
    int i;
    for (i = 0; mods[i]; ++i) {
        HMODULE h = GetModuleHandleA(mods[i]);
        void *p;
        if (!h) h = LoadLibraryA(mods[i]);
        if (!h) continue;
        p = (void *)GetProcAddress(h, n);
        if (p) return p;
    }
    return 0;
}

static unsigned int c1_djb2(const unsigned char *s)
{
    unsigned int h = 5381u;
    while (*s) h = ((h << 5) + h) + (unsigned int)(*s++);
    return h;
}

static __attribute__((noinline)) void *c1_gpah(unsigned int want, unsigned char *b, unsigned int n, unsigned int k)
{
    unsigned int i;
    char *name;
    for (i = 0u; i < n; ++i) b[i] = (unsigned char)(b[i] ^ (unsigned char)(k + i * 7u));
    b[n] = 0u;
    name = (char *)b;
    if (c1_djb2((const unsigned char *)name) != want) return 0;
    return c1_gpa(name);
}

#define C1_FN(fname) ((__typeof__(&fname))c1_gpa(#fname))
#endif
"""

FPID = r"""
#ifndef C1_OP_FPID
#define C1_OP_FPID
/* Operator helper: noinline identity on a function pointer, used to force the
   call through a register instead of a direct relative call. */
static __attribute__((noinline)) void *c1_fpid(void *p) { return p; }
#endif
"""

DEAD = r"""
#ifndef C1_OP_DEAD
#define C1_OP_DEAD
/* Operator helper: opaque-false guard payload.  Never executed, but the
   compiler cannot prove it, so the block survives -O2. */
static volatile unsigned int c1_vzd = 0u;
static __attribute__((noinline)) void c1_dead(void)
{
    unsigned int k = c1_vzd;
    c1_vzd = k + 0x9E3779B9u;
}
#endif
"""

HELPER_BLOCKS: dict[str, str] = {
    "volatile": VOLATILE,
    "decode": DECODE,
    "resolve": RESOLVE,
    "fpid": FPID,
    "dead": DEAD,
}


def helper_edits(program: Program, names: tuple[str, ...]) -> list[tuple[int, int, str]]:
    """Return the insertion edits for the helper blocks not yet present."""
    out: list[tuple[int, int, str]] = []
    for name in names:
        edit = program.helper_edit(name, HELPER_BLOCKS[name].strip("\n"))
        if edit is not None:
            out.append(edit)
    return out
