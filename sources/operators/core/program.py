"""Program representation: source text + build configuration + injected helpers."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path

from .index import Index, build_index


@dataclass(frozen=True)
class BuildConfig:
    """Compiler/linker flags.

    ``flags`` are appended to the canonical base recipe
    (``-O2 -I <shared> <auto-libs>``).  Operators at the ``build`` level only
    ever touch this object -- they never rewrite source text.
    """

    flags: tuple[str, ...] = ()

    def with_flag(self, flag: str) -> "BuildConfig":
        if flag in self.flags:
            return self
        return BuildConfig(flags=tuple(sorted(self.flags + (flag,))))

    def command_flags(self) -> list[str]:
        return list(self.flags)


class Program:
    """An immutable C translation unit under transformation.

    ``source`` is always a full, compilable ``.c`` file.  Every operator
    receives a ``Program`` and returns text edits; the caller produces a new
    ``Program``.  The structural ``index`` is cached lazily.
    """

    __slots__ = ("source", "path", "build", "helpers", "_index")

    def __init__(self, source: str, path: Path | None = None,
                 build: BuildConfig | None = None,
                 helpers: frozenset[str] = frozenset()):
        self.source = source
        self.path = path
        self.build = build or BuildConfig()
        self.helpers = helpers
        self._index: Index | None = None

    # ------------------------------------------------------------------ views
    @property
    def index(self) -> Index:
        if self._index is None:
            self._index = build_index(self.source)
        return self._index

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.source.encode("utf-8", "surrogateescape")).hexdigest()

    def text(self, start: int, end: int) -> str:
        return self.source[start:end]

    # ------------------------------------------------------------- derivation
    def with_source(self, source: str) -> "Program":
        return Program(source, self.path, self.build, self.helpers)

    def with_build(self, build: BuildConfig) -> "Program":
        return Program(self.source, self.path, build, self.helpers)

    def with_helper(self, name: str) -> "Program":
        return Program(self.source, self.path, self.build, self.helpers | {name})

    # -------------------------------------------------------------- injection
    def injection_point(self) -> int:
        """Byte offset right before the first function definition.

        Injecting there guarantees that ``#include`` directives, typedefs and
        ``#define`` macros are already visible, while nothing in the user code
        has been shifted yet.
        """
        idx = self.index
        if not idx.function_order:
            return len(self.source)
        return idx.functions[idx.function_order[0]].start

    def helper_edit(self, name: str, code: str) -> tuple[int, int, str] | None:
        """Return an insertion edit for a helper block, or ``None`` if present."""
        if name in self.helpers:
            return None
        return (self.injection_point(), self.injection_point(), code + "\n\n")

    def __repr__(self) -> str:  # pragma: no cover
        return f"Program(len={len(self.source)}, helpers={sorted(self.helpers)})"


def load_program(path: Path) -> Program:
    return Program(path.read_text(encoding="utf-8", errors="surrogateescape"), path)


def empty_program() -> Program:
    return Program("")
