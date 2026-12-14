"""Build-level operators (``level="build"``).

They never rewrite source text; they append flags to the canonical build
recipe.  They are part of the search space because a build profile *is* a
program transformation in the PE sense -- it changes the header, the section
layout and the amount of debug metadata embedded in the image.

``build_strip`` is deliberately isolated: it removes the MinGW symbol table and
the ``GCC: (…)`` ident string, which is a very large, very visible effect.
C3 attribution must report it separately or it will drown the source-level
operators.
"""

from __future__ import annotations

from ..core.registry import Operator, OperatorRegistry


def _strip(program, node, params: dict):
    return ["-s", "-fno-ident"]


def _subsystem(program, node, params: dict):
    return ["-mwindows"]


def _stack(program, node, params: dict):
    size = int(params.get("size", 1 << 20))
    return [f"-Wl,--stack,{size}"]


def _align(program, node, params: dict):
    return ["-Wl,--section-alignment,0x2000", "-Wl,--file-alignment,0x400"]


def register(registry: OperatorRegistry) -> None:
    registry.register(Operator(
        id="build_strip", version=1, level="build", tier="metadata",
        description="Strip the symbol table and the compiler ident string.",
        targets=("header", "size", "strings"),
        preconditions=("linker supports -s",),
        params_schema={},
        apply_fn=_strip,
    ))
    registry.register(Operator(
        id="build_subsystem", version=1, level="build", tier="metadata",
        description="Link as a GUI subsystem image (-mwindows).",
        targets=("header", "subsystem"),
        preconditions=("entry point is main()",),
        params_schema={},
        apply_fn=_subsystem,
    ))
    registry.register(Operator(
        id="build_stack", version=1, level="build", tier="metadata",
        description="Change the PE SizeOfStackReserve field.",
        targets=("header", "stack_reserve"),
        preconditions=("linker supports --stack",),
        params_schema={"size": {"type": "integer", "minimum": 65536, "maximum": 16777216}},
        apply_fn=_stack,
    ))
    registry.register(Operator(
        id="build_align", version=1, level="build", tier="metadata",
        description="Change section and file alignment.",
        targets=("header", "sections", "size"),
        preconditions=("linker supports --section-alignment",),
        params_schema={},
        apply_fn=_align,
    ))
