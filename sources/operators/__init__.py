"""Adaptive program-transformation operator pool.

This package is the shared search space for every optimisation strategy in the
thesis (Random, Heuristic, GA, Bandit, Hybrid, Single-Agent LLM, Proposed).
There is exactly one way to change a program, :func:`operators.apply_edit`, so
all strategies are compared on identical transformations, on an identical build
recipe, over the identical corpus.

Quick start::

    from operators import apply_edit, default_registry, load_program

    registry = default_registry()          # 27 operators
    program = load_program("dataset/g1_process_injection/g1_01_local_thread.c")

    result = apply_edit(program, registry.candidates(program)[0], registry)
    if result.ok:
        print(result.program.source)

A genome is an ordered set of concrete edits::

    from operators import Genome

    genome = Genome(edits=tuple(registry.candidates(program)[:4]))
    rendered, log = genome.render(program, registry)   # deterministic

Read ``operators/README.md`` for the design rationale, the operator catalogue
and the measurement gates.
"""

from .core.anchor import Anchor, anchor_for, resolve
from .core.edit import (
    ApplyResult,
    Edit,
    RenderResult,
    apply_edit,
    apply_text_edits,
    canonical_order,
    render,
)
from .core.genome import Genome, GenomeError
from .core.index import Index, Node, build_index
from .core.program import BuildConfig, Program, load_program
from .core.registry import Operator, OperatorRegistry, default_registry
from .core.validate import compile_program, detect_libraries
from .paths import (
    DATASET_DIR,
    PROTECTED_LITERALS,
    dataset_files,
    group_of,
    sample_id,
)

__all__ = [
    # transformation
    "apply_edit",
    "apply_text_edits",
    "render",
    "canonical_order",
    "Edit",
    "ApplyResult",
    "RenderResult",
    "Anchor",
    "anchor_for",
    "resolve",
    "Genome",
    "GenomeError",
    # representation
    "Program",
    "BuildConfig",
    "load_program",
    "Index",
    "Node",
    "build_index",
    # pool
    "Operator",
    "OperatorRegistry",
    "default_registry",
    # build
    "compile_program",
    "detect_libraries",
    # corpus
    "DATASET_DIR",
    "PROTECTED_LITERALS",
    "dataset_files",
    "group_of",
    "sample_id",
]
