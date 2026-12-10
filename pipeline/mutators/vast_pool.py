from __future__ import annotations

import random
import re
import shutil
from pathlib import Path

from pipeline.ga_only.operators import Gene
from sources.operators.core.anchor import anchor_for
from sources.operators.core.edit import Edit, apply_edit
from sources.operators.core.program import load_program
from sources.operators.core.registry import OperatorRegistry
from sources.operators.ops import (
    build_meta,
    negative_control,
    source_control,
    source_data,
    source_structure,
)

BUILD_FLAGS_RE = re.compile(r"/\*\s*VAST_BUILD_FLAGS:\s*(.*?)\s*\*/")


def build_vast_registry(include_negative: bool = False) -> OperatorRegistry:
    reg = OperatorRegistry()
    modules = [source_structure, source_control, source_data, build_meta]
    if include_negative:
        modules.append(negative_control)
    for mod in modules:
        mod.register(reg)
    return reg


class VastOperatorPool:
    """Adapter exposing sources/operators/ (24 real-world operators) with NativePool API."""

    def __init__(
        self,
        include_negative: bool = False,
        include_subsystem: bool = False,
        validate_clang: bool = False,
    ):
        self.binary = "vast_operators"
        self.environment = "native"
        self.functions = ("main",)
        self.driver_args = []
        self.validate_clang = validate_clang
        self.registry = build_vast_registry(include_negative=include_negative)
        self.operators = {op.id: op for op in self.registry.list()}
        if not include_subsystem:
            # ponytail: skip -mwindows by default so console stdout and EMBER subsystem priors stay intact
            self.operators.pop("build_subsystem", None)

    def doctor(self) -> dict:
        return {
            "ready": True,
            "binary": self.binary,
            "resolved_binary": self.binary,
            "operators": sorted(self.operators),
            "functions": list(self.functions),
            "driver_args": [],
        }

    def transform(self, source: Path, genes: tuple[Gene, ...], destination: Path) -> list[dict]:
        source = Path(source).resolve()
        destination = Path(destination).resolve()
        if not source.is_file() or source.suffix.lower() != ".c":
            raise ValueError(f"Expected an existing .c source: {source}")
        unknown = {g.operator for g in genes if g.operator != "noop"} - set(self.operators)
        if unknown:
            raise ValueError("Unknown operators: " + ", ".join(sorted(unknown)))

        destination.parent.mkdir(parents=True, exist_ok=True)
        program = load_program(source)
        trace: list[dict] = []

        for gene in genes:
            if gene.operator == "noop":
                continue
            op = self.operators[gene.operator]
            rng = random.Random(gene.seed)

            if op.level == "build":
                edit = Edit.make(op.id, None, version=op.version)
                res = apply_edit(program, edit, self.registry, validate=self.validate_clang)
                if res.ok and res.program is not None:
                    program = res.program
                trace.append({"operator": op.id, "seed": gene.seed, "status": res.status})
                continue

            # Source-level: find matching nodes in current program index
            candidates = []
            for kind in op.anchor_kinds:
                for node in program.index.by_kind.get(kind, ()):
                    if op.accepts(program, node):
                        candidates.append(node)
            if not candidates:
                trace.append({"operator": op.id, "seed": gene.seed, "status": "no_target"})
                continue

            rng.shuffle(candidates)
            applied_status = "rejected"
            for node in candidates[:5]:
                edit = Edit.make(op.id, anchor_for(node), version=op.version)
                res = apply_edit(program, edit, self.registry, validate=self.validate_clang)
                applied_status = res.status
                if res.ok and res.program is not None:
                    program = res.program
                    break
            trace.append({"operator": op.id, "seed": gene.seed, "status": applied_status})

        rendered = program.source
        extra_flags = program.build.command_flags()
        if extra_flags:
            rendered = f"/* VAST_BUILD_FLAGS: {' '.join(extra_flags)} */\n" + rendered
        destination.write_text(rendered, encoding="utf-8")

        for sibling in source.parent.iterdir():
            if sibling.name == source.name:
                continue
            target = destination.parent / sibling.name
            if sibling.is_file() and not target.exists():
                shutil.copyfile(sibling, target)

        return trace


def load_operator_pool(pool_arg: str | Path):
    text = str(pool_arg).strip()
    if text.lower() in ("vast", "vast_pool", "vast-operators"):
        return VastOperatorPool()
    from pipeline.ga_only.operators import TigressPool
    return TigressPool.load(Path(pool_arg))
