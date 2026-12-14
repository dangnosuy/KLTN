"""The operator pool.

Importing this module does not register anything; call :func:`register_all`
with an :class:`~operators.core.registry.OperatorRegistry`.
"""

from __future__ import annotations

from ..core.registry import OperatorRegistry
from . import build_meta, negative_control, source_control, source_data, source_structure

MODULES = (source_data, source_control, source_structure, build_meta, negative_control)


def register_all(registry: OperatorRegistry) -> OperatorRegistry:
    for module in MODULES:
        module.register(registry)
    return registry


__all__ = ["register_all", "MODULES"]
