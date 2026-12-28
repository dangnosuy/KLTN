"""LLM clients for the C2 coordinator (Phase 4.4).

Exposes the two transport clients (OpenAI-compatible + Ollama), the
operator-recipe parser, and the :class:`LLMClient` facade that turns a
per-generation context dictionary into a :class:`~algorithms.coordinator.Proposal`.

The facade's ``generate(context)`` is a bound method, so the coordinator's token
budget check (``getattr(generate, "__self__", None).total_tokens_used``) works
unchanged.
"""

from .client import LLMClient, LLMConfig
from .openai_compatible import OpenAICompatibleClient
from .ollama import OllamaClient
from .parse import parse_llm_genes
from .prompt import SYSTEM_PROMPT, build_prompt

__all__ = [
    "LLMClient",
    "LLMConfig",
    "OpenAICompatibleClient",
    "OllamaClient",
    "parse_llm_genes",
    "SYSTEM_PROMPT",
    "build_prompt",
]
