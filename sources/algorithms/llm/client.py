"""LLM facade for the C2 coordinator.

Wraps an OpenAI-compatible client (remote Qwen4-35B) with an Ollama fallback
(local), accumulates token usage, and exposes ``generate(context)`` as a bound
method whose ``__self__`` carries ``total_tokens_used`` — exactly what
:class:`~algorithms.coordinator.Coordinator` reads for its token budget.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..coordinator import Proposal
from .openai_compatible import OpenAICompatibleClient
from .ollama import OllamaClient
from .parse import parse_llm_genes
from .prompt import build_prompt

SOURCES_ROOT = Path(__file__).resolve().parents[2]  # <repo>/sources
REPO_ROOT = SOURCES_ROOT.parent
CONFIG_PATH = SOURCES_ROOT / "config" / "llm.json"

_ENV_MODEL = "THESIS_LLM_MODEL"
_ENV_URL = "THESIS_LLM_BASE_URL"
_ENV_FALLBACK_MODEL = "THESIS_LLM_FALLBACK_MODEL"
_ENV_FALLBACK_URL = "THESIS_LLM_FALLBACK_BASE_URL"


@dataclass(frozen=True)
class LLMConfig:
    model: str = "unsloth/Qwen4-35B-A3B-GGUF:UD-Q4_K_M"
    base_url: str = "http://100.116.215.48:9931/v1"
    temperature: float = 0.35
    max_tokens: int = 4096
    timeout: int = 180
    reasoning_effort: str = "low"
    fallback_model: str = "huihui_ai/qwen3.5-abliterated:9b"
    fallback_base_url: str = "http://127.0.0.1:11434"
    fallback_timeout: int = 300

    def to_dict(self) -> dict:
        from dataclasses import asdict

        return asdict(self)

    @classmethod
    def load(cls, path: Path | str | None = None) -> "LLMConfig":
        """Load from ``sources/config/llm.json``, then apply env overrides."""
        data: dict = {}
        p = Path(path) if path is not None else CONFIG_PATH
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))

        def pick(key: str, default):
            return data.get(key, default)

        overrides = {
            "model": os.environ.get(_ENV_MODEL),
            "base_url": os.environ.get(_ENV_URL),
            "fallback_model": os.environ.get(_ENV_FALLBACK_MODEL),
            "fallback_base_url": os.environ.get(_ENV_FALLBACK_URL),
        }
        cfg = cls(
            model=overrides["model"] or pick("model", cls.model),
            base_url=overrides["base_url"] or pick("base_url", cls.base_url),
            temperature=pick("temperature", cls.temperature),
            max_tokens=pick("max_tokens", cls.max_tokens),
            timeout=pick("timeout", cls.timeout),
            reasoning_effort=pick("reasoning_effort", cls.reasoning_effort),
            fallback_model=overrides["fallback_model"] or pick("fallback_model", cls.fallback_model),
            fallback_base_url=overrides["fallback_base_url"] or pick("fallback_base_url", cls.fallback_base_url),
            fallback_timeout=pick("fallback_timeout", cls.fallback_timeout),
        )
        return cfg


class LLMClient:
    """Accumulating facade over the two transports.

    ``generate`` is a bound method, so ``generate.__self__`` is ``self`` and the
    coordinator's ``total_tokens_used`` check works unchanged.
    """

    def __init__(
        self,
        config: LLMConfig | None = None,
        openai_client: OpenAICompatibleClient | None = None,
        ollama_client: OllamaClient | None = None,
    ):
        self.config = config or LLMConfig.load()
        self.openai = openai_client or OpenAICompatibleClient(
            model=self.config.model,
            base_url=self.config.base_url,
            timeout=self.config.timeout,
            max_tokens=self.config.max_tokens,
            reasoning_effort=self.config.reasoning_effort,
        )
        self.ollama = ollama_client or OllamaClient(
            model=self.config.fallback_model,
            base_url=self.config.fallback_base_url,
            timeout=self.config.fallback_timeout,
        )
        self.total_tokens_used = 0
        self.total_calls = 0
        # Per-call token split of the most recent successful call, consumed by
        # the coordinator (per-individual attribution) and MetricLogger.
        self.last_call: dict = {}

    def doctor(self) -> dict:
        primary = self.openai.doctor()
        fallback = self.ollama.doctor()
        return {
            "ready": bool(primary.get("ready") or fallback.get("ready")),
            "primary": primary,
            "fallback": fallback,
        }

    def _call(self, system: str, user: str, temperature: float | None = None) -> tuple[str, int]:
        """Try the primary transport, then fall back; raise on total failure.

        On success, records the full prompt/completion/total split in
        ``self.last_call`` for downstream token accounting.
        """
        temp = self.config.temperature if temperature is None else temperature
        last_error: Exception | None = None
        try:
            content, tokens = self.openai.generate(system, user, temp)
            self.last_call = dict(getattr(self.openai, "last_usage", {}) or {})
            return content, tokens
        except Exception as error:  # noqa: BLE001 — any transport error triggers fallback
            last_error = error
        try:
            content, tokens = self.ollama.generate(system, user, temp)
            self.last_call = dict(getattr(self.ollama, "last_usage", {}) or {})
            return content, tokens
        except Exception as error:  # noqa: BLE001
            last_error = error
        raise RuntimeError(f"All LLM transports failed: {last_error}")

    def raw_generate(self, system: str, user: str, temperature: float | None = None) -> str:
        """Raw text generation for the code-synthesis baselines (single/multi-agent).

        Returns the model's raw text (full C or a JSON recipe) with token
        accounting, instead of the Option-B ``Proposal`` parsed by ``generate``.
        """
        content, tokens = self._call(system, user, temperature)
        self.total_tokens_used += tokens
        self.total_calls += 1
        return content

    def generate(self, context: dict) -> Optional[Proposal]:
        """Build the prompt, call the LLM, parse the recipe into a ``Proposal``.

        Returns ``None`` when the response contains no usable operator.
        """
        system, user = build_prompt(context)
        content, tokens = self._call(system, user)
        self.total_tokens_used += tokens
        self.total_calls += 1

        operators = set(context.get("operators") or [])
        try:
            thought, operator_ids = parse_llm_genes(content, operators)
        except (ValueError, json.JSONDecodeError):
            return None
        if not operator_ids:
            return None
        return Proposal(thought=thought, operator_ids=operator_ids)
