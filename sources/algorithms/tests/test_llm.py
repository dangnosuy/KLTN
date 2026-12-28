"""Hermetic tests for the Phase 4.4 LLM client (no network)."""

from __future__ import annotations

import json

import pytest

from algorithms.llm import (
    LLMClient,
    LLMConfig,
    build_prompt,
    parse_llm_genes,
)
from algorithms.coordinator import Proposal


OPS = {"str_encrypt", "opaque_pred", "dead_branch", "api_indirect", "build_strip"}


# ---------------------------------------------------------------- parse_llm_genes
def test_parse_valid_recipe():
    response = json.dumps({
        "thought": "obfuscate the C2 string",
        "genes": [{"operator": "str_encrypt", "seed": 7}, {"operator": "opaque_pred", "seed": 3}],
    })
    thought, ops = parse_llm_genes(response, OPS)
    assert thought == "obfuscate the C2 string"
    assert ops == ("str_encrypt", "opaque_pred")


def test_parse_string_genes_and_noop_drop():
    response = json.dumps({
        "thought": "t",
        "genes": ["str_encrypt", "noop", {"operator": "dead_branch"}],
    })
    _, ops = parse_llm_genes(response, OPS)
    assert ops == ("str_encrypt", "dead_branch")


def test_parse_drops_unknown_and_dedupes():
    response = json.dumps({
        "thought": "t",
        "genes": [
            {"operator": "str_encrypt", "seed": 1},
            {"operator": "not_an_op", "seed": 1},
            {"operator": "str_encrypt", "seed": 2},
        ],
    })
    _, ops = parse_llm_genes(response, OPS)
    assert ops == ("str_encrypt",)


def test_parse_caps_at_max_genes():
    genes = [{"operator": op, "seed": 1} for op in sorted(OPS)]
    response = json.dumps({"thought": "t", "genes": genes})
    _, ops = parse_llm_genes(response, OPS, max_genes=2)
    assert len(ops) == 2


def test_parse_rejects_c_code():
    with pytest.raises(ValueError):
        parse_llm_genes("```c\n#include <stdio.h>\n```", OPS)


def test_parse_rejects_no_json():
    with pytest.raises(ValueError):
        parse_llm_genes("just some prose", OPS)


def test_parse_rejects_missing_keys():
    with pytest.raises(ValueError):
        parse_llm_genes(json.dumps({"thought": "t"}), OPS)


def test_parse_rejects_empty_thought():
    with pytest.raises(ValueError):
        parse_llm_genes(json.dumps({"thought": "  ", "genes": []}), OPS)


# ---------------------------------------------------------------- build_prompt
def test_build_prompt_contains_operators_and_source():
    system, user = build_prompt({
        "trigger_reason": "TRIGGER_LLM_STAGNATION",
        "sample_id": "g1_01_local_thread",
        "operators": ["str_encrypt", "opaque_pred"],
        "op_descriptions": {"str_encrypt": "XOR-decoded string"},
        "source": "int main(void){return 0;}",
    })
    assert "operator recipe" in system.lower() or "Available Operators" in user
    assert "str_encrypt" in user
    assert "opaque_pred" in user
    assert "int main(void){return 0;}" in user
    assert "TRIGGER_LLM_STAGNATION" in user


def test_build_prompt_empty_operators():
    system, user = build_prompt({"source": "x"})
    assert "(none)" in user


# ---------------------------------------------------------------- LLMClient
class _FakeTransport:
    def __init__(self, content=None, tokens=100, error=None):
        self.content = content
        self.tokens = tokens
        self.error = error

    def doctor(self):
        return {"ready": True}

    def generate(self, system, user, temperature):
        if self.error is not None:
            raise RuntimeError(self.error)
        return self.content, self.tokens


def _recipe(ops):
    return json.dumps({"thought": "t", "genes": [{"operator": o, "seed": 1} for o in ops]})


def test_client_generate_returns_proposal_and_counts_tokens():
    primary = _FakeTransport(content=_recipe(["str_encrypt", "dead_branch"]), tokens=120)
    client = LLMClient(config=LLMConfig(), openai_client=primary, ollama_client=_FakeTransport())
    proposal = client.generate({"operators": list(OPS), "source": "int x;"})
    assert isinstance(proposal, Proposal)
    assert proposal.operator_ids == ("str_encrypt", "dead_branch")
    assert client.total_tokens_used == 120
    assert client.total_calls == 1


def test_client_generate_none_on_unparseable():
    primary = _FakeTransport(content="not json at all", tokens=10)
    client = LLMClient(config=LLMConfig(), openai_client=primary, ollama_client=_FakeTransport())
    proposal = client.generate({"operators": list(OPS), "source": "int x;"})
    assert proposal is None
    # tokens still counted for the call that was made
    assert client.total_tokens_used == 10


def test_client_falls_back_when_primary_fails():
    primary = _FakeTransport(error="down")
    fallback = _FakeTransport(content=_recipe(["opaque_pred"]), tokens=30)
    client = LLMClient(config=LLMConfig(), openai_client=primary, ollama_client=fallback)
    proposal = client.generate({"operators": list(OPS), "source": "int x;"})
    assert proposal is not None
    assert proposal.operator_ids == ("opaque_pred",)
    assert client.total_tokens_used == 30


def test_client_raises_when_all_transports_fail():
    client = LLMClient(
        config=LLMConfig(),
        openai_client=_FakeTransport(error="down"),
        ollama_client=_FakeTransport(error="down"),
    )
    with pytest.raises(RuntimeError):
        client.generate({"operators": list(OPS), "source": "int x;"})


def test_generate_is_bound_and_exposes_token_usage():
    # The coordinator reads generate.__self__.total_tokens_used.
    client = LLMClient(config=LLMConfig(), openai_client=_FakeTransport(content=_recipe(["str_encrypt"])), ollama_client=_FakeTransport())
    assert getattr(client.generate, "__self__", None) is client
    client.generate({"operators": list(OPS), "source": "int x;"})
    assert client.total_tokens_used > 0


# ---------------------------------------------------------------- LLMConfig
def test_config_env_override(tmp_path, monkeypatch):
    cfg_file = tmp_path / "llm.json"
    cfg_file.write_text(json.dumps({
        "model": "default/model",
        "base_url": "http://x/v1",
        "temperature": 0.5,
        "max_tokens": 1234,
        "timeout": 99,
        "reasoning_effort": "high",
        "fallback_model": "fb/model",
        "fallback_base_url": "http://y",
        "fallback_timeout": 1,
    }), encoding="utf-8")
    monkeypatch.setenv("THESIS_LLM_MODEL", "env/model")
    monkeypatch.setenv("THESIS_LLM_BASE_URL", "http://env/v1")
    cfg = LLMConfig.load(cfg_file)
    assert cfg.model == "env/model"
    assert cfg.base_url == "http://env/v1"
    assert cfg.temperature == 0.5
    assert cfg.max_tokens == 1234
    assert cfg.fallback_model == "fb/model"
