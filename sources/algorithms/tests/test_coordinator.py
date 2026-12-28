"""Unit tests for the C2 coordinator (`algorithms.coordinator`) — hermetic."""

import random
import unittest
from pathlib import Path

from operators import DATASET_DIR, default_registry, load_program

from algorithms.coordinator import (
    Coordinator,
    CoordinatorConfig,
    Proposal,
    Trigger,
    materialize_proposal,
)
from algorithms.genome import MAX_EDITS

SAMPLE = Path(DATASET_DIR) / "g7_benign_controls" / "g7_01_file_crud.c"


def _load():
    return load_program(SAMPLE)


def _registry():
    return default_registry()


def _coordinator(**kwargs):
    return Coordinator(CoordinatorConfig(**kwargs))


class StagnationTriggerTest(unittest.TestCase):
    def test_triggers_after_patience_no_improvement(self):
        # Gen 0 establishes the baseline (detection 0.8, improvement vs 1.0).
        # Two further generations with no drop -> trigger (N=2).
        c = _coordinator()
        self.assertEqual(c.observe(0.8, 0.0), Trigger.STANDARD)    # gen0: baseline
        self.assertEqual(c.observe(0.8, 0.0), Trigger.STANDARD)    # gen1: counter 1
        self.assertEqual(c.observe(0.8, 0.0), Trigger.STAGNATION)  # gen2: counter 2

    def test_improvement_resets_counter(self):
        c = _coordinator()
        c.observe(0.8, 0.0)  # baseline 0.8
        c.observe(0.8, 0.0)  # counter 1
        c.observe(0.6, 0.0)  # detection dropped -> reset
        self.assertEqual(c.stagnation_counter, 0)
        c.observe(0.6, 0.0)  # counter 1
        self.assertEqual(c.observe(0.6, 0.0), Trigger.STAGNATION)  # counter 2


class FailureTriggerTest(unittest.TestCase):
    def test_failure_rate_threshold(self):
        c = _coordinator()
        # First observation shows improvement (no stagnation), but failure rate high.
        c.observe(0.5, 0.0)  # best was 1.0 -> improvement, counter reset
        self.assertEqual(c.observe(0.5, 0.6), Trigger.FAILURE)

    def test_below_threshold_no_trigger(self):
        c = _coordinator()
        c.observe(0.5, 0.0)
        self.assertEqual(c.observe(0.5, 0.49), Trigger.STANDARD)


class BudgetTest(unittest.TestCase):
    def test_no_generate_is_exhausted(self):
        self.assertTrue(_coordinator().llm_budget_exhausted)

    def test_call_limit_enforced(self):
        c = _coordinator(max_llm_calls=2)
        c.generate = lambda ctx: Proposal(thought="t", operator_ids=("str_encrypt",))
        program, registry = _load(), _registry()
        rng = random.Random(0)
        out1 = c.run_llm(program, registry, rng, {})
        out2 = c.run_llm(program, registry, rng, {})
        out3 = c.run_llm(program, registry, rng, {})
        self.assertEqual(len(out1), 1)
        self.assertEqual(len(out2), 1)
        self.assertEqual(len(out3), 0)  # budget exhausted
        self.assertEqual(c.llm_calls, 2)
        self.assertTrue(c.llm_budget_exhausted)

    def test_token_limit_enforced(self):
        class Client:
            def __init__(self):
                self.total_tokens_used = 100

            def generate(self, ctx):
                return Proposal(operator_ids=("str_encrypt",))

        client = Client()
        c = _coordinator(max_llm_tokens=50)
        c.generate = client.generate  # bound method -> __self__ is client
        self.assertTrue(c.llm_budget_exhausted)


class RunLLMTest(unittest.TestCase):
    def test_origin_tagged_and_materialized(self):
        c = _coordinator()
        c.generate = lambda ctx: Proposal(thought="encrypt", operator_ids=("str_encrypt",))
        program, registry = _load(), _registry()
        rng = random.Random(1)
        # Force a trigger generation label: observe twice to advance generation.
        c.observe(0.8, 0.0)
        c.observe(0.8, 0.0)  # -> STAGNATION, generation == 1
        out = c.run_llm(program, registry, rng, {})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].origin, "llm:gen1")
        self.assertEqual(len(out[0].genome.edits), 1)
        self.assertEqual(out[0].genome.edits[0].op, "str_encrypt")

    def test_none_proposal_returns_empty(self):
        c = _coordinator()
        c.generate = lambda ctx: None
        program, registry = _load(), _registry()
        self.assertEqual(c.run_llm(program, registry, random.Random(0), {}), [])
        self.assertEqual(c.llm_calls, 0)


class TokenAttributionTest(unittest.TestCase):
    """Cluster #1: LLM-origin individuals carry the producing call's tokens."""

    @staticmethod
    def _client(total, tokens):
        class Client:
            def __init__(self):
                self.total_tokens_used = total
                self.last_call = {"total_tokens": tokens}

            def generate(self, ctx):
                return Proposal(thought="t", operator_ids=("str_encrypt",))

        return Client()

    def test_llm_individual_carries_call_tokens(self):
        c = _coordinator()
        client = self._client(total=150, tokens=150)
        c.generate = client.generate  # bound method -> __self__ is the client
        program, registry = _load(), _registry()
        out = c.run_llm(program, registry, random.Random(0), {})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].llm_tokens, 150)
        self.assertEqual(c.last_call.get("total_tokens"), 150)

    def test_parse_failure_still_records_usage(self):
        c = _coordinator()
        client = self._client(total=80, tokens=80)
        fn = lambda ctx: None
        fn.__self__ = client  # function objects accept attributes
        c.generate = fn
        program, registry = _load(), _registry()
        self.assertEqual(c.run_llm(program, registry, random.Random(0), {}), [])
        self.assertEqual(c.last_call.get("total_tokens"), 80)
        self.assertEqual(client.total_tokens_used, 80)

    def test_plain_function_generate_tolerates_no_client(self):
        # Existing-style fakes (no __self__) must not crash the attribution path.
        c = _coordinator()
        c.generate = lambda ctx: Proposal(operator_ids=("str_encrypt",))
        program, registry = _load(), _registry()
        out = c.run_llm(program, registry, random.Random(0), {})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].llm_tokens, 0)


class MaterializeTest(unittest.TestCase):
    def test_resolves_and_caps(self):
        program, registry = _load(), _registry()
        g = materialize_proposal(program, registry, random.Random(2),
                                 ("str_encrypt", "str_encrypt", "api_indirect"),
                                 max_edits=MAX_EDITS)
        # Duplicate operator requests resolve to distinct anchors (identity-deduped),
        # and every edit stays within the requested operator set.
        ids = [e.identity for e in g.edits]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue({e.op for e in g.edits} <= {"str_encrypt", "api_indirect"})
        self.assertLessEqual(len(g.edits), 3)

    def test_unknown_operator_ignored(self):
        program, registry = _load(), _registry()
        g = materialize_proposal(program, registry, random.Random(2), ("nope",))
        self.assertEqual(len(g.edits), 0)


class ConfigTest(unittest.TestCase):
    def test_roundtrip(self):
        cfg = CoordinatorConfig()
        self.assertEqual(CoordinatorConfig.from_dict(cfg.to_dict()), cfg)

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            CoordinatorConfig(failure_rate_threshold=1.5)


if __name__ == "__main__":
    unittest.main()
