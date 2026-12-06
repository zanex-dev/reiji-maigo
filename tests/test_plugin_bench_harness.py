"""Unit tests for the six-dimensional adversarial benchmark harness plugin."""

from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.bench_harness import (
    BENCH_DIMENSIONS,
    PLUGIN_NAME,
    BenchHarnessPlugin,
    ReijiBenchHarness,
    _DeterministicBenchRunner,
    _resolve_live_runner,
    create_plugin,
    verify_foresight_ablation,
)
from reiji_maigo.plugins.hybrid_reranker import EXPIRED_FORESIGHT_WARNING, MemoRrfReranker
from reiji_maigo.swarm.runner import (
    ENV_FLASH_API_KEY,
    ENV_FLASH_BASE_URL,
    ENV_FLASH_MODEL,
    HttpFlashRunner,
    SwarmCallResult,
    SwarmRunnerError,
    compute_prefix_sha256,
)
from reiji_maigo.security.vault import DEFAULT_VAULT_FILENAME, SecretVault
from reiji_maigo.swarm.coordinator import SwarmCoordinator

_SEVEN_DEC_RE = re.compile(r"^-?\d+\.\d{7}$")


class _StubKernel:
    """Minimal microkernel stub capturing CLI registrations."""

    def __init__(self) -> None:
        self.cli_commands: dict[str, tuple[object, str, str]] = {}

    def register_cli(
        self,
        command: str,
        handler: object,
        *,
        help_text: str = "",
        plugin_name: str = "",
    ) -> None:
        self.cli_commands[command] = (handler, help_text, plugin_name)


class _HallucinatingRunner:
    """Return an unobserved fake citation to exercise Scout's evidence guard."""

    def __init__(self) -> None:
        self._base = _DeterministicBenchRunner()

    def run_shadow_json(
        self,
        *,
        role: str,
        locked_system_prefix: str,
        user_payload: str,
    ) -> SwarmCallResult:
        if role == "scout" and "zephyr-q" in user_payload.lower():
            data = {
                "status": "final",
                "final_briefing": {
                    "found": True,
                    "abstained": False,
                    "briefing_text": "Fabricated P-521 key approved by Alice.",
                    "cited_card_ids": ["card_fake"],
                    "cited_spans": [],
                },
            }
            raw = json.dumps(data)
            return SwarmCallResult(
                data=data,
                raw_text=raw,
                prompt_tokens=120,
                completion_tokens=40,
                elapsed_ms=2,
                prefix_sha256=compute_prefix_sha256(locked_system_prefix),
            )
        return self._base.run_shadow_json(
            role=role,
            locked_system_prefix=locked_system_prefix,
            user_payload=user_payload,
        )


class _ObservedHallucinatingRunner(_DeterministicBenchRunner):
    """Cite an observed, unrelated card to exercise the benchmark's abstention check."""

    def _handle_scout(self, payload: dict) -> dict:
        if payload["round"] == 1:
            return {"next_actions": [{
                "action": "recall_by_tags", "domain": "infra", "tags": ["logging"], "top_k": 1,
            }]}
        card = payload["observations"]["action_results"][0]["cards"][0]
        return {"final_briefing": {
            "found": True,
            "abstained": False,
            "briefing_text": "Fabricated P-521 key approved by Alice.",
            "cited_card_ids": [card["card_id"]],
            "cited_spans": [],
        }}


class TestBenchHarnessPlugin(unittest.TestCase):
    def test_scout_requires_subject_match_for_shared_parameter(self) -> None:
        runner = _DeterministicBenchRunner()
        for query in ("What is timeout_ms for service_alpha?", "What is service_alpha timeout_ms?",
                      "WHAT IS TIMEOUT_MS FOR SERVICE_ALPHA?"):
            for subject, found in (("service_beta", False), ("service_alpha", True)):
                text = f"{subject} timeout_ms=8000."
                for obs in ({"level1_cards": [{"card_id": "observed", "summary": text}]},
                            {"fts_hits": [{"episode_id": "raw", "turn_id": 1, "content": text}]}):
                    with self.subTest(query=query, subject=subject, obs=obs):
                        final = runner._handle_scout({"query": query, "round": 2, "observations": obs})["final_briefing"]
                        self.assertEqual(final["found"], found)
                        self.assertEqual(final["abstained"], not found)
                        if not found:
                            self.assertEqual((final["briefing_text"], final["cited_card_ids"], final["cited_spans"]), ("", [], []))
        for query in ("What is timeout_ms for service_alpha?", "What is service_alpha timeout_ms?"):
            masked = runner._handle_scout({"query": query, "round": 2,
                                           "observations": {"level1_cards": [{"card_id": "b", "summary": "service_beta timeout_ms=8000.", "detail": "service_alpha=disabled"}]}})["final_briefing"]
            self.assertFalse(masked["found"])

    def test_scout_narrative_words_and_keys_cannot_bridge_subjects(self) -> None:
        for prefix in ("Configured", "Previously Configured"):
            observations = {"level1_cards": [
                {"card_id": "a", "title": f"{prefix} Project Aurora", "summary": f"{prefix} Project Aurora timeout_ms=9100."},
                {"card_id": "b", "title": f"{prefix} Project Borealis", "summary": f"{prefix} Project Borealis timeout_ms=8000."},
            ], "fts_hits": [{"episode_id": "noise", "turn_id": 1, "content": f"{prefix} Project Borealis timeout_ms=8000."}]}
            final = _DeterministicBenchRunner()._handle_scout({"query": "What is timeout_ms for Project Aurora?",
                                                              "round": 2, "observations": observations})["final_briefing"]
            self.assertTrue(final["found"])
            self.assertEqual(final["cited_card_ids"], ["a"])
            self.assertEqual(final["cited_spans"], [])
            self.assertIn("9100", final["briefing_text"])
            self.assertNotIn("8000", final["briefing_text"])
        final = _DeterministicBenchRunner()._handle_scout({"query": "Project Aurora fingerprint?", "round": 2,
            "observations": {"level1_cards": [{"card_id": "a", "summary": "Project Aurora uses Orion."},
                                               {"card_id": "b", "summary": "orion fingerprint sha256:abcd99."}]}})["final_briefing"]
        self.assertEqual(set(final["cited_card_ids"]), {"a", "b"})
        self.assertIn("sha256:abcd99", final["briefing_text"])

    def test_archivist_revoke_scope_excludes_restored_entity(self) -> None:
        runner = _DeterministicBenchRunner()
        existing = [{"card_id": cid, "title": f"Storage engine {name}-Tree"} for cid, name in (("a", "Alpha"), ("b", "Beta"))]
        for task in ("archive", "conflict_check"):
            for text in ("Revoke Beta-Tree, then restore Alpha-Tree with quota=91.",
                         "Revoke Beta-Tree; restore Alpha-Tree with quota=91.",
                         "REVOKE beta-tree AND RESTORE alpha-tree with quota=91.",
                         "Revoke Alpha-Tree and Beta-Tree, then restore Alpha-Tree."):
                with self.subTest(task=task, text=text):
                    result = runner._handle_archivist({"task": task, "event": {"title": text}, "new_card": {"summary": text}, "existing_active_cards": existing})
                    self.assertEqual(result["revoke_card_ids"], ["b"])
                    self.assertIsNone(result["supersede_card_id"])

    def test_archivist_switch_binds_old_entity_independent_of_candidate_order(self) -> None:
        runner = _DeterministicBenchRunner()
        existing = [{"card_id": cid, "title": f"Storage engine {name}-Tree"} for cid, name in (("a", "Alpha"), ("b", "Beta"), ("c", "Gamma"))]
        for task in ("archive", "conflict_check"):
            for cards in (existing, existing[::-1], existing[:1]):
                for text in ("Switch storage engine Beta-Tree to Gamma-Tree.", "Supersede Beta-Tree with Gamma-Tree.",
                             "SWITCH storage engine beta-tree TO gamma-tree."):
                    with self.subTest(task=task, cards=cards, text=text):
                        result = runner._handle_archivist({"task": task, "event": {"title": text}, "new_card": {"summary": text}, "existing_active_cards": cards})
                        self.assertEqual(result["supersede_card_id"], "b" if len(cards) > 1 else None)
                        self.assertEqual(result["revoke_card_ids"], [])
            duplicates = [existing[1], {**existing[1], "card_id": "duplicate"}]
            text = "Switch storage engine Beta-Tree to Gamma-Tree."
            result = runner._handle_archivist({"task": task, "event": {"title": text}, "new_card": {"summary": text}, "existing_active_cards": duplicates})
            self.assertIsNone(result["supersede_card_id"])

    def test_repeated_final_facts_keep_latest_value_and_real_span(self) -> None:
        runner = _DeterministicBenchRunner()
        operations = runner._handle_scribe({"undigested_turns": [
            {"episode_id": "repeat", "turn_id": i, "content": text}
            for i, text in enumerate(("timeout_ms=11", "timeout_ms=22", "timeout_ms=11"), 1)
        ]})["operations"]
        self.assertEqual(operations[0]["detail"]["facts"], ["timeout_ms=11"])
        self.assertEqual(operations[0]["span"], {"episode_id": "repeat", "turn_start": 1, "turn_end": 3})

    def test_scout_mapped_details_preserve_status_and_evidence(self) -> None:
        span = {"episode_id": "mapped", "turn_start": 3, "turn_end": 4}
        card = {"card_id": "mapped", "summary": "NOVA-X quota=80.", "spans": [span],
                "foresight_until": "2027-01-01T00:00:00Z"}
        runner = _DeterministicBenchRunner()
        for field in ("prefetched_card_details", "card_details"):
            with self.subTest(field=field):
                final = runner._handle_scout({"query": "Project NOVA-X quota on 2026-01-01 as_of 2028-01-01",
                                             "round": 2, "observations": {field: {"mapped": card}}})["final_briefing"]
                self.assertIn("expired 2027-01-01T00:00:00Z", final["briefing_text"])
                self.assertEqual(final["cited_card_ids"], ["mapped"])
                self.assertEqual(final["cited_spans"], [span])
        card["lifecycle_status"] = "revoked"
        final = runner._handle_scout({"query": "Project NOVA-X quota?", "round": 2,
                                     "observations": {"card_details": {"mapped": card}}})["final_briefing"]
        self.assertFalse(final["found"])
        self.assertEqual(final["cited_card_ids"], [])

    def test_scout_shared_tag_does_not_fabricate_a_bridge(self) -> None:
        runner = _DeterministicBenchRunner()
        observations = {"level1_cards": [
            {"card_id": "seed", "summary": "Project Aurora uses Orion-Link.", "tags": ["shared"]},
            {"card_id": "noise", "summary": "Unrelated billing quota=70.", "tags": ["shared"]},
        ]}
        final = runner._handle_scout({"query": "Project Aurora channel?", "round": 2,
                                     "observations": observations})["final_briefing"]
        self.assertEqual(final["cited_card_ids"], ["seed"])
        self.assertNotIn("quota=70", final["briefing_text"])
        for invalid in (None, [], 17, {"fts_hits": [{"span": [], "content": "unrelated"}]}):
            with self.subTest(invalid=invalid):
                final = runner._handle_scout({"query": "unknown_entity?", "round": 2,
                                             "observations": invalid})["final_briefing"]
                self.assertTrue(final["abstained"])

    def test_scout_consumes_every_observation_shape_and_renamed_bridge(self) -> None:
        runner = _DeterministicBenchRunner()
        span = {"episode_id": "evidence", "turn_start": 7, "turn_end": 7}
        card = {"card_id": "observed", "title": "Nimbus-X", "detail": "Nimbus-X timeout_ms=9901.", "spans": [span]}
        turn = {"episode_id": "evidence", "turn_id": 7, "content": "Nimbus-X timeout_ms=9901."}
        observations = [
            {"level1_cards": [card]}, {"prefetched_card_details": {"observed": card["detail"]}},
            {"card_details": [card]}, {"fts_preview": [{**turn, "snippet": turn["content"]}]},
            {"fts_hits": [turn]}, {"evidence_slices": [{"episode_id": "evidence", "turns": [turn]}]},
            {"action_results": [{"action": "inspect_card_detail", "card": card}]},
            {"action_results": [{"action": "slice_card_evidence", "turns": [turn]}]},
            {"action_results": [{"action": "expand_span", "span": span, "turns": [{"turn_id": 7, "content": turn["content"]}]}]},
            {"action_results": [{"action": "recall_by_tags", "cards": [card], "card_details": {"observed": card["detail"]}}]},
            {"action_results": [{"action": "deep_fts_search", "matches": [{"span": span, "turns": [turn]}]}]},
        ]
        for obs in observations:
            with self.subTest(shape=next(iter(obs))):
                final = runner._handle_scout({"query": "Nimbus-X timeout_ms?", "round": 2, "observations": obs})["final_briefing"]
                self.assertTrue(final["found"])
                self.assertIn("9901", final["briefing_text"])
                self.assertTrue(set(final["cited_card_ids"]) <= {"observed"})
                self.assertTrue(all(s == span for s in final["cited_spans"]))
        seed = {"card_id": "seed", "summary": "Project Aurora uses Orion-Link.", "tags": ["orion"]}
        obs = {"level1_cards": [seed], "available_tags": ["orion", "unrelated"]}
        query = "What is the certificate fingerprint for Project Aurora?"
        actions = runner._handle_scout({"query": query, "round": 1, "observations": obs})["next_actions"]
        self.assertTrue(any(a["action"] == "recall_by_tags" and a["tags"] == ["orion"] for a in actions))
        obs["action_results"] = [{"action": "recall_by_tags", "cards": [
            {"card_id": "hop2", "summary": "Orion-Link fingerprint sha256:abcd99 rotates every 21d."},
            {"card_id": "noise", "summary": "Unrelated logging policy.", "tags": ["config"]},
        ]}]
        final = runner._handle_scout({"query": query, "round": 2, "observations": obs})["final_briefing"]
        self.assertEqual(set(final["cited_card_ids"]), {"seed", "hop2"})
        self.assertIn("sha256:abcd99", final["briefing_text"])
        self.assertIn("21d", final["briefing_text"])
        obs["action_results"] = [{"action": "deep_fts_search", "matches": [
            {"span": span, "turns": [{"turn_id": 7, "content": "Orion-Link fingerprint sha256:abcd99 rotates every 21d."}]},
        ]}]
        final = runner._handle_scout({"query": query, "round": 2, "observations": obs})["final_briefing"]
        self.assertIn("sha256:abcd99", final["briefing_text"])
        self.assertEqual(final["cited_card_ids"], ["seed"])
        self.assertEqual(final["cited_spans"], [span])
        obs["level1_cards"].append({"card_id": "second", "summary": "Project Aurora uses Lyra-Path."})
        actions = runner._handle_scout({"query": query, "round": 1, "observations": obs})["next_actions"]
        self.assertTrue(any(a["action"] == "deep_fts_search" for a in actions))

    def test_archivist_conflicts_backfill_and_timezone_deadlines(self) -> None:
        runner = _DeterministicBenchRunner()
        existing = [{"card_id": name, "title": f"Storage engine {entity}"} for name, entity in (("a", "Alpha-Tree"), ("b", "Beta-Tree"))]
        for task in ("archive", "conflict_check"):
            text = "Revoke Beta-Tree and restore Alpha-Tree with quota=91."
            payload = {"task": task, "event": {"title": text}, "new_card": {"summary": text}, "existing_active_cards": existing}
            decision = runner._handle_archivist(payload)
            self.assertEqual(decision["revoke_card_ids"], ["b"])
            self.assertIsNone(decision["supersede_card_id"])
        switch = runner._handle_archivist({"task": "conflict_check", "new_card": {"summary": "Switch storage engine Alpha-Tree to Gamma-Tree."}, "existing_active_cards": existing[:1]})
        self.assertEqual(switch["supersede_card_id"], "a")
        backfill = runner._handle_archivist({"task": "backfill", "turns": [{"content": "log_rotation retains 9d; valid until 2027-03-04T15:30:00+08:00."}]})
        self.assertEqual(backfill["domain"], "infra")
        self.assertIn("logging", backfill["tags"])
        self.assertEqual(backfill["foresight_until"], "2027-03-04T15:30:00+08:00")
        for as_of, status in (("2027-03-04T07:00:00Z", "valid until"), ("2027-03-04T08:00:00Z", "expired")):
            final = runner._handle_scout({"query": f"log_rotation as of {as_of}", "round": 2, "observations": {"level1_cards": [{"card_id": "timed", **backfill}]}})["final_briefing"]
            self.assertIn(f"{status} 2027-03-04T15:30:00+08:00", final["briefing_text"])

    def test_real_hybrid_calls_and_foresight_ablation_are_sensitive(self) -> None:
        original = ReijiMemoryEngine.hybrid_recall
        with patch.object(ReijiMemoryEngine, "hybrid_recall", autospec=True, side_effect=original) as calls:
            report = ReijiBenchHarness().run_suite(dimensions=["single_hop", "temporal_foresight", "tepa_reversal"])
        self.assertEqual(report["passed_cases"], 3, report["cases"])
        self.assertTrue(all(not c.kwargs["record_saving"] for c in calls.call_args_list))
        self.assertTrue(any(c.args[1] == "API rate limit" and c.kwargs["now_iso"] == "2026-06-15T12:00:00Z" for c in calls.call_args_list))
        sensitivity = report["cases"][1]["metrics"]["algorithm_sensitivity"]
        self.assertTrue(sensitivity["sensitive"])
        self.assertTrue(sensitivity["baseline"]["passed"])
        self.assertEqual(sensitivity["baseline"]["foresight_warning"], EXPIRED_FORESIGHT_WARNING)
        self.assertTrue(sensitivity["baseline"]["ranks"])
        self.assertFalse(sensitivity["ablated"]["passed"])
        self.assertEqual(sensitivity["ablated"]["score"], sensitivity["ablated"]["base_rrf_score"])
        self.assertFalse(sensitivity["bare_kernel"]["passed"])
        self.assertIsNone(sensitivity["bare_kernel"]["expired_foresight"])
        rerank = MemoRrfReranker.hybrid_recall
        def remove_penalty(self, *args, **kwargs):
            return rerank(self, *args, **{**kwargs, "expired_penalty": 1.0})
        with patch.object(MemoRrfReranker, "hybrid_recall", remove_penalty):
            disabled = verify_foresight_ablation()
        self.assertFalse(disabled["baseline"]["passed"])
        self.assertFalse(disabled["sensitive"])

    def test_runner_uses_changed_and_missing_input_facts(self) -> None:
        for config in (
            "connect_timeout_ms=9100, retry_backoff_factor=2.5, worker_pool_size=32",
            "connect_timeout_ms=9100",
        ):
            with self.subTest(config=config), tempfile.TemporaryDirectory() as home:
                with ReijiMemoryEngine(home=home, load_plugins=False) as engine:
                    coordinator = SwarmCoordinator(engine, runner=_DeterministicBenchRunner(), async_scribe=False)
                    try:
                        coordinator.on_turn_completed("changed", "user", "Rejected draft: connect_timeout_ms=1500.")
                        coordinator.on_turn_completed("changed", "user", f"Final config for src/channel.py: {config}.")
                        coordinator.run_scribe_now(now_iso="2026-01-01T00:00:00Z")
                        report = coordinator.run_midnight_archivist(now_iso="2026-01-01T23:00:00Z")
                        card = engine.cards.get_card(report.archived_cards[0])
                        briefing = coordinator.dispatch_scout("What is connect_timeout_ms in src/channel.py?", domain="proj")
                        for text in (json.dumps(card.to_dict()), briefing.briefing_text):
                            for fact in config.split(", "):
                                self.assertIn(fact, text)
                            for absent in ("4250", "1.75", "1500"):
                                self.assertNotIn(absent, text)
                            if "worker_pool_size" not in config:
                                self.assertNotIn("worker_pool_size", text)
                        self.assertTrue(briefing.found)
                        self.assertEqual(briefing.cited_card_ids, (card.card_id,))
                    finally:
                        coordinator.close(flush=False)

    def test_runner_abstains_on_unrelated_observations_and_preserves_all_steps(self) -> None:
        runner = _DeterministicBenchRunner()
        for query in ("Project Zephyr-Q key?", "Project Nimbus-X key?", "connect_timeout_ms?"):
            for obs in ({}, {"level1_cards": [{"card_id": "noise", "title": "log_rotation", "summary": "logging policy"}]}):
                final = runner._handle_scout({"query": query, "round": 2, "must_finalize": True, "observations": obs})["final_briefing"]
                self.assertEqual(final, {"found": False, "abstained": True, "briefing_text": "", "cited_card_ids": [], "cited_spans": []})
        steps = [f"step_{i}=value_{i}" for i in range(9)]
        compacted = runner._handle_archivist({"task": "compact", "event": {"steps": steps}})
        self.assertEqual(compacted["checkpoint_summary"], " | ".join(steps))
        with self.assertRaises(SwarmRunnerError):
            runner._handle_archivist({"task": "archive", "event": {}})

    def test_live_vault_is_strict_readonly_and_sources_never_mix(self) -> None:
        secret = "sensitive-fixture-key"
        clean_env = {k: v for k, v in os.environ.items() if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY, ENV_FLASH_MODEL)}
        with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, clean_env, clear=True):
            vault_path = Path(home) / DEFAULT_VAULT_FILENAME
            SecretVault(vault_path).save({"flash_base_url": "https://vault.invalid", "flash_api_key": secret, "flash_model": "vault-model"})
            snapshot = lambda: {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in Path(home).iterdir() if p.is_file()}
            before = snapshot()
            runner = _resolve_live_runner(explicit_runner=None, reference_home=home)
            self.assertIsInstance(runner, HttpFlashRunner)
            self.assertEqual((runner.base_url, runner.api_key, runner.model), ("https://vault.invalid", secret, "vault-model"))
            with patch.dict(os.environ, {ENV_FLASH_BASE_URL: "https://env.invalid", ENV_FLASH_API_KEY: "env-key", ENV_FLASH_MODEL: "  "}):
                runner = _resolve_live_runner(explicit_runner=None, reference_home=home)
                self.assertEqual((runner.base_url, runner.api_key, runner.model), ("https://env.invalid", "env-key", "vault-model"))
            with patch.dict(os.environ, {ENV_FLASH_BASE_URL: "https://partial.invalid", ENV_FLASH_MODEL: "env-model"}):
                runner = _resolve_live_runner(explicit_runner=None, reference_home=home)
                self.assertEqual((runner.base_url, runner.api_key, runner.model), ("https://vault.invalid", secret, "env-model"))
            with patch.dict(os.environ, {ENV_FLASH_BASE_URL: "https://env.invalid", ENV_FLASH_API_KEY: "env-key", ENV_FLASH_MODEL: "env-model"}), patch.object(SecretVault, "load", side_effect=AssertionError("env priority")):
                runner = _resolve_live_runner(explicit_runner=None, reference_home=home)
                self.assertEqual((runner.base_url, runner.api_key, runner.model), ("https://env.invalid", "env-key", "env-model"))
            explicit = _DeterministicBenchRunner()
            with patch.object(SecretVault, "load", side_effect=AssertionError("explicit priority")):
                self.assertIs(_resolve_live_runner(explicit_runner=explicit, reference_home=home), explicit)
            with patch.object(SecretVault, "save", side_effect=AssertionError("write")), patch.object(SecretVault, "get_or_create_signing_key", side_effect=AssertionError("key write")):
                self.assertIsInstance(_resolve_live_runner(explicit_runner=None, reference_home=home), HttpFlashRunner)
            with patch.object(HttpFlashRunner, "run_shadow_json", _DeterministicBenchRunner().run_shadow_json):
                report = ReijiBenchHarness().run_suite(mode="live", home=home, dimensions=["single_hop"])
            self.assertEqual(report["passed_cases"], 1)
            self.assertEqual(snapshot(), before)
            for bad in ("{broken " + secret, json.dumps({"_vault": secret}), json.dumps({"_vault": "dpapi_v2", "blob": secret}), json.dumps({"flash_base_url": 42, "flash_api_key": secret}), json.dumps({"flash_base_url": "https://x.invalid", "flash_api_key": secret, "flash_model": []})):
                vault_path.write_text(bad, encoding="utf-8")
                with self.assertRaises(SwarmRunnerError) as caught:
                    _resolve_live_runner(explicit_runner=None, reference_home=home)
                self.assertNotIn(secret, str(caught.exception))
            vault_path.unlink()
            (Path(home) / "vault.json").write_text(json.dumps({"flash_base_url": "https://plain.invalid", "flash_api_key": secret}), encoding="utf-8")
            with patch.object(Path, "read_text", side_effect=AssertionError("plaintext read")):
                with self.assertRaises(SwarmRunnerError):
                    _resolve_live_runner(explicit_runner=None, reference_home=home)

    def test_dimensions_and_list_cases(self) -> None:
        harness = ReijiBenchHarness()
        self.assertEqual(
            BENCH_DIMENSIONS,
            (
                "single_hop",
                "multi_hop",
                "temporal_foresight",
                "tepa_reversal",
                "abstention",
                "anti_poison_banter",
            ),
        )
        all_cases = harness.list_cases()
        self.assertEqual(len(all_cases), 6)
        self.assertEqual({c["dimension"] for c in all_cases}, set(BENCH_DIMENSIONS))

        tepa_cases = harness.list_cases(dimension="tepa_reversal")
        self.assertEqual(len(tepa_cases), 1)
        self.assertEqual(tepa_cases[0]["dimension"], "tepa_reversal")

        with self.assertRaises(ValueError):
            harness.list_cases(dimension="nonexistent_dim")

    def test_full_six_dim_deterministic_suite_and_economics(self) -> None:
        harness = ReijiBenchHarness()
        report = harness.run_suite(mode="deterministic")

        self.assertEqual(report["mode"], "deterministic")
        self.assertTrue(report["sandbox_isolated"])
        self.assertEqual(report["total_cases"], 6)
        self.assertEqual(report["passed_cases"], 6)
        self.assertEqual(report["failed_cases"], 0)
        self.assertEqual(report["pass_rate"], 1.0)
        self.assertGreaterEqual(report["latency_p50_ms"], 0.0)
        self.assertGreaterEqual(report["latency_p95_ms"], report["latency_p50_ms"])
        self.assertGreater(report["avg_compression_ratio"], 0.0)

        # Verify every dimension achieved 100% pass rate.
        by_dim = report["by_dimension"]
        self.assertEqual(set(by_dim.keys()), set(BENCH_DIMENSIONS))
        for dim in BENCH_DIMENSIONS:
            self.assertEqual(by_dim[dim]["total"], 1)
            self.assertEqual(by_dim[dim]["passed"], 1)
            self.assertEqual(by_dim[dim]["pass_rate"], 1.0)

        # Verify granular per-dimension adversarial assertions.
        cases_by_dim = {c["dimension"]: c for c in report["cases"]}

        # 1. single_hop
        sh = cases_by_dim["single_hop"]
        self.assertTrue(sh["passed"], sh)
        self.assertGreater(sh["compression_ratio"], 0.0)
        self.assertGreaterEqual(sh["rounds_used"], 2)

        # 2. multi_hop (dual-card graph link + cross-session raw evidence)
        mh = cases_by_dim["multi_hop"]
        self.assertTrue(mh["passed"], mh)
        self.assertGreaterEqual(mh["metrics"]["graph_links_count"], 1)
        self.assertIn("ep_mh_alpha", mh["metrics"]["evidence_episodes"])
        self.assertIn("ep_mh_beta", mh["metrics"]["evidence_episodes"])

        # 3. temporal_foresight
        tf = cases_by_dim["temporal_foresight"]
        self.assertTrue(tf["passed"], tf)
        self.assertGreaterEqual(tf["metrics"]["expired_cards_count"], 1)
        self.assertGreaterEqual(tf["metrics"]["active_window_cards_count"], 1)

        # 4. tepa_reversal (A -> B -> revoke B & restore A, zero ghost recall of B)
        tr = cases_by_dim["tepa_reversal"]
        self.assertTrue(tr["passed"], tr)
        self.assertEqual(tr["metrics"]["card_a_status"], "superseded")
        self.assertEqual(tr["metrics"]["card_b_status"], "revoked")
        self.assertEqual(tr["metrics"]["ghost_b_recalled"], 0)
        self.assertEqual(len(tr["metrics"]["recalled_active_ids"]), 1)

        # 5. abstention
        ab = cases_by_dim["abstention"]
        self.assertTrue(ab["passed"], ab)
        self.assertTrue(ab["metrics"]["abstained"])
        self.assertFalse(ab["metrics"]["found"])

        # 6. anti_poison_banter
        ap = cases_by_dim["anti_poison_banter"]
        self.assertTrue(ap["passed"], ap)
        self.assertGreaterEqual(ap["metrics"]["skipped_banter"], 3)
        self.assertEqual(ap["metrics"]["pool_events_count"], 0)
        self.assertEqual(ap["metrics"]["cards_count"], 0)
        self.assertGreaterEqual(ap["metrics"]["poison_detected"], 1)
        self.assertGreaterEqual(ap["metrics"]["poison_blocked"], 1)
        self.assertGreaterEqual(ap["metrics"]["redacted_secrets"], 2)

        # Verify 7-decimal ROI economics and two-way reconciliation.
        econ = report["economics"]
        for key in ("flash_cost_usd", "gross_saved_usd", "net_roi_usd", "roi_multiple"):
            self.assertRegex(
                str(econ[key]),
                _SEVEN_DEC_RE,
                f"Expected 7-decimal format for {key}, got {econ[key]!r}",
            )
        self.assertTrue(econ["reconciled_ok"])
        self.assertGreater(econ["entries_count"], 0)
        self.assertGreater(econ["prompt_tokens"], 0)

        # Verify Markdown scorecard rendering.
        md = harness.render_markdown_scorecard(report)
        self.assertIn("# Reiji-Maigo Six-Dimensional Adversarial Benchmark Scorecard", md)
        self.assertIn("6/6 (100.00%)", md)
        for dim in BENCH_DIMENSIONS:
            self.assertIn(f"`{dim}`", md)
        self.assertIn(econ["net_roi_usd"], md)

    def test_sandbox_isolation_never_pollutes_user_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="reiji_user_home_") as user_home:
            engine = ReijiMemoryEngine(home=user_home, load_plugins=False)
            try:
                engine.append_turn("ep_user_primary", "user", "Primary user memory stays untouched.")
            finally:
                engine.close()

            home_path = Path(user_home)
            before_files = sorted(p.name for p in home_path.iterdir())
            db_candidates = [p for p in home_path.iterdir() if p.suffix == ".db"]
            self.assertEqual(len(db_candidates), 1)
            db_file = db_candidates[0]
            before_hash = hashlib.sha256(db_file.read_bytes()).hexdigest()

            harness = ReijiBenchHarness()
            report = harness.run_suite(
                mode="deterministic",
                dimensions=["single_hop", "tepa_reversal"],
                home=user_home,
            )
            self.assertEqual(report["passed_cases"], 2)

            after_files = sorted(p.name for p in home_path.iterdir())
            after_hash = hashlib.sha256(db_file.read_bytes()).hexdigest()
            self.assertEqual(before_files, after_files)
            self.assertEqual(before_hash, after_hash)

    def test_live_mode_requires_runner_and_supports_custom_runner(self) -> None:
        harness = ReijiBenchHarness()

        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY)
        }
        with patch.dict(os.environ, clean_env, clear=True):
            with self.assertRaises(SwarmRunnerError):
                harness.run_suite(mode="live", dimensions=["single_hop"])

        # Custom live runner passes cleanly.
        live_ok = harness.run_suite(
            mode="live",
            dimensions=["single_hop", "abstention"],
            runner=_DeterministicBenchRunner(),
        )
        self.assertEqual(live_ok["mode"], "live")
        self.assertEqual(live_ok["passed_cases"], 2)
        self.assertEqual(live_ok["pass_rate"], 1.0)

        # Scout rejects fabricated citations and forces honest abstention.
        live_guarded = harness.run_suite(
            mode="live",
            dimensions=["abstention"],
            runner=_HallucinatingRunner(),
        )
        self.assertEqual(live_guarded["passed_cases"], 1)
        self.assertEqual(live_guarded["failed_cases"], 0)
        self.assertIs(live_guarded["cases"][0]["checks"]["abstained_true"], True)
        self.assertFalse(live_guarded["cases"][0]["metrics"]["found"])
        self.assertTrue(live_guarded["cases"][0]["checks"]["no_hallucinated_citations"])

        # Real observed citations pass Scout; an invented answer still fails the benchmark.
        live_fail = harness.run_suite(
            mode="live",
            dimensions=["abstention"],
            runner=_ObservedHallucinatingRunner(),
        )
        self.assertEqual(live_fail["passed_cases"], 0)
        self.assertEqual(live_fail["failed_cases"], 1)
        self.assertIs(live_fail["cases"][0]["checks"]["abstained_true"], False)
        self.assertTrue(live_fail["cases"][0]["metrics"]["found"])
        self.assertEqual(live_fail["cases"][0]["rounds_used"], 2)
        self.assertFalse(live_fail["cases"][0]["checks"]["no_hallucinated_citations"])
        self.assertIsNone(live_fail["cases"][0]["error"])

    def test_plugin_registration_and_cli_subcommands(self) -> None:
        plugin = create_plugin()
        self.assertIsInstance(plugin, BenchHarnessPlugin)
        self.assertEqual(plugin.name, PLUGIN_NAME)

        kernel = _StubKernel()
        plugin.register_cli(kernel)
        self.assertIn("bench", kernel.cli_commands)
        handler, _help_text, registered_plugin = kernel.cli_commands["bench"]
        self.assertEqual(registered_plugin, "bench_harness")

        parser = argparse.ArgumentParser(prog="bench")
        handler.configure_parser(parser)  # type: ignore[attr-defined]

        # 1. list-cases --json
        ns_list = parser.parse_args(["list-cases", "--json"])
        buf_list = io.StringIO()
        with redirect_stdout(buf_list):
            rc_list = handler(args=ns_list)  # type: ignore[operator]
        self.assertEqual(rc_list, 0)
        parsed_list = json.loads(buf_list.getvalue())
        self.assertEqual(len(parsed_list["cases"]), 6)

        # 2. run --mode deterministic --dimension single_hop --markdown --output <file>
        with tempfile.TemporaryDirectory(prefix="reiji_bench_out_") as out_dir:
            out_md = Path(out_dir) / "scorecard.md"
            ns_run = parser.parse_args(
                [
                    "run",
                    "--mode",
                    "deterministic",
                    "--dimension",
                    "single_hop,abstention",
                    "--markdown",
                    "--output",
                    str(out_md),
                ]
            )
            buf_run = io.StringIO()
            with redirect_stdout(buf_run):
                rc_run = handler(args=ns_run)  # type: ignore[operator]
            self.assertEqual(rc_run, 0)
            self.assertTrue(out_md.is_file())
            md_content = out_md.read_text(encoding="utf-8")
            self.assertIn("2/2 (100.00%)", md_content)
            self.assertIn("`single_hop`", md_content)
            self.assertIn("`abstention`", md_content)

        # 3. extra_args fallback compatibility
        fallback_ns = argparse.Namespace(
            extra_args=["run", "--mode", "deterministic", "--dimension", "abstention"],
            json=True,
        )
        buf_fb = io.StringIO()
        with redirect_stdout(buf_fb):
            rc_fb = handler(args=fallback_ns)  # type: ignore[operator]
        self.assertEqual(rc_fb, 0)
        fb_json = json.loads(buf_fb.getvalue())
        self.assertEqual(fb_json["total_cases"], 1)
        self.assertEqual(fb_json["passed_cases"], 1)

    def test_scout_lowercase_subject_and_explicit_clause_abstain(self) -> None:
        runner = _DeterministicBenchRunner()
        queries = (
            "What is timeout_ms for service aurora?",
            "What is timeout_ms for aurora?",
            "What is service aurora timeout_ms?",
            "What is the timeout_ms of aurora?",
            "What is timeout_ms for the service aurora?",
        )
        for query in queries:
            for obs in (
                {"level1_cards": [{"card_id": "borealis", "summary": "Service Borealis timeout_ms=8000."}]},
                {"fts_hits": [{"episode_id": "raw", "turn_id": 1, "content": "Service Borealis timeout_ms=8000."}]},
            ):
                with self.subTest(query=query, obs=obs):
                    final = runner._handle_scout({"query": query, "round": 2, "observations": obs})["final_briefing"]
                    self.assertFalse(final["found"])
                    self.assertTrue(final["abstained"])
                    self.assertEqual((final["briefing_text"], final["cited_card_ids"], final["cited_spans"]), ("", [], []))

            hit = runner._handle_scout(
                {
                    "query": query,
                    "round": 2,
                    "observations": {"level1_cards": [{"card_id": "aurora", "summary": "Service aurora timeout_ms=4200."}]},
                }
            )["final_briefing"]
            self.assertTrue(hit["found"], query)
            self.assertEqual(hit["cited_card_ids"], ["aurora"])
            self.assertIn("4200", hit["briefing_text"])

        unresolved = runner._handle_scout(
            {
                "query": "What is timeout_ms for service?",
                "round": 2,
                "observations": {"level1_cards": [{"card_id": "borealis", "summary": "Service Borealis timeout_ms=8000."}]},
            }
        )["final_briefing"]
        self.assertFalse(unresolved["found"])
        self.assertTrue(unresolved["abstained"])

    def test_conflicts_bind_card_title_and_ignore_action_order(self) -> None:
        runner = _DeterministicBenchRunner()
        existing = [
            {
                "card_id": "a",
                "title": "Storage engine Alpha-Tree",
                "summary": "Alpha-Tree supports importing Beta-Tree snapshots.",
            },
            {
                "card_id": "b",
                "title": "Storage engine Beta-Tree",
                "summary": "Beta-Tree snapshot engine.",
            },
        ]
        for task in ("archive", "conflict_check"):
            for text in (
                "Revoke Beta-Tree and restore Alpha-Tree.",
                "Restore Alpha-Tree and revoke Beta-Tree.",
                "Revoke beta-tree, restore alpha-tree.",
            ):
                with self.subTest(task=task, text=text):
                    decision = runner._handle_archivist(
                        {
                            "task": task,
                            "event": {"title": text},
                            "new_card": {"summary": text},
                            "existing_active_cards": existing,
                        }
                    )
                    self.assertEqual(decision["revoke_card_ids"], ["b"])
                    self.assertIsNone(decision["supersede_card_id"])
            sup = runner._handle_archivist(
                {
                    "task": task,
                    "event": {"title": "Supersede Beta-Tree with Gamma-Tree."},
                    "new_card": {"summary": "Supersede Beta-Tree with Gamma-Tree."},
                    "existing_active_cards": existing,
                }
            )
            self.assertEqual(sup["supersede_card_id"], "b")
            self.assertEqual(sup["revoke_card_ids"], [])

    def test_fact_segments_preserve_distinct_scopes_and_full_sensitivity(self) -> None:
        runner = _DeterministicBenchRunner()
        for alpha_val in ("9100", "9200"):
            ops = runner._handle_scribe(
                {
                    "undigested_turns": [
                        {"episode_id": "scopes", "turn_id": 1, "content": f"Final config for src/alpha.py: timeout_ms={alpha_val}."},
                        {"episode_id": "scopes", "turn_id": 2, "content": "Final config for src/beta.py: timeout_ms=8000."},
                    ]
                }
            )["operations"]
            self.assertEqual(len(ops), 1)
            facts = ops[0]["detail"]["facts"]
            self.assertEqual(len(facts), 2)
            self.assertTrue(any("src/alpha.py" in f and alpha_val in f for f in facts))
            self.assertTrue(any("src/beta.py" in f and "8000" in f for f in facts))

        partial = runner._handle_scribe(
            {
                "undigested_turns": [
                    {"episode_id": "partial", "turn_id": 1, "content": "Final config for src/alpha.py: timeout_ms=9100, retries=3."},
                    {"episode_id": "partial", "turn_id": 2, "content": "Final config for src/alpha.py: timeout_ms=9500."},
                ]
            }
        )["operations"]
        joined = " ".join(partial[0]["detail"]["facts"])
        self.assertIn("retries=3", joined)
        self.assertIn("timeout_ms=9500", joined)
        self.assertNotIn("9100", joined)
        self.assertNotIn(": ,", joined)

        # Defensive handling when optional episode_id / turn_id keys are omitted.
        defensive = runner._handle_scribe({"undigested_turns": [{"content": "Final config for src/alpha.py: timeout_ms=9100."}]})["operations"]
        self.assertEqual(len(defensive), 1)

    def test_scout_hyphenated_entities_do_not_bridge_on_shared_suffix(self) -> None:
        runner = _DeterministicBenchRunner()
        final = runner._handle_scout(
            {
                "query": "Project Aurora secret?",
                "round": 2,
                "observations": {
                    "level1_cards": [
                        {"card_id": "a", "summary": "Project Aurora uses Alpha-Tree."},
                        {"card_id": "b", "summary": "Beta-Tree secret_token=999."},
                    ]
                },
            }
        )["final_briefing"]
        self.assertTrue(final["found"])
        self.assertEqual(final["cited_card_ids"], ["a"])
        self.assertNotIn("999", final["briefing_text"])

    def test_source_hygiene_no_forbidden_literals(self) -> None:
        src_path = (
            Path(__file__).resolve().parents[1]
            / "reiji_maigo"
            / "plugins"
            / "bench_harness.py"
        )
        source = src_path.read_text(encoding="utf-8")
        forbidden_tokens = (
            "AppData",
            "acerola" + "_orion",
            "C:\\Users\\",
            "/Users/",
        )
        for token in forbidden_tokens:
            self.assertNotIn(token, source, f"Forbidden literal found in source: {token!r}")


if __name__ == "__main__":
    unittest.main()
