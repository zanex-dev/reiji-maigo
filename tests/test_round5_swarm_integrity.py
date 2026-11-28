"""Round 5 regression tests for Reiji-Maigo swarm integrity (T09).

Covers:
1. ArchivistAgent does not misreport L1-blocked/pending_approval supersede or
   revoke operations as completed.
2. ScribeAgent refuses writing OFF_POOL_STATUSES and refuses mutating events
   already in archived/dropped/hibernated states (without fallback creation).
3. ScoutAgent validates recall_by_tags tags/domain inputs and isolates
   ValueError/TypeError into structured error observations without crashing
   investigate().
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from reiji_maigo import MemoryCard, SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.pool.active_pool import OFF_POOL_STATUSES
from reiji_maigo.swarm.archivist import ArchivistAgent
from reiji_maigo.swarm.guards import (
    ArchivistCapabilities,
    ScoutCapabilities,
    ScribeCapabilities,
)
from reiji_maigo.swarm.runner import CallableFlashRunner
from reiji_maigo.swarm.scout import ScoutAgent
from reiji_maigo.swarm.scribe import (
    SCRIBE_L0_PREFIX,
    ScribeAgent,
    _normalize_status,
)


def _make_engine(tmpdir: str) -> ReijiMemoryEngine:
    home = Path(tmpdir) / "reiji_home"
    return ReijiMemoryEngine(home=home, load_plugins=False)


def _collect_error_dicts(obj: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(obj, dict):
        if "error" in obj and "action" in obj:
            found.append(obj)
        for v in obj.values():
            found.extend(_collect_error_dicts(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_error_dicts(item))
    return found


class _L1BlockingArchivistCaps(ArchivistCapabilities):
    """Wrapper simulating L1 approval gate responses on supersede/revoke."""

    def __init__(
        self,
        engine: ReijiMemoryEngine,
        *,
        block_supersede: bool = True,
        block_revoke: bool = True,
    ) -> None:
        super().__init__(engine)
        object.__setattr__(self, "_block_supersede", block_supersede)
        object.__setattr__(self, "_block_revoke", block_revoke)
        object.__setattr__(self, "supersede_calls", [])
        object.__setattr__(self, "revoke_calls", [])

    def supersede_card(
        self,
        old_card_id: str,
        new_card: MemoryCard,
        *,
        now_iso: str | None = None,
    ) -> Any:
        self.supersede_calls.append(old_card_id)
        if self._block_supersede:
            return {
                "allowed": False,
                "status": "pending_approval",
                "card_id": old_card_id,
                "reason": "L1 approval required for protected card",
            }
        return super().supersede_card(old_card_id, new_card, now_iso=now_iso)

    def revoke_card(
        self,
        card_id: str,
        *,
        now_iso: str | None = None,
    ) -> Any:
        self.revoke_calls.append(card_id)
        if self._block_revoke:
            return {
                "allowed": False,
                "status": "pending_approval",
                "card_id": card_id,
                "reason": "L1 approval required for protected card",
            }
        return super().revoke_card(card_id, now_iso=now_iso)


class TestArchivistL1GateIntegrity(unittest.TestCase):
    """Verify Archivist respects L1 rejection/pending_approval return dicts."""

    def test_apply_tepa_does_not_report_l1_blocked_supersede_or_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                base_caps = ArchivistCapabilities(engine)
                span = SourceSpan("ep_r5_1", 1, 2)
                old_sup = base_caps.create_card(
                    domain="proj",
                    card_type="decision",
                    title="Old Auth Architecture",
                    state={"summary": "Use session cookies"},
                    tags=["auth"],
                    spans=[span],
                )
                old_rev = base_caps.create_card(
                    domain="proj",
                    card_type="decision",
                    title="Old Cache Policy",
                    state={"summary": "Disable cache"},
                    tags=["cache"],
                    spans=[span],
                )
                new_card = base_caps.create_card(
                    domain="proj",
                    card_type="decision",
                    title="New Auth Architecture",
                    state={"summary": "Use JWT with rotation"},
                    tags=["auth"],
                    spans=[span],
                )

                blocked_caps = _L1BlockingArchivistCaps(
                    engine, block_supersede=True, block_revoke=True
                )
                runner = CallableFlashRunner(lambda _sys, _usr: "{}")
                agent = ArchivistAgent(blocked_caps, runner)

                superseded_cards: list[str] = []
                revoked_cards: list[str] = []
                superseded_seen: set[str] = set()
                revoked_seen: set[str] = set()
                metrics: dict[str, Any] = {}

                agent._apply_tepa_and_links(
                    new_card,
                    llm_data={
                        "supersede_card_ids": [old_sup.card_id],
                        "revoke_card_ids": [old_rev.card_id],
                        "related_card_ids": [],
                    },
                    unseen_domain_candidates=[],
                    ts="2026-11-29T04:00:00Z",
                    metrics=metrics,
                    superseded_cards=superseded_cards,
                    revoked_cards=revoked_cards,
                    superseded_seen=superseded_seen,
                    revoked_seen=revoked_seen,
                )

                self.assertEqual(blocked_caps.supersede_calls, [old_sup.card_id])
                self.assertEqual(blocked_caps.revoke_calls, [old_rev.card_id])
                self.assertEqual(superseded_cards, [])
                self.assertEqual(revoked_cards, [])
                self.assertEqual(superseded_seen, set())
                self.assertEqual(revoked_seen, set())

                # Both old cards must still remain active in storage.
                still_sup = base_caps.get_card(old_sup.card_id)
                still_rev = base_caps.get_card(old_rev.card_id)
                self.assertIsNotNone(still_sup)
                self.assertIsNotNone(still_rev)
                self.assertEqual(still_sup.lifecycle_status, "active")
                self.assertEqual(still_rev.lifecycle_status, "active")
            finally:
                engine.close()

    def test_real_protected_card_l1_gate_not_misreported_in_curate_midnight(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                caps = ArchivistCapabilities(engine)
                scribe_caps = ScribeCapabilities(engine)
                t1 = engine.append_turn("ep_r5_l1", "user", "Update companion preference")
                t2 = engine.append_turn("ep_r5_l1", "assistant", "Recorded preference")
                span = SourceSpan("ep_r5_l1", t1, t2)

                # Protected card (persona / companion / sealed) routed to L1 gate.
                protected_old = caps.create_card(
                    domain="companion",
                    card_type="persona",
                    title="Protected Companion Persona",
                    state={"summary": "Prefer formal tone"},
                    tags=["persona"],
                    spans=[span],
                )
                engine.seal_card(protected_old.card_id)

                ev = scribe_caps.create_event(
                    "Companion tone update",
                    "User switched tone preference",
                    span,
                    scope="quest",
                )
                scribe_caps.update_status(ev.event_id, "done")

                def _fake_model(_sys: str, _usr: str) -> str:
                    return json.dumps(
                        {
                            "domain": "companion",
                            "card_type": "persona",
                            "title": "Updated Companion Persona",
                            "state": {"summary": "Prefer casual tone"},
                            "tags": ["persona"],
                            "supersede_card_ids": [protected_old.card_id],
                            "revoke_card_ids": [],
                            "related_card_ids": [],
                            "detail": "Switched tone.",
                        }
                    )

                agent = ArchivistAgent(caps, CallableFlashRunner(_fake_model))
                report = agent.curate_midnight(now_iso="2026-11-29T04:00:00Z")

                refreshed = caps.get_card(protected_old.card_id)
                self.assertIsNotNone(refreshed)
                # Real ArchivistCapabilities routes companion/persona supersede to L1 pending_approval.
                self.assertEqual(refreshed.lifecycle_status, "active")
                self.assertNotIn(protected_old.card_id, report.superseded_cards)
            finally:
                engine.close()

    def test_allowed_supersede_still_recorded(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                caps = _L1BlockingArchivistCaps(
                    engine, block_supersede=False, block_revoke=False
                )
                span = SourceSpan("ep_r5_ok", 1, 1)
                old_card = caps.create_card(
                    domain="proj",
                    card_type="fact",
                    title="Old Port",
                    state={"summary": "Listen on 8000"},
                    tags=["port"],
                    spans=[span],
                )
                new_card = caps.create_card(
                    domain="proj",
                    card_type="fact",
                    title="New Port",
                    state={"summary": "Listen on 9000"},
                    tags=["port"],
                    spans=[span],
                )

                agent = ArchivistAgent(caps, CallableFlashRunner(lambda _s, _u: "{}"))
                superseded_cards: list[str] = []
                revoked_cards: list[str] = []
                superseded_seen: set[str] = set()
                revoked_seen: set[str] = set()

                agent._apply_tepa_and_links(
                    new_card,
                    llm_data={"supersede_card_ids": [old_card.card_id]},
                    unseen_domain_candidates=[],
                    ts="2026-11-29T04:00:00Z",
                    metrics={},
                    superseded_cards=superseded_cards,
                    revoked_cards=revoked_cards,
                    superseded_seen=superseded_seen,
                    revoked_seen=revoked_seen,
                )

                self.assertEqual(superseded_cards, [old_card.card_id])
                refreshed = caps.get_card(old_card.card_id)
                self.assertIsNotNone(refreshed)
                self.assertEqual(refreshed.lifecycle_status, "superseded")
            finally:
                engine.close()


class TestScribeOffPoolIntegrity(unittest.TestCase):
    """Verify Scribe cannot write OFF_POOL_STATUSES or mutate off-pool events."""

    def test_normalize_status_rejects_off_pool_statuses(self) -> None:
        for off_status in OFF_POOL_STATUSES:
            self.assertIsNone(_normalize_status(off_status))
            self.assertIsNone(_normalize_status(off_status.upper()))
        self.assertIsNone(_normalize_status("paused"))

        self.assertEqual(_normalize_status("active"), "active")
        self.assertEqual(_normalize_status("blocked"), "blocked")
        self.assertEqual(_normalize_status("done"), "done")
        self.assertEqual(_normalize_status("aborted"), "aborted")
        self.assertEqual(_normalize_status("resolved"), "done")
        self.assertEqual(_normalize_status("stalled"), "blocked")
        self.assertEqual(_normalize_status("cancelled"), "aborted")

        self.assertNotIn('"hibernated"', SCRIBE_L0_PREFIX)
        self.assertNotIn('"dropped"', SCRIBE_L0_PREFIX)

    def test_scribe_blocks_writing_off_pool_status_on_create_and_update(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                caps = ScribeCapabilities(engine)
                t1 = engine.append_turn("ep_s1", "user", "Start task alpha")
                t2 = engine.append_turn("ep_s1", "assistant", "Working on alpha")
                existing = caps.create_event(
                    "Existing active task",
                    "Initial step",
                    SourceSpan("ep_s1", t1, t1),
                    scope="quest",
                )

                def _fake_model(_sys: str, _usr: str) -> str:
                    return json.dumps(
                        {
                            "skipped_banter": 0,
                            "operations": [
                                {
                                    "op": "create_event",
                                    "title": "Should stay active",
                                    "scope": "quest",
                                    "step": "Created with illegal dropped status",
                                    "status": "dropped",
                                    "span": {
                                        "episode_id": "ep_s1",
                                        "turn_start": t1,
                                        "turn_end": t2,
                                    },
                                },
                                {
                                    "op": "update_status",
                                    "event_id": existing.event_id,
                                    "status": "hibernated",
                                },
                                {
                                    "op": "update_status",
                                    "event_id": existing.event_id,
                                    "status": "archived",
                                },
                            ],
                        }
                    )

                agent = ScribeAgent(caps, CallableFlashRunner(_fake_model))
                report = agent.digest_once(now_iso="2026-11-29T04:00:00Z")

                self.assertEqual(len(report.created_ids), 1)
                created_ev = caps.get_event(report.created_ids[0])
                self.assertIsNotNone(created_ev)
                self.assertEqual(created_ev.status, "active")

                unchanged_ev = caps.get_event(existing.event_id)
                self.assertIsNotNone(unchanged_ev)
                self.assertEqual(unchanged_ev.status, "active")
                self.assertNotIn(existing.event_id, report.updated_ids)
            finally:
                engine.close()

    def test_scribe_rejects_mutating_archived_dropped_hibernated_events_without_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                caps = ScribeCapabilities(engine)
                t1 = engine.append_turn("ep_s2", "user", "Old topic mention")
                t2 = engine.append_turn("ep_s2", "assistant", "Follow-up")
                span = SourceSpan("ep_s2", t1, t2)

                off_events: dict[str, str] = {}
                for status in ("archived", "dropped", "hibernated"):
                    ev = caps.create_event(
                        f"Task {status}",
                        f"Step before {status}",
                        span,
                        scope="quest",
                    )
                    caps.update_status(ev.event_id, status)
                    off_events[status] = ev.event_id

                ops: list[dict[str, Any]] = []
                for status, eid in off_events.items():
                    ops.extend(
                        [
                            {
                                "op": "append_step",
                                "event_id": eid,
                                "title": f"Should NOT fallback {status}",
                                "step": f"Stranded step for {status}",
                                "status": "active",
                                "span": {
                                    "episode_id": "ep_s2",
                                    "turn_start": t1,
                                    "turn_end": t2,
                                },
                                "detail": {"summary": "Must not overwrite"},
                            },
                            {
                                "op": "update_status",
                                "event_id": eid,
                                "status": "active",
                            },
                            {
                                "op": "touch_event",
                                "event_id": eid,
                            },
                        ]
                    )

                agent = ScribeAgent(
                    caps,
                    CallableFlashRunner(
                        lambda _s, _u: json.dumps(
                            {"skipped_banter": 0, "operations": ops}
                        )
                    ),
                )
                report = agent.digest_once(now_iso="2026-11-29T04:10:00Z")

                # Must NOT fallback-create new events and must NOT update any off-pool event.
                self.assertEqual(report.created_ids, ())
                self.assertEqual(report.updated_ids, ())

                for status, eid in off_events.items():
                    ev = caps.get_event(eid)
                    self.assertIsNotNone(ev)
                    self.assertEqual(ev.status, status)
                    self.assertEqual(len(ev.steps), 1)
                    self.assertNotIn("Stranded step", ev.steps[0])
                    self.assertIsNone(caps.get_event_note(eid))
            finally:
                engine.close()

    def test_scribe_append_step_still_falls_back_for_genuinely_missing_event_id(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                caps = ScribeCapabilities(engine)
                t1 = engine.append_turn("ep_s3", "user", "New work item")
                agent = ScribeAgent(
                    caps,
                    CallableFlashRunner(
                        lambda _s, _u: json.dumps(
                            {
                                "skipped_banter": 0,
                                "operations": [
                                    {
                                        "op": "append_step",
                                        "event_id": "ev_nonexistent_999",
                                        "title": "Fallback Created Event",
                                        "step": "Recorded via fallback",
                                        "status": "blocked",
                                        "span": {
                                            "episode_id": "ep_s3",
                                            "turn_start": t1,
                                            "turn_end": t1,
                                        },
                                    }
                                ],
                            }
                        )
                    ),
                )
                report = agent.digest_once(now_iso="2026-11-29T04:20:00Z")
                self.assertEqual(len(report.created_ids), 1)
                created = caps.get_event(report.created_ids[0])
                self.assertIsNotNone(created)
                self.assertEqual(created.status, "blocked")
            finally:
                engine.close()


class _RaisingRecallScoutCaps(ScoutCapabilities):
    """Wrapper forcing recall_level1 to raise ValueError/TypeError."""

    def recall_level1(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("forced recall_level1 validation failure")


class TestScoutMalformedActionIsolation(unittest.TestCase):
    """Verify Scout isolates malformed recall_by_tags tags/domain without crashing."""

    def test_investigate_survives_malformed_recall_by_tags_domain_and_tags(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                arch_caps = ArchivistCapabilities(engine)
                t1 = engine.append_turn("ep_sc1", "user", "Auth uses RS256 JWT")
                card = arch_caps.create_card(
                    domain="proj",
                    card_type="decision",
                    title="JWT Algorithm",
                    state={"summary": "Use RS256 for signing tokens"},
                    tags=["auth", "jwt"],
                    spans=[SourceSpan("ep_sc1", t1, t1)],
                )

                seen_payloads: list[dict[str, Any]] = []
                call_count = 0

                def _fake_model(_sys: str, user_payload: str) -> str:
                    nonlocal call_count
                    call_count += 1
                    parsed = json.loads(user_payload)
                    seen_payloads.append(parsed)
                    if call_count == 1:
                        return json.dumps(
                            {
                                "status": "need_more",
                                "reasoning": "Try malformed recall_by_tags params",
                                "next_actions": [
                                    {
                                        "action": "recall_by_tags",
                                        "tags": "auth",
                                        "domain": "proj",
                                    },
                                    {
                                        "action": "recall_by_tags",
                                        "tags": 12345,
                                        "domain": "proj",
                                    },
                                    {
                                        "action": "recall_by_tags",
                                        "tags": ["auth"],
                                        "domain": "invalid_domain_xyz",
                                    },
                                    {
                                        "action": "recall_by_tags",
                                        "tags": ["auth"],
                                        "domain": 42,
                                    },
                                ],
                            }
                        )
                    return json.dumps(
                        {
                            "status": "done",
                            "found": True,
                            "abstained": False,
                            "briefing_text": "Auth uses RS256 JWT.",
                            "cited_card_ids": [card.card_id],
                            "cited_spans": [
                                {
                                    "episode_id": "ep_sc1",
                                    "turn_start": t1,
                                    "turn_end": t1,
                                }
                            ],
                        }
                    )

                scout = ScoutAgent(
                    ScoutCapabilities(engine),
                    CallableFlashRunner(_fake_model),
                    max_rounds=3,
                )
                briefing = scout.investigate(
                    "Which JWT algorithm is used?",
                    domain="proj",
                    hint_tags=["auth"],
                )

                self.assertEqual(call_count, 2)
                self.assertTrue(briefing.found)
                self.assertFalse(briefing.abstained)
                self.assertIn("RS256", briefing.briefing_text)

                # Round 2 payload must contain structured error observations for all 4 bad calls.
                error_obs = _collect_error_dicts(seen_payloads[1])
                self.assertGreaterEqual(len(error_obs), 4)
                errors = [str(obs.get("error", "")) for obs in error_obs]
                self.assertTrue(any("invalid tags" in err for err in errors))
                self.assertTrue(any("invalid domain" in err for err in errors))
            finally:
                engine.close()

    def test_investigate_catches_recall_level1_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = _make_engine(tmpdir)
            try:
                seen_payloads: list[dict[str, Any]] = []
                call_count = 0

                def _fake_model(_sys: str, user_payload: str) -> str:
                    nonlocal call_count
                    call_count += 1
                    seen_payloads.append(json.loads(user_payload))
                    if call_count == 1:
                        return json.dumps(
                            {
                                "status": "need_more",
                                "reasoning": "Query by tags",
                                "next_actions": [
                                    {
                                        "action": "recall_by_tags",
                                        "tags": ["auth"],
                                        "domain": "proj",
                                    },
                                    "non_mapping_action_entry",
                                ],
                            }
                        )
                    return json.dumps(
                        {
                            "status": "done",
                            "found": False,
                            "abstained": True,
                            "briefing_text": "",
                            "cited_card_ids": [],
                            "cited_spans": [],
                        }
                    )

                scout = ScoutAgent(
                    _RaisingRecallScoutCaps(engine),
                    CallableFlashRunner(_fake_model),
                    max_rounds=2,
                )
                briefing = scout.investigate("Check auth", domain="proj")

                self.assertEqual(call_count, 2)
                self.assertTrue(briefing.abstained)
                error_obs = _collect_error_dicts(seen_payloads[1])
                self.assertTrue(
                    any(
                        obs.get("action") == "recall_by_tags"
                        and "forced recall_level1 validation failure"
                        in str(obs.get("error", ""))
                        for obs in error_obs
                    )
                )
            finally:
                engine.close()


if __name__ == "__main__":
    unittest.main()
