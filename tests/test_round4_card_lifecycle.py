"""Round 4 regression tests: EpochColdVault Step-4 TOCTOU recheck & supersede_card CAS."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from reiji_maigo import MemoryCard, SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.epoch_vault import COLD_STUB_KEY, EpochColdVault


def _make_card(
    card_id: str,
    *,
    domain: str = "proj",
    title: str = "Card",
    state: dict | None = None,
    lifecycle_status: str = "active",
    valid_from: str = "2026-01-01T00:00:00+00:00",
    valid_to: str | None = None,
    superseded_by: str | None = None,
    tags: tuple[str, ...] = ("audit",),
    spans: tuple[SourceSpan, ...] = (SourceSpan("ep-1", 1, 1),),
) -> MemoryCard:
    return MemoryCard(
        card_id=card_id,
        domain=domain,
        card_type="decision",
        title=title,
        state=state if state is not None else {"value": card_id},
        lifecycle_status=lifecycle_status,
        valid_from=valid_from,
        valid_to=valid_to,
        superseded_by=superseded_by,
        tags=tags,
        spans=spans,
    )


class TestRound4EpochVaultStep4RecheckAndCAS(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.engine = ReijiMemoryEngine(home=self.root / "home", load_plugins=False)
        self.vault = EpochColdVault(self.root / "vault")

    def tearDown(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def _set_watermark(self, turn_id: int) -> None:
        self.engine.db.set_watermark("global", turn_id)

    def test_seal_epoch_skips_turn_newly_cited_by_active_card_during_seal(self) -> None:
        t1 = self.engine.append_turn(
            "ep-old", "user", "stale but later cited", created_at="2026-01-10T00:00:00+00:00"
        )
        t2 = self.engine.append_turn(
            "ep-old", "assistant", "stale and truly unreferenced", created_at="2026-01-10T00:01:00+00:00"
        )
        self._set_watermark(t2)

        orig_verify = self.vault._verify_epoch_dir_from_disk
        injected = {"done": False}

        def _inject_active_card_before_step4(*args, **kwargs):
            result = orig_verify(*args, **kwargs)
            if not injected["done"]:
                injected["done"] = True
                self.engine.cards.create_card(
                    "proj",
                    "decision",
                    "Active card citing t1 mid-seal",
                    {"note": "cites t1"},
                    ("audit",),
                    (SourceSpan("ep-old", t1, t1),),
                    card_id="card-active-race",
                    valid_from="2026-04-01T00:00:00+00:00",
                    created_at="2026-04-01T00:00:00+00:00",
                    updated_at="2026-04-01T00:00:00+00:00",
                )
            return result

        self.vault._verify_epoch_dir_from_disk = _inject_active_card_before_step4  # type: ignore[method-assign]

        res = self.vault.seal_epoch(
            self.engine,
            older_than_days=30,
            now_iso="2026-04-01T00:00:00+00:00",
            confirm=True,
        )

        self.assertTrue(res["ok"])
        self.assertTrue(res["sealed"])
        self.assertEqual(res["turn_ids"], [t2])
        self.assertEqual(res["turn_count"], 1)
        self.assertEqual(res["skipped_turns"], 1)
        self.assertEqual(res["skipped_turn_ids"], [t1])

        evidence = self.engine.read_evidence("card-active-race", pad=0)
        self.assertEqual([row["turn_id"] for row in evidence], [t1])
        self.assertEqual(evidence[0]["content"], "stale but later cited")

        with self.engine.db.read_connection() as conn:
            t2_row = conn.execute("SELECT turn_id FROM raw_turns WHERE turn_id = ?", (t2,)).fetchone()
            self.assertIsNone(t2_row)
            audit_row = conn.execute(
                "SELECT detail_json FROM audit_chain WHERE seq = ?",
                (res["audit_seq"],),
            ).fetchone()
            self.assertIsNotNone(audit_row)
            detail = json.loads(audit_row["detail_json"])
            self.assertEqual(detail["skipped_turns"], 1)
            self.assertEqual(detail["skipped_turn_ids"], [t1])
            self.assertEqual(detail["turn_count"], 1)

        verify = self.vault.verify_vault()
        self.assertTrue(verify["ok"])

    def test_seal_epoch_skips_turn_newly_protected_by_pool_and_backfill(self) -> None:
        t1 = self.engine.append_turn(
            "ep-race", "user", "protected by pool", created_at="2026-01-10T00:00:00+00:00"
        )
        t2 = self.engine.append_turn(
            "ep-race", "assistant", "protected by backfill", created_at="2026-01-10T00:01:00+00:00"
        )
        self._set_watermark(t2)

        orig_verify = self.vault._verify_epoch_dir_from_disk
        injected = {"done": False}

        def _inject_protections(*args, **kwargs):
            result = orig_verify(*args, **kwargs)
            if not injected["done"]:
                injected["done"] = True
                self.engine.pool.create_event(
                    "Active pool event",
                    "cites t1",
                    SourceSpan("ep-race", t1, t1),
                    scope="quest",
                    now_iso="2026-04-01T00:00:00+00:00",
                )
                with self.engine.db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO pending_backfills(episode_id, turn_start, turn_end, reason, status, created_at)
                        VALUES ('ep-race', ?, ?, 'mid-seal-backfill', 'pending', '2026-04-01T00:00:00+00:00')
                        """,
                        (t2, t2),
                    )
            return result

        self.vault._verify_epoch_dir_from_disk = _inject_protections  # type: ignore[method-assign]

        res = self.vault.seal_epoch(
            self.engine,
            older_than_days=30,
            now_iso="2026-04-01T00:00:00+00:00",
            confirm=True,
        )

        self.assertEqual(res["turn_ids"], [])
        self.assertEqual(res["turn_count"], 0)
        self.assertEqual(res["skipped_turns"], 2)
        self.assertEqual(res["skipped_turn_ids"], [t1, t2])
        with self.engine.db.read_connection() as conn:
            rows = conn.execute("SELECT turn_id FROM raw_turns ORDER BY turn_id ASC").fetchall()
            self.assertEqual([int(r["turn_id"]) for r in rows], [t1, t2])

    def test_seal_epoch_card_cas_skips_modified_or_reactivated_cards(self) -> None:
        t1 = self.engine.append_turn(
            "ep-cards", "user", "evidence", created_at="2026-01-01T00:00:00+00:00"
        )
        for cid in ("card-modified", "card-reactivated", "card-unchanged"):
            self.engine.cards.create_card(
                "proj",
                "decision",
                cid,
                {"v": 1},
                ("audit",),
                (SourceSpan("ep-cards", t1, t1),),
                card_id=cid,
                valid_from="2026-01-02T00:00:00+00:00",
                created_at="2026-01-02T00:00:00+00:00",
                updated_at="2026-01-02T00:00:00+00:00",
            )
            self.engine.cards.revoke_card(cid, now_iso="2026-01-05T00:00:00+00:00")

        orig_verify = self.vault._verify_epoch_dir_from_disk
        mutated = {"done": False}

        def _mutate_cards_mid_seal(*args, **kwargs):
            result = orig_verify(*args, **kwargs)
            if not mutated["done"]:
                mutated["done"] = True
                with self.engine.db.transaction() as conn:
                    conn.execute(
                        "UPDATE memory_cards SET state_json = ?, updated_at = ? WHERE card_id = ?",
                        (
                            json.dumps({"v": 2, "edited": True}, sort_keys=True),
                            "2026-04-01T00:00:00+00:00",
                            "card-modified",
                        ),
                    )
                    conn.execute(
                        "UPDATE memory_cards SET lifecycle_status = 'active', updated_at = ? WHERE card_id = ?",
                        ("2026-04-01T00:00:00+00:00", "card-reactivated"),
                    )
            return result

        self.vault._verify_epoch_dir_from_disk = _mutate_cards_mid_seal  # type: ignore[method-assign]

        res = self.vault.seal_epoch(
            self.engine,
            older_than_days=30,
            now_iso="2026-04-01T00:00:00+00:00",
            confirm=True,
        )

        self.assertTrue(res["ok"])
        self.assertEqual(res["card_ids"], ["card-unchanged"])
        self.assertEqual(res["card_count"], 1)
        self.assertEqual(res["skipped_cards"], 2)
        self.assertEqual(sorted(res["skipped_card_ids"]), ["card-modified", "card-reactivated"])

        modified_now = self.engine.cards.get_card("card-modified")
        reactivated_now = self.engine.cards.get_card("card-reactivated")
        unchanged_now = self.engine.cards.get_card("card-unchanged")
        assert modified_now is not None and reactivated_now is not None and unchanged_now is not None
        self.assertEqual(modified_now.state, {"v": 2, "edited": True})
        self.assertEqual(reactivated_now.lifecycle_status, "active")
        self.assertEqual(reactivated_now.state, {"v": 1})
        self.assertTrue(unchanged_now.state.get(COLD_STUB_KEY))

        with self.engine.db.read_connection() as conn:
            audit_row = conn.execute(
                "SELECT detail_json FROM audit_chain WHERE seq = ?",
                (res["audit_seq"],),
            ).fetchone()
            assert audit_row is not None
            detail = json.loads(audit_row["detail_json"])
            self.assertEqual(detail["skipped_cards"], 2)
            self.assertEqual(sorted(detail["skipped_card_ids"]), ["card-modified", "card-reactivated"])

        restored = self.vault.restore_card(
            self.engine, "card-unchanged", now_iso="2026-04-02T00:00:00+00:00"
        )
        self.assertEqual(restored.state, {"v": 1})
        self.assertTrue(self.vault.verify_vault()["ok"])


class TestRound4SupersedeCardCAS(unittest.TestCase):
    def test_stale_active_replacement_cannot_revive_inactive_card(self) -> None:
        for status in ('revoked', 'superseded'):
            with self.subTest(status=status):
                old, replacement = [self.engine.cards.create_card(
                    'proj', 'fact', name, {}, ['audit'], [SourceSpan('ep-sup', self.t1, self.t1)]
                ) for name in ('old', 'replacement')]
                if status == 'revoked':
                    self.engine.cards.revoke_card(replacement.card_id)
                else:
                    self.engine.cards.supersede_card(replacement.card_id, _make_card('successor'))
                with self.assertRaises(ValueError):
                    self.engine.cards.supersede_card(old.card_id, replacement)
                self.assertEqual(self.engine.cards.get_card(old.card_id), old)
                self.assertEqual(self.engine.cards.get_card(replacement.card_id).lifecycle_status, status)

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.engine = ReijiMemoryEngine(home=self.root / "home", load_plugins=False)
        self.t1 = self.engine.append_turn(
            "ep-sup", "user", "initial fact", created_at="2026-01-01T00:00:00+00:00"
        )

    def tearDown(self) -> None:
        self.engine.close()
        self._tmp.cleanup()

    def test_second_supersede_with_different_card_raises_and_rolls_back(self) -> None:
        self.engine.cards.create_card(
            "proj",
            "decision",
            "A",
            {"value": "A"},
            ("audit",),
            (SourceSpan("ep-sup", self.t1, self.t1),),
            card_id="A",
            valid_from="2026-01-01T00:00:00+00:00",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )
        card_b = _make_card("B", spans=(SourceSpan("ep-sup", self.t1, self.t1),))
        card_c = _make_card("C", spans=(SourceSpan("ep-sup", self.t1, self.t1),))

        t_first = "2026-02-01T00:00:00+00:00"
        self.engine.cards.supersede_card("A", card_b, now_iso=t_first)

        with self.assertRaises(ValueError):
            self.engine.cards.supersede_card("A", card_c, now_iso="2026-03-01T00:00:00+00:00")

        loaded_a = self.engine.cards.get_card("A")
        assert loaded_a is not None
        self.assertEqual(loaded_a.lifecycle_status, "superseded")
        self.assertEqual(loaded_a.superseded_by, "B")
        self.assertEqual(loaded_a.valid_to, t_first)
        self.assertIsNotNone(self.engine.cards.get_card("B"))
        self.assertIsNone(self.engine.cards.get_card("C"))

    def test_supersede_same_replacement_is_idempotent(self) -> None:
        self.engine.cards.create_card(
            "proj",
            "decision",
            "A",
            {"value": "A"},
            ("audit",),
            (SourceSpan("ep-sup", self.t1, self.t1),),
            card_id="A",
            valid_from="2026-01-01T00:00:00+00:00",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )
        card_b = _make_card("B", spans=(SourceSpan("ep-sup", self.t1, self.t1),))

        t_first = "2026-02-01T00:00:00+00:00"
        first_res = self.engine.cards.supersede_card("A", card_b, now_iso=t_first)
        retry_res = self.engine.cards.supersede_card("A", card_b, now_iso="2026-03-01T00:00:00+00:00")

        self.assertEqual(retry_res.card_id, first_res.card_id)
        loaded_a = self.engine.cards.get_card("A")
        assert loaded_a is not None
        self.assertEqual(loaded_a.lifecycle_status, "superseded")
        self.assertEqual(loaded_a.superseded_by, "B")
        self.assertEqual(loaded_a.valid_to, t_first)

    def test_supersede_revoked_card_raises_and_preserves_revocation(self) -> None:
        self.engine.cards.create_card(
            "proj",
            "decision",
            "B",
            {"value": "B"},
            ("audit",),
            (SourceSpan("ep-sup", self.t1, self.t1),),
            card_id="B",
            valid_from="2026-01-01T00:00:00+00:00",
            created_at="2026-01-01T00:00:00+00:00",
            updated_at="2026-01-01T00:00:00+00:00",
        )
        card_c = _make_card("C", spans=(SourceSpan("ep-sup", self.t1, self.t1),))
        self.engine.cards.revoke_card("B", now_iso="2026-02-01T00:00:00+00:00")

        with self.assertRaises(ValueError):
            self.engine.cards.supersede_card("B", card_c, now_iso="2026-03-01T00:00:00+00:00")

        loaded_b = self.engine.cards.get_card("B")
        assert loaded_b is not None
        self.assertEqual(loaded_b.lifecycle_status, "revoked")
        self.assertIsNone(loaded_b.superseded_by)
        self.assertIsNone(self.engine.cards.get_card("C"))

    def test_supersede_missing_card_raises_key_error(self) -> None:
        card_c = _make_card("C", spans=(SourceSpan("ep-sup", self.t1, self.t1),))
        with self.assertRaises(KeyError):
            self.engine.cards.supersede_card("NO_SUCH_CARD", card_c)


if __name__ == "__main__":
    unittest.main()
