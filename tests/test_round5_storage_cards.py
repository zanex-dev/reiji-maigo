"""Round 5 regression tests for storage, card lifecycle CAS, engine archive guard, and contracts."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from reiji_maigo.cards.card_store import CardStore
from reiji_maigo.core.contracts import MemoryCard, PoolEvent, SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.storage.sqlite_engine import ReijiDatabase


class TestRound5StorageAndCards(unittest.TestCase):
    def test_engine_recall_filters_validity_in_tag_lexical_and_provider_paths(self) -> None:
        from reiji_maigo.plugins.hybrid_reranker import MemoRrfReranker
        with ReijiMemoryEngine(db_path=':memory:', load_plugins=False) as engine:
            for cid, start, end in (('current', '2020-01-01', None),
                                    ('future', '2999-01-01', None),
                                    ('a-expired', '2000-01-01', '2020-01-01')):
                engine.cards.create_card('proj', 'fact', 'needle', {}, ['time'],
                    [SourceSpan('ep-time', 1, 1)], card_id=cid, valid_from=start, valid_to=end)
            self.assertEqual([c.card_id for c in engine.recall_cards('proj', ['time'],
                             as_of='2020-01-01T00:00:00Z')], ['current'])
            self.assertEqual([c.card_id for c in engine.hybrid_recall('needle')], ['current'])
            engine.kernel.register_providers('reranker', 'memo_rrf', MemoRrfReranker())
            for key in ('cards', 'results', 'items'):
                payload = {key: [{'card_id': cid} for cid in ('future', 'current')], 'metadata': 'keep'}
                with patch.object(engine.kernel, 'get_provider', return_value=lambda *a, **kw: payload):
                    self.assertEqual(engine.hybrid_recall('needle'), {key: [{'card_id': 'current'}], 'metadata': 'keep'})
            self.assertEqual([c['card_id'] for c in engine.hybrid_recall('needle', top_k=1)], ['current'])
            self.assertEqual([c['card_id'] for c in engine.hybrid_recall('', query_tags=['time'], now_iso='2010-01-01')], ['a-expired'])

    def test_archive_and_wake_rollback_all_writes_and_emit_after_commit(self) -> None:
        with ReijiMemoryEngine(db_path=':memory:', load_plugins=False) as engine:
            span = SourceSpan('ep-atomic', 1, 1)
            event = engine.pool.create_event('atomic', 'start', span)
            notifications = []
            for name in ('pool.archived', 'card.woken'):
                engine.kernel.register_hooks(name, lambda p: notifications.append(engine.db._conn.in_transaction))
            update = engine.pool.update_status
            def fail_status(*args, **kwargs):
                update(*args, **kwargs)
                raise RuntimeError('after pool update')
            with patch.object(engine.pool, 'update_status', side_effect=fail_status):
                with self.assertRaises(RuntimeError):
                    engine.archive_pool_event(event.event_id, domain='proj', tags=['atomic'], state={})
            with engine.db.read_connection() as conn:
                for table in ('memory_cards', 'card_seals', 'memory_tags'):
                    self.assertEqual(conn.execute(f'SELECT COUNT(*) FROM {table}').fetchone()[0], 0)
            self.assertEqual(engine.pool.get_event(event.event_id), event)
            self.assertEqual(notifications, [])
            card = engine.archive_pool_event(event.event_id, domain='proj', tags=['atomic'], state={}, hibernate=True)
            revoke = engine.cards.revoke_card
            def fail_revoke(*args, **kwargs):
                revoke(*args, **kwargs)
                raise RuntimeError('after card revocation')
            for standalone in (False, True):
                if standalone:
                    with engine.db.transaction() as conn:
                        conn.execute('DELETE FROM pool_events')
                before = engine.pool.list_events(include_inactive=True)
                with patch.object(engine.cards, 'revoke_card', side_effect=fail_revoke):
                    with self.assertRaises(RuntimeError):
                        engine.wake_hibernated_card(card.card_id, 'resume', span)
                self.assertEqual(engine.pool.list_events(include_inactive=True), before)
                self.assertEqual(engine.cards.get_card(card.card_id), card)
                self.assertTrue(engine.verify_card_seals()['ok'])
                self.assertEqual(notifications, [False])
            woken = engine.wake_hibernated_card(card.card_id, 'resume', span)
            self.assertEqual(woken.steps, ('start', 'resume'))
            self.assertEqual(len(engine.pool.list_events(include_inactive=True)), 1)
            self.assertEqual(notifications, [False, False])

    def _seed_turns(self, db: ReijiDatabase, episode_id: str, count: int) -> list[int]:
        turn_ids: list[int] = []
        for idx in range(1, count + 1):
            tid = db.append_turn(
                episode_id,
                "user" if idx % 2 else "assistant",
                f"turn-{idx}",
            )
            turn_ids.append(tid)
        return turn_ids

    # 1. read_span core preservation & balanced/on-demand padding
    def test_read_span_preserves_core_rows_under_tight_cap(self) -> None:
        with ReijiDatabase(":memory:") as db:
            tids = self._seed_turns(db, "ep-span", 20)
            # Core is 3 turns in the middle: turns 11..13 (0-indexed 10..12)
            core = tids[10:13]
            span = SourceSpan(episode_id="ep-span", turn_start=core[0], turn_end=core[-1])

            rows = db.read_span(span, pad=10, max_turns=5)
            got_ids = [r["turn_id"] for r in rows]
            self.assertEqual(len(got_ids), 5)
            for cid in core:
                self.assertIn(cid, got_ids)
            # Balanced adjacent padding: 1 before (tids[9]) + 3 core + 1 after (tids[13])
            self.assertEqual(got_ids, [tids[9], *core, tids[13]])

    def test_read_span_core_fills_entire_cap_drops_padding_not_core(self) -> None:
        with ReijiDatabase(":memory:") as db:
            tids = self._seed_turns(db, "ep-full", 15)
            core = tids[5:10]  # 5 core rows
            span = SourceSpan(episode_id="ep-full", turn_start=core[0], turn_end=core[-1])

            rows = db.read_span(span, pad=5, max_turns=5)
            self.assertEqual([r["turn_id"] for r in rows], core)

    def test_read_span_reallocates_unused_side_padding_and_handles_rem_one(self) -> None:
        with ReijiDatabase(":memory:") as db:
            tids = self._seed_turns(db, "ep-asym", 12)
            # Near start: only 1 row before core (tids[0]), plenty after
            span_start = SourceSpan(episode_id="ep-asym", turn_start=tids[1], turn_end=tids[2])
            rows_start = db.read_span(span_start, pad=10, max_turns=6)
            self.assertEqual([r["turn_id"] for r in rows_start], tids[0:6])

            # Near end: only 1 row after core (tids[11]), plenty before
            span_end = SourceSpan(episode_id="ep-asym", turn_start=tids[9], turn_end=tids[10])
            rows_end = db.read_span(span_end, pad=10, max_turns=6)
            self.assertEqual([r["turn_id"] for r in rows_end], tids[6:12])

            # rem == 1: guards against Python before_rows[-0:] slice trap
            span_mid = SourceSpan(episode_id="ep-asym", turn_start=tids[4], turn_end=tids[6])
            rows_mid = db.read_span(span_mid, pad=5, max_turns=4)
            got_mid = [r["turn_id"] for r in rows_mid]
            self.assertEqual(len(got_mid), 4)
            self.assertEqual(got_mid[:3], tids[4:7])
            self.assertEqual(got_mid[3], tids[7])

    # 2. __init__ failure closes SQLite handle (no Windows file lock leak)
    def test_database_init_failure_closes_connection_and_allows_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "fail_init.db"
            with patch.object(
                ReijiDatabase,
                "_configure_and_init",
                side_effect=RuntimeError("boom during schema init"),
            ):
                with self.assertRaisesRegex(RuntimeError, "boom during schema init"):
                    ReijiDatabase(db_path)

            # On Windows, an unclosed sqlite3 connection raises PermissionError on unlink.
            if db_path.exists():
                db_path.unlink()
            self.assertFalse(db_path.exists())

    def test_engine_init_failure_closes_db_and_allows_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "engine_fail.db"
            with self.assertRaises(ValueError):
                ReijiMemoryEngine(db_path=db_path, signing_key=b"", load_plugins=False)

            if db_path.exists():
                db_path.unlink()
            self.assertFalse(db_path.exists())

    # 3. revoke_card CAS & supersede_card non-active replacement rejection
    def test_revoke_card_cas_blocks_superseded_and_double_revoke(self) -> None:
        with ReijiDatabase(":memory:") as db:
            tids = self._seed_turns(db, "ep-cas", 4)
            span = SourceSpan(episode_id="ep-cas", turn_start=tids[0], turn_end=tids[1])
            store = CardStore(db)

            old_card = store.create_card(
                domain="proj",
                card_type="decision",
                title="Old decision",
                state={"v": 1},
                tags=["arch"],
                spans=[span],
                valid_from="2026-01-01T00:00:00+00:00",
                created_at="2026-01-01T00:00:00+00:00",
                updated_at="2026-01-01T00:00:00+00:00",
            )
            replacement = MemoryCard(
                card_id="card-replacement-active",
                domain="proj",
                card_type="decision",
                title="New decision",
                state={"v": 2},
                lifecycle_status="active",
                valid_from="2026-01-02T00:00:00+00:00",
                valid_to=None,
                superseded_by=None,
                tags=("arch",),
                spans=(span,),
            )
            store.supersede_card(old_card.card_id, replacement, now_iso="2026-01-02T00:00:00+00:00")

            # Revoking an already superseded card must fail CAS and preserve superseded state
            self.assertFalse(
                store.revoke_card(old_card.card_id, now_iso="2026-01-03T00:00:00+00:00")
            )
            reloaded_old = store.get_card(old_card.card_id)
            assert reloaded_old is not None
            self.assertEqual(reloaded_old.lifecycle_status, "superseded")
            self.assertEqual(reloaded_old.superseded_by, replacement.card_id)
            self.assertEqual(reloaded_old.valid_to, "2026-01-02T00:00:00+00:00")

            # Active card revokes once, second revoke returns False and preserves timestamp
            self.assertTrue(
                store.revoke_card(replacement.card_id, now_iso="2026-01-04T00:00:00+00:00")
            )
            self.assertFalse(
                store.revoke_card(replacement.card_id, now_iso="2026-01-05T00:00:00+00:00")
            )
            reloaded_new = store.get_card(replacement.card_id)
            assert reloaded_new is not None
            self.assertEqual(reloaded_new.lifecycle_status, "revoked")
            self.assertEqual(reloaded_new.valid_to, "2026-01-04T00:00:00+00:00")

    def test_supersede_card_rejects_non_active_replacement(self) -> None:
        with ReijiDatabase(":memory:") as db:
            tids = self._seed_turns(db, "ep-sup", 2)
            span = SourceSpan(episode_id="ep-sup", turn_start=tids[0], turn_end=tids[1])
            store = CardStore(db)

            active = store.create_card(
                domain="proj",
                card_type="decision",
                title="Active card",
                state={"v": 1},
                tags=["arch"],
                spans=[span],
            )
            for bad_status in ("revoked", "superseded"):
                bad_new = MemoryCard(
                    card_id=f"card-bad-{bad_status}",
                    domain="proj",
                    card_type="decision",
                    title="Bad replacement",
                    state={"v": 2},
                    lifecycle_status=bad_status,
                    valid_from="2026-01-02T00:00:00+00:00",
                    valid_to=None,
                    superseded_by=None,
                    tags=("arch",),
                    spans=(span,),
                )
                with self.assertRaises(ValueError):
                    store.supersede_card(active.card_id, bad_new)

            reloaded = store.get_card(active.card_id)
            assert reloaded is not None
            self.assertEqual(reloaded.lifecycle_status, "active")

    # 4. archive_pool_event rejects already off-pool events
    def test_archive_pool_event_rejects_off_pool_statuses(self) -> None:
        with ReijiMemoryEngine(db_path=":memory:", load_plugins=False) as engine:
            t1 = engine.db.append_turn("ep-arch", "user", "work item")
            span = SourceSpan(episode_id="ep-arch", turn_start=t1, turn_end=t1)

            # Case A: archived -> cannot archive again
            ev_arch = engine.pool.create_event(
                title="Arch task",
                step="init",
                span=span,
                scope="quest",
            )
            card1 = engine.archive_pool_event(
                ev_arch.event_id,
                domain="proj",
                tags=["done"],
                state={"summary": "ok"},
            )
            self.assertIsNotNone(card1)
            with self.assertRaises(ValueError):
                engine.archive_pool_event(
                    ev_arch.event_id,
                    domain="proj",
                    tags=["done"],
                    state={"summary": "dup"},
                )

            # Case B: hibernated -> cannot archive again
            ev_hib = engine.pool.create_event(
                title="Hib task",
                step="init",
                span=span,
                scope="quest",
            )
            engine.archive_pool_event(
                ev_hib.event_id,
                domain="proj",
                tags=["hib"],
                state={"summary": "paused"},
                hibernate=True,
            )
            with self.assertRaises(ValueError):
                engine.archive_pool_event(
                    ev_hib.event_id,
                    domain="proj",
                    tags=["hib"],
                    state={"summary": "dup"},
                )

            # Case C: dropped -> cannot archive
            ev_drop = engine.pool.create_event(
                title="Drop task",
                step="init",
                span=span,
                scope="quest",
            )
            engine.pool.update_status(ev_drop.event_id, "dropped")
            with self.assertRaises(ValueError):
                engine.archive_pool_event(
                    ev_drop.event_id,
                    domain="proj",
                    tags=["drop"],
                    state={"summary": "should fail"},
                )

            # Ensure exactly 2 cards exist (no duplicate cards created)
            with engine.db.read_connection() as conn:
                card_count = conn.execute("SELECT COUNT(*) FROM memory_cards").fetchone()[0]
            self.assertEqual(card_count, 2)

    # 5. PoolEvent.from_dict & MemoryCard.from_dict handle explicit None fields
    def test_contracts_from_dict_normalizes_explicit_none_iterables(self) -> None:
        ev = PoolEvent.from_dict(
            {
                "event_id": "ev-none",
                "title": "None fields event",
                "scope": "quest",
                "status": "active",
                "steps": None,
                "spans": None,
                "created_at": "2026-01-01T00:00:00+00:00",
                "last_touched_at": "2026-01-01T00:00:00+00:00",
            }
        )
        self.assertEqual(ev.steps, ())
        self.assertEqual(ev.spans, ())

        card = MemoryCard.from_dict(
            {
                "card_id": "card-none",
                "domain": "proj",
                "card_type": "note",
                "title": "None fields card",
                "state": None,
                "lifecycle_status": "active",
                "valid_from": "2026-01-01T00:00:00+00:00",
                "tags": None,
                "spans": None,
            }
        )
        self.assertEqual(card.tags, ())
        self.assertEqual(card.spans, ())
        self.assertEqual(card.state, {})


if __name__ == "__main__":
    unittest.main()
