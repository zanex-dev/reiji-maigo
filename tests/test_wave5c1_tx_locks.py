"""File-backed regression probes for atomic writes and lost curation leases."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from reiji_maigo.core.contracts import SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.bootstrap_importer import BootstrapImporter
from reiji_maigo.plugins.epoch_vault import EpochColdVault
from reiji_maigo.plugins.roi_ledger import RoiLedgerPlugin
from reiji_maigo.swarm.coordinator import SwarmCoordinator
from reiji_maigo.swarm.guards import ScribeCapabilities
from reiji_maigo.swarm.runner import CallableFlashRunner


class TestWave5c1(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.engine = ReijiMemoryEngine(home=Path(tmp.name), load_plugins=False)
        self.addCleanup(self.engine.close)
        self.tid = self.engine.append_turn("wave", "user", "Evidence", created_at="2026-01-01T00:00:00Z")
        self.span = SourceSpan("wave", self.tid, self.tid)

    def snapshot(self):
        with self.engine.db.read_connection() as conn:
            return {table: [tuple(row) for row in conn.execute(f"SELECT * FROM {table} ORDER BY 1")]
                    for table in ("memory_cards", "card_seals", "audit_chain", "audit_chain_anchor", "raw_turns", "raw_turns_fts")}

    def card(self):
        return self.engine.cards.create_card("proj", "fact", "Atomic", {}, ["atomic"], [self.span],
                                             valid_from="2026-01-01T00:00:00Z", updated_at="2026-01-01T00:00:00Z")

    def test_import_publishes_committed_audit_anchor(self):
        importer = BootstrapImporter(self.engine)
        args = dict(source_kind="test", episode_id="import", source_seq=1, role="user",
                    content="My key is sk-1234567890abcdefghijklmnop please note.")
        self.assertTrue(importer._import_turn_if_new(**args)[0])
        with self.engine.db.read_connection() as conn:
            head = dict(conn.execute("SELECT * FROM audit_chain_anchor").fetchone())
            self.assertGreater(head["head_seq"], 0)
        anchor = json.loads(Path(str(self.engine.db.db_path) + ".audit_anchor").read_text(encoding="utf-8"))
        self.assertEqual((head["head_seq"], head["head_hash"]), (anchor["head_seq"], anchor["head_hash"]))
        self.assertTrue(self.engine.audit.verify_chain()["ok"])
        self.assertFalse(importer._import_turn_if_new(**args)[0])

    def test_l0_audit_failure_rolls_back_mutations_and_seals(self):
        old, new = self.card(), self.card()
        for op in ("revoke", "supersede"):
            with self.subTest(op=op):
                before = self.snapshot()
                with patch.object(self.engine.audit, "_append_in_tx", side_effect=RuntimeError("audit failed")):
                    with self.assertRaisesRegex(RuntimeError, "audit failed"):
                        self.engine.approval_gate.guard_supersede_or_revoke(
                            self.engine.cards, actor="assistant", op_kind=op, target_card_id=old.card_id,
                            replacement_card=new if op == "supersede" else None)
                self.assertEqual(self.snapshot(), before)

    def test_epoch_seal_and_restore_failures_allow_retry(self):
        card = self.card()
        self.engine.cards.revoke_card(card.card_id, now_iso="2026-01-02T00:00:00Z")
        self.engine.db.set_watermark("pool_digested", self.tid)
        vault = EpochColdVault(self.engine.home / "epoch_vault")
        for operation in ("seal", "restore"):
            for target, attr in ((self.engine, "seal_card"), (self.engine.audit, "_append_in_tx")):
                with self.subTest(operation=operation, failure=attr):
                    before = self.snapshot()
                    with patch.object(target, attr, side_effect=RuntimeError("write failed")):
                        with self.assertRaisesRegex(RuntimeError, "write failed"):
                            if operation == "seal":
                                vault.seal_epoch(self.engine, confirm=True, now_iso="2026-04-01T00:00:00Z")
                            else:
                                vault.restore_card(self.engine, card.card_id)
                    self.assertEqual(self.snapshot(), before)
                    self.assertTrue(self.engine.audit.verify_chain()["ok"])
            if operation == "seal":
                self.assertTrue(vault.seal_epoch(self.engine, confirm=True, now_iso="2026-04-01T00:00:00Z")["sealed"])
                self.assertTrue(self.engine.cards.get_card(card.card_id).state["_cold_stub"])
            else:
                self.assertEqual(vault.restore_card(self.engine, card.card_id).state, card.state)
            self.assertTrue(self.engine.audit.verify_chain()["ok"])

    def test_model_return_after_takeover_cannot_commit(self):
        caps = ScribeCapabilities(self.engine)
        for phase in ("scribe", "archive", "compact", "backfill", "skip_backfill"):
            with self.subTest(phase=phase):
                entered, release = threading.Event(), threading.Event()
                def model(_system, _prompt):
                    entered.set()
                    self.assertTrue(release.wait(5))
                    return {"domain": "proj", "tags": ["atomic"], "skip": phase == "skip_backfill",
                            "operations": [{"op": "create", "title": "Atomic", "scope": "quest", "step": "Saved",
                                            "span": self.span.to_dict(), "detail": {"summary": "Saved"}}]}
                with SwarmCoordinator(self.engine, runner=CallableFlashRunner(model)) as coord:
                    if phase in ("archive", "compact"):
                        ev = caps.create_event("Work", "Step", self.span, scope="quest")
                        if phase == "archive":
                            caps.update_status(ev.event_id, "done")
                        else:
                            for i in range(6):
                                caps.append_step(ev.event_id, f"Step {i}", self.span)
                    if "backfill" in phase:
                        self.engine.cards.deep_slice_level3("Evidence", limit=1, pad=0)
                    with self.engine.db.read_connection() as conn:
                        before = list(conn.iterdump())
                    results = []
                    worker = threading.Thread(target=lambda: results.append(coord.auto_curate(
                        min_undigested=0 if phase == "scribe" else 100)))
                    worker.start()
                    try:
                        self.assertTrue(entered.wait(5))
                        lock = self.engine.home / "swarm_curate.lock"
                        owner = json.loads(lock.read_text(encoding="utf-8"))
                        owner["owner_token"] = "successor"
                        lock.write_text(json.dumps(owner), encoding="utf-8")
                        state = self.engine.home / "swarm_curate_state.json"
                        state.write_text('{"successor": true}', encoding="utf-8")
                    finally:
                        release.set()
                        worker.join(5)
                    self.assertFalse(worker.is_alive())
                    self.assertEqual(results, [{"ok": False, "skipped": True, "reason": "lock_lost"}])
                    with self.engine.db.read_connection() as conn:
                        self.assertEqual(list(conn.iterdump()), before)
                    self.assertEqual(state.read_text(encoding="utf-8"), '{"successor": true}')
                    self.assertEqual(json.loads(lock.read_text(encoding="utf-8"))["owner_token"], "successor")
                    self.assertFalse(hasattr(coord._curate_guard_tls, "before_commit"))
                    lock.unlink()
                    with self.engine.db.transaction() as conn:
                        for table in ("pool_events", "pool_event_notes", "pending_backfills"):
                            conn.execute(f"DELETE FROM {table}")

    def test_roi_failures_and_rollback_release_deduplication(self):
        card = self.card()
        RoiLedgerPlugin().register_hooks(self.engine.kernel)
        for failure in ("raise", "false", "rollback"):
            with self.subTest(failure=failure):
                self.engine._credited_card_ids.clear()
                def hook(_payload):
                    if failure == "raise":
                        raise RuntimeError("handler failed")
                    return {"ok": False}
                if failure == "rollback":
                    with self.assertRaisesRegex(RuntimeError, "rollback"):
                        with self.engine.db.transaction():
                            self.engine.recall_cards("proj", ["atomic"])
                            raise RuntimeError("rollback")
                else:
                    self.engine.kernel.hooks.register("roi.window_saved", hook)
                    self.engine.recall_cards("proj", ["atomic"])
                    self.engine.kernel.hooks.unregister("roi.window_saved", hook)
                self.assertNotIn(card.card_id, self.engine._credited_card_ids)
                self.assertTrue(self.engine.recall_cards("proj", ["atomic"]))
                self.assertIn(card.card_id, self.engine._credited_card_ids)
        with self.engine.db.read_connection() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM roi_ledger_entries").fetchone()[0], 5)

    def test_guard_blocks_micro_missing_backfill_and_telemetry(self):
        with SwarmCoordinator(self.engine, runner=CallableFlashRunner(lambda *_: self.fail("unexpected model"))) as coord:
            ev = coord._scribe_caps.create_event("Micro", "Done", self.span, scope="micro")
            coord._scribe_caps.update_status(ev.event_id, "done")
            for phase in ("micro", "missing_backfill", "telemetry"):
                with self.subTest(phase=phase):
                    if phase == "missing_backfill":
                        self.engine.cards.deep_slice_level3("Evidence", limit=1, pad=0)
                        with self.engine.db.transaction() as conn:
                            conn.execute("DELETE FROM raw_turns")
                    with self.engine.db.read_connection() as conn:
                        before = list(conn.iterdump())
                    def guard():
                        raise RuntimeError("lost")
                    with self.assertRaisesRegex(RuntimeError, "lost"):
                        coord.archivist.curate_midnight(before_commit=guard)
                    with self.engine.db.read_connection() as conn:
                        self.assertEqual(list(conn.iterdump()), before)
                    with self.engine.db.transaction() as conn:
                        for table in ("pool_events", "pending_backfills"):
                            conn.execute(f"DELETE FROM {table}")

    def test_backfill_late_guard_rolls_back_card_and_seal(self):
        self.engine.cards.deep_slice_level3("Evidence", limit=1, pad=0)
        with SwarmCoordinator(self.engine, runner=CallableFlashRunner(lambda *_: {})) as coord:
            with self.engine.db.read_connection() as conn:
                before = list(conn.iterdump())
            calls = []
            def guard():
                calls.append(True)
                if len(calls) == 2:
                    raise RuntimeError("lost before resolve")
            with self.assertRaisesRegex(RuntimeError, "lost before resolve"):
                coord.archivist.curate_midnight(before_commit=guard)
            self.assertEqual(len(calls), 2)
            with self.engine.db.read_connection() as conn:
                self.assertEqual(list(conn.iterdump()), before)

    def test_l0_rejects_store_from_another_connection(self):
        card = self.card()
        with ReijiMemoryEngine(home=self.engine.home / "other", load_plugins=False) as other:
            before = self.snapshot()
            with self.assertRaisesRegex(ValueError, "database connection"):
                other.approval_gate.guard_supersede_or_revoke(
                    self.engine.cards, actor="assistant", op_kind="revoke", target_card_id=card.card_id)
            self.assertEqual(self.snapshot(), before)

    def test_readonly_vault_uses_only_standard_keys(self):
        vault = EpochColdVault(self.engine.home / "epoch_vault")
        vault._ensure_layout()
        expected = set(vault.vault_summary(self.engine))
        with SwarmCoordinator(self.engine, read_only=True) as coord:
            for disabled in (True, False):
                with patch.object(self.engine.kernel, "plugins_disabled", disabled):
                    cold = coord.pulse_summary(read_only=True)["cold_vault"]
                    self.assertEqual(set(cold), expected)
                    self.assertEqual(cold["exists"], not disabled)
