"""Round 5 security gate regression tests for reiji-maigo (T06).

Covers:
1. AuditChainLedger anti-truncation anchor table + external <db>.audit_anchor sidecar
   (strict 4-key verify_chain contract, legacy one-time migration, no auto-resign).
2. MutationApprovalGate admin-only authorization on approve_review & reject_review.
3. MutationApprovalGate restoring 'pending' status on malformed JSON / invalid MemoryCard payload.
4. loopback_guard duplicate sensitive HTTP header rejection (403) across get_all/getlist/case-variants.
5. mcp_stdio MAX_MESSAGE_BYTES (16 MiB) framing limit rejecting oversized Content-Length.
"""

from __future__ import annotations

from email.message import Message
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from reiji_maigo.bridges.mcp_stdio import MAX_MESSAGE_BYTES, _read_next_frame
from reiji_maigo.cards.card_store import CardStore
from reiji_maigo.core.contracts import MemoryCard, SourceSpan
from reiji_maigo.security.audit_gate import (
    AuditChainLedger,
    MutationApprovalGate,
)
from reiji_maigo.security.loopback_guard import (
    ADMIN_TOKEN_HEADER,
    REQUEST_ID_HEADER,
    ReplayGuard,
    validate_loopback_request,
)
from reiji_maigo.storage.sqlite_engine import ReijiDatabase


def _close_db(db: ReijiDatabase) -> None:
    closer = getattr(db, "close", None)
    if callable(closer):
        closer()


def _make_card(
    card_id: str,
    *,
    domain: str = "proj",
    card_type: str = "core_rule",
    title: str = "Protected Rule",
) -> MemoryCard:
    return MemoryCard(
        card_id=card_id,
        domain=domain,
        card_type=card_type,
        title=title,
        state={"rule": "strict", "version": card_id},
        lifecycle_status="active",
        valid_from="2026-01-01T00:00:00+00:00",
        valid_to=None,
        superseded_by=None,
        tags=("security",),
        spans=(SourceSpan(episode_id="ep_r5", turn_start=1, turn_end=1),),
    )


class AuditChainAnchorTests(unittest.TestCase):
    def test_empty_chain_exact_4_key_contract(self) -> None:
        db = ReijiDatabase(":memory:")
        try:
            ledger = AuditChainLedger(db, signing_key=b"test-signing-key")
            result = ledger.verify_chain()
            self.assertEqual(
                result,
                {"ok": True, "checked": 0, "broken_seq": None, "reason": "empty chain"},
            )
            self.assertEqual(set(result.keys()), {"ok", "checked", "broken_seq", "reason"})
        finally:
            _close_db(db)

    def test_tail_truncation_detected_in_memory_and_file_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "audit.sqlite3"
            sidecar_path = Path(f"{db_path}.audit_anchor")
            key = b"r5-secret-key"

            db = ReijiDatabase(db_path)
            try:
                ledger = AuditChainLedger(db, signing_key=key)
                ledger.append("alice", "op1", target_id="c1")
                ledger.append("alice", "op2", target_id="c2")
                ledger.append("alice", "op3", target_id="c3")

                ok_res = ledger.verify_chain()
                self.assertEqual(
                    ok_res,
                    {"ok": True, "checked": 3, "broken_seq": None, "reason": "ok"},
                )
                self.assertTrue(sidecar_path.exists())
                sc_payload = json.loads(sidecar_path.read_text(encoding="utf-8"))
                self.assertEqual(sc_payload["head_seq"], 3)

                # Tail truncation: delete seq=3 from audit_chain
                with db.transaction() as conn:
                    conn.execute("DELETE FROM audit_chain WHERE seq = 3")

                trunc_res = ledger.verify_chain()
                self.assertFalse(trunc_res["ok"])
                self.assertEqual(set(trunc_res.keys()), {"ok", "checked", "broken_seq", "reason"})
                self.assertEqual(trunc_res["checked"], 2)

                # Even if attacker deletes the in-DB anchor row, verification fails and never auto-resigns
                with db.transaction() as conn:
                    conn.execute("DELETE FROM audit_chain_anchor")

                missing_anchor_res = ledger.verify_chain()
                self.assertFalse(missing_anchor_res["ok"])
                self.assertEqual(
                    set(missing_anchor_res.keys()),
                    {"ok", "checked", "broken_seq", "reason"},
                )

                # Re-opening ledger must NOT auto-resign missing anchor row
                reopened = AuditChainLedger(db, signing_key=key)
                self.assertFalse(reopened.verify_chain()["ok"])
            finally:
                _close_db(db)

    def test_full_wipe_caught_by_db_anchor_and_external_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "wipe.sqlite3"
            sidecar_path = Path(f"{db_path}.audit_anchor")
            key = b"wipe-secret-key"

            db = ReijiDatabase(db_path)
            try:
                ledger = AuditChainLedger(db, signing_key=key)
                ledger.append("alice", "op1", target_id="c1")
                ledger.append("alice", "op2", target_id="c2")
                self.assertTrue(sidecar_path.exists())

                # Wipe audit_chain only -> in-DB anchor has head_seq=2 > 0
                with db.transaction() as conn:
                    conn.execute("DELETE FROM audit_chain")
                res1 = ledger.verify_chain()
                self.assertFalse(res1["ok"])
                self.assertEqual(set(res1.keys()), {"ok", "checked", "broken_seq", "reason"})

                # Wipe both audit_chain and audit_chain_anchor -> external sidecar still catches it
                with db.transaction() as conn:
                    conn.execute("DELETE FROM audit_chain_anchor")
                res2 = ledger.verify_chain()
                self.assertFalse(res2["ok"])
                self.assertEqual(set(res2.keys()), {"ok", "checked", "broken_seq", "reason"})
                self.assertIn("external anchor", res2["reason"])
            finally:
                _close_db(db)

    def test_sidecar_tampering_or_deletion_fails_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "sidecar.sqlite3"
            sidecar_path = Path(f"{db_path}.audit_anchor")
            key = b"sidecar-secret-key"

            db = ReijiDatabase(db_path)
            try:
                ledger = AuditChainLedger(db, signing_key=key)
                ledger.append("alice", "op1", target_id="c1")
                self.assertTrue(ledger.verify_chain()["ok"])

                # Corrupt sidecar MAC
                data = json.loads(sidecar_path.read_text(encoding="utf-8"))
                data["mac"] = "0" * 64
                sidecar_path.write_text(json.dumps(data), encoding="utf-8")
                bad_mac = ledger.verify_chain()
                self.assertFalse(bad_mac["ok"])
                self.assertIn("mac mismatch", bad_mac["reason"])

                # Delete sidecar completely
                sidecar_path.unlink()
                missing_sc = ledger.verify_chain()
                self.assertFalse(missing_sc["ok"])
                self.assertIn("missing", missing_sc["reason"])
            finally:
                _close_db(db)

    def test_wrong_key_and_unsigned_ledger_preserve_original_row_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "keys.sqlite3"
            db = ReijiDatabase(db_path)
            try:
                ledger = AuditChainLedger(db, signing_key=b"key-alpha")
                ledger.append("alice", "op1", target_id="c1")

                wrong_key_ledger = AuditChainLedger(db, signing_key=b"key-beta")
                wrong_res = wrong_key_ledger.verify_chain()
                self.assertFalse(wrong_res["ok"])
                self.assertIn("entry_hash mismatch", wrong_res["reason"])

                unsigned_ledger = AuditChainLedger(db, signing_key=None)
                unsigned_res = unsigned_ledger.verify_chain()
                self.assertFalse(unsigned_res["ok"])
                self.assertIn("sig_mode mismatch", unsigned_res["reason"])
            finally:
                _close_db(db)

    def test_legacy_db_without_anchor_table_migrates_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.sqlite3"
            sidecar_path = Path(f"{db_path}.audit_anchor")
            key = b"legacy-key"

            db = ReijiDatabase(db_path)
            try:
                ledger = AuditChainLedger(db, signing_key=key)
                ledger.append("alice", "op1", target_id="c1")
                ledger.append("alice", "op2", target_id="c2")

                # Simulate pre-upgrade legacy DB: drop anchor table and remove sidecar
                with db.transaction() as conn:
                    conn.execute("DROP TABLE audit_chain_anchor")
                if sidecar_path.exists():
                    sidecar_path.unlink()

                migrated = AuditChainLedger(db, signing_key=key)
                self.assertEqual(
                    migrated.verify_chain(),
                    {"ok": True, "checked": 2, "broken_seq": None, "reason": "ok"},
                )
                self.assertTrue(sidecar_path.exists())

                # If attacker drops anchor table AND truncates chain while sidecar exists,
                # __init__ must NOT overwrite or re-sign against the sidecar.
                with db.transaction() as conn:
                    conn.execute("DELETE FROM audit_chain WHERE seq = 2")
                    conn.execute("DROP TABLE audit_chain_anchor")

                reopened = AuditChainLedger(db, signing_key=key)
                self.assertFalse(reopened.verify_chain()["ok"])
            finally:
                _close_db(db)


class MutationApprovalGateSecurityTests(unittest.TestCase):
    def _setup_pending_supersede(
        self,
        *,
        admin_actors: tuple[str, ...] = ("human_admin",),
    ) -> tuple[ReijiDatabase, CardStore, MutationApprovalGate, str, str]:
        db = ReijiDatabase(":memory:")
        cards = CardStore(db)
        gate = MutationApprovalGate(db, admin_actors=admin_actors)
        orig = cards.create_card(
            domain="proj",
            card_type="core_rule",
            title="Rule v1",
            state={"rule": "v1"},
            tags=("security",),
            spans=(SourceSpan(episode_id="ep_r5", turn_start=1, turn_end=1),),
        )
        replacement = _make_card("card_replacement_v2", title="Rule v2")
        staged = gate.guard_supersede_or_revoke(
            cards,
            actor="assistant_worker",
            op_kind="supersede",
            target_card_id=orig.card_id,
            replacement_card=replacement,
            reason="upgrade rule",
        )
        self.assertEqual(staged["status"], "pending_approval")
        return db, cards, gate, orig.card_id, str(staged["review_id"])

    def test_non_admin_cannot_self_approve_or_reject_l1(self) -> None:
        db, cards, gate, orig_id, review_id = self._setup_pending_supersede()
        try:
            with self.assertRaises(PermissionError):
                gate.approve_review(review_id, cards, approver="assistant_worker")
            with self.assertRaises(PermissionError):
                gate.reject_review(review_id, reviewer="assistant_worker", reason="self reject")

            # Status must remain pending and target card must remain untouched
            with db.read_connection() as conn:
                row = conn.execute(
                    "SELECT status FROM mutation_reviews WHERE review_id = ?",
                    (review_id,),
                ).fetchone()
            self.assertEqual(row["status"], "pending")
            self.assertEqual(cards.get_card(orig_id).lifecycle_status, "active")

            # Default human_admin succeeds
            approved = gate.approve_review(review_id, cards)
            self.assertEqual(approved["status"], "approved")
        finally:
            _close_db(db)

    def test_custom_admin_actors_enforced(self) -> None:
        db, cards, gate, _orig_id, review_id = self._setup_pending_supersede(
            admin_actors=("security_officer",)
        )
        try:
            with self.assertRaises(PermissionError):
                gate.approve_review(review_id, cards, approver="human_admin")
            with self.assertRaises(PermissionError):
                gate.reject_review(review_id, reviewer="human_admin")

            rejected = gate.reject_review(
                review_id, reviewer="security_officer", reason="denied"
            )
            self.assertEqual(rejected["status"], "rejected")
        finally:
            _close_db(db)

    def test_malformed_replacement_json_restores_pending_instead_of_stuck_approving(
        self,
    ) -> None:
        db, cards, gate, _orig_id, review_id = self._setup_pending_supersede()
        try:
            # Corrupt replacement_card_json with invalid JSON syntax
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE mutation_reviews SET replacement_card_json = ? WHERE review_id = ?",
                    ("{not-valid-json", review_id),
                )

            with self.assertRaises(json.JSONDecodeError):
                gate.approve_review(review_id, cards, approver="human_admin")

            with db.read_connection() as conn:
                status = conn.execute(
                    "SELECT status FROM mutation_reviews WHERE review_id = ?",
                    (review_id,),
                ).fetchone()["status"]
            self.assertEqual(status, "pending")

            # Corrupt with valid JSON that fails MemoryCard.from_dict
            with db.transaction() as conn:
                conn.execute(
                    "UPDATE mutation_reviews SET replacement_card_json = ? WHERE review_id = ?",
                    ('{"incomplete": true}', review_id),
                )

            with self.assertRaises(Exception):
                gate.approve_review(review_id, cards, approver="human_admin")

            with db.read_connection() as conn:
                status2 = conn.execute(
                    "SELECT status FROM mutation_reviews WHERE review_id = ?",
                    (review_id,),
                ).fetchone()["status"]
            self.assertEqual(status2, "pending")

            # Because status was restored to pending, admin can cleanly reject the bad review
            rejected = gate.reject_review(review_id, reviewer="human_admin", reason="corrupt payload")
            self.assertEqual(rejected["status"], "rejected")
        finally:
            _close_db(db)


class _MultiDictHeaders:
    """Minimal Werkzeug/Starlette-style headers container exposing getlist()."""

    def __init__(self, pairs: list[tuple[str, str]]) -> None:
        self._pairs = list(pairs)

    def getlist(self, name: str) -> list[str]:
        target = name.lower()
        return [v for k, v in self._pairs if k.lower() == target]

    def get(self, name: str, default: str | None = None) -> str | None:
        vals = self.getlist(name)
        return vals[0] if vals else default


class LoopbackGuardDuplicateHeaderTests(unittest.TestCase):
    def _base_message(self) -> Message:
        msg = Message()
        msg.add_header("Host", "127.0.0.1:8765")
        msg.add_header("Origin", "http://127.0.0.1:8765")
        msg.add_header("Sec-Fetch-Site", "same-origin")
        msg.add_header(ADMIN_TOKEN_HEADER, "secret-token")
        return msg

    def test_valid_single_headers_pass(self) -> None:
        msg = self._base_message()
        ok, status, reason = validate_loopback_request(msg, admin_token="secret-token")
        self.assertTrue(ok)
        self.assertEqual(status, 200)
        self.assertEqual(reason, "ok")

    def test_duplicate_host_origin_sec_fetch_rejected_403_via_get_all(self) -> None:
        for header_name, spoofed_val in (
            ("Host", "evil.example.com"),
            ("Origin", "https://evil.example.com"),
            ("Sec-Fetch-Site", "cross-site"),
        ):
            with self.subTest(header=header_name):
                msg = self._base_message()
                msg.add_header(header_name, spoofed_val)
                ok, status, _reason = validate_loopback_request(
                    msg, admin_token="secret-token"
                )
                self.assertFalse(ok)
                self.assertEqual(status, 403)

    def test_duplicate_headers_rejected_403_via_getlist(self) -> None:
        for dup_pair in (
            ("Host", "evil.example.com"),
            ("Origin", "https://evil.example.com"),
            ("Sec-Fetch-Site", "cross-site"),
        ):
            with self.subTest(dup_pair=dup_pair):
                headers = _MultiDictHeaders(
                    [
                        ("Host", "127.0.0.1:8765"),
                        ("Origin", "http://127.0.0.1:8765"),
                        ("Sec-Fetch-Site", "same-origin"),
                        (ADMIN_TOKEN_HEADER, "secret-token"),
                        dup_pair,
                    ]
                )
                ok, status, _reason = validate_loopback_request(
                    headers, admin_token="secret-token"
                )
                self.assertFalse(ok)
                self.assertEqual(status, 403)

    def test_case_variant_duplicate_headers_in_plain_dict_rejected_403(self) -> None:
        headers = {
            "Host": "127.0.0.1:8765",
            "host": "evil.example.com",
            "Origin": "http://127.0.0.1:8765",
            "Sec-Fetch-Site": "same-origin",
            ADMIN_TOKEN_HEADER: "secret-token",
        }
        ok, status, _reason = validate_loopback_request(
            headers, admin_token="secret-token"
        )
        self.assertFalse(ok)
        self.assertEqual(status, 403)

    def test_duplicate_token_and_request_id_headers_rejected_403(self) -> None:
        msg_tok = self._base_message()
        msg_tok.add_header(ADMIN_TOKEN_HEADER, "other-token")
        ok1, status1, _ = validate_loopback_request(msg_tok, admin_token="secret-token")
        self.assertFalse(ok1)
        self.assertEqual(status1, 403)

        msg_req = self._base_message()
        msg_req.add_header(REQUEST_ID_HEADER, "req-1")
        msg_req.add_header(REQUEST_ID_HEADER, "req-2")
        guard = ReplayGuard()
        ok2, status2, _ = validate_loopback_request(
            msg_req, admin_token="secret-token", replay_guard=guard
        )
        self.assertFalse(ok2)
        self.assertEqual(status2, 403)


class McpStdioFrameLimitTests(unittest.TestCase):
    def test_max_message_bytes_constant_is_16_mib(self) -> None:
        self.assertEqual(MAX_MESSAGE_BYTES, 16 * 1024 * 1024)

    def test_oversized_content_length_returns_framing_error_immediately(self) -> None:
        for oversized in (MAX_MESSAGE_BYTES + 1, 10**12):
            with self.subTest(content_length=oversized):
                raw = f"Content-Length: {oversized}\r\n\r\n".encode("ascii")
                stream = io.BytesIO(raw)
                res = _read_next_frame(stream, framing="lsp", binary=True)
                self.assertIsNotNone(res)
                assert res is not None
                mode, payload, err = res
                self.assertEqual(mode, "lsp")
                self.assertIsNone(payload)
                self.assertIsNotNone(err)
                assert err is not None
                self.assertIn("exceeds", err.lower())

    def test_valid_small_lsp_frame_still_succeeds(self) -> None:
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        raw = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        res = _read_next_frame(io.BytesIO(raw), framing="lsp", binary=True)
        self.assertEqual(res, ("lsp", body, None))


if __name__ == "__main__":
    unittest.main()
