"""Unit tests for reiji_maigo.plugins.thermal_sync."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from reiji_maigo.core.kernel import ReijiKernel
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.thermal_sync import (
    ACTIVE_GRACE_SEC,
    CACHE_SAFE_TTL_SEC,
    FILE_ATTRIBUTE_REPARSE_POINT,
    TAIL_READ_BYTES,
    TIER_2X_THRESHOLD_TOKENS,
    TIER_2X_WARN_TOKENS,
    WARN_IDLE_SEC,
    ThermalSyncManager,
    ThermalSyncPlugin,
    TranscriptCursor,
    _extract_context_tokens,
    _parse_jsonl_tail,
    _posix_read_tail_raw,
    _read_shared_tail_window,
    _win32_read_tail_raw,
    create_plugin,
    evaluate_thermal_state,
    has_reparse_or_symlink,
    read_shared_tail_bytes,
)


class ThermalStateMachineTests(unittest.TestCase):
    def test_constants_match_contract(self) -> None:
        self.assertEqual(TAIL_READ_BYTES, 16 * 1024)
        self.assertEqual(CACHE_SAFE_TTL_SEC, 250.0)
        self.assertEqual(ACTIVE_GRACE_SEC, 5.0)
        self.assertEqual(WARN_IDLE_SEC, 190.0)
        self.assertEqual(TIER_2X_WARN_TOKENS, 180_000)
        self.assertEqual(TIER_2X_THRESHOLD_TOKENS, 200_000)

    def test_five_thermal_phases(self) -> None:
        now = 1_700_000_000.0

        empty = evaluate_thermal_state(last_activity_epoch=None, now_epoch=now)
        self.assertEqual(empty.phase, "empty")
        self.assertIsNone(empty.idle_sec)
        self.assertEqual(empty.remaining_ttl_sec, 0.0)
        self.assertEqual(empty.pricing_tier, "1x")
        self.assertFalse(empty.should_digest_on_cooldown)

        active = evaluate_thermal_state(
            last_activity_epoch=now - 3.0,
            now_epoch=now,
            context_tokens=40_000,
        )
        self.assertEqual(active.phase, "active")
        self.assertAlmostEqual(active.remaining_ttl_sec, 247.0)
        self.assertFalse(active.should_digest_on_cooldown)

        in_flight = evaluate_thermal_state(
            last_activity_epoch=now - 260.0,
            now_epoch=now,
            context_tokens=195_000,
            in_flight=True,
        )
        self.assertEqual(in_flight.phase, "active")
        self.assertEqual(in_flight.pricing_tier, "near_2x")
        self.assertFalse(in_flight.should_digest_on_cooldown)

        hot = evaluate_thermal_state(
            last_activity_epoch=now - 90.0,
            now_epoch=now,
            context_tokens=80_000,
        )
        self.assertEqual(hot.phase, "hot")
        self.assertAlmostEqual(hot.remaining_ttl_sec, 160.0)
        self.assertFalse(hot.should_digest_on_cooldown)

        warning = evaluate_thermal_state(
            last_activity_epoch=now - 210.0,
            now_epoch=now,
            context_tokens=120_000,
        )
        self.assertEqual(warning.phase, "warning")
        self.assertAlmostEqual(warning.remaining_ttl_sec, 40.0)
        self.assertFalse(warning.should_digest_on_cooldown)

        cold = evaluate_thermal_state(
            last_activity_epoch=now - 255.0,
            now_epoch=now,
            context_tokens=60_000,
        )
        self.assertEqual(cold.phase, "cold")
        self.assertEqual(cold.remaining_ttl_sec, 0.0)
        self.assertTrue(cold.should_digest_on_cooldown)

    def test_pricing_tier_thresholds(self) -> None:
        now = 1_700_000_000.0

        tier_1x = evaluate_thermal_state(
            last_activity_epoch=now - 20.0,
            now_epoch=now,
            context_tokens=179_999,
        )
        self.assertEqual(tier_1x.pricing_tier, "1x")
        self.assertFalse(tier_1x.should_digest_on_cooldown)

        near_2x = evaluate_thermal_state(
            last_activity_epoch=now - 20.0,
            now_epoch=now,
            context_tokens=180_000,
        )
        self.assertEqual(near_2x.pricing_tier, "near_2x")
        self.assertTrue(near_2x.should_digest_on_cooldown)

        tier_2x = evaluate_thermal_state(
            last_activity_epoch=now - 20.0,
            now_epoch=now,
            context_tokens=200_000,
        )
        self.assertEqual(tier_2x.pricing_tier, "2x")
        self.assertTrue(tier_2x.should_digest_on_cooldown)


class TranscriptParsingTests(unittest.TestCase):
    def test_role_aliases_nested_priority_and_explicit_trust(self) -> None:
        for aliases, role, trust in (
            (("user", "human", "prompt"), "user", "user_verified"),
            (("assistant", "model", "ai", "bot"), "assistant", "assistant"),
            (("system", "tool", "function", "external", "unknown"), None, "untrusted_external"),
        ):
            for alias in aliases:
                with self.subTest(alias=alias):
                    row = {"role": "user", "content": "outer", "message": {"sender": f" {alias.upper()} ", "text": "inner"}}
                    turn = _parse_jsonl_tail((json.dumps(row) + "\n").encode())[0][0]
                    self.assertEqual((turn["role"], turn["content"], turn["origin_trust"]), (role or alias, "inner", trust))
        for value, expected in (
            (None, "assistant"), (" USER_VERIFIED ", "user_verified"),
            (" Assistant ", "assistant"), (" UNTRUSTED_EXTERNAL ", "untrusted_external"),
            ("admin", "untrusted_external"), ("", "untrusted_external"),
            (7, "untrusted_external"), (True, "untrusted_external"),
            ([], "untrusted_external"), ({}, "untrusted_external"),
        ):
            for outer in (False, True):
                with self.subTest(value=value, outer=outer):
                    row = {"message": {"author": "model", "content": "safe"}}
                    row["origin_trust"] = value if outer else None
                    row["message"]["origin_trust"] = "assistant" if outer else value
                    turn = _parse_jsonl_tail((json.dumps(row) + "\n").encode())[0][0]
                    self.assertEqual(turn["origin_trust"], expected)
        row = {"message": {"role": "user", "content": ""}, "content": "outer", "usage": {"context_tokens": 0}, "in_flight": True}
        turns, lines, _, tokens, flight = _parse_jsonl_tail((json.dumps(row) + "\n").encode())
        self.assertEqual((turns, lines, tokens, flight), ([], 1, 0, True))

    def test_four_usage_layers_priority_and_strict_cache_types(self) -> None:
        for wrap in (lambda x: x, lambda x: {"usage": x}, lambda x: {"message": x}, lambda x: {"message": {"usage": x}}):
            for values, expected in (
                ({"context_tokens": 0, "prompt_tokens": 9}, 0),
                ({"context_tokens": False, "prompt_tokens": 3, "total_tokens": 99}, 3),
                ({"input_tokens": 10, "cache_read_input_tokens": 20, "cache_creation_input_tokens": 30, "total_tokens": 99}, 60),
                ({"input_tokens": 10}, 10),
                ({"input_tokens": 0, "cache_read_input_tokens": None}, 0),
            ):
                with self.subTest(values=values, wrap=wrap):
                    self.assertEqual(_extract_context_tokens(wrap(values)), expected)
            for bad in (True, False, 1.5, "2", -1, [], {}):
                self.assertIsNone(_extract_context_tokens(wrap({key: bad for key in ("context_tokens", "prompt_tokens", "input_tokens", "total_tokens")})))
                for cache_key in ("cache_read_input_tokens", "cache_creation_input_tokens"):
                    self.assertEqual(_extract_context_tokens(wrap({"input_tokens": 10, cache_key: bad, "total_tokens": 7})), 7)
        row = {"total_tokens": 1, "usage": {"context_tokens": 2}, "message": {"context_tokens": 3, "usage": {"context_tokens": 4}}}
        for expected in range(1, 5):
            self.assertEqual(_extract_context_tokens(row), expected)
            if expected == 1:
                del row["total_tokens"]
            elif expected == 2:
                del row["usage"]
            elif expected == 3:
                del row["message"]["context_tokens"]
        for tokens, tier in ((179999, "1x"), (180000, "near_2x"), (199999, "near_2x"), (200000, "2x")):
            self.assertEqual(evaluate_thermal_state(last_activity_epoch=1000, now_epoch=1020, context_tokens=tokens).pricing_tier, tier)

    def test_metadata_timestamp_fallback_and_flight_transitions(self) -> None:
        rows = [
            {"timestamp": float("nan"), "in_flight": None, "message": {"timestamp": 1000, "in_flight": True}},
            {"timestamp": float("inf"), "usage": {"prompt_tokens": 22}},
            {"timestamp": 900, "message": {"timestamp": 2000}, "in_flight": "false"},
            {"timestamp": "-inf", "message": {"usage": {"context_tokens": 0}, "in_flight": False}},
        ]
        parsed = _parse_jsonl_tail(("\n".join(map(json.dumps, rows)) + "\n").encode(), initial_in_flight=True)
        self.assertEqual(parsed, ([], 4, 1000, 0, False))
        for value in (None, "false", 0, 1, [], {}):
            row = {"in_flight": value, "message": {"in_flight": False}}
            self.assertEqual(_parse_jsonl_tail(json.dumps(row).encode(), initial_in_flight=True)[-1], value is not None)
        self.assertTrue(_parse_jsonl_tail(b"", initial_in_flight=True)[-1])


class SharedTailReaderTests(unittest.TestCase):
    def test_rejects_media_suffixes_and_user_uploaded_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(PermissionError):
                read_shared_tail_bytes(root / "photo.png")
            with self.assertRaises(PermissionError):
                read_shared_tail_bytes(root / "clip.mp4")
            with self.assertRaises(PermissionError):
                read_shared_tail_bytes(root / ".user_uploaded" / "transcript.jsonl")

    def test_detects_symlink_and_reparse_point_and_refuses_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "fake.jsonl"
            p.write_text('{"role":"user","content":"ok"}\n', encoding="utf-8")

            self.assertFalse(has_reparse_or_symlink(p))

            fake_symlink_stat = mock.MagicMock()
            fake_symlink_stat.st_mode = stat.S_IFLNK | 0o777
            fake_symlink_stat.st_file_attributes = 0
            with mock.patch("os.lstat", return_value=fake_symlink_stat):
                self.assertTrue(has_reparse_or_symlink(p))
                with self.assertRaises(PermissionError):
                    read_shared_tail_bytes(p)

            fake_reparse_stat = mock.MagicMock()
            fake_reparse_stat.st_mode = stat.S_IFREG | 0o644
            fake_reparse_stat.st_file_attributes = FILE_ATTRIBUTE_REPARSE_POINT
            with mock.patch("os.lstat", return_value=fake_reparse_stat):
                self.assertTrue(has_reparse_or_symlink(p))
                with self.assertRaises(PermissionError):
                    read_shared_tail_bytes(p)

    def test_strips_leading_utf8_fragment_and_trailing_unflushed_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "utf8_tail.jsonl"
            # Build lines containing multi-byte UTF-8 CJK characters
            line1 = '{"role":"user","content":"第一行中文测试数据用于切分验证"}\n'.encode("utf-8")
            line2 = '{"role":"assistant","content":"第二行完整回复保留下来"}\n'.encode("utf-8")
            partial_tail = '{"role":"user","content":"尚未刷盘的半'.encode("utf-8")
            p.write_bytes(line1 + line2 + partial_tail)

            # Choose max_bytes so the cut lands strictly inside a multi-byte UTF-8 char of line1
            total_size = len(line1) + len(line2) + len(partial_tail)
            max_bytes = total_size - 28  # cuts inside the CJK bytes of line1
            tail = read_shared_tail_bytes(p, max_bytes=max_bytes)

            # Should decode cleanly as strict UTF-8 and contain only complete line2
            decoded = tail.decode("utf-8")
            self.assertEqual(decoded, line2.decode("utf-8"))

    def test_shared_read_while_writer_keeps_file_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "live.jsonl"
            with open(p, "wb") as writer:
                row = '{"role":"user","content":"live stream turn"}\n'.encode("utf-8")
                writer.write(row)
                writer.flush()
                tail = read_shared_tail_bytes(p)
                self.assertEqual(tail, row)

    def test_snapshot_end_offsets_and_short_reads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tail.jsonl"
            rows = b"first\nsecond\nthird\n"
            path.write_bytes(rows)
            reader = _win32_read_tail_raw if os.name == "nt" else _posix_read_tail_raw
            self.assertEqual(reader(path, 7, end_offset=13), (b"\nsecond\n", 13, True))
            self.assertEqual(_read_shared_tail_window(path, max_bytes=7, end_offset=13), (b"second\n", 13, 13, True))
            if os.name == "nt":
                with mock.patch("os.name", "posix"):
                    self.assertEqual(_posix_read_tail_raw(path, 7, end_offset=13), (b"\nsecond\n", 13, True))
            for raw, expected in ((b"", 0), (b"first", 0), (b"first\nsec", 6)):
                with mock.patch(f"reiji_maigo.plugins.thermal_sync.{reader.__name__}", return_value=(raw, len(rows), False)):
                    self.assertEqual(_read_shared_tail_window(path)[1], expected)


class ThermalSyncManagerAndPluginTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.engine = ReijiMemoryEngine(
            home=self.root / "reiji_home",
            disable_plugins=True,
        )

    def tearDown(self) -> None:
        close_engine = getattr(self.engine, "close", None)
        if callable(close_engine):
            close_engine()
        db = getattr(self.engine, "db", None)
        close_db = getattr(db, "close", None)
        if callable(close_db):
            close_db()
        self._tmp.cleanup()

    def test_incremental_sync_with_partial_line_and_cooldown_handoff(self) -> None:
        transcript = self.root / "session.jsonl"
        t0 = 1_700_000_000.0
        line1 = json.dumps(
            {
                "role": "user",
                "content": "First complete turn",
                "timestamp": t0,
                "context_tokens": 50_000,
            }
        )
        partial_prefix = '{"role":"assistant","content":"Second turn '
        partial_suffix = f'completed","timestamp":{t0 + 10.0},"context_tokens":55000}}\n'

        transcript.write_text(line1 + "\n" + partial_prefix, encoding="utf-8")

        handoffs: list[dict] = []
        scribe_events: list[dict] = []
        self.engine.kernel.hooks.register("thermal.handoff_ready", handoffs.append)
        self.engine.kernel.hooks.register("thermal.scribe_requested", scribe_events.append)

        mgr = ThermalSyncManager(self.engine)
        res1 = mgr.sync_tail(
            transcript,
            episode_id="ep-thermal-1",
            now_epoch=t0 + 20.0,
            trigger_scribe_on_cool=True,
        )
        self.assertEqual(res1["synced_turns"], 1)
        self.assertEqual(res1["phase"], "hot")
        self.assertFalse(res1["handoff_emitted"])
        self.assertFalse(res1["scribe_triggered"])
        self.assertEqual(len(handoffs), 0)

        # Complete the partial second line and sync again at cooldown (>250s idle)
        with open(transcript, "a", encoding="utf-8") as fh:
            fh.write(partial_suffix)

        res2 = mgr.sync_tail(
            transcript,
            episode_id="ep-thermal-1",
            now_epoch=t0 + 300.0,
            trigger_scribe_on_cool=True,
        )
        self.assertEqual(res2["synced_turns"], 1)
        self.assertEqual(res2["phase"], "cold")
        self.assertTrue(res2["handoff_emitted"])
        self.assertTrue(res2["scribe_triggered"])
        self.assertEqual(len(handoffs), 1)
        self.assertEqual(handoffs[0]["reason"], "cache_cooldown")
        self.assertEqual(len(scribe_events), 1)

        # Third sync with no new bytes must not duplicate turns
        res3 = mgr.sync_tail(
            transcript,
            episode_id="ep-thermal-1",
            now_epoch=t0 + 305.0,
        )
        self.assertEqual(res3["synced_turns"], 0)
        self.assertEqual(self.engine.status()["counts"]["raw_turns"], 2)

    def test_near_2x_emits_handoff_even_while_hot(self) -> None:
        transcript = self.root / "heavy.jsonl"
        t0 = 1_700_000_000.0
        transcript.write_text(
            json.dumps(
                {
                    "role": "user",
                    "content": "Context approaching cliff",
                    "timestamp": t0,
                    "usage": {"prompt_tokens": 185_000},
                }
            )
            + "\n",
            encoding="utf-8",
        )

        handoffs: list[dict] = []
        self.engine.kernel.hooks.register("thermal.handoff_ready", handoffs.append)

        mgr = ThermalSyncManager(self.engine)
        res = mgr.sync_tail(transcript, now_epoch=t0 + 30.0)
        self.assertEqual(res["phase"], "hot")
        self.assertEqual(res["pricing_tier"], "near_2x")
        self.assertTrue(res["handoff_emitted"])
        self.assertEqual(handoffs[0]["reason"], "pricing_tier_near_2x")

    def test_cursor_resets_when_file_truncated(self) -> None:
        transcript = self.root / "rotated.jsonl"
        t0 = 1_700_000_000.0
        transcript.write_text(
            json.dumps({"role": "user", "content": "Longer original turn payload", "timestamp": t0})
            + "\n",
            encoding="utf-8",
        )
        mgr = ThermalSyncManager(self.engine)
        res1 = mgr.sync_tail(transcript, now_epoch=t0 + 5.0)
        self.assertEqual(res1["synced_turns"], 1)

        # Truncate to a shorter new file
        transcript.write_text(
            json.dumps({"role": "user", "content": "New", "timestamp": t0 + 10.0}) + "\n",
            encoding="utf-8",
        )
        res2 = mgr.sync_tail(transcript, now_epoch=t0 + 12.0)
        self.assertTrue(res2["cursor_reset"])
        self.assertEqual(res2["synced_turns"], 1)

    def test_nested_turns_reach_real_sanitizer_with_valid_trust(self) -> None:
        transcript = self.root / "trust.jsonl"
        rows = [{"message": {"role": role, "content": "ordinary text"}, "origin_trust": trust}
                for role in ("human", "model", "tool", "system", "unknown")
                for trust in (None, " ASSISTANT ", "admin", "", 1, True, [])]
        transcript.write_text("\n".join(map(json.dumps, rows)) + "\n", encoding="utf-8")
        events = []
        self.engine.kernel.hooks.register("turn.appended", events.append)
        result = ThermalSyncManager(self.engine).sync_tail(transcript)
        self.assertEqual(result["synced_turns"], len(rows))
        for row, event in zip(rows, events, strict=True):
            role = row["message"]["role"]
            if row["origin_trust"] is None:
                expected = {"human": "user_verified", "model": "assistant"}.get(role, "untrusted_external")
            else:
                expected = "assistant" if row["origin_trust"] == " ASSISTANT " else "untrusted_external"
            self.assertEqual(event["origin_trust"], expected)

    def test_persistent_flight_sequence_and_read_only_probe_agreement(self) -> None:
        transcript = self.root / "flight.jsonl"
        t0 = 1_700_000_000.0
        transcript.write_text(json.dumps({"timestamp": t0, "in_flight": True, "context_tokens": 200000}) + "\n", encoding="utf-8")
        handoffs, scribes = [], []
        self.engine.kernel.hooks.register("thermal.handoff_ready", handoffs.append)
        self.engine.kernel.hooks.register("thermal.scribe_requested", scribes.append)
        mgr = ThermalSyncManager(self.engine)
        mgr.sync_tail(transcript, now_epoch=t0)
        mgr = ThermalSyncManager(self.engine)
        self.assertTrue(mgr.get_cursor(transcript).in_flight)
        for role in (None, "assistant", "tool", "user", "stop"):
            if role:
                row = {"timestamp": t0 - 10, "message": {"role": role, "content": "complete"}}
                if role == "stop":
                    row["message"]["in_flight"] = False
                with transcript.open("a", encoding="utf-8") as stream:
                    stream.write(json.dumps(row) + "\n")
            before = (mgr.status_summary(), mgr._cursor_store_path.read_bytes(), self.engine.status()["counts"])
            with (
                mock.patch.object(self.engine, "append_turn", wraps=self.engine.append_turn) as append,
                mock.patch.object(mgr, "_save_cursors") as save,
                mock.patch.object(self.engine.kernel.hooks, "emit") as emit,
            ):
                probe = mgr.probe_transcript(transcript, now_epoch=t0 + 600)
                append.assert_not_called()
                save.assert_not_called()
                emit.assert_not_called()
            self.assertEqual((mgr.status_summary(), mgr._cursor_store_path.read_bytes(), self.engine.status()["counts"]), before)
            synced = mgr.sync_tail(transcript, now_epoch=t0 + 600, trigger_scribe_on_cool=True)
            self.assertEqual(probe["thermal"], synced["thermal"])
            self.assertEqual(probe["consumed_end_offset"], synced["cursor"]["offset"])
            self.assertEqual(synced["phase"], "cold" if role == "stop" else "active")
            self.assertEqual(synced["handoff_emitted"], role == "stop")
            self.assertEqual(synced["scribe_triggered"], role == "stop")
            self.assertEqual(synced["thermal"]["last_activity_epoch"], t0)
        self.assertEqual((len(handoffs), len(scribes)), (1, 1))
        saved = json.loads(mgr._cursor_store_path.read_text(encoding="utf-8"))
        key = mgr._cursor_key(transcript)
        for value in ("missing", "false", 0, 1, 0.0, None, [], {}, True, False):
            if value == "missing":
                saved[key].pop("in_flight", None)
            else:
                saved[key]["in_flight"] = value
            mgr._cursor_store_path.write_text(json.dumps(saved), encoding="utf-8")
            restored = ThermalSyncManager(self.engine).get_cursor(transcript)
            self.assertIs(restored.in_flight, value is True)
            self.assertIs(restored.to_dict()["in_flight"], value is True)
        self.assertFalse(TranscriptCursor("old", 0, 0, 0, 0, 0, None, 0, 0).in_flight)

    def test_partial_utf8_window_and_metadata_activity(self) -> None:
        transcript = self.root / "partial.jsonl"
        t0 = 1_700_000_000.0
        mgr = ThermalSyncManager(self.engine)
        prefix = json.dumps({"timestamp": t0, "in_flight": True}).encode() + b"\n"
        line = json.dumps({"role": "assistant", "content": "中文"}, ensure_ascii=False).encode() + b"\n"
        transcript.write_bytes(prefix)
        mgr.sync_tail(transcript, now_epoch=t0)
        with transcript.open("ab") as stream:
            stream.write(b"x" * TAIL_READ_BYTES + b"\n" + line[:-4])
        first = mgr.sync_tail(transcript, now_epoch=t0 + 600)
        self.assertTrue(first["window_truncated"])
        self.assertEqual(first["phase"], "active")
        self.assertEqual(first["synced_turns"], 0)
        self.assertEqual(first["cursor"]["offset"], len(prefix) + TAIL_READ_BYTES + 1)
        with transcript.open("ab") as stream:
            stream.write(line[-4:])
        os.utime(transcript, (t0 + 20, t0 + 20))
        result = mgr.sync_tail(transcript, now_epoch=t0 + 30)
        self.assertEqual(result["synced_turns"], 1)
        self.assertEqual(result["cursor"]["last_activity_epoch"], t0 + 20)
        os.utime(transcript, (t0 + 1000, t0 + 1000))
        self.assertEqual(mgr.sync_tail(transcript, now_epoch=t0 + 1001)["cursor"]["last_activity_epoch"], t0 + 20)

    def test_truncation_matrix_and_read_races_do_not_advance_dirty_cursor(self) -> None:
        transcript = self.root / "races.jsonl"
        row = b'{"role":"user","content":"ok"}\n'
        for partial in (False, True):
            transcript.write_bytes(row + (b"x" * 100 if partial else b""))
            mgr = ThermalSyncManager(self.engine)
            mgr.sync_tail(transcript)
            prev = mgr.get_cursor(transcript)
            prev.in_flight, prev.last_context_tokens = True, 200000
            prev.last_activity_epoch = 1234
            transcript.write_bytes(row if partial else b"")
            result = mgr.sync_tail(transcript)
            self.assertTrue(result["cursor_reset"])
            activity = transcript.stat().st_mtime if partial else None
            self.assertEqual((result["cursor"]["in_flight"], result["context_tokens"], result["thermal"]["last_activity_epoch"]), (False, 0, activity))
            self.assertEqual(result["cursor"]["synced_turns"], int(partial))
        transcript.write_bytes(row)
        mgr = ThermalSyncManager(self.engine, cursor_store_path=self.root / "race_cursors.json")
        read = _read_shared_tail_window
        def append_during_read(path, **kwargs):
            with transcript.open("ab") as stream:
                stream.write(row)
            return read(path, **kwargs)
        with mock.patch("reiji_maigo.plugins.thermal_sync._read_shared_tail_window", side_effect=append_during_read):
            result = mgr.sync_tail(transcript)
        self.assertEqual((result["synced_turns"], result["cursor"]["offset"], result["cursor"]["size"]), (1, len(row), len(row)))
        self.assertEqual(mgr.sync_tail(transcript)["synced_turns"], 1)
        with transcript.open("ab") as stream:
            stream.write(row)
        prev = mgr.get_cursor(transcript).to_dict()
        with (
            mock.patch("reiji_maigo.plugins.thermal_sync._read_shared_tail_window", return_value=(row, len(row), len(row), False)),
            mock.patch.object(self.engine, "append_turn") as append,
        ):
            with self.assertRaises(OSError):
                mgr.sync_tail(transcript)
            append.assert_not_called()
        self.assertEqual(mgr.get_cursor(transcript).to_dict(), prev)
        with transcript.open("ab") as stream:
            stream.write(row)
        reader_name = "_win32_read_tail_raw" if os.name == "nt" else "_posix_read_tail_raw"
        for raw, advance in ((b"", 0), (b"\n" + row[:8], 0), (b"\n" + row, len(row))):
            with mock.patch(f"reiji_maigo.plugins.thermal_sync.{reader_name}", return_value=(raw, transcript.stat().st_size, True)):
                result = mgr.sync_tail(transcript)
            self.assertEqual(result["cursor"]["offset"], prev["offset"] + advance)
            self.assertLessEqual(0, result["cursor"]["offset"])
            self.assertLessEqual(result["cursor"]["offset"], result["cursor"]["size"])
        self.assertEqual(mgr.sync_tail(transcript)["synced_turns"], 1)
        prev = mgr.get_cursor(transcript).to_dict()
        with transcript.open("ab") as stream:
            stream.write(row)
        def replace_during_read(path, **kwargs):
            result = read(path, **kwargs)
            replacement = self.root / "replacement.jsonl"
            replacement.write_bytes(row * 6)
            os.replace(replacement, transcript)
            return result
        with (
            mock.patch("reiji_maigo.plugins.thermal_sync._read_shared_tail_window", side_effect=replace_during_read),
            mock.patch.object(self.engine, "append_turn") as append,
        ):
            with self.assertRaises(OSError):
                mgr.sync_tail(transcript)
            append.assert_not_called()
        self.assertEqual(mgr.get_cursor(transcript).to_dict(), prev)
        self.assertTrue(mgr.sync_tail(transcript)["cursor_reset"])

    def test_plugin_registration_and_radar_cli_subcommands(self) -> None:
        plugin = create_plugin()
        self.assertIsInstance(plugin, ThermalSyncPlugin)
        self.assertEqual(plugin.name, "thermal_sync")

        kernel = ReijiKernel(home=self.root / "k_home", disable_plugins=True)
        plugin.register(kernel, engine=self.engine)

        spec = kernel.get_cli_command("radar")
        self.assertIsNotNone(spec)
        assert spec is not None
        self.assertTrue(callable(getattr(spec.handler, "configure_parser", None)))

        parser = argparse.ArgumentParser(prog="reiji radar")
        spec.handler.configure_parser(parser)

        transcript = self.root / "cli_chat.jsonl"
        t0 = 1_700_000_000.0
        transcript.write_text(
            json.dumps(
                {
                    "role": "user",
                    "content": "Radar CLI check",
                    "timestamp": t0,
                    "context_tokens": 205_000,
                }
            )
            + "\n",
            encoding="utf-8",
        )

        # 1. probe
        probe_args = parser.parse_args(
            ["probe", str(transcript), "--now-epoch", str(t0 + 15.0), "--json"]
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = spec.handler(probe_args, self.engine)
        self.assertEqual(rc, 0)
        probe_out = json.loads(buf.getvalue())
        self.assertEqual(probe_out["phase"], "hot")
        self.assertEqual(probe_out["pricing_tier"], "2x")

        # 2. sync
        sync_args = parser.parse_args(
            [
                "sync",
                str(transcript),
                "--episode-id",
                "ep-cli",
                "--now-epoch",
                str(t0 + 20.0),
                "--trigger-scribe",
            ]
        )
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = spec.handler(sync_args, self.engine)
        self.assertEqual(rc, 0)
        sync_out = json.loads(buf.getvalue())
        self.assertEqual(sync_out["synced_turns"], 1)
        self.assertTrue(sync_out["handoff_emitted"])
        self.assertTrue(sync_out["scribe_triggered"])

        # 3. status
        status_args = parser.parse_args(["status"])
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = spec.handler(status_args, self.engine)
        self.assertEqual(rc, 0)
        status_out = json.loads(buf.getvalue())
        self.assertEqual(status_out["tracked_files"], 1)

    def test_large_file_caps_read_to_16kb_tail_window(self) -> None:
        transcript = self.root / "large.jsonl"
        t0 = 1_700_000_000.0
        lines = [
            json.dumps(
                {
                    "role": "user" if idx % 2 == 0 else "assistant",
                    "content": f"turn-{idx:04d}-" + ("x" * 200),
                    "timestamp": t0 + idx,
                }
            )
            for idx in range(120)
        ]
        transcript.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertGreater(transcript.stat().st_size, TAIL_READ_BYTES)

        tail = read_shared_tail_bytes(transcript)
        self.assertLessEqual(len(tail), TAIL_READ_BYTES)
        self.assertIn(b"turn-0119-", tail)
        self.assertNotIn(b"turn-0000-", tail)

        mgr = ThermalSyncManager(self.engine)
        res = mgr.sync_tail(transcript, now_epoch=t0 + 130.0)
        self.assertTrue(res["window_truncated"])
        self.assertGreater(res["synced_turns"], 0)
        self.assertLess(res["synced_turns"], 120)

    def test_nested_transcript_default_episode_id_avoids_collision(self) -> None:
        import sqlite3
        from reiji_maigo.plugins.thermal_sync import _infer_default_episode_id

        t0 = 1_700_000_000.0
        conv_a = "11111111-aaaa-4444-8888-aaaaaaaaaaaa"
        conv_b = "22222222-bbbb-4444-8888-bbbbbbbbbbbb"
        path_a = self.root / conv_a / ".system_generated" / "logs" / "transcript_full.jsonl"
        path_b = self.root / conv_b / ".system_generated" / "logs" / "transcript_full.jsonl"
        path_a.parent.mkdir(parents=True, exist_ok=True)
        path_b.parent.mkdir(parents=True, exist_ok=True)

        path_a.write_text(
            json.dumps({"role": "user", "content": "session A turn", "timestamp": t0}) + "\n",
            encoding="utf-8",
        )
        path_b.write_text(
            json.dumps({"role": "user", "content": "session B turn", "timestamp": t0 + 1.0}) + "\n",
            encoding="utf-8",
        )

        self.assertEqual(_infer_default_episode_id(path_a), f"thermal:{conv_a[:12]}")
        self.assertEqual(_infer_default_episode_id(path_b), f"thermal:{conv_b[:12]}")
        self.assertEqual(
            _infer_default_episode_id(self.root / "custom_ep.jsonl"),
            "thermal:custom_ep",
        )
        self.assertEqual(
            _infer_default_episode_id(self.root / "plain_dir" / "transcript.jsonl"),
            "thermal:transcript",
        )

        mgr = ThermalSyncManager(self.engine)
        res_a = mgr.sync_tail(path_a, now_epoch=t0 + 10.0)
        res_b = mgr.sync_tail(path_b, now_epoch=t0 + 10.0)
        self.assertEqual(res_a["synced_turns"], 1)
        self.assertEqual(res_b["synced_turns"], 1)

        conn = sqlite3.connect(self.engine.home / "reiji_maigo.db")
        try:
            ep_ids = {
                row[0]
                for row in conn.execute("SELECT DISTINCT episode_id FROM raw_turns").fetchall()
            }
        finally:
            conn.close()
        self.assertEqual(ep_ids, {f"thermal:{conv_a[:12]}", f"thermal:{conv_b[:12]}"})

    def test_plugin_source_hygiene_and_no_package_init(self) -> None:
        plugin_path = Path(__file__).resolve().parents[1] / "reiji_maigo" / "plugins" / "thermal_sync.py"
        src = plugin_path.read_text(encoding="utf-8").lower()
        for forbidden in ("app" + "data", "acerola" + "_orion", "c:\\" + "users\\"):
            self.assertNotIn(forbidden, src)

    def test_save_cursors_concurrent_threads_no_collision_or_tmp_residue(self) -> None:
        import threading

        store_path = self.root / "concurrent_cursors.json"
        mgr = ThermalSyncManager(self.engine, cursor_store_path=store_path)
        errors: list[BaseException] = []

        def _worker(idx: int) -> None:
            try:
                for step in range(15):
                    mgr._cursors[f"k-{idx}"] = type(
                        "_StubCursor",
                        (),
                        {"to_dict": lambda self, i=idx, s=step: {"worker": i, "step": s}},
                    )()
                    mgr._save_cursors()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertTrue(store_path.exists())
        parsed = json.loads(store_path.read_text(encoding="utf-8"))
        self.assertIsInstance(parsed, dict)
        self.assertGreaterEqual(len(parsed), 1)
        leftover_tmps = list(self.root.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])

    def test_save_cursors_cleans_unique_tmp_when_replace_fails(self) -> None:
        store_path = self.root / "fail_cursors.json"
        mgr = ThermalSyncManager(self.engine, cursor_store_path=store_path)
        seen_src: list[Path] = []

        def _failing_replace(src: Path, dst: Path) -> None:
            seen_src.append(Path(src))
            raise OSError("simulated replace failure")

        with mock.patch("reiji_maigo.plugins.thermal_sync.os.replace", side_effect=_failing_replace):
            mgr._save_cursors()

        self.assertEqual(len(seen_src), 1)
        self.assertNotEqual(seen_src[0].name, store_path.with_suffix(".tmp").name)
        self.assertTrue(seen_src[0].name.startswith(f"{store_path.name}."))
        self.assertTrue(seen_src[0].name.endswith(".tmp"))
        self.assertEqual(list(self.root.glob("*.tmp")), [])


if __name__ == "__main__":
    unittest.main()
