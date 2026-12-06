"""Unit tests for lock-guarded, throttled SwarmCoordinator.auto_curate and CLI entry."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from reiji_maigo import cli
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.security.vault import _file_lock
from reiji_maigo.swarm.archivist import ArchivistReport
from reiji_maigo.swarm.coordinator import (
    SwarmCoordinator,
    _CURATE_LOCK_FILENAME,
    _CURATE_STATE_FILENAME,
    _save_curate_state_if_owned,
)
from reiji_maigo.swarm.scribe import DEFAULT_WATERMARK_KEY, ScribeDigestReport


def _dummy_runner(_system: str, _user: str) -> str:
    return json.dumps({"events": [], "skipped_banter": 0})


def _env_without_reiji() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("REIJI_")}


def _seed_turns(engine: ReijiMemoryEngine, count: int, *, episode_id: str = "ep-auto") -> list[int]:
    turn_ids: list[int] = []
    for idx in range(count):
        role = "user" if idx % 2 == 0 else "assistant"
        tid = engine.append_turn(
            episode_id,
            role,
            f"turn content #{idx + 1}",
            origin_trust="user_verified" if role == "user" else "assistant",
            sanitize=False,
        )
        turn_ids.append(tid)
    return turn_ids


class TestAutoCurate(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_slow_archivist_renews_lease_during_contention(self) -> None:
        entered, release = threading.Event(), threading.Event()
        results = []
        def slow_archivist(**_kwargs):
            entered.set()
            self.assertTrue(release.wait(3))
            return ArchivistReport((), (), (), (), (), (), (), 1)
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine, SwarmCoordinator(engine, runner=_dummy_runner) as coord:
            lock_path = self.home / _CURATE_LOCK_FILENAME
            with patch("reiji_maigo.swarm.coordinator._CURATE_LOCK_STALE_SEC", 0.3), patch.object(engine.pool, "plan_midnight_triage", return_value={"work": [1]}), patch.object(coord, "run_midnight_archivist", side_effect=slow_archivist):
                worker = threading.Thread(target=lambda: results.append(coord.auto_curate()))
                worker.start()
                try:
                    self.assertTrue(entered.wait(2))
                    initial = json.loads(lock_path.read_text(encoding="utf-8"))
                    with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
                        time.sleep(0.15)
                    for _ in range(8):
                        time.sleep(0.05)
                        self.assertEqual(coord.auto_curate()["reason"], "locked")
                    self.assertGreater(json.loads(lock_path.read_text(encoding="utf-8"))["heartbeat_epoch"], initial["heartbeat_epoch"])
                finally:
                    release.set()
                    worker.join(timeout=3)
                self.assertFalse(worker.is_alive())
                self.assertEqual(results[0]["reason"], "curated")
                self.assertFalse(lock_path.exists())

    def test_takeover_stops_scheduling_and_preserves_successor_files(self) -> None:
        for phase, token in (("scribe", "successor"), ("scribe_failure", "successor"), ("midnight", "successor"), ("scribe", None)):
            with self.subTest(phase=phase, token=token), ReijiMemoryEngine(home=self.home / f"{phase}_{token}", load_plugins=False) as engine, SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                _seed_turns(engine, 2)
                lock_path, state_path = engine.home / _CURATE_LOCK_FILENAME, engine.home / _CURATE_STATE_FILENAME
                successor_data = {"pid": os.getpid(), "heartbeat_epoch": time.time()}
                if token is not None:
                    successor_data["owner_token"] = token
                successor = json.dumps(successor_data)
                def take_over(**_kwargs):
                    with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
                        lock_path.write_text(successor, encoding="utf-8")
                        state_path.write_text('{"successor": true}', encoding="utf-8")
                    if phase == "scribe_failure":
                        raise RuntimeError("scribe failed after takeover")
                    return ScribeDigestReport(1, 0, (), (), 0, 1) if phase == "scribe" else ArchivistReport((), (), (), (), (), (), (), 1)
                with patch.object(engine.pool, "plan_midnight_triage", return_value={"work": [1]}), patch.object(coord, "run_scribe_now", side_effect=take_over) as scribe, patch.object(coord, "run_midnight_archivist", side_effect=take_over) as midnight:
                    result = coord.auto_curate(min_undigested=12 if phase == "midnight" else 0)
                self.assertEqual(result, {"ok": False, "skipped": True, "reason": "lock_lost"})
                self.assertEqual((scribe.call_count, midnight.call_count), (0, 1) if phase == "midnight" else (1, 0))
                self.assertFalse(_save_curate_state_if_owned(lock_path, "old-token", state_path, {"overwritten": True}))
                self.assertEqual(state_path.read_text(encoding="utf-8"), '{"successor": true}')
                self.assertEqual(lock_path.read_text(encoding="utf-8"), successor)
                lock_path.unlink()

    def test_pending_backfill_alone_triggers_midnight(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine, SwarmCoordinator(engine, runner=_dummy_runner) as coord:
            engine.append_turn("backfill", "user", "Unique backfill evidence")
            engine.cards.deep_slice_level3("Unique backfill", limit=1, pad=0)
            self.assertTrue(engine.cards.list_pending_backfills())
            self.assertFalse(any(engine.pool.plan_midnight_triage().values()))
            with patch.object(coord, "run_midnight_archivist", return_value=ArchivistReport((), (), (), (), (), (), (), 1)) as midnight:
                result = coord.auto_curate()
            self.assertTrue(result["midnight_ran"])
            midnight.assert_called_once()

    def test_unconfigured_runner_skips_cleanly(self) -> None:
        with patch.dict(os.environ, _env_without_reiji(), clear=True):
            with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
                _seed_turns(engine, 15)
                with SwarmCoordinator(engine) as coord:
                    self.assertFalse(coord.is_configured)
                    res = coord.auto_curate()
                    self.assertEqual(
                        res,
                        {"ok": True, "skipped": True, "reason": "runner_unconfigured"},
                    )
                    self.assertFalse((self.home / _CURATE_LOCK_FILENAME).exists())

    def test_below_threshold_skips_without_calling_scribe(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
            _seed_turns(engine, 5)
            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                with patch.object(coord, "run_scribe_now") as mock_scribe:
                    res = coord.auto_curate(min_undigested=12, now_iso="2026-11-28T10:00:00Z")
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["skipped"])
                    self.assertEqual(res["reason"], "below_threshold")
                    self.assertEqual(res["undigested_before"], 5)
                    mock_scribe.assert_not_called()

    def test_multi_batch_advances_watermark_and_cooldown_throttles(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
            turn_ids = _seed_turns(engine, 20)
            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                batch_calls = 0

                def fake_scribe(*, now_iso: str | None = None) -> ScribeDigestReport:
                    nonlocal batch_calls
                    batch_calls += 1
                    current_wm = int(engine.db.get_watermark(DEFAULT_WATERMARK_KEY))
                    next_wm = min(current_wm + 6, turn_ids[-1])
                    engine.db.set_watermark(DEFAULT_WATERMARK_KEY, next_wm)
                    return ScribeDigestReport(
                        turns_digested=next_wm - current_wm,
                        watermark_after=next_wm,
                        created_ids=(f"evt-{batch_calls}",),
                        updated_ids=(),
                        skipped_banter=0,
                        elapsed_ms=15,
                    )

                with patch.object(coord, "run_scribe_now", side_effect=fake_scribe):
                    res1 = coord.auto_curate(
                        min_undigested=12,
                        max_batches=2,
                        scribe_cooldown_sec=300.0,
                        now_iso="2026-11-28T10:00:00Z",
                    )
                    self.assertTrue(res1["ok"])
                    self.assertFalse(res1["skipped"])
                    self.assertEqual(res1["scribe_batches"], 2)
                    self.assertEqual(res1["turns_digested"], 12)
                    self.assertEqual(res1["watermark_before"], 0)
                    self.assertEqual(res1["watermark_after"], 12)
                    self.assertEqual(res1["undigested_after"], 8)
                    self.assertFalse((self.home / _CURATE_LOCK_FILENAME).exists())
                    self.assertTrue((self.home / _CURATE_STATE_FILENAME).is_file())

                    # Add more turns to stay above threshold, but call within cooldown window.
                    _seed_turns(engine, 6)
                    res2 = coord.auto_curate(
                        min_undigested=12,
                        max_batches=2,
                        scribe_cooldown_sec=300.0,
                        now_iso="2026-11-28T10:02:00Z",
                    )
                    self.assertTrue(res2["ok"])
                    self.assertTrue(res2["skipped"])
                    self.assertEqual(res2["reason"], "cooldown")
                    self.assertEqual(batch_calls, 2)

                    # Force bypasses cooldown.
                    res3 = coord.auto_curate(
                        min_undigested=12,
                        max_batches=1,
                        scribe_cooldown_sec=300.0,
                        force=True,
                        now_iso="2026-11-28T10:02:30Z",
                    )
                    self.assertTrue(res3["ok"])
                    self.assertFalse(res3["skipped"])
                    self.assertEqual(res3["scribe_batches"], 1)
                    self.assertEqual(batch_calls, 3)

                    # After cooldown expires, normal trigger succeeds again.
                    _seed_turns(engine, 12)
                    res4 = coord.auto_curate(
                        min_undigested=12,
                        max_batches=1,
                        scribe_cooldown_sec=300.0,
                        now_iso="2026-11-28T10:10:00Z",
                    )
                    self.assertTrue(res4["ok"])
                    self.assertFalse(res4["skipped"])
                    self.assertEqual(batch_calls, 4)

    def test_scribe_failure_persists_cooldown_across_coordinators(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
            turn_ids = _seed_turns(engine, 14)
            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                with patch.object(coord, "run_scribe_now", side_effect=RuntimeError("runner unavailable")):
                    with self.assertRaisesRegex(RuntimeError, "runner unavailable"):
                        coord.auto_curate(scribe_cooldown_sec=300, now_iso="2026-11-28T10:00:00Z")
                self.assertFalse((self.home / _CURATE_LOCK_FILENAME).exists())
                state = json.loads((self.home / _CURATE_STATE_FILENAME).read_text(encoding="utf-8"))
                self.assertGreater(state["last_scribe_epoch"], 0)
                self.assertEqual(engine.db.get_watermark(DEFAULT_WATERMARK_KEY), 0)

            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                with patch.object(coord, "run_scribe_now") as mock_scribe:
                    for timestamp in ("2026-11-28T10:01:00Z", "2026-11-28T10:02:00Z"):
                        result = coord.auto_curate(scribe_cooldown_sec=300, now_iso=timestamp)
                        self.assertTrue(result["skipped"])
                        self.assertEqual(result["reason"], "cooldown")
                    mock_scribe.assert_not_called()

                with patch.object(coord, "run_scribe_now", side_effect=RuntimeError("still unavailable")) as mock_scribe:
                    with self.assertRaisesRegex(RuntimeError, "still unavailable"):
                        coord.auto_curate(force=True, scribe_cooldown_sec=300, now_iso="2026-11-28T10:02:30Z")
                    mock_scribe.assert_called_once()

                with patch.object(coord, "run_scribe_now") as mock_scribe:
                    result = coord.auto_curate(scribe_cooldown_sec=300, now_iso="2026-11-28T10:05:00Z")
                    self.assertEqual(result["reason"], "cooldown")
                    mock_scribe.assert_not_called()

                def recovered_scribe(*, now_iso: str | None = None) -> ScribeDigestReport:
                    engine.db.set_watermark(DEFAULT_WATERMARK_KEY, turn_ids[-1])
                    return ScribeDigestReport(
                        turns_digested=14,
                        watermark_after=turn_ids[-1],
                        created_ids=(),
                        updated_ids=(),
                        skipped_banter=0,
                        elapsed_ms=1,
                    )

                with patch.object(coord, "run_scribe_now", side_effect=recovered_scribe) as mock_scribe:
                    result = coord.auto_curate(scribe_cooldown_sec=300, now_iso="2026-11-28T10:07:30Z")
                    self.assertFalse(result["skipped"])
                    self.assertEqual(result["turns_digested"], 14)
                    mock_scribe.assert_called_once()

    def test_lock_prevents_reentry_and_recovers_stale_lock(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
            _seed_turns(engine, 14)
            lock_path = self.home / _CURATE_LOCK_FILENAME

            # Active lock owned by current live process blocks concurrent run.
            lock_path.write_text(
                json.dumps({"pid": os.getpid(), "created_epoch": round(time.time(), 3)}),
                encoding="utf-8",
            )
            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                with patch.object(coord, "run_scribe_now") as mock_scribe:
                    blocked = coord.auto_curate(min_undigested=12, now_iso="2026-11-28T10:00:00Z")
                    self.assertEqual(blocked, {"ok": True, "skipped": True, "reason": "locked"})
                    mock_scribe.assert_not_called()

                # Stale timestamp lock is automatically reclaimed.
                lock_path.write_text(
                    json.dumps({"pid": os.getpid(), "created_epoch": round(time.time() - 3600.0, 3)}),
                    encoding="utf-8",
                )

                def fake_scribe(*, now_iso: str | None = None) -> ScribeDigestReport:
                    engine.db.set_watermark(DEFAULT_WATERMARK_KEY, 14)
                    return ScribeDigestReport(
                        turns_digested=14,
                        watermark_after=14,
                        created_ids=("evt-reclaimed",),
                        updated_ids=(),
                        skipped_banter=0,
                        elapsed_ms=10,
                    )

                with patch.object(coord, "run_scribe_now", side_effect=fake_scribe):
                    res = coord.auto_curate(min_undigested=12, now_iso="2026-11-28T10:00:00Z")
                    self.assertTrue(res["ok"])
                    self.assertFalse(res["skipped"])
                    self.assertEqual(res["turns_digested"], 14)
                    self.assertFalse(lock_path.exists())

    def test_midnight_triage_runs_when_cooldown_elapsed_and_work_exists(self) -> None:
        with ReijiMemoryEngine(home=self.home, load_plugins=False) as engine:
            with SwarmCoordinator(engine, runner=_dummy_runner) as coord:
                fake_triage = {
                    "to_archive_done": ["dummy-event"],
                    "to_compact": [],
                    "to_hibernate": [],
                    "to_drop_micro": [],
                }
                fake_arch = ArchivistReport(
                    dropped_micro=(),
                    compacted_events=(),
                    archived_cards=("card-1",),
                    hibernated_cards=(),
                    superseded_cards=(),
                    revoked_cards=(),
                    backfilled_cards=(),
                    elapsed_ms=22,
                )
                with (
                    patch.object(engine.pool, "plan_midnight_triage", return_value=fake_triage),
                    patch.object(coord, "run_midnight_archivist", return_value=fake_arch) as mock_midnight,
                ):
                    res1 = coord.auto_curate(
                        min_undigested=12,
                        midnight_cooldown_sec=43200.0,
                        now_iso="2026-11-28T10:00:00Z",
                    )
                    self.assertTrue(res1["ok"])
                    self.assertFalse(res1["skipped"])
                    self.assertTrue(res1["midnight_ran"])
                    self.assertEqual(res1["midnight_summary"]["archived_cards"], 1)
                    mock_midnight.assert_called_once()

                    # Within midnight cooldown, Archivist is skipped.
                    res2 = coord.auto_curate(
                        min_undigested=12,
                        midnight_cooldown_sec=43200.0,
                        now_iso="2026-11-28T12:00:00Z",
                    )
                    self.assertTrue(res2["ok"])
                    self.assertTrue(res2["skipped"])
                    self.assertFalse(res2["midnight_ran"])
                    mock_midnight.assert_called_once()

    def test_cli_swarm_auto_curate_json(self) -> None:
        with (
            patch.dict(os.environ, _env_without_reiji(), clear=True),
            patch("reiji_maigo.swarm.coordinator._resolve_runner", return_value=(None, "unconfigured")),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(
                    [
                        "swarm",
                        "auto-curate",
                        "--home",
                        str(self.home),
                        "--min-undigested",
                        "12",
                        "--max-batches",
                        "2",
                        "--force",
                        "--now-iso",
                        "2026-11-28T10:00:00Z",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(
                payload,
                {"ok": True, "skipped": True, "reason": "runner_unconfigured"},
            )


class TestWin32PidAlive(unittest.TestCase):
    def test_is_pid_alive_uses_win32_handle_types_and_last_error(self) -> None:
        import ctypes
        from unittest.mock import MagicMock

        from reiji_maigo.swarm.coordinator import _is_pid_alive

        if not hasattr(ctypes, "wintypes"):
            self.skipTest("ctypes.wintypes unavailable on this platform")
        from ctypes import wintypes

        high_64bit_handle = 0x1_0000_0042
        observed_handles: list[int] = []
        exit_code_to_write = [259]
        open_return = [high_64bit_handle]

        class _FakeFn:
            def __init__(self, impl):
                self._impl = impl
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                return self._impl(*args)

        def _open_process(access, inherit, pid):
            return open_return[0]

        def _get_exit_code(handle, ptr):
            observed_handles.append(handle)
            ptr._obj.value = exit_code_to_write[0]
            return 1

        def _close_handle(handle):
            observed_handles.append(handle)
            return 1

        fake_kernel32 = MagicMock()
        fake_kernel32.OpenProcess = _FakeFn(_open_process)
        fake_kernel32.GetExitCodeProcess = _FakeFn(_get_exit_code)
        fake_kernel32.CloseHandle = _FakeFn(_close_handle)

        with (
            patch("os.name", "nt"),
            patch("ctypes.WinDLL", return_value=fake_kernel32) as mock_windll,
            patch("ctypes.get_last_error", return_value=5) as mock_last_err,
        ):
            self.assertTrue(_is_pid_alive(4242))
            mock_windll.assert_called_with("kernel32", use_last_error=True)
            self.assertEqual(
                fake_kernel32.OpenProcess.argtypes,
                [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD],
            )
            self.assertIs(fake_kernel32.OpenProcess.restype, wintypes.HANDLE)
            self.assertIs(fake_kernel32.GetExitCodeProcess.argtypes[0], wintypes.HANDLE)
            self.assertEqual(fake_kernel32.CloseHandle.argtypes, [wintypes.HANDLE])
            self.assertEqual(observed_handles, [high_64bit_handle, high_64bit_handle])

            exit_code_to_write[0] = 0
            self.assertFalse(_is_pid_alive(4242))

            open_return[0] = None
            mock_last_err.return_value = 5
            self.assertTrue(_is_pid_alive(4242))

            mock_last_err.return_value = 87
            self.assertFalse(_is_pid_alive(4242))

    def test_is_pid_alive_current_process_and_non_positive(self) -> None:
        from reiji_maigo.swarm.coordinator import _is_pid_alive

        self.assertFalse(_is_pid_alive(0))
        self.assertFalse(_is_pid_alive(-10))
        self.assertTrue(_is_pid_alive(os.getpid()))


if __name__ == "__main__":
    unittest.main()
