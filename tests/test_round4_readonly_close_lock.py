from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from reiji_maigo.bridges.mcp_stdio import (
    ERR_FORBIDDEN_READ_ONLY,
    MUTATING_TOOL_NAMES,
    ReijiMcpServer,
)
from reiji_maigo.bridges.shinobu import ReijiShinobuPlugin
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.security.vault import export_safe_bundle, import_safe_bundle
from reiji_maigo.swarm.coordinator import (
    SwarmCoordinator,
    _acquire_curate_lock,
    _release_curate_lock,
)


class TestReadOnlyMcpScoutBlocked(unittest.TestCase):
    def test_mutating_tool_names_includes_scout_deep(self) -> None:
        self.assertIn("reiji_update_pool", MUTATING_TOOL_NAMES)
        self.assertIn("reiji_scout_deep", MUTATING_TOOL_NAMES)

    def test_read_only_hides_and_blocks_reiji_scout_deep(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "reiji.db"
            # Initialize engine + swarm schema first, then close.
            init_engine = ReijiMemoryEngine(db_path=db_path, load_plugins=False)
            init_coord = SwarmCoordinator(init_engine)
            init_coord.close()
            init_engine.close()

            ro_server = ReijiMcpServer(db_path=db_path, read_only=True)
            try:
                list_resp = ro_server.handle_rpc_message(
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                )
                assert list_resp is not None
                tool_names = {
                    t["name"] for t in list_resp["result"]["tools"]
                }
                self.assertNotIn("reiji_scout_deep", tool_names)
                self.assertNotIn("reiji_update_pool", tool_names)

                call_resp = ro_server.handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "reiji_scout_deep",
                            "arguments": {"query": "test query"},
                        },
                    }
                )
                assert call_resp is not None
                self.assertIn("error", call_resp)
                self.assertEqual(call_resp["error"]["code"], ERR_FORBIDDEN_READ_ONLY)
            finally:
                ro_server.close()

            conn = sqlite3.connect(db_path)
            try:
                pb_count = conn.execute(
                    "SELECT COUNT(*) FROM pending_backfills"
                ).fetchone()[0]
                st_count = conn.execute(
                    "SELECT COUNT(*) FROM swarm_telemetry"
                ).fetchone()[0]
                self.assertEqual((pb_count, st_count), (0, 0))
            finally:
                conn.close()

            rw_server = ReijiMcpServer(db_path=db_path, read_only=False)
            try:
                rw_list = rw_server.handle_rpc_message(
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}
                )
                assert rw_list is not None
                rw_names = {t["name"] for t in rw_list["result"]["tools"]}
                self.assertIn("reiji_scout_deep", rw_names)
            finally:
                rw_server.close()


class TestShinobuCloseAndDel(unittest.TestCase):
    def test_close_releases_lifecycle_lock_before_coordinator_close(self) -> None:
        plugin = ReijiShinobuPlugin(load_plugins=False)
        lock_acquired_from_other_thread: list[bool] = []
        observed_timeouts: list[float] = []
        engine_closed = False

        class _FakeCoordinator:
            def close(self, *, timeout: float = 20.0) -> None:
                observed_timeouts.append(timeout)
                acquired: list[bool] = []

                def _probe() -> None:
                    got = plugin._lifecycle_lock.acquire(blocking=False)
                    if got:
                        plugin._lifecycle_lock.release()
                    acquired.append(got)

                t = threading.Thread(target=_probe)
                t.start()
                t.join(timeout=2.0)
                lock_acquired_from_other_thread.extend(acquired)
                # Ensure references are already detached inside lock.
                assert plugin._closed is True
                assert plugin._coordinator is None
                assert plugin._engine is None

        class _FakeEngine:
            def close(self) -> None:
                nonlocal engine_closed
                engine_closed = True

        plugin._coordinator = _FakeCoordinator()  # type: ignore[assignment]
        plugin._owns_coordinator = True
        plugin._engine = _FakeEngine()  # type: ignore[assignment]
        plugin._owns_engine = True

        plugin.close(timeout=3.5)

        self.assertEqual(observed_timeouts, [3.5])
        self.assertEqual(lock_acquired_from_other_thread, [True])
        self.assertTrue(engine_closed)

    def test_close_still_closes_engine_if_coordinator_close_raises(self) -> None:
        plugin = ReijiShinobuPlugin(load_plugins=False)
        engine_closed = False

        class _BoomCoordinator:
            def close(self, *, timeout: float = 20.0) -> None:
                raise RuntimeError("boom")

        class _FakeEngine:
            def close(self) -> None:
                nonlocal engine_closed
                engine_closed = True

        plugin._coordinator = _BoomCoordinator()  # type: ignore[assignment]
        plugin._owns_coordinator = True
        plugin._engine = _FakeEngine()  # type: ignore[assignment]
        plugin._owns_engine = True

        with self.assertRaises(RuntimeError):
            plugin.close(timeout=1.0)
        self.assertTrue(engine_closed)

    def test_del_calls_close_with_timeout_zero_and_does_not_block(self) -> None:
        plugin = ReijiShinobuPlugin(load_plugins=False)
        observed_timeouts: list[float] = []
        release_worker = threading.Event()

        class _FakeCoordinator:
            def close(self, *, timeout: float = 20.0) -> None:
                observed_timeouts.append(timeout)

        worker = threading.Thread(
            target=lambda: release_worker.wait(timeout=5.0),
            daemon=True,
        )
        worker.start()
        try:
            plugin._bg_threads.append(worker)
            plugin._coordinator = _FakeCoordinator()  # type: ignore[assignment]
            plugin._owns_coordinator = True

            t0 = time.monotonic()
            plugin.__del__()
            elapsed = time.monotonic() - t0

            self.assertEqual(observed_timeouts, [0])
            self.assertLess(elapsed, 0.5)
        finally:
            release_worker.set()
            worker.join(timeout=2.0)


class TestCurateLockAtomicClaim(unittest.TestCase):
    def test_stale_lock_atomic_claim_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = Path(tmpdir) / "curate.lock"
            lock_path.write_text(
                json.dumps({"pid": 99999999, "created_epoch": 1.0}),
                encoding="utf-8",
            )
            acquired = _acquire_curate_lock(lock_path, stale_sec=1.0)
            self.assertTrue(acquired)
            try:
                data = json.loads(lock_path.read_text(encoding="utf-8"))
                self.assertEqual(data["pid"], os.getpid())
                stale_leftovers = list(Path(tmpdir).glob("curate.lock.stale.*"))
                self.assertEqual(stale_leftovers, [])
            finally:
                _release_curate_lock(lock_path)

    def test_stale_lock_replace_filenotfound_aborts_without_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = Path(tmpdir) / "curate.lock"
            lock_path.write_text(
                json.dumps({"pid": 99999999, "created_epoch": 1.0}),
                encoding="utf-8",
            )
            with mock.patch(
                "reiji_maigo.swarm.coordinator.os.replace",
                side_effect=FileNotFoundError("already claimed by peer"),
            ) as replace_mock:
                acquired = _acquire_curate_lock(lock_path, stale_sec=1.0)
            self.assertFalse(acquired)
            self.assertEqual(replace_mock.call_count, 1)
            # Lock file should not have been blindly unlinked by the loser.
            self.assertTrue(lock_path.exists())

    def test_concurrent_stale_lock_claim_single_winner(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = Path(tmpdir) / "curate.lock"
            lock_path.write_text(
                json.dumps({"pid": 99999999, "created_epoch": 1.0}),
                encoding="utf-8",
            )
            barrier = threading.Barrier(2)
            results: list[bool] = []
            res_lock = threading.Lock()

            def _contest() -> None:
                barrier.wait()
                won = _acquire_curate_lock(lock_path, stale_sec=1.0)
                with res_lock:
                    results.append(won)

            t1 = threading.Thread(target=_contest)
            t2 = threading.Thread(target=_contest)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            self.assertEqual(results.count(True), 1)
            self.assertEqual(results.count(False), 1)
            self.assertTrue(lock_path.exists())
            stale_leftovers = list(Path(tmpdir).glob("curate.lock.stale.*"))
            self.assertEqual(stale_leftovers, [])
            _release_curate_lock(lock_path)


class TestVaultSidecarBeforeReplace(unittest.TestCase):
    def _create_db(self, db_path: Path, note: str) -> None:
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)")
            conn.execute("INSERT INTO notes (body) VALUES (?)", (note,))
            conn.commit()
        finally:
            conn.close()

    def test_overwrite_aborts_before_replace_when_sidecar_locked(self) -> None:
        signing_key = b"test-signing-key-32-bytes-012345"
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src_db = root / "src.db"
            dst_db = root / "dst.db"
            bundle = root / "backup.reiji-vault"

            self._create_db(src_db, "new-source-data")
            self._create_db(dst_db, "original-destination-data")
            export_safe_bundle(src_db, bundle, signing_key=signing_key)

            original_bytes = dst_db.read_bytes()
            wal_path = Path(f"{dst_db}-wal")
            shm_path = Path(f"{dst_db}-shm")
            wal_path.write_bytes(b"fake-wal")
            shm_path.write_bytes(b"fake-shm")

            real_remove = os.remove

            def _flaky_remove(path: str | os.PathLike[str]) -> None:
                if str(path).endswith("-wal"):
                    raise PermissionError("wal busy")
                real_remove(path)

            with mock.patch("reiji_maigo.security.vault.os.remove", side_effect=_flaky_remove):
                with self.assertRaises(PermissionError) as ctx:
                    import_safe_bundle(
                        bundle, dst_db, signing_key=signing_key, overwrite=True
                    )
            self.assertIn("in use", str(ctx.exception).lower())
            # Main DB must remain completely untouched.
            self.assertEqual(dst_db.read_bytes(), original_bytes)
            # No temp staging files left behind.
            leftovers = [p.name for p in root.iterdir() if ".tmp" in p.name]
            self.assertEqual(leftovers, [])

            # Once sidecars are removable, overwrite succeeds and clears them.
            res = import_safe_bundle(
                bundle, dst_db, signing_key=signing_key, overwrite=True
            )
            self.assertEqual(res["status"], "overwritten")
            self.assertFalse(wal_path.exists())
            self.assertFalse(shm_path.exists())
            self.assertNotEqual(dst_db.read_bytes(), original_bytes)

    def test_fresh_import_aborts_before_replace_when_orphan_sidecar_locked(self) -> None:
        signing_key = b"test-signing-key-32-bytes-012345"
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            src_db = root / "src.db"
            dst_db = root / "fresh_dst.db"
            bundle = root / "backup.reiji-vault"

            self._create_db(src_db, "fresh-data")
            export_safe_bundle(src_db, bundle, signing_key=signing_key)

            wal_path = Path(f"{dst_db}-wal")
            wal_path.write_bytes(b"orphan-wal")

            real_remove = os.remove

            def _flaky_remove(path: str | os.PathLike[str]) -> None:
                if str(path).endswith("-wal"):
                    raise PermissionError("orphan wal busy")
                real_remove(path)

            with mock.patch("reiji_maigo.security.vault.os.remove", side_effect=_flaky_remove):
                with self.assertRaises(PermissionError):
                    import_safe_bundle(
                        bundle, dst_db, signing_key=signing_key, overwrite=False
                    )
            self.assertFalse(dst_db.exists())
            leftovers = [p.name for p in root.iterdir() if ".tmp" in p.name]
            self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
