"""End-to-end integration tests for SwarmCoordinator, telemetry pulse, `reiji swarm` CLI, and Shinobu bridge."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any
from unittest import mock

import reiji_maigo.swarm as swarm_pkg
from reiji_maigo.bridges.shinobu import ReijiShinobuPlugin, create_plugin
from reiji_maigo.cli import main as cli_main
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.swarm import (
    ARCHIVIST_L0_PREFIX,
    SCOUT_L0_PREFIX,
    SCRIBE_L0_PREFIX,
    ArchivistAgent,
    ArchivistReport,
    AsyncScribeWorker,
    CallableFlashRunner,
    ENV_FLASH_API_KEY,
    ENV_FLASH_BASE_URL,
    ScoutAgent,
    ScoutBriefing,
    ScribeAgent,
    ScribeDigestReport,
    SwarmCoordinator,
    SwarmRunnerError,
)


def _make_tri_worker_runner() -> CallableFlashRunner:
    """Offline deterministic runner serving Scribe, Scout, and Archivist shadow calls."""
    calls: list[str] = []

    def _dispatch(role: str, locked_system_prefix: str, user_payload: str) -> dict[str, Any]:
        calls.append(role)
        payload = json.loads(user_payload)

        if role == "scribe":
            turns = payload.get("undigested_turns") or []
            if not turns:
                return {"skipped_banter": 0, "operations": []}
            first_tid = int(turns[0]["turn_id"])
            last_tid = int(turns[-1]["turn_id"])
            ep = str(turns[0].get("episode_id", "ep_int"))
            return {
                "skipped_banter": 1,
                "operations": [
                    {
                        "op": "create_event",
                        "title": "Deploy Reiji Swarm Pipeline",
                        "scope": "quest",
                        "status": "done",
                        "step": "Configured SwarmCoordinator telemetry and Shinobu bridge hooks",
                        "span": {
                            "episode_id": ep,
                            "turn_start": first_tid,
                            "turn_end": last_tid,
                        },
                        "detail": {
                            "summary": "SwarmCoordinator and bridge closed-loop wired with port 8787",
                            "facts": ["Telemetry banner locks L0 prefixes", "Port 8787 reserved"],
                            "entities": ["SwarmCoordinator", "ReijiShinobuPlugin"],
                            "open_questions": [],
                        },
                    }
                ],
            }

        if role == "scout":
            l1_cards = payload.get("level1_cards") or []
            card_ids = [str(c["card_id"]) for c in l1_cards if isinstance(c, dict) and c.get("card_id")]
            return {
                "status": "final",
                "final_briefing": {
                    "found": True,
                    "abstained": False,
                    "briefing_text": "SwarmCoordinator locks L0 cache prefixes and reserves port 8787.",
                    "cited_card_ids": card_ids,
                    "cited_spans": [{"episode_id": "ep_int", "turn_start": 1, "turn_end": 2}],
                },
            }

        if role == "archivist":
            task = payload.get("task", "archive")
            if task == "compact":
                return {"checkpoint_summary": "Lossless checkpoint covering early swarm setup steps."}
            return {
                "domain": "infra",
                "card_type": "architecture",
                "title": "Reiji Swarm Pipeline Architecture",
                "tags": ["swarm", "telemetry"],
                "state": {
                    "summary": "Headless three-worker swarm with L0 prefix locking on port 8787.",
                    "detail": ["Scribe, Scout, Archivist physically isolated", "Port 8787"],
                    "open_questions": [],
                },
                "foresight_note": "",
                "foresight_until": None,
                "supersede_card_id": None,
                "revoke_card_ids": [],
                "related_card_ids": [],
                "skip": False,
            }

        raise AssertionError(f"Unexpected role: {role!r}")

    runner = CallableFlashRunner(_dispatch)
    runner.calls = calls  # type: ignore[attr-defined]
    return runner


class _FakeHookBus:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Any]] = {}

    def on(self, event_name: str, handler: Any) -> tuple[str, Any]:
        self.handlers.setdefault(event_name, []).append(handler)
        return (event_name, handler)

    def emit(self, event_name: str, payload: Any = None, **kwargs: Any) -> list[Any]:
        results = []
        for fn in self.handlers.get(event_name, []):
            results.append(fn(payload, **kwargs))
        return results


class _FakeKernel:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.tools: list[Any] = []

    def register_tools(self, tools: list[Any]) -> None:
        self.tools.extend(tools)


class TestSwarmCoordinatorAndPulse(unittest.TestCase):
    def test_close_timeout_retains_worker_until_exit(self) -> None:
        entered, release = threading.Event(), threading.Event()
        def slow_model(_s, _u):
            entered.set()
            self.assertTrue(release.wait(5))
            return {"operations": []}
        with tempfile.TemporaryDirectory() as tmp, ReijiMemoryEngine(home=tmp, load_plugins=False) as engine:
            coord = SwarmCoordinator(engine, runner=slow_model, async_scribe=True, debounce_sec=0)
            try:
                coord.on_turn_completed("slow", "user", "Slow worker evidence")
                self.assertTrue(entered.wait(2))
                worker = coord.async_worker
                self.assertIs(coord.close(timeout=0.01), False)
                self.assertIs(coord.async_worker, worker)
            finally:
                release.set()
                self.assertIs(coord.close(timeout=5), True)
            self.assertIsNone(coord.async_worker)

    def test_read_only_pulse_never_initializes_or_writes_and_detects_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, ReijiMemoryEngine(home=tmp, load_plugins=False, disable_plugins=False) as engine:
            coord = SwarmCoordinator(engine, runner=lambda _s, _u: {})
            with engine.db.transaction() as conn:
                conn.execute("DROP TABLE swarm_telemetry")
                conn.execute("DROP TABLE pool_event_notes")
            for seeded in (False, True):
                if seeded:
                    with engine.db.transaction() as conn:
                        conn.execute("CREATE TABLE swarm_telemetry (id INTEGER PRIMARY KEY, role TEXT, action TEXT, metrics_json TEXT, created_at TEXT)")
                        conn.execute("INSERT INTO swarm_telemetry VALUES (1, 'scribe', 'digest', ?, '')",
                                     (json.dumps({"prefix_sha256": "wrong"}),))
                with engine.db.transaction() as conn:
                    conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
                    before = {p.relative_to(tmp): p.read_bytes() for p in Path(tmp).rglob("*") if p.is_file()}
                    conn.execute("PRAGMA query_only=ON")
                    try:
                        with mock.patch("reiji_maigo.swarm.coordinator.ensure_swarm_tables", side_effect=AssertionError("DDL")):
                            pulse = coord.pulse_summary(read_only=True)
                            banner = coord.render_pulse_banner(read_only=True)
                    finally:
                        conn.execute("PRAGMA query_only=OFF")
                    self.assertEqual(before, {p.relative_to(tmp): p.read_bytes() for p in Path(tmp).rglob("*") if p.is_file()})
                self.assertEqual(pulse["l0_cache"]["locked"], not seeded)
                self.assertEqual(pulse["l0_cache"]["mismatch_count"], int(seeded))
                self.assertIn("DRIFT DETECTED" if seeded else "100% LOCKED", banner)
            for disabled in (True, False):
                engine.kernel.plugins_disabled = disabled
                engine.kernel.disabled_plugins = frozenset() if disabled else frozenset({"roi_ledger", "epoch_vault"})
                with mock.patch("reiji_maigo.plugins.roi_ledger.RoiLedger") as roi, mock.patch("reiji_maigo.plugins.epoch_vault.EpochColdVault") as vault:
                    self.assertEqual(coord.pulse_summary()["economics"]["entries_count"], 0)
                    roi.assert_not_called()
                    vault.assert_not_called()
            coord.close()

    def test_swarm_package_exports_complete(self) -> None:
        for sym in (
            "SwarmCoordinator",
            "ScribeAgent",
            "AsyncScribeWorker",
            "ScribeDigestReport",
            "SCRIBE_L0_PREFIX",
            "ScoutAgent",
            "ScoutBriefing",
            "SCOUT_L0_PREFIX",
            "ArchivistAgent",
            "ArchivistReport",
            "ARCHIVIST_L0_PREFIX",
        ):
            self.assertTrue(hasattr(swarm_pkg, sym), f"Missing swarm export: {sym}")

    def test_unconfigured_runner_pulse_zero_error(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY)
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with ReijiMemoryEngine(home=tmp, load_plugins=False) as engine:
                    engine.append_turn("ep_u", "user", "hello unconfigured swarm")
                    with SwarmCoordinator(engine) as coord:
                        self.assertFalse(coord.is_configured)
                        self.assertEqual(coord.runner_source, "unconfigured")

                        summary = coord.pulse_summary()
                        self.assertEqual(summary["runner"]["status"], "unconfigured")
                        self.assertFalse(summary["runner"]["configured"])
                        self.assertEqual(summary["l0_cache"]["status"], "100% LOCKED")
                        self.assertEqual(summary["storage"]["raw_turns"], 1)
                        self.assertEqual(summary["active_pool"]["undigested_turns"], 1)

                        banner = coord.render_pulse_banner()
                        self.assertIn("L0 Cache: 100% LOCKED", banner)
                        self.assertIn("runner=unconfigured", banner)
                        self.assertIn("Active Pool", banner)
                        self.assertIn("Scribe", banner)
                        self.assertIn("Scout", banner)
                        self.assertIn("Archivist", banner)

                        with self.assertRaises(SwarmRunnerError):
                            coord.run_scribe_now()
                        with self.assertRaises(SwarmRunnerError):
                            coord.dispatch_scout("anything")
                        with self.assertRaises(SwarmRunnerError):
                            coord.run_midnight_archivist()

    def test_full_closed_loop_scribe_scout_archivist_and_pulse(self) -> None:
        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            with ReijiMemoryEngine(home=tmp, load_plugins=False) as engine:
                with SwarmCoordinator(engine, runner=runner, async_scribe=True, debounce_sec=0.02) as coord:
                    self.assertTrue(coord.is_configured)
                    t1 = coord.on_turn_completed("ep_int", "user", "haha morning!")
                    t2 = coord.on_turn_completed(
                        "ep_int",
                        "assistant",
                        "Wired SwarmCoordinator telemetry and reserved port 8787.",
                    )
                    self.assertGreater(t2, t1)
                    self.assertTrue(coord.flush_scribe(timeout=5.0))

                    events = engine.pool.list_events(include_inactive=True)
                    self.assertEqual(len(events), 1)
                    self.assertEqual(events[0].title, "Deploy Reiji Swarm Pipeline")

                    arch_report = coord.run_midnight_archivist()
                    self.assertIsInstance(arch_report, ArchivistReport)
                    self.assertEqual(len(arch_report.archived_cards), 1)

                    briefing = coord.dispatch_scout(
                        "Which port is reserved by SwarmCoordinator?",
                        domain="infra",
                        hint_tags=["swarm"],
                    )
                    self.assertIsInstance(briefing, ScoutBriefing)
                    self.assertTrue(briefing.found)
                    self.assertFalse(briefing.abstained)
                    self.assertIn("8787", briefing.briefing_text)
                    self.assertTrue(briefing.to_tail_block().startswith("[Scout Briefing"))

                    summary = coord.pulse_summary()
                    self.assertEqual(summary["scribe"]["runs"], 1)
                    self.assertEqual(summary["scribe"]["turns_digested"], 2)
                    self.assertEqual(summary["scribe"]["skipped_banter"], 1)
                    self.assertEqual(summary["scout"]["runs"], 1)
                    self.assertEqual(summary["archivist"]["runs"], 1)
                    self.assertEqual(summary["archivist"]["archived_cards"], 1)

                    banner = coord.render_pulse_banner()
                    self.assertIn("L0 Cache: 100% LOCKED", banner)
                    self.assertIn("raw turns ->", banner)
                    self.assertIn("distilled tok", banner)
                    self.assertIn("revoked=0/archived=1/compacted=0", banner)

    def test_kernel_extractor_provider_fallback(self) -> None:
        runner = _make_tri_worker_runner()
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY)
        }
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, clean_env, clear=True):
                with ReijiMemoryEngine(home=tmp, load_plugins=False) as engine:
                    engine.kernel.register_providers("extractor", "mock_flash", runner)
                    with SwarmCoordinator(engine) as coord:
                        self.assertTrue(coord.is_configured)
                        self.assertEqual(coord.runner_source, "kernel_extractor")
                        coord.on_turn_completed("ep_int", "user", "Use port 8787 for swarm")
                        report = coord.run_scribe_now()
                        self.assertIsInstance(report, ScribeDigestReport)
                        self.assertEqual(report.turns_digested, 1)


class TestSwarmCLIAndSubprocess(unittest.TestCase):
    def test_bare_subprocess_reiji_swarm_status_without_api_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY)
            }
            env["REIJI_MAIGO_DISABLE_PLUGINS"] = "1"
            repo_root = str(Path(__file__).resolve().parents[1])
            env["PYTHONPATH"] = (
                f"{repo_root}{os.pathsep}{env['PYTHONPATH']}"
                if env.get("PYTHONPATH")
                else repo_root
            )

            proc = subprocess.run(
                [sys.executable, "-m", "reiji_maigo.cli", "--home", tmp, "swarm", "status"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("L0 Cache: 100% LOCKED", proc.stdout)
            self.assertIn("runner=unconfigured", proc.stdout)

            proc_json = subprocess.run(
                [sys.executable, "-m", "reiji_maigo.cli", "--home", tmp, "swarm", "status", "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)
            data = json.loads(proc_json.stdout)
            self.assertEqual(data["runner"]["status"], "unconfigured")
            self.assertEqual(data["l0_cache"]["status"], "100% LOCKED")

            proc_scribe_err = subprocess.run(
                [sys.executable, "-m", "reiji_maigo.cli", "--home", tmp, "swarm", "scribe"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc_scribe_err.returncode, 2)
            self.assertIn("unconfigured", proc_scribe_err.stderr)

    def test_cli_swarm_scribe_scout_midnight_with_mock_coordinator_runner(self) -> None:
        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            with ReijiMemoryEngine(home=tmp, load_plugins=False) as engine:
                engine.append_turn("ep_int", "user", "Set up swarm telemetry on port 8787")

            with mock.patch("reiji_maigo.swarm.coordinator._resolve_runner", return_value=(runner, "explicit")):
                with mock.patch("sys.stdout") as fake_out:
                    chunks: list[str] = []
                    fake_out.write.side_effect = chunks.append

                    rc1 = cli_main(["--home", tmp, "swarm", "scribe", "--json"])
                    self.assertEqual(rc1, 0)
                    scribe_data = json.loads("".join(chunks))
                    self.assertEqual(scribe_data["turns_digested"], 1)
                    chunks.clear()

                    rc2 = cli_main(["--home", tmp, "swarm", "midnight", "--json"])
                    self.assertEqual(rc2, 0)
                    arch_data = json.loads("".join(chunks))
                    self.assertEqual(len(arch_data["archived_cards"]), 1)
                    chunks.clear()

                    rc3 = cli_main(
                        ["--home", tmp, "swarm", "scout", "--query", "port 8787", "--domain", "infra", "--json"]
                    )
                    self.assertEqual(rc3, 0)
                    scout_data = json.loads("".join(chunks))
                    self.assertTrue(scout_data["found"])
                    self.assertIn("8787", scout_data["briefing_text"])


class TestShinobuSwarmBridge(unittest.TestCase):
    def test_close_timeout_preserves_database_until_archive_finishes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=tmp, runner=_make_tri_worker_runner(), load_plugins=False)
            coord = plugin.get_coordinator()
            engine = plugin.get_engine()
            entered, release = threading.Event(), threading.Event()
            errors = []
            def curate(**kwargs):
                entered.set()
                release.wait(5)
                try:
                    engine.append_turn('close-test', 'user', 'archive finished')
                except Exception as exc:
                    errors.append(exc)
            with mock.patch.object(coord, 'auto_curate', side_effect=curate), mock.patch.object(engine, 'close', wraps=engine.close) as close:
                plugin._spawn_archive_curate(coord)
                worker = plugin._bg_threads[0]
                try:
                    self.assertTrue(entered.wait(2))
                    plugin.close(timeout=0)
                    close.assert_not_called()
                    self.assertIs(plugin._engine, engine)
                    self.assertIs(plugin._coordinator, coord)
                    self.assertIn(worker, plugin._bg_threads)
                    self.assertIsNone(plugin._spawn_archive_curate(coord))
                    with self.assertRaises(RuntimeError):
                        plugin.get_engine()
                finally:
                    release.set()
                    worker.join(5)
                    self.assertIsNone(plugin._engine)
                    plugin.close(timeout=2)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
                close.assert_called_once_with()
                self.assertIsNone(plugin._engine)

    def test_close_preserves_worker_ownership_and_external_resources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=tmp, load_plugins=False)
            coord, engine = plugin.get_coordinator(), plugin.get_engine()
            with mock.patch.object(coord, '_async_worker', object()), mock.patch.object(coord, 'close', side_effect=RuntimeError('worker stop failed')), mock.patch.object(engine, 'close') as close:
                with self.assertRaisesRegex(RuntimeError, 'worker stop failed'):
                    plugin.close(timeout=0)
                self.assertIs(plugin._engine, engine)
                self.assertIs(plugin._coordinator, coord)
                close.assert_not_called()
            with mock.patch.object(coord, 'close', side_effect=[False, True]), mock.patch.object(engine, 'close', wraps=engine.close) as close:
                plugin.close(timeout=0)
                close.assert_not_called()
                self.assertIs(plugin._coordinator, coord)
                self.assertIs(plugin._engine, engine)
                plugin.close(timeout=2)
                close.assert_called_once_with()
            with ReijiMemoryEngine(home=tmp, load_plugins=False) as shared, SwarmCoordinator(shared) as external:
                plugin = create_plugin(coordinator=external)
                with mock.patch.object(shared, 'close') as engine_close, mock.patch.object(external, 'close') as coord_close:
                    plugin.close(timeout=0)
                    engine_close.assert_not_called()
                    coord_close.assert_not_called()

    def test_close_shares_one_deadline_across_threads_and_coordinator(self) -> None:
        import gc
        import threading
        import time

        plugin = create_plugin(load_plugins=False)
        first, second, coord = mock.Mock(), mock.Mock(), mock.Mock()
        coord.close.return_value = False
        plugin._bg_threads = [first, second]
        plugin._coordinator = coord
        real_monotonic = time.monotonic
        owner_tid = threading.get_ident()
        ticks = iter((100, 101, 102, 103))

        def _fake_monotonic() -> float:
            if threading.get_ident() != owner_tid:
                return real_monotonic()
            return next(ticks, 103)

        gc.collect()
        was_gc_enabled = gc.isenabled()
        gc.disable()
        try:
            with mock.patch('reiji_maigo.bridges.shinobu.time.monotonic', side_effect=_fake_monotonic):
                plugin.close(timeout=4)
        finally:
            if was_gc_enabled:
                gc.enable()
            plugin._bg_threads.clear()
            plugin._coordinator = None
        first.join.assert_called_once_with(timeout=3)
        second.join.assert_called_once_with(timeout=2)
        coord.close.assert_called_once_with(timeout=1)

    def test_shinobu_tools_and_closed_loop_hooks(self) -> None:
        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            kernel = _FakeKernel(Path(tmp))
            bus = _FakeHookBus()
            plugin = create_plugin(home=Path(tmp) / "reiji_home", runner=runner)
            try:
                tools = plugin.register_tools(kernel)
                tool_map = {t.name: t for t in tools}
                self.assertIn("reiji_scout_deep", tool_map)
                self.assertIn("reiji_swarm_pulse", tool_map)
                self.assertIn("reiji_hybrid_recall", tool_map)
                self.assertIn("reiji_security_audit", tool_map)
                self.assertEqual(len(tools), 8)

                plugin.register_hooks(bus)
                self.assertIn("done", bus.handlers)
                self.assertIn("episode_consolidated", bus.handlers)

                done_results = bus.emit(
                    "done",
                    {
                        "episode_id": "ep_int",
                        "user_message": "Hey, set up SwarmCoordinator on port 8787.",
                        "assistant_message": "Done, telemetry banner and bridge hooks wired.",
                    },
                )
                self.assertEqual(len(done_results), 1)
                self.assertEqual(len(done_results[0]["turn_ids"]), 2)
                self.assertIsNotNone(done_results[0]["scribe_report"])
                self.assertEqual(done_results[0]["scribe_report"].turns_digested, 2)

                arch_results = bus.emit("episode_consolidated", {})
                self.assertEqual(len(arch_results), 1)
                self.assertIsInstance(arch_results[0], ArchivistReport)
                self.assertEqual(len(arch_results[0].archived_cards), 1)

                scout_raw = tool_map["reiji_scout_deep"].handler(
                    query="Which port is reserved?",
                    domain="infra",
                    hint_tags=["swarm"],
                )
                scout_payload = json.loads(scout_raw)
                self.assertTrue(scout_payload["ok"])
                self.assertTrue(scout_payload["found"])
                self.assertIn("8787", scout_payload["tail_block"])

                pulse_raw = tool_map["reiji_swarm_pulse"].handler(format="both")
                pulse_payload = json.loads(pulse_raw)
                self.assertTrue(pulse_payload["ok"])
                self.assertIn("L0 Cache: 100% LOCKED", pulse_payload["banner"])
                self.assertEqual(pulse_payload["summary"]["scribe"]["runs"], 1)
                self.assertEqual(pulse_payload["summary"]["scout"]["runs"], 1)
                self.assertEqual(pulse_payload["summary"]["archivist"]["runs"], 1)
            finally:
                plugin.close()

    def test_shinobu_bridge_graceful_when_unconfigured(self) -> None:
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in (ENV_FLASH_BASE_URL, ENV_FLASH_API_KEY)
        }
        clean_env["REIJI_MAIGO_DISABLE_PLUGINS"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, clean_env, clear=True):
                plugin = ReijiShinobuPlugin(home=Path(tmp), load_plugins=False)
                try:
                    tools = {t.name: t for t in plugin.build_tools()}
                    pulse_payload = json.loads(tools["reiji_swarm_pulse"].handler())
                    self.assertTrue(pulse_payload["ok"])
                    self.assertEqual(pulse_payload["summary"]["runner"]["status"], "unconfigured")
                    self.assertIn("runner=unconfigured", pulse_payload["banner"])

                    scout_payload = json.loads(tools["reiji_scout_deep"].handler(query="anything"))
                    self.assertFalse(scout_payload["ok"])
                    self.assertTrue(scout_payload["abstained"])

                    bus = _FakeHookBus()
                    plugin.register_hooks(bus)
                    done_res = bus.emit("done", {"episode_id": "ep_x", "role": "user", "content": "hi"})
                    self.assertEqual(len(done_res[0]["turn_ids"]), 1)
                    self.assertIsNone(done_res[0]["scribe_report"])
                    arch_res = bus.emit("episode_consolidated", {})
                    self.assertEqual(arch_res, [None])
                finally:
                    plugin.close()

    def test_create_plugin_default_async_scribe_tri_state(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as tmp:
            configured_env = {
                **os.environ,
                "REIJI_MAIGO_HOME": str(Path(tmp) / "ep_home"),
                "REIJI_MAIGO_DISABLE_PLUGINS": "1",
                ENV_FLASH_BASE_URL: "http://127.0.0.1:1/v1",
                ENV_FLASH_API_KEY: "test-flash-key",
            }
            with mock.patch.dict(os.environ, configured_env, clear=True):
                # True zero-arg entry_point style with configured env: defaults to async_scribe=True
                plugin = create_plugin()
                try:
                    self.assertTrue(plugin._async_scribe)
                    coord = plugin.get_coordinator()
                    self.assertTrue(coord.is_configured)
                    self.assertIsNotNone(coord.async_worker)

                    bus = _FakeHookBus()
                    plugin.register_hooks(bus)
                    t0 = time.monotonic()
                    done_res = bus.emit(
                        "done",
                        {
                            "episode_id": "ep_async_default",
                            "user_message": "Remember port 8787",
                            "assistant_message": "Noted.",
                        },
                    )
                    self.assertLess(time.monotonic() - t0, 0.2)
                    self.assertEqual(len(done_res[0]["turn_ids"]), 2)
                    self.assertIsNone(done_res[0]["scribe_report"])
                finally:
                    plugin.close()

            # Explicit runner without async_scribe: defaults to sync (False)
            runner = _make_tri_worker_runner()
            sync_plugin = create_plugin(home=Path(tmp) / "sync_home", runner=runner)
            try:
                self.assertFalse(sync_plugin._async_scribe)
                self.assertIsNone(sync_plugin.get_coordinator().async_worker)
            finally:
                sync_plugin.close()

            # Explicit async_scribe=True overrides runner presence
            async_plugin = create_plugin(
                home=Path(tmp) / "explicit_async_home",
                runner=runner,
                async_scribe=True,
                debounce_sec=0.05,
            )
            try:
                self.assertTrue(async_plugin._async_scribe)
                self.assertIsNotNone(async_plugin.get_coordinator().async_worker)
            finally:
                async_plugin.close()

    def test_episode_archived_non_blocking_and_drained_on_close(self) -> None:
        import threading
        import time

        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            reiji_home = Path(tmp) / "reiji_home"
            plugin = create_plugin(home=reiji_home, runner=runner)
            bus = _FakeHookBus()
            plugin.register_hooks(bus)

            # Seed digested turns so archivist has work to archive
            bus.emit(
                "done",
                {
                    "episode_id": "ep_arch",
                    "user_message": "Configure SwarmCoordinator on port 8787.",
                    "assistant_message": "Configured.",
                },
            )

            coordinator = plugin.get_coordinator()
            orig_auto_curate = coordinator.auto_curate
            started = threading.Event()
            release = threading.Event()
            finished = threading.Event()
            captured_kwargs: dict[str, object] = {}

            def _wrapped_auto_curate(*, force: bool = False, now_iso: str | None = None):
                captured_kwargs["force"] = force
                captured_kwargs["now_iso"] = now_iso
                started.set()
                release.wait(timeout=2.0)
                try:
                    return orig_auto_curate(force=force, now_iso=now_iso)
                finally:
                    finished.set()

            coordinator.auto_curate = _wrapped_auto_curate  # type: ignore[method-assign]

            t0 = time.monotonic()
            res = bus.emit("episode_archived", {"now_iso": "2026-11-28T23:55:00+08:00"})
            elapsed = time.monotonic() - t0

            self.assertLess(elapsed, 0.25)
            self.assertEqual(len(res), 1)
            self.assertTrue(res[0]["scheduled"])
            self.assertTrue(started.wait(timeout=1.0))
            self.assertFalse(finished.is_set())

            # Release background curate slightly after close() starts so close() must join()
            releaser = threading.Timer(0.05, release.set)
            releaser.start()
            try:
                plugin.close()
            finally:
                releaser.cancel()

            self.assertTrue(finished.is_set())
            self.assertEqual(captured_kwargs["force"], True)
            self.assertEqual(captured_kwargs["now_iso"], "2026-11-28T23:55:00+08:00")

            # Verify archive output was persisted before engine closed
            verify_plugin = create_plugin(home=reiji_home, runner=runner)
            try:
                verify_bus = _FakeHookBus()
                verify_plugin.register_hooks(verify_bus)
                search_hits = verify_bus.emit("memory_search", {"query": "8787", "limit": 5})[0]
                self.assertGreaterEqual(len(search_hits), 1)
            finally:
                verify_plugin.close()

    def test_fact_upserted_and_memory_search_hooks_closed_loop(self) -> None:
        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=Path(tmp) / "reiji_home", runner=runner)
            try:
                bus = _FakeHookBus()
                plugin.register_hooks(bus)
                self.assertIn("fact_upserted", bus.handlers)
                self.assertIn("memory_search", bus.handlers)
                self.assertIn("episode_archived", bus.handlers)

                # Default episode_id falls back to "shinobu:facts"
                fact_res = bus.emit("fact_upserted", {"key": "gateway_port", "value": "8787"})
                self.assertEqual(len(fact_res), 1)
                self.assertIsInstance(fact_res[0], int)

                # Explicit episode_id is preserved
                fact_res2 = bus.emit(
                    "fact_upserted",
                    {"episode_id": "ep_custom_fact", "key": "mode", "value": "strict"},
                )
                self.assertEqual(len(fact_res2), 1)
                self.assertIsInstance(fact_res2[0], int)

                # Invalid/empty payload ignored gracefully
                self.assertEqual(bus.emit("fact_upserted", {"key": "", "value": "x"}), [None])
                self.assertEqual(bus.emit("fact_upserted", {"key": "k"}), [None])

                snapshot = plugin.get_engine().pool_snapshot(include_undigested=True)
                self.assertIn("gateway_port: 8787", snapshot)
                self.assertIn("shinobu:facts", snapshot)

                # Digest and archive into cards, then query via memory_search hook
                bus.emit(
                    "done",
                    {
                        "episode_id": "ep_search",
                        "user_message": "Set up SwarmCoordinator on port 8787.",
                        "assistant_message": "Done.",
                    },
                )
                bus.emit("episode_consolidated", {})

                search_res = bus.emit("memory_search", {"query": "SwarmCoordinator 8787", "limit": 3})
                self.assertEqual(len(search_res), 1)
                hits = search_res[0]
                self.assertIsInstance(hits, list)
                self.assertGreaterEqual(len(hits), 1)
                first = hits[0]
                self.assertEqual(first["source"], "reiji_card")
                self.assertTrue(first["id"])
                self.assertTrue(first["content"].startswith("["))
                self.assertIn("] ", first["content"])
                self.assertIn(": ", first["content"])

                # Empty query returns []
                self.assertEqual(bus.emit("memory_search", {"query": "   ", "limit": 3}), [[]])
            finally:
                plugin.close()

    def test_bare_kernel_memory_search_summary_and_revoked_zero_leak(self) -> None:
        import json
        import os
        from unittest import mock

        runner = _make_tri_worker_runner()
        with mock.patch.dict(os.environ, {"REIJI_MAIGO_DISABLE_PLUGINS": "1"}):
            with tempfile.TemporaryDirectory() as tmp:
                plugin = create_plugin(home=Path(tmp) / "reiji_home", runner=runner)
                try:
                    bus = _FakeHookBus()
                    plugin.register_hooks(bus)

                    bus.emit(
                        "done",
                        {
                            "episode_id": "ep_bare_search",
                            "user_message": "Set up SwarmCoordinator on port 8787.",
                            "assistant_message": "Done.",
                        },
                    )
                    bus.emit("episode_consolidated", {})

                    search_res = bus.emit(
                        "memory_search",
                        {"query": "SwarmCoordinator 8787", "limit": 5},
                    )
                    self.assertEqual(len(search_res), 1)
                    hits = search_res[0]
                    self.assertGreaterEqual(len(hits), 1)
                    first = hits[0]
                    self.assertEqual(first["source"], "reiji_card")
                    self.assertTrue(first["id"])
                    self.assertIn(": ", first["content"])
                    summary_part = first["content"].split(": ", 1)[1].strip()
                    self.assertTrue(summary_part)

                    # Compact JSON fallback when card.state has no "summary" key (<=180 chars)
                    engine = plugin.get_engine()
                    long_state = {"a_port": 8787, "z_detail": "k" * 240}
                    with engine.db.transaction() as conn:
                        conn.execute(
                            """
                            INSERT INTO memory_cards (
                                card_id, domain, card_type, title, state_json,
                                lifecycle_status, valid_from, spans_json, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                "card_compact_json_test",
                                "infra",
                                "archived_event",
                                "CompactStateCard",
                                json.dumps(long_state),
                                "active",
                                "2026-01-01T00:00:00+00:00",
                                "[]",
                                "2026-01-01T00:00:00+00:00",
                                "2026-01-01T00:00:00+00:00",
                            ),
                        )
                    compact_hits = bus.emit(
                        "memory_search",
                        {"query": "CompactStateCard", "limit": 3},
                    )[0]
                    self.assertEqual(len(compact_hits), 1)
                    compact_summary = compact_hits[0]["content"].split(": ", 1)[1].strip()
                    self.assertTrue(compact_summary)
                    self.assertLessEqual(len(compact_summary), 180)
                    self.assertIn("8787", compact_summary)

                    # TEPA revoked / superseded cards must never leak via lexical or FTS5 fallback
                    revoked_turn_id = engine.db.append_turn(
                        "ep_tepa_revoked",
                        "user",
                        "Secret token tepa_revoked_sentinel_9941 must stay revoked.",
                    )
                    superseded_turn_id = engine.db.append_turn(
                        "ep_tepa_superseded",
                        "user",
                        "Old token tepa_superseded_sentinel_9942 was superseded.",
                    )
                    with engine.db.transaction() as conn:
                        conn.execute(
                            """
                            INSERT INTO memory_cards (
                                card_id, domain, card_type, title, state_json,
                                lifecycle_status, valid_from, spans_json, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                "card_tepa_revoked",
                                "infra",
                                "archived_event",
                                "RevokedCard tepa_revoked_sentinel_9941",
                                json.dumps({"summary": "tepa_revoked_sentinel_9941"}),
                                "revoked",
                                "2026-01-01T00:00:00+00:00",
                                json.dumps([{"episode_id": "ep_tepa_revoked", "turn_start": revoked_turn_id, "turn_end": revoked_turn_id}]),
                                "2026-01-01T00:00:00+00:00",
                                "2026-01-01T00:00:00+00:00",
                            ),
                        )
                        conn.execute(
                            """
                            INSERT INTO memory_cards (
                                card_id, domain, card_type, title, state_json,
                                lifecycle_status, valid_from, spans_json, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                "card_tepa_superseded",
                                "infra",
                                "archived_event",
                                "SupersededCard tepa_superseded_sentinel_9942",
                                json.dumps({"summary": "tepa_superseded_sentinel_9942"}),
                                "superseded",
                                "2026-01-01T00:00:00+00:00",
                                json.dumps([{"episode_id": "ep_tepa_superseded", "turn_start": superseded_turn_id, "turn_end": superseded_turn_id}]),
                                "2026-01-01T00:00:00+00:00",
                                "2026-01-01T00:00:00+00:00",
                            ),
                        )
                        conn.execute(
                            "UPDATE memory_cards SET lifecycle_status = 'revoked' WHERE card_id = ?",
                            (first["id"],),
                        )

                    self.assertEqual(
                        bus.emit("memory_search", {"query": "tepa_revoked_sentinel_9941", "limit": 5})[0],
                        [],
                    )
                    self.assertEqual(
                        bus.emit("memory_search", {"query": "tepa_superseded_sentinel_9942", "limit": 5})[0],
                        [],
                    )
                    post_revoke_hits = bus.emit(
                        "memory_search",
                        {"query": "SwarmCoordinator 8787", "limit": 5},
                    )[0]
                    self.assertNotIn(first["id"], [h["id"] for h in post_revoke_hits])
                finally:
                    plugin.close()

    def test_done_text_fallback_and_nested_fact_upserted(self) -> None:
        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=Path(tmp) / "reiji_home", runner=runner)
            try:
                bus = _FakeHookBus()
                plugin.register_hooks(bus)

                # Host done payload with user_message + text records both user and assistant turns
                done_res = bus.emit(
                    "done",
                    {
                        "episode_id": "ep1",
                        "user_message": "hi",
                        "text": "hello",
                        "auto_digest": False,
                    },
                )
                self.assertEqual(len(done_res), 1)
                self.assertEqual(len(done_res[0]["turn_ids"]), 2)

                # Explicit role == "user" does not duplicate text as assistant reply
                done_user_only = bus.emit(
                    "done",
                    {
                        "episode_id": "ep_user_only",
                        "user_message": "ping",
                        "role": "user",
                        "text": "ping",
                        "auto_digest": False,
                    },
                )
                self.assertEqual(len(done_user_only[0]["turn_ids"]), 1)

                # Nested fact payload with empty episode_id falls back to "shinobu:facts"
                fact_res = bus.emit(
                    "fact_upserted",
                    {"fact": {"key": "donut", "value": "pon"}, "episode_id": ""},
                )
                self.assertEqual(len(fact_res), 1)
                self.assertIsInstance(fact_res[0], int)

                # Nested fact payload with source_episode falls back to source_episode
                fact_src_res = bus.emit(
                    "fact_upserted",
                    {
                        "fact": {
                            "key": "tea",
                            "value": "oolong",
                            "source_episode": "ep_fact_src",
                        },
                        "episode_id": "",
                    },
                )
                self.assertEqual(len(fact_src_res), 1)
                self.assertIsInstance(fact_src_res[0], int)

                snapshot = plugin.get_engine().pool_snapshot(include_undigested=True)
                self.assertIn("hi", snapshot)
                self.assertIn("hello", snapshot)
                self.assertIn("donut: pon", snapshot)
                self.assertIn("shinobu:facts", snapshot)
                self.assertIn("tea: oolong", snapshot)
                self.assertIn("ep_fact_src", snapshot)
            finally:
                plugin.close()

    def test_register_hooks_lazy_isolated_kernel_and_close_timeout(self) -> None:
        import inspect
        import os
        from types import SimpleNamespace
        from unittest import mock

        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            fake_user_home = Path(tmp) / "fake_user_home"
            fake_user_home.mkdir(parents=True, exist_ok=True)
            isolated_home = Path(tmp) / "isolated_shinobu"
            isolated_home.mkdir(parents=True, exist_ok=True)
            with (
                mock.patch.dict(os.environ, {"REIJI_MAIGO_HOME": ""}, clear=False),
                mock.patch.object(Path, "home", return_value=fake_user_home),
            ):
                plugin = create_plugin(runner=runner)
                try:
                    self.assertEqual(
                        inspect.signature(plugin.close).parameters["timeout"].default,
                        20.0,
                    )
                    bus = _FakeHookBus()
                    plugin.register_hooks(bus)

                    # register_hooks must not eagerly initialize engine/coordinator or touch global DB
                    self.assertIsNone(plugin._engine)
                    self.assertIsNone(plugin._coordinator)
                    self.assertFalse((fake_user_home / ".reiji_maigo").exists())

                    # Bind isolated kernel after register_hooks and verify lazy init stays isolated
                    bus.kernel = SimpleNamespace(home=isolated_home)
                    fact_res = bus.emit(
                        "fact_upserted",
                        {"fact": {"key": "donut", "value": "pon"}, "episode_id": ""},
                    )
                    self.assertEqual(len(fact_res), 1)
                    self.assertIsInstance(fact_res[0], int)

                    expected_root = isolated_home / "reiji_maigo"
                    self.assertTrue(expected_root.exists())
                    self.assertTrue(
                        any(expected_root.rglob("*.db"))
                        or any(expected_root.rglob("*.sqlite*"))
                    )
                    self.assertFalse((fake_user_home / ".reiji_maigo").exists())
                finally:
                    plugin.close(timeout=2.0)

    def test_shinobu_bridge_thread_safe_lazy_init_and_no_resurrection_after_close(self) -> None:
        import threading

        runner = _make_tri_worker_runner()
        with tempfile.TemporaryDirectory() as tmp:
            plugin = create_plugin(home=Path(tmp) / "reiji_home", runner=runner)
            bus = _FakeHookBus()
            plugin.register_hooks(bus)

            num_threads = 8
            barrier = threading.Barrier(num_threads)
            engines: list[Any] = []
            coords: list[Any] = []
            errors: list[BaseException] = []
            res_lock = threading.Lock()

            def _worker() -> None:
                try:
                    barrier.wait(timeout=3.0)
                    eng = plugin.get_engine()
                    coord = plugin.get_coordinator()
                    with res_lock:
                        engines.append(eng)
                        coords.append(coord)
                except BaseException as exc:  # pragma: no cover - surfaced by assertion
                    with res_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=_worker) for _ in range(num_threads)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)

            self.assertEqual(errors, [])
            self.assertEqual(len(engines), num_threads)
            self.assertEqual(len(coords), num_threads)
            self.assertEqual(len({id(e) for e in engines}), 1)
            self.assertEqual(len({id(c) for c in coords}), 1)

            plugin.close(timeout=2.0)
            self.assertTrue(plugin._closed)
            self.assertIsNone(plugin._engine)
            self.assertIsNone(plugin._coordinator)

            with self.assertRaises(RuntimeError):
                plugin.get_engine()
            with self.assertRaises(RuntimeError):
                plugin.get_coordinator()

            # Hooks fired after close raise RuntimeError (isolated by host HookBus) or no-op,
            # and must never resurrect engine/coordinator
            for event_name, payload in (
                ("done", {"episode_id": "ep_closed", "user_message": "hi", "assistant_message": "bye"}),
                ("fact_upserted", {"key": "k", "value": "v"}),
                ("episode_consolidated", {}),
                ("episode_archived", {}),
                ("memory_search", {"query": "anything", "limit": 3}),
            ):
                try:
                    bus.emit(event_name, payload)
                except RuntimeError as exc:
                    self.assertIn("closed", str(exc).lower())
            self.assertIsNone(plugin._engine)
            self.assertIsNone(plugin._coordinator)

            # Repeated close() is idempotent
            plugin.close(timeout=2.0)
            self.assertTrue(plugin._closed)


if __name__ == "__main__":
    unittest.main()
