# -*- coding: utf-8 -*-
"""Round-4 T10 tests: cross-process cursor locking, key-level merge, and rasen failure guard."""
from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRATCH_ROOT = Path(__file__).resolve().parents[2]
_GLOBAL_PLUGINS = Path.home() / ".gemini" / "config" / "plugins"


def _resolve_plugin_script(plugin: str, script: str) -> Path:
    global_path = _GLOBAL_PLUGINS / plugin / "scripts" / script
    if global_path.is_file():
        return global_path
    return SCRATCH_ROOT / ".agents" / "plugins" / plugin / "scripts" / script


REIJI_STOP_SCRIPT = _resolve_plugin_script("reiji-maigo", "agy_stop_sync.py")
RASEN_STOP_SCRIPT = _resolve_plugin_script("rasen-fuukin", "agy_stop_ingest.py")

from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.thermal_sync import ThermalSyncManager


def _make_user_line(text: str, ts: str = "2026-11-28T00:00:00Z") -> str:
    return (
        json.dumps(
            {
                "type": "USER_INPUT",
                "source": "USER_EXPLICIT",
                "content": f"<USER_REQUEST>{text}</USER_REQUEST>",
                "created_at": ts,
            },
            ensure_ascii=False,
        )
        + "\n"
    )


def _load_script_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestRound4CursorLock(unittest.TestCase):
    @unittest.skipUnless(REIJI_STOP_SCRIPT.is_file(), "local agy_stop_sync.py hook script not installed")
    def test_reiji_stop_hook_concurrent_subprocesses_preserve_both_keys_no_duplicates(self) -> None:
        """Two concurrent subprocesses writing different keys to thermal_cursors.json keep both keys."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "reiji_home"
            # Pre-initialize SQLite DB/WAL once so concurrent subprocesses race on cursor merge rather than cold DB creation
            with ReijiMemoryEngine(home=home, load_plugins=False):
                pass
            tx = root / "tx"
            tx.mkdir(parents=True, exist_ok=True)
            ta = tx / "a.jsonl"
            tb = tx / "b.jsonl"
            ta.write_text(_make_user_line("msg 1") + _make_user_line("msg 2"), encoding="utf-8")
            tb.write_text(_make_user_line("other 1") + _make_user_line("other 2"), encoding="utf-8")

            env = os.environ.copy()
            env["REIJI_MAIGO_HOME"] = str(home)
            env["REIJI_MAIGO_DISABLE_PLUGINS"] = "1"
            env["REIJI_AUTO_CURATE"] = "0"

            payload_a = json.dumps({"transcriptPath": str(ta), "conversationId": "aaaaaaaa-1"}).encode("utf-8")
            payload_b = json.dumps({"transcriptPath": str(tb), "conversationId": "bbbbbbbb-1"}).encode("utf-8")

            # Launch both stop hooks concurrently across OS processes
            p1 = subprocess.Popen(
                [sys.executable, str(REIJI_STOP_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            p2 = subprocess.Popen(
                [sys.executable, str(REIJI_STOP_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert p1.stdin is not None and p2.stdin is not None
            p1.stdin.write(payload_a)
            p2.stdin.write(payload_b)
            p1.stdin.close()
            p2.stdin.close()

            out1, err1 = p1.communicate(timeout=20)
            out2, err2 = p2.communicate(timeout=20)
            self.assertEqual(p1.returncode, 0, msg=f"p1 stderr={err1.decode('utf-8', 'replace')}")
            self.assertEqual(p2.returncode, 0, msg=f"p2 stderr={err2.decode('utf-8', 'replace')}")

            cursor_file = home / "thermal_cursors.json"
            self.assertTrue(cursor_file.is_file())
            cursors = json.loads(cursor_file.read_text(encoding="utf-8"))
            key_a = os.path.normcase(os.path.abspath(str(ta)))
            key_b = os.path.normcase(os.path.abspath(str(tb)))
            self.assertIn(key_a, cursors)
            self.assertIn(key_b, cursors)
            self.assertEqual(cursors[key_a]["offset"], ta.stat().st_size)
            self.assertEqual(cursors[key_b]["offset"], tb.stat().st_size)

            # Append msg 3 to A and re-run stop hook -> every message in A must have count == 1
            with ta.open("a", encoding="utf-8") as fh:
                fh.write(_make_user_line("msg 3"))

            res3 = subprocess.run(
                [sys.executable, str(REIJI_STOP_SCRIPT)],
                input=payload_a,
                capture_output=True,
                env=env,
                timeout=20,
                check=False,
            )
            self.assertEqual(res3.returncode, 0, msg=res3.stderr.decode("utf-8", "replace"))

            with ReijiMemoryEngine(home=home, load_plugins=False) as eng:
                with eng.db.read_connection() as conn:
                    rows = conn.execute(
                        "SELECT content, COUNT(*) c FROM raw_turns WHERE episode_id='agy:aaaaaaaa' GROUP BY content ORDER BY content"
                    ).fetchall()
            self.assertEqual([(r[0], r[1]) for r in rows], [("msg 1", 1), ("msg 2", 1), ("msg 3", 1)])

    @unittest.skipUnless(RASEN_STOP_SCRIPT.is_file(), "local agy_stop_ingest.py hook script not installed")
    def test_rasen_stop_hook_concurrent_subprocesses_preserve_both_keys(self) -> None:
        """Two concurrent subprocesses running rasen agy_stop_ingest.py preserve both keys."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "rasen_home"
            tx = root / "tx"
            tx.mkdir(parents=True, exist_ok=True)
            tinit = tx / "init.jsonl"
            tinit.write_text(_make_user_line("预热初始化"), encoding="utf-8")
            ta = tx / "ra.jsonl"
            tb = tx / "rb.jsonl"
            ta.write_text(_make_user_line("下次部署前先核对迁移脚本"), encoding="utf-8")
            tb.write_text(_make_user_line("提醒我明天检查日志归档"), encoding="utf-8")

            env = os.environ.copy()
            env["RASEN_FUUKIN_HOME"] = str(home)
            env["RASEN_FUUKIN_DISABLE_PLUGINS"] = "1"

            # Pre-initialize Rasen DB/WAL once so concurrent subprocesses race on cursor merge rather than cold DB creation
            subprocess.run(
                [sys.executable, str(RASEN_STOP_SCRIPT)],
                input=json.dumps({"transcriptPath": str(tinit), "conversationId": "init"}).encode("utf-8"),
                capture_output=True,
                env=env,
                timeout=20,
                check=False,
            )

            payload_a = json.dumps({"transcriptPath": str(ta), "conversationId": "rc1"}).encode("utf-8")
            payload_b = json.dumps({"transcriptPath": str(tb), "conversationId": "rc2"}).encode("utf-8")

            p1 = subprocess.Popen(
                [sys.executable, str(RASEN_STOP_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            p2 = subprocess.Popen(
                [sys.executable, str(RASEN_STOP_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
            assert p1.stdin is not None and p2.stdin is not None
            p1.stdin.write(payload_a)
            p2.stdin.write(payload_b)
            p1.stdin.close()
            p2.stdin.close()

            _, err1 = p1.communicate(timeout=20)
            _, err2 = p2.communicate(timeout=20)
            self.assertEqual(p1.returncode, 0, msg=err1.decode("utf-8", "replace"))
            self.assertEqual(p2.returncode, 0, msg=err2.decode("utf-8", "replace"))

            cursor_file = home / "agy_ingest_cursors.json"
            self.assertTrue(cursor_file.is_file())
            cursors = json.loads(cursor_file.read_text(encoding="utf-8"))
            key_a = os.path.normcase(os.path.abspath(str(ta)))
            key_b = os.path.normcase(os.path.abspath(str(tb)))
            self.assertIn(
                key_a,
                cursors,
                msg=f"key_a missing; err1={err1.decode('utf-8', 'replace')!r} err2={err2.decode('utf-8', 'replace')!r}",
            )
            self.assertIn(
                key_b,
                cursors,
                msg=f"key_b missing; err1={err1.decode('utf-8', 'replace')!r} err2={err2.decode('utf-8', 'replace')!r}",
            )
            self.assertEqual(cursors[key_a]["offset"], ta.stat().st_size)
            self.assertEqual(cursors[key_b]["offset"], tb.stat().st_size)

    @unittest.skipUnless(REIJI_STOP_SCRIPT.is_file(), "local agy_stop_sync.py hook script not installed")
    def test_thermal_sync_merges_only_own_key_and_shares_lock_with_stop_hook(self) -> None:
        """ThermalSync._save_cursors re-reads disk under lock and does not clobber another process's key."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "reiji_home"
            # Pre-initialize SQLite DB/WAL once so concurrent subprocesses race on cursor merge rather than cold DB creation
            with ReijiMemoryEngine(home=home, load_plugins=False):
                pass
            tx = root / "tx"
            tx.mkdir(parents=True, exist_ok=True)
            ta = tx / "ta.jsonl"
            tb = tx / "tb.jsonl"
            ta.write_text(_make_user_line("thermal a1"), encoding="utf-8")
            tb.write_text(_make_user_line("stop b1"), encoding="utf-8")

            with ReijiMemoryEngine(home=home, load_plugins=False) as eng:
                manager = ThermalSyncManager(eng, cursor_store_path=home / "thermal_cursors.json")
                # Initial sync of tb via ThermalSync so manager._cursors caches an older tb offset
                manager.sync_tail(tb)
                key_a = os.path.normcase(os.path.abspath(str(ta)))
                key_b = os.path.normcase(os.path.abspath(str(tb)))
                old_tb_offset = tb.stat().st_size

                # Another process (agy_stop_sync) appends to tb and updates thermal_cursors.json
                with tb.open("a", encoding="utf-8") as fh:
                    fh.write(_make_user_line("stop b2"))
                env = os.environ.copy()
                env["REIJI_MAIGO_HOME"] = str(home)
                env["REIJI_MAIGO_DISABLE_PLUGINS"] = "1"
                env["REIJI_AUTO_CURATE"] = "0"
                payload_b = json.dumps({"transcriptPath": str(tb), "conversationId": "bbbbbbbb-1"}).encode("utf-8")
                res = subprocess.run(
                    [sys.executable, str(REIJI_STOP_SCRIPT)],
                    input=payload_b,
                    capture_output=True,
                    env=env,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, msg=res.stderr.decode("utf-8", "replace"))
                new_tb_offset = tb.stat().st_size
                self.assertGreater(new_tb_offset, old_tb_offset)

                # Now ThermalSync syncs ta -> must merge only key_a, preserving key_b's newer offset!
                manager.sync_tail(ta)

                cursors = json.loads((home / "thermal_cursors.json").read_text(encoding="utf-8"))
                self.assertIn(key_a, cursors)
                self.assertIn(key_b, cursors)
                self.assertEqual(cursors[key_a]["offset"], ta.stat().st_size)
                self.assertEqual(cursors[key_b]["offset"], new_tb_offset)

    def test_lock_timeout_skips_write_and_warns_stderr(self) -> None:
        """When another holder keeps .lock past timeout, _save_cursors skips write and writes stderr warning."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "reiji_home"
            # Pre-initialize SQLite DB/WAL once so concurrent subprocesses race on cursor merge rather than cold DB creation
            with ReijiMemoryEngine(home=home, load_plugins=False):
                pass
            tx = root / "tx"
            tx.mkdir(parents=True, exist_ok=True)
            ta = tx / "ta.jsonl"
            ta.write_text(_make_user_line("hello lock"), encoding="utf-8")
            cursor_file = home / "thermal_cursors.json"
            home.mkdir(parents=True, exist_ok=True)
            sentinel = {"existing_key": {"offset": 42}}
            cursor_file.write_text(json.dumps(sentinel), encoding="utf-8")

            # Hold the cross-process lock in the parent while testing a short timeout
            with ThermalSyncManager._cursor_lock(cursor_file, timeout_s=1.0) as held:
                self.assertTrue(held)
                with ReijiMemoryEngine(home=home, load_plugins=False) as eng:
                    manager = ThermalSyncManager(eng, cursor_store_path=cursor_file)
                    stderr_buf = io.StringIO()
                    orig_cursor_lock = ThermalSyncManager._cursor_lock

                    def _fast_lock(path: Path, timeout_s: float = 5.0):
                        return orig_cursor_lock(path, timeout_s=0.12)

                    with mock.patch.object(manager, "_cursor_lock", side_effect=_fast_lock):
                        with mock.patch.object(sys, "stderr", stderr_buf):
                            manager.sync_tail(ta)

                    self.assertIn("cursor lock timeout", stderr_buf.getvalue())
                    # Existing cursor file must remain intact (not overwritten)
                    after = json.loads(cursor_file.read_text(encoding="utf-8"))
                    self.assertEqual(after, sentinel)

    @unittest.skipUnless(RASEN_STOP_SCRIPT.is_file(), "local agy_stop_ingest.py hook script not installed")
    def test_rasen_stop_ingest_failure_stops_offset_at_failed_turn_and_logs_stderr(self) -> None:
        """If ingest_turn raises on turn 2, offset stops at turn 2 start, logs stderr, and retries cleanly."""
        mod = _load_script_module("agy_stop_ingest_r4_test", RASEN_STOP_SCRIPT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "rasen_home"
            tx = root / "tx"
            tx.mkdir(parents=True, exist_ok=True)
            tf = tx / "session.jsonl"
            line1 = _make_user_line("第一轮正常消息", ts="2026-11-28T00:00:01Z")
            line2 = _make_user_line("第二轮触发故障", ts="2026-11-28T00:00:02Z")
            line3 = _make_user_line("第三轮后续消息", ts="2026-11-28T00:00:03Z")
            tf.write_bytes((line1 + line2 + line3).encode("utf-8"))
            expected_turn2_start = len(line1.encode("utf-8"))

            ingested: list[str] = []
            fail_on_second = {"enabled": True}

            class _FakeRasenEngine:
                def __init__(self, **kwargs) -> None:
                    self.kwargs = kwargs

                def __enter__(self):
                    return self

                def __exit__(self, exc_type, exc, tb):
                    return False

                def ingest_turn(self, text, now_iso=None, origin_trust=None, auto_compile=None):
                    if fail_on_second["enabled"] and "第二轮" in text:
                        raise RuntimeError("simulated ingest crash")
                    ingested.append(text)

                def sync_foresight_cards(self):
                    return None

                def probe_transcript(self, target, persist=True):
                    return None

            payload = json.dumps({"transcriptPath": str(tf), "conversationId": "conv-fail"}).encode("utf-8")

            class _FakeStdin:
                def __init__(self, data: bytes) -> None:
                    self.buffer = io.BytesIO(data)

            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"RASEN_FUUKIN_HOME": str(home), "RASEN_FUUKIN_DISABLE_PLUGINS": "1"}):
                with mock.patch.object(mod, "_import_rasen_engine", return_value=_FakeRasenEngine):
                    with mock.patch.object(sys, "stdin", _FakeStdin(payload)):
                        with mock.patch.object(sys, "stderr", stderr_buf):
                            mod._ingest_from_stdin()

            self.assertEqual(ingested, ["第一轮正常消息"])
            self.assertIn("ingest_turn failed", stderr_buf.getvalue())
            self.assertIn("simulated ingest crash", stderr_buf.getvalue())

            cursor_file = home / "agy_ingest_cursors.json"
            cursors = json.loads(cursor_file.read_text(encoding="utf-8"))
            key = os.path.normcase(os.path.abspath(str(tf)))
            self.assertEqual(cursors[key]["offset"], expected_turn2_start)
            self.assertEqual(cursors[key]["ingested_turns"], 1)

            # Retry after transient failure resolves -> resumes from turn 2 start without duplicating turn 1
            fail_on_second["enabled"] = False
            stderr_buf2 = io.StringIO()
            with mock.patch.dict(os.environ, {"RASEN_FUUKIN_HOME": str(home), "RASEN_FUUKIN_DISABLE_PLUGINS": "1"}):
                with mock.patch.object(mod, "_import_rasen_engine", return_value=_FakeRasenEngine):
                    with mock.patch.object(sys, "stdin", _FakeStdin(payload)):
                        with mock.patch.object(sys, "stderr", stderr_buf2):
                            mod._ingest_from_stdin()

            self.assertEqual(ingested, ["第一轮正常消息", "第二轮触发故障", "第三轮后续消息"])
            self.assertEqual(stderr_buf2.getvalue(), "")
            cursors2 = json.loads(cursor_file.read_text(encoding="utf-8"))
            self.assertEqual(cursors2[key]["offset"], tf.stat().st_size)
            self.assertEqual(cursors2[key]["ingested_turns"], 3)

    def test_cursor_lock_high_contention_two_subprocesses_multiple_rounds(self) -> None:
        """Two subprocesses contending on the exact same .lock file across 20 rapid updates never lose keys."""
        with tempfile.TemporaryDirectory() as tmp:
            cursor_file = Path(tmp) / "thermal_cursors.json"
            worker_code = (
                "import json, os, sys, tempfile\n"
                "from pathlib import Path\n"
                "from reiji_maigo.plugins.thermal_sync import ThermalSyncManager\n"
                "cursor_path = Path(sys.argv[1])\n"
                "key = sys.argv[2]\n"
                "for i in range(1, 21):\n"
                "    with ThermalSyncManager._cursor_lock(cursor_path, timeout_s=5.0) as ok:\n"
                "        assert ok, 'lock timeout'\n"
                "        data = json.loads(cursor_path.read_text(encoding='utf-8')) if cursor_path.is_file() else {}\n"
                "        data[key] = {'offset': i}\n"
                "        fd, tp = tempfile.mkstemp(dir=str(cursor_path.parent), prefix='.cur.', suffix='.tmp')\n"
                "        with os.fdopen(fd, 'w', encoding='utf-8') as fh:\n"
                "            json.dump(data, fh)\n"
                "        os.replace(tp, cursor_path)\n"
            )
            p1 = subprocess.Popen(
                [sys.executable, "-c", worker_code, str(cursor_file), "key_alpha"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            p2 = subprocess.Popen(
                [sys.executable, "-c", worker_code, str(cursor_file), "key_beta"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            _, e1 = p1.communicate(timeout=20)
            _, e2 = p2.communicate(timeout=20)
            self.assertEqual(p1.returncode, 0, msg=e1.decode("utf-8", "replace"))
            self.assertEqual(p2.returncode, 0, msg=e2.decode("utf-8", "replace"))
            final = json.loads(cursor_file.read_text(encoding="utf-8"))
            self.assertEqual(final.get("key_alpha"), {"offset": 20})
            self.assertEqual(final.get("key_beta"), {"offset": 20})


if __name__ == "__main__":
    unittest.main()
