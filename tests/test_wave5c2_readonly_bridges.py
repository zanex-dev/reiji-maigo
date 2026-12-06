from contextlib import ExitStack, closing
from dataclasses import replace
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from reiji_maigo import cli
from reiji_maigo.bridges.mcp_stdio import MAX_MESSAGE_BYTES, ReijiMcpServer
from reiji_maigo.bridges.shinobu import ReijiShinobuPlugin
from reiji_maigo.core.contracts import SourceSpan
from reiji_maigo.core.kernel import ReijiKernel
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.security.audit_gate import AuditChainLedger, MutationApprovalGate
from reiji_maigo.storage.sqlite_engine import ReijiDatabase
from reiji_maigo.swarm.runner import CallableFlashRunner

class TestWave5C2(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1] / 'reiji_maigo' / '_versions')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        entry_point = SimpleNamespace(name='readonly_probe', load=lambda: SimpleNamespace(register_cli=lambda k: k.register_cli('readonly_probe', lambda *args: 0)))
        self.enterContext(mock.patch('reiji_maigo.core.kernel.importlib_metadata.entry_points', return_value=[entry_point]))
        self.enterContext(mock.patch.dict('sys.modules', {'shinobu_core': None}))
    def request(self, name, arguments=None):
        return {'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments or {}}}
    def payload(self, response):
        self.assertNotIn('error', response)
        self.assertFalse(response['result'].get('isError', False), response)
        return json.loads(response['result']['content'][0]['text'])
    def run_cli(self, home, wire):
        out = io.StringIO()
        with mock.patch('sys.stdin', io.StringIO(wire)), mock.patch('sys.stdout', out), mock.patch('sys.stderr', io.StringIO()):
            rc = cli.main(['--home', str(home), 'mcp', '--read-only'])
        return rc, out.getvalue()
    def snapshot(self, home):
        return {p.relative_to(home): (p.read_bytes(), p.stat().st_mtime_ns) for p in home.rglob('*') if p.is_file()}

    def test_existing_legacy_and_encrypted_vaults_stay_untouched(self):
        for legacy in (False, True):
            home = self.root / str(legacy)
            with ReijiMemoryEngine(home=home, load_plugins=False) as engine:
                tid = engine.append_turn('ep', 'user', 'remember needle')
                engine.audit.append('test', 'seed')
                engine.cards.create_card('proj', 'fact', 'needle', {}, ['needle'], [SourceSpan('ep', tid, tid)], card_id='live', valid_from='2020-01-01')
                key, vault = engine._signing_key, engine.vault.vault_path
            if legacy:
                vault.write_text(json.dumps({'signing_key_hex': key.hex()}), encoding='utf-8')
            Path(f'{vault}.lock').unlink(missing_ok=True)
            before = self.snapshot(home)
            rc, output = self.run_cli(home, json.dumps(self.request('reiji_security_audit')) + '\n')
            self.assertEqual((rc, self.payload(json.loads(output))['ok']), (0, True))
            with ReijiMcpServer(home=home, read_only=True) as server:
                self.assertEqual((server.engine._signing_key, server.engine.read_only), (key, True))
                data = self.payload(server.handle_rpc_message(self.request('reiji_recall_cards', {'query_tags': ['needle']})))
                self.assertEqual([c['card_id'] for c in data['cards']], ['live'])
                with server.engine.db.read_connection() as conn, self.assertRaises(sqlite3.OperationalError):
                    conn.execute('CREATE TABLE forbidden (id INTEGER)')
                self.assertEqual(self.snapshot(home), before)
            self.assertEqual(self.snapshot(home), before)
            with closing(sqlite3.connect(home / 'reiji_maigo.db')) as conn:
                conn.executescript('DROP TABLE audit_chain; DROP TABLE audit_chain_anchor;')
            with ReijiMemoryEngine(home=home, read_only=True, load_plugins=False) as engine:
                self.assertFalse(engine.audit.verify_chain()['ok'])

    def test_new_home_cli_serves_all_readonly_tools_without_creating_it(self):
        home = self.root / 'absent' / 'nested'
        requests = [self.request(name, args) for name, args in (
            ('reiji_recall_cards', {'query_tags': ['needle'], 'query': 'needle'}),
            ('reiji_hybrid_recall', {'query': 'needle'}), ('reiji_security_audit', {'include_entries': True}),
            ('reiji_swarm_pulse', {'format': ' BoTh '}))]
        rc, output = self.run_cli(home, '\n'.join(map(json.dumps, requests)) + '\n')
        self.assertEqual((rc, len(output.splitlines())), (0, len(requests)))
        for line in output.splitlines():
            self.assertTrue(self.payload(json.loads(line))['ok'])
        self.assertFalse(home.parent.exists())

    def test_incomplete_old_database_and_missing_tables(self):
        db_path = self.root / 'old.db'
        with closing(sqlite3.connect(db_path)) as conn:
            conn.executescript("CREATE TABLE raw_turns(turn_id INTEGER); CREATE TABLE memory_cards(card_id TEXT); INSERT INTO memory_cards VALUES ('unsealed');")
        before = db_path.read_bytes(), db_path.stat().st_mtime_ns
        with ReijiMemoryEngine(home=self.root, db_path=db_path, read_only=True, load_plugins=False) as engine:
            ledger = AuditChainLedger(engine.db, read_only=True)
            gate = MutationApprovalGate(engine.db, read_only=True)
            self.assertEqual((ledger.verify_chain()['ok'], ledger.list_entries(), gate.list_reviews(), gate.get_review('missing')), (True, [], [], None))
            plugin = ReijiShinobuPlugin(engine=engine, read_only=True)
            tools = {t.name: t.handler for t in plugin.build_tools(read_only=True)}
            data = json.loads(tools['reiji_security_audit'](include_entries=True))
            self.assertEqual((data['card_seals']['unsealed'], data['security']['pending_l1']), (['unsealed'], 0))
            plugin.close(timeout=0)
            self.assertFalse(engine.db._closed)
        self.assertEqual((db_path.read_bytes(), db_path.stat().st_mtime_ns), before)
        with closing(sqlite3.connect(db_path)) as conn:
            conn.execute('DROP TABLE memory_cards')
        with ReijiMemoryEngine(db_path=db_path, read_only=True, load_plugins=False) as engine:
            self.assertEqual(engine.verify_card_seals(), {'ok': True, 'checked': 0, 'sealed': 0, 'tampered': [], 'unsealed': [], 'orphan_seals': []})

    def test_stale_provider_cards_are_reloaded_for_every_shape_and_bridge(self):
        home = self.root / 'providers'
        request = self.request('reiji_hybrid_recall', {'query': 'needle', 'include_deep_slice': False})
        with ReijiMemoryEngine(home=home, load_plugins=False) as writer:
            cards = [writer.cards.create_card('proj', 'fact', cid, {}, ['needle'], [SourceSpan('ep', 1, 1)], card_id=cid, valid_from='2000-01-01')
                for cid in ('live', 'revoked', 'superseded', 'expired', 'missing')]
            writer.cards.revoke_card('revoked')
            writer.cards.supersede_card('superseded', replace(cards[2], card_id='replacement'))
            with writer.db.transaction() as conn:
                conn.execute("UPDATE memory_cards SET valid_to='2020-01-01' WHERE card_id='expired'")
                conn.execute("DELETE FROM memory_cards WHERE card_id='missing'")
        with ReijiMemoryEngine(home=home, read_only=True, load_plugins=False) as engine:
            with mock.patch.object(engine, '_emit_recall_saving') as emit:
                for convert in (lambda c: c, lambda c: c.to_dict(), lambda c: {'card': c, 'card_id': 'live'}):
                    items = [convert(c) for c in cards]
                    for wrap in (list, tuple, lambda v: {'cards': v, 'metadata': 'keep'},
                                 lambda v: {'results': tuple(v)}, lambda v: {'items': v},
                                 lambda v: json.dumps(v, default=lambda c: c.to_dict(), ensure_ascii=False),
                                 lambda v: json.dumps({'cards': v, 'metadata': '保留'}, default=lambda c: c.to_dict(), ensure_ascii=False)):
                        provider = SimpleNamespace(hybrid_recall=lambda *a, **kw: wrap(items))
                        with mock.patch.object(engine.kernel, 'get_provider', return_value=provider):
                            self.assertEqual(engine.hybrid_recall('needle'), wrap(items[:1]))
                    self.assertIsNone(engine._filter_hybrid_results(items[1]))
                    self.assertIsNone(json.loads(engine._filter_hybrid_results(json.dumps(items[1], default=lambda c: c.to_dict()))))
                    self.assertEqual(engine._filter_hybrid_results(items[0]), items[0])
                self.assertEqual(engine._filter_hybrid_results({'cards': cards, 'items': cards}), {'cards': cards[:1], 'items': cards[:1]})
                for outer in ({'card': cards[1]}, {'card_id': 'missing'}, {'card': cards[1], 'card_id': 'live'}):
                    self.assertIsNone(engine._filter_hybrid_results({**outer, 'results': []}))
                self.assertEqual(engine._filter_hybrid_results({'card': cards[0], 'items': cards}), {'card': cards[0], 'items': cards[:1]})
                self.assertEqual(engine._filter_hybrid_results([None, 42, {'card_id': []}, {'card_id': ''}, {'card_id': 'LIVE'}, {'card': None, 'card_id': 'live'}]),
                    [{'card': None, 'card_id': 'live'}])
                self.assertEqual(engine._filter_hybrid_results(cards[3], as_of='2010-01-01'), cards[3])
                for text in ('plain', '{bad', 'null', '42', '"text"'):
                    self.assertEqual(engine._filter_hybrid_results(text), text)
                with self.assertRaises(ValueError):
                    engine._filter_hybrid_results(cards, as_of='invalid')
                with ReijiMcpServer(engine=engine, read_only=True) as server:
                    for raw in (cards, {'cards': [c.to_dict() for c in cards]}, json.dumps([c.to_dict() for c in cards]),
                                json.dumps({'items': [{'card': c.to_dict()} for c in cards]})):
                        provider = SimpleNamespace(hybrid_recall=lambda query: raw)
                        with mock.patch.object(engine.kernel, 'get_provider', return_value=provider):
                            data = self.payload(server.handle_rpc_message(request))
                        hits = data.get('cards', data.get('items', data.get('results')))
                        self.assertEqual((len(hits), hits[0].get('card', hits[0])['card_id']), (1, 'live'))
                emit.assert_not_called()
            self.assertFalse(engine.db._closed)
        with ReijiMemoryEngine(home=home, load_plugins=False) as engine, ReijiMcpServer(engine=engine, read_only=True) as server:
            provider = SimpleNamespace(hybrid_recall=lambda query: json.dumps(cards[1].to_dict()))
            with mock.patch.object(engine.kernel, 'get_provider', return_value=provider):
                self.assertIsNone(self.payload(server.handle_rpc_message(request))['results'])
                with engine.db.transaction() as conn:
                    conn.execute("UPDATE memory_cards SET state_json='{' WHERE card_id='revoked'")
                result = server.handle_rpc_message(request)
                self.assertTrue(result['result']['isError'])
                self.assertNotIn('revoked', json.dumps(result))

    def test_async_worker_timeout_eventually_closes_owned_resources(self):
        entered, release = threading.Event(), threading.Event()
        plugin = ReijiShinobuPlugin(home=self.root / 'async', load_plugins=False,
            runner=CallableFlashRunner(lambda **kw: {'operations': []}), async_scribe=True, debounce_sec=0)
        coordinator, engine = plugin.get_coordinator(), plugin.get_engine()
        def digest(**kwargs):
            entered.set()
            if not release.wait(5):
                raise TimeoutError('test did not release scribe')
            engine.append_turn('ep', 'user', 'background finished')
            return SimpleNamespace(turns_digested=0)
        try:
            with mock.patch.object(coordinator.scribe, 'digest_once', side_effect=digest):
                coordinator.async_worker.notify('ep', 1)
                self.assertTrue(entered.wait(2))
                self.assertEqual(plugin._bg_threads, [])
                start = time.monotonic()
                plugin.close(timeout=0.05)
                self.assertLess(time.monotonic() - start, 0.5)
                self.assertFalse(engine.db._closed)
                plugin.close(timeout=0)
                self.assertEqual(len(plugin._bg_threads), 1)
                waiter = plugin._bg_threads[0]
                with self.assertRaises(RuntimeError):
                    plugin.get_engine()
                release.set()
                waiter.join(3)
                self.assertEqual((waiter.is_alive(), engine.db._closed, plugin._coordinator, coordinator.async_worker), (False, True, None, None))
        finally:
            release.set()
            plugin.close(timeout=2)

    def test_cli_propagates_oversized_frame_exit_status(self):
        home = self.root / 'oversized'
        rc, output = self.run_cli(home, f'Content-Length: {MAX_MESSAGE_BYTES + 1}\r\n\r\n')
        self.assertEqual((rc, home.exists()), (1, False))
        self.assertIn('exceeds', output)

    def test_close_cleans_worker_that_exits_after_timeout(self):
        plugin = ReijiShinobuPlugin(db_path=':memory:', load_plugins=False)
        engine, done = plugin.get_engine(), threading.Event()
        self.addCleanup(plugin.close, timeout=0)
        thread = threading.Thread(target=lambda: None)
        thread.start()
        thread.join()
        plugin._coordinator = SimpleNamespace(async_worker=SimpleNamespace(_thread=thread), close=mock.Mock(side_effect=[False, True]))
        close = engine.close
        with mock.patch.object(engine, 'close', side_effect=lambda: (close(), done.set())):
            plugin.close(timeout=0)
            self.assertTrue(done.wait(2))
        self.assertEqual((engine.db._closed, plugin._coordinator), (True, None))

    def test_readonly_database_memory_uri_and_invalid_vault_keys(self):
        missing = self.root / 'missing #汉.db'
        for path in (':memory:', self.root / 'absent' / 'db', missing.as_uri(), missing.as_uri() + '?mode=rwc', missing.as_uri() + '?mode=rw&mode=rwc'):
            with ReijiDatabase(path, read_only=True) as db, db.read_connection() as conn:
                self.assertEqual(conn.execute('SELECT COUNT(*) FROM raw_turns').fetchone()[0], 0)
                with self.assertRaises(sqlite3.OperationalError):
                    conn.execute('INSERT INTO raw_turns DEFAULT VALUES')
            self.assertFalse(missing.exists())
        self.assertFalse((self.root / 'absent').exists())
        path = self.root / 'uri.db'
        with closing(sqlite3.connect(path)) as conn:
            conn.execute('CREATE TABLE legacy(id INTEGER)')
        for target in (path, missing):
            with self.assertRaisesRegex(sqlite3.OperationalError, 'no such vfs'):
                ReijiDatabase(target.as_uri() + '?vfs=missing_vfs&mode=rwc', read_only=True)
        before = self.snapshot(self.root)
        for target in (path.as_uri(), 'file:' + path.relative_to(Path.cwd()).as_posix()):
            for suffix in ('', '?mode=rw', '?mode=rwc', '?mode=ro&mode=rwc', '?%6dode=rwc'):
                with ReijiDatabase(target + suffix, read_only=True) as db, db.read_connection() as conn:
                    self.assertEqual([r[0] for r in conn.execute("SELECT name FROM sqlite_master")], ['legacy'])
                    self.assertEqual(conn.execute('PRAGMA query_only').fetchone()[0], 1)
                self.assertEqual(self.snapshot(self.root), before)
        uri = (self.root / 'named').as_uri() + '?mode=memory&cache=shared'
        with closing(sqlite3.connect(uri, uri=True)) as owner:
            owner.execute('CREATE TABLE shared(id INTEGER)')
            for candidate in (uri, uri + '&mode=rwc'):
                with ReijiDatabase(candidate, read_only=True) as reader, reader.read_connection() as conn:
                    self.assertIsNotNone(conn.execute("SELECT name FROM sqlite_master WHERE name='shared'").fetchone())
        for key in (None, 42, ' ' * 64, 'g' * 64, '00' * 32):
            vault = self.root / '.reiji_vault.json'
            vault.write_text(json.dumps({'signing_key_hex': key}), encoding='utf-8')
            before = vault.read_bytes(), vault.stat().st_mtime_ns
            with ReijiMemoryEngine(home=self.root, db_path=':memory:', read_only=True, load_plugins=False) as engine:
                self.assertEqual(len(engine._signing_key), 32)
                if key == '00' * 32:
                    self.assertEqual(engine._signing_key, bytes(32))
            self.assertEqual((vault.read_bytes(), vault.stat().st_mtime_ns), before)
            self.assertFalse(Path(f'{vault}.lock').exists())

    def test_readers_refresh_quiescent_and_live_wal_without_closing_writer(self):
        for state in ('live', 'closed', 'reopened'):
            with self.subTest(state=state), ExitStack() as stack:
                home = self.root / state
                writer = stack.enter_context(ReijiMemoryEngine(home=home, load_plugins=False))
                card = writer.cards.create_card('proj', 'fact', 'needle', {}, ['needle'], [SourceSpan('ep', 1, 1)], card_id='live', valid_from='2000-01-01')
                if state != 'live':
                    writer.close()
                with mock.patch.object(ReijiKernel, 'load_plugins', autospec=True, side_effect=ReijiKernel.load_plugins) as load:
                    readers = [stack.enter_context(ReijiMemoryEngine(home=home, db_path=path, read_only=True))
                               for path in (None, Path(writer.db.db_path).as_uri() + '?mode=rwc')]
                    self.assertEqual((load.call_count, ['readonly_probe' in r.kernel.cli_commands for r in readers]),
                                     (2, [not readers[0].kernel.plugins_disabled] * 2))
                sides = [Path(f'{writer.db.db_path}{s}') for s in ('-wal', '-shm')]
                for reader in readers:
                    self.assertEqual(reader._filter_hybrid_results(card), card)
                    with reader.db.read_connection() as outer, reader.db.read_connection() as inner, reader.db.transaction() as tx, reader.db.read_connection() as nested:
                        self.assertIs(outer, inner)
                        self.assertIs(tx, nested)
                self.assertEqual(any(p.exists() for p in sides), state == 'live')
                if state != 'live':
                    writer = stack.enter_context(ReijiMemoryEngine(home=home, load_plugins=False))
                writer.cards.revoke_card(card.card_id)
                if state == 'closed':
                    writer.close()
                for reader in readers:
                    self.assertIsNone(reader._filter_hybrid_results(card))
                    self.assertEqual(reader.db._conn.total_changes, 0)
                    reader.close()
                self.assertEqual((writer.db._closed, any(p.exists() for p in sides)), (state == 'closed', state != 'closed'))
