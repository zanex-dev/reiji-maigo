"""Unit tests for the zero-dependency native Stdio MCP server bridge."""

from __future__ import annotations

import ast
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from reiji_maigo.bridges.mcp_stdio import (
    DEFAULT_MCP_VERSION,
    ERR_FORBIDDEN_READ_ONLY,
    ERR_INVALID_PARAMS,
    ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND,
    ERR_PARSE_ERROR,
    ERR_RESOURCE_NOT_FOUND,
    SUPPORTED_MCP_VERSIONS,
    ReijiMcpServer,
)
from reiji_maigo.engine import ReijiMemoryEngine


def _encode_lsp(payload: dict | list | bytes) -> bytes:
    body = (
        payload
        if isinstance(payload, bytes)
        else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    )
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _decode_lsp_stream(raw: bytes) -> list[dict]:
    messages: list[dict] = []
    idx = 0
    total = len(raw)
    while idx < total:
        sep = raw.find(b"\r\n\r\n", idx)
        if sep == -1:
            raise AssertionError(f"Missing LSP header separator in remaining bytes: {raw[idx:]!r}")
        header_block = raw[idx:sep].decode("ascii")
        length = None
        for line in header_block.split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        if length is None:
            raise AssertionError(f"Missing Content-Length in header: {header_block!r}")
        body_start = sep + 4
        body_end = body_start + length
        body = raw[body_start:body_end]
        if len(body) != length:
            raise AssertionError(f"Expected {length} bytes, got {len(body)}")
        messages.append(json.loads(body.decode("utf-8")))
        idx = body_end
    return messages


class TestReijiMcpStdioBridge(unittest.TestCase):
    def test_frame_limits_stop_before_tail_for_binary_and_utf8_text(self) -> None:
        for wire, style in ((b'{"padding":"' + b'x' * 80 + b'"}\n', 'ndjson'),
                            ('{"padding":"' + '\u96f6' * 25 + '"}\n', 'ndjson'),
                            (b'X: ' + b'x' * 80 + b'\r\n\r\n{}', 'lsp'),
                            (b'Content-Length: 2\r\nX: ' + b'x' * 80 + b'\r\n\r\n{}', 'lsp'),
                            (b'Content-Length: 2\r\n' + b'X: a\r\n' * 8 + b'\r\n{}', 'lsp'),
                            (b'Content-Length: 33\r\n\r\n' + b'x' * 33, 'lsp')):
            for framing in (style, 'auto'):
                with self.subTest(wire=wire, framing=framing):
                    stream = io.BytesIO(wire + b'\n{}\n') if isinstance(wire, bytes) else io.StringIO(wire + '\n{}\n')
                    output = io.BytesIO()
                    with ReijiMcpServer(engine=self.engine, max_message_bytes=32) as server:
                        with mock.patch.object(stream, 'readline', wraps=stream.readline) as read, contextlib.redirect_stderr(io.StringIO()):
                            self.assertEqual(server.serve_stdio(stream, output, framing=framing), 1)
                        self.assertTrue(all(call.args and 0 < call.args[0] <= 33 for call in read.call_args_list))
                    self.assertLessEqual(stream.tell(), 33)
                    replies = _decode_lsp_stream(output.getvalue()) if style == 'lsp' else [json.loads(output.getvalue())]
                    self.assertEqual(len(replies), 1)
                    self.assertEqual(replies[0]['error']['code'], ERR_PARSE_ERROR)
                    self.assertIn('exceeds', replies[0]['error']['message'])

    def test_readonly_pulse_and_security_never_write(self) -> None:
        from reiji_maigo.swarm.coordinator import SwarmCoordinator
        with ReijiMemoryEngine(home=self.home / 'readonly', load_plugins=False, disable_plugins=False) as engine:
            with SwarmCoordinator(engine) as coord, ReijiMcpServer(engine=engine, coordinator=coord, read_only=True) as server:
                engine.append_turn('readonly', 'user', 'credential sk-testtoken1234567890abcd')
                expected_security = engine.security_summary()
                with engine.db.transaction() as conn:
                    conn.execute("INSERT INTO swarm_telemetry(role, action, metrics_json, created_at) VALUES ('scribe', 'digest', '{\"prompt_tokens\":1000}', '')")
                with engine.db.read_connection() as conn, mock.patch('reiji_maigo.engine.ensure_security_tables', side_effect=AssertionError('DDL')), mock.patch('reiji_maigo.swarm.coordinator.ensure_swarm_tables', side_effect=AssertionError('DDL')):
                    before = conn.total_changes
                    conn.execute('PRAGMA query_only=ON')
                    try:
                        requests = [('resources/read', {'uri': uri}) for uri in (
                            'reiji://pool/snapshot', 'reiji://swarm/pulse', 'reiji://security/summary')]
                        requests += [('tools/call', {'name': name, 'arguments': args}) for name, args in (
                            ('reiji_swarm_pulse', {'format': ' BoTh '}),
                            ('reiji_security_audit', {'include_entries': True}))]
                        for method, params in requests:
                            response = server.handle_rpc_message({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params})
                            self.assertIn('result', response)
                            self.assertFalse(response['result'].get('isError', False), response)
                            item = response['result'].get('contents', response['result'].get('content'))[0]
                            if 'security' in params.get('uri', params.get('name', '')):
                                self.assertEqual(json.loads(item['text'])['security'], expected_security)
                        self.assertEqual(conn.total_changes, before)
                        self.assertIsNone(conn.execute("SELECT name FROM sqlite_master WHERE name='roi_ledger_entries'").fetchone())
                    finally:
                        conn.execute('PRAGMA query_only=OFF')
                self.assertFalse((engine.home / 'epoch_vault').exists())

    def test_message_limit_requires_positive_integer(self) -> None:
        for invalid in (0, -1, True, None, 1.5, '32'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                ReijiMcpServer(engine=self.engine, max_message_bytes=invalid)

    def test_readonly_pulse_preserves_existing_roi_rows(self) -> None:
        from reiji_maigo.plugins.roi_ledger import RoiLedger
        from reiji_maigo.swarm.coordinator import SwarmCoordinator
        with ReijiMemoryEngine(home=self.home / 'roi', load_plugins=False, disable_plugins=False) as engine:
            RoiLedger(engine.db)
            with SwarmCoordinator(engine) as coord, ReijiMcpServer(engine=engine, coordinator=coord, read_only=True) as server:
                with engine.db.transaction() as conn:
                    conn.execute("INSERT INTO swarm_telemetry(role, action, metrics_json, created_at) VALUES ('scribe', 'digest', '{\"prompt_tokens\":1000}', '')")
                with engine.db.read_connection() as conn:
                    before = conn.total_changes
                    for method, params in [('resources/read', {'uri': 'reiji://swarm/pulse'}), ('tools/call', {'name': 'reiji_swarm_pulse'})]:
                        response = server.handle_rpc_message({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params})
                        self.assertIn('result', response)
                        self.assertFalse(response['result'].get('isError', False))
                    self.assertEqual(conn.total_changes, before)
                    self.assertEqual(conn.execute('SELECT COUNT(*) FROM roi_ledger_entries').fetchone()[0], 0)

    def test_readonly_lazy_pulse_never_initializes_or_writes_tables(self) -> None:
        from reiji_maigo.swarm.guards import ensure_swarm_tables
        for has_swarm, has_reviews in ((False, False), (False, True), (True, False), (True, True)):
            for query_only in (False, True):
                for method, params in (('resources/read', {'uri': 'reiji://swarm/pulse'}),
                                       ('tools/call', {'name': 'reiji_swarm_pulse'})):
                    with self.subTest(swarm=has_swarm, reviews=has_reviews, query_only=query_only, method=method), ReijiMemoryEngine(home=self.home / f'{has_swarm}_{has_reviews}_{query_only}_{method.replace("/", "_")}', load_plugins=False, disable_plugins=False) as engine:
                        model, conn = mock.Mock(spec=(), return_value={'operations': []}), engine.db._conn
                        engine.kernel.register_providers('extractor', 'readonly_probe', model, default=True)
                        engine.append_turn('readonly_probe', 'user', 'An undigested turn before a read-only pulse')
                        with mock.patch.dict('os.environ', {'REIJI_FLASH_BASE_URL': '', 'REIJI_FLASH_API_KEY': ''}), mock.patch.object(engine.vault, '_read_strict', return_value=({}, True)), mock.patch.object(engine.vault, 'save', wraps=engine.vault.save) as save:
                            if has_swarm:
                                ensure_swarm_tables(engine.db)
                                conn.execute("INSERT INTO swarm_telemetry(role, action, metrics_json, created_at) VALUES ('scribe', 'digest', '{}', '')")
                                conn.commit()
                            if not has_reviews:
                                conn.execute('DROP TABLE mutation_reviews')
                            files_before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in engine.home.iterdir() if p.is_file() and not p.name.endswith('-shm')}
                            before, statements = conn.total_changes, []
                            conn.execute(f'PRAGMA query_only={int(query_only)}')
                            conn.set_trace_callback(statements.append)
                            try:
                                with ReijiMcpServer(engine=engine, read_only=True) as server:
                                    self.assertIsNone(server._plugin._coordinator)
                                    response = server.handle_rpc_message({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params})
                                    self.assertEqual(server.coordinator.runner_source, 'kernel_extractor')
                                    self.assertIsNone(server.coordinator.async_worker)
                                model.assert_not_called()
                                save.assert_not_called()
                                self.assertEqual(engine.db.get_watermark('pool_digested'), 0)
                                self.assertIn('result', response)
                                result = response['result']
                                self.assertFalse(result.get('isError', False), response)
                                payload = json.loads(result.get('contents', result.get('content'))[0]['text'])
                                self.assertTrue(payload['ok'])
                                self.assertEqual(payload['summary']['telemetry_total'], int(has_swarm))
                                self.assertEqual(payload['summary']['security']['pending_l1'], 0)
                                self.assertEqual(conn.total_changes, before)
                                self.assertTrue(statements and all(s.lstrip().upper().startswith(('SELECT', 'PRAGMA DATABASE_LIST', '-- SELECT')) for s in statements), statements)
                                self.assertEqual({p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in engine.home.iterdir() if p.is_file() and not p.name.endswith('-shm')}, files_before)
                            finally:
                                conn.set_trace_callback(None)
                                conn.execute('PRAGMA query_only=OFF')

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        self.home = Path(self._tmpdir.name) / "reiji_home"
        self.engine = ReijiMemoryEngine(home=self.home, load_plugins=False)
        self.addCleanup(self.engine.close)
        # Seed raw turns so card archiving, Level-2 evidence, and Level-3 FTS work end-to-end.
        self.engine.append_turn(
            "ep_mcp_01",
            "user",
            "We need sqlite wal tuning and mcp stdio framing with Content-Length support.",
            origin_trust="user_verified",
        )
        self.engine.append_turn(
            "ep_mcp_01",
            "assistant",
            "Agreed: enable WAL mode and dual NDJSON plus LSP Content-Length stdio framing.",
            origin_trust="assistant",
        )

    # ------------------------------------------------------------------
    # Handshake, Version Negotiation, Ping & Notifications
    # ------------------------------------------------------------------

    def test_initialize_version_negotiation_and_notifications(self) -> None:
        server = ReijiMcpServer(engine=self.engine)

        for supported in SUPPORTED_MCP_VERSIONS:
            resp = server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": f"init-{supported}",
                    "method": "initialize",
                    "params": {"protocolVersion": supported},
                }
            )
            assert resp is not None
            self.assertEqual(resp["id"], f"init-{supported}")
            self.assertEqual(resp["result"]["protocolVersion"], supported)
            self.assertIn("tools", resp["result"]["capabilities"])
            self.assertIn("resources", resp["result"]["capabilities"])
            self.assertEqual(resp["result"]["serverInfo"]["name"], "reiji-maigo")

        fallback = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {"protocolVersion": "1999-01-01"},
            }
        )
        assert fallback is not None
        self.assertEqual(fallback["id"], 0)
        self.assertEqual(fallback["result"]["protocolVersion"], DEFAULT_MCP_VERSION)

        # Notification (no id) must return None.
        notif = server.handle_rpc_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        )
        self.assertIsNone(notif)

        ping = server.handle_rpc_message({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        self.assertEqual(ping, {"jsonrpc": "2.0", "id": 99, "result": {}})

    # ------------------------------------------------------------------
    # Stdio Framing (NDJSON, LSP Content-Length, Auto & Stderr Isolation)
    # ------------------------------------------------------------------

    def test_serve_stdio_auto_ndjson_roundtrip(self) -> None:
        server = ReijiMcpServer(engine=self.engine)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        ]
        raw_in = ("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8")
        in_buf = io.BytesIO(raw_in)
        out_buf = io.BytesIO()
        err_buf = io.StringIO()

        with contextlib.redirect_stderr(err_buf):
            rc = server.serve_stdio(in_buf, out_buf, framing="auto")

        self.assertEqual(rc, 0)
        raw_out = out_buf.getvalue()
        self.assertNotIn(b"Content-Length:", raw_out)
        lines = [line for line in raw_out.decode("utf-8").splitlines() if line.strip()]
        # 3 requests + 1 silent notification -> 3 responses
        self.assertEqual(len(lines), 3)
        parsed = [json.loads(line) for line in lines]
        self.assertEqual([m["id"] for m in parsed], [1, 2, 3])
        self.assertEqual(parsed[0]["result"]["protocolVersion"], "2025-03-26")
        self.assertEqual(parsed[1]["result"], {})
        self.assertEqual(len(parsed[2]["result"]["tools"]), 8)

    def test_serve_stdio_auto_lsp_content_length_utf8_roundtrip(self) -> None:
        server = ReijiMcpServer(engine=self.engine)
        create_req = {
            "jsonrpc": "2.0",
            "id": "cn-1",
            "method": "tools/call",
            "params": {
                "name": "reiji_update_pool",
                "arguments": {
                    "action": "create",
                    "title": "零依赖协议验证",
                    "step": "中文多字节 Content-Length 长度校验",
                    "span": {"episode_id": "ep_mcp_01", "turn_start": 1, "turn_end": 2},
                },
            },
        }
        raw_in = (
            _encode_lsp({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
            + _encode_lsp({"jsonrpc": "2.0", "method": "notifications/initialized"})
            + _encode_lsp(create_req)
        )
        in_buf = io.BytesIO(raw_in)
        out_buf = io.BytesIO()

        rc = server.serve_stdio(in_buf, out_buf, framing="auto")
        self.assertEqual(rc, 0)
        messages = _decode_lsp_stream(out_buf.getvalue())
        self.assertEqual(len(messages), 2)
        self.assertEqual(messages[0]["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(messages[1]["id"], "cn-1")
        self.assertFalse(messages[1]["result"]["isError"])
        tool_payload = json.loads(messages[1]["result"]["content"][0]["text"])
        self.assertTrue(tool_payload["ok"])
        self.assertEqual(tool_payload["event"]["title"], "零依赖协议验证")

    def test_serve_stdio_explicit_framing_and_text_streams(self) -> None:
        server = ReijiMcpServer(engine=self.engine)

        # Text stream with explicit ndjson
        text_in = io.StringIO(json.dumps({"jsonrpc": "2.0", "id": "t1", "method": "ping"}) + "\n")
        text_out = io.StringIO()
        self.assertEqual(server.serve_stdio(text_in, text_out, framing="ndjson"), 0)
        self.assertEqual(json.loads(text_out.getvalue().strip())["id"], "t1")

        # Explicit lsp forcing Content-Length reply
        lsp_in = io.BytesIO(_encode_lsp({"jsonrpc": "2.0", "id": "l1", "method": "ping"}))
        lsp_out = io.BytesIO()
        self.assertEqual(server.serve_stdio(lsp_in, lsp_out, framing="lsp"), 0)
        decoded = _decode_lsp_stream(lsp_out.getvalue())
        self.assertEqual(decoded[0]["id"], "l1")

        with self.assertRaises(ValueError):
            server.serve_stdio(io.BytesIO(b""), io.BytesIO(), framing="invalid")

    def test_serve_stdio_parse_errors_isolated_to_stderr(self) -> None:
        server = ReijiMcpServer(engine=self.engine)
        raw_in = (
            b"{not valid json\n"
            + json.dumps({"jsonrpc": "2.0", "id": "ok-after-err", "method": "ping"}).encode("utf-8")
            + b"\n"
        )
        in_buf = io.BytesIO(raw_in)
        out_buf = io.BytesIO()
        err_buf = io.StringIO()

        with contextlib.redirect_stderr(err_buf):
            rc = server.serve_stdio(in_buf, out_buf, framing="auto")

        self.assertEqual(rc, 0)
        self.assertIn("[reiji-mcp]", err_buf.getvalue())
        lines = [ln for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        err_resp = json.loads(lines[0])
        self.assertIsNone(err_resp["id"])
        self.assertEqual(err_resp["error"]["code"], ERR_PARSE_ERROR)
        ok_resp = json.loads(lines[1])
        self.assertEqual(ok_resp["id"], "ok-after-err")
        self.assertEqual(ok_resp["result"], {})

    def test_serve_stdio_malformed_lsp_headers_return_parse_error(self) -> None:
        server = ReijiMcpServer(engine=self.engine)
        raw_in = b"Content-Length: notanint\r\n\r\n"
        in_buf = io.BytesIO(raw_in)
        out_buf = io.BytesIO()
        err_buf = io.StringIO()

        with contextlib.redirect_stderr(err_buf):
            rc = server.serve_stdio(in_buf, out_buf, framing="lsp")

        self.assertEqual(rc, 0)
        decoded = _decode_lsp_stream(out_buf.getvalue())
        self.assertEqual(len(decoded), 1)
        self.assertEqual(decoded[0]["error"]["code"], ERR_PARSE_ERROR)
        self.assertIn("Invalid Content-Length", err_buf.getvalue())

    # ------------------------------------------------------------------
    # Tools List, Tool Calls & Hybrid Recall (Fallback + Reranker Plugin)
    # ------------------------------------------------------------------

    def test_tools_list_schema_and_end_to_end_memory_tools(self) -> None:
        server = ReijiMcpServer(engine=self.engine)
        listed = server.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed is not None
        tools = listed["result"]["tools"]
        names = [t["name"] for t in tools]
        expected_names = {
            "reiji_pool_snapshot",
            "reiji_update_pool",
            "reiji_recall_cards",
            "reiji_read_evidence",
            "reiji_scout_deep",
            "reiji_swarm_pulse",
            "reiji_security_audit",
            "reiji_hybrid_recall",
        }
        self.assertEqual(set(names), expected_names)
        for tool in tools:
            self.assertIn("inputSchema", tool)
            self.assertNotIn("parameters", tool)
            self.assertEqual(tool["inputSchema"]["type"], "object")
            self.assertIn("annotations", tool)
            self.assertIsInstance(tool["annotations"].get("readOnlyHint"), bool)
            for prop_name, prop_schema in tool["inputSchema"]["properties"].items():
                self.assertTrue(
                    prop_schema.get("description"),
                    msg=f"Missing parameter description on {tool['name']}.{prop_name}",
                )

        # 1. Create event via reiji_update_pool
        create_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "create",
                        "title": "MCP Stdio Bridge",
                        "step": "Implement native stdio transport",
                        "span": {"episode_id": "ep_mcp_01", "turn_start": 1, "turn_end": 2},
                    },
                },
            }
        )
        assert create_resp is not None
        self.assertFalse(create_resp["result"]["isError"])
        event_id = json.loads(create_resp["result"]["content"][0]["text"])["event"]["event_id"]

        # 2. Verify snapshot includes created event
        snap_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "reiji_pool_snapshot", "arguments": {}},
            }
        )
        assert snap_resp is not None
        self.assertFalse(snap_resp["result"]["isError"])
        snap_data = json.loads(snap_resp["result"]["content"][0]["text"])
        self.assertIn("MCP Stdio Bridge", snap_data["snapshot"])

        # 3. Archive event to long-term card
        arch_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "archive",
                        "event_id": event_id,
                        "domain": "proj",
                        "tags": ["sqlite", "mcp", "stdio"],
                        "state": {"framing": "dual"},
                    },
                },
            }
        )
        assert arch_resp is not None
        self.assertFalse(arch_resp["result"]["isError"])
        card_id = json.loads(arch_resp["result"]["content"][0]["text"])["card"]["card_id"]

        # 4. Recall cards & read Level-2 evidence
        recall_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "reiji_recall_cards",
                    "arguments": {"domain": "proj", "query_tags": ["mcp"]},
                },
            }
        )
        assert recall_resp is not None
        recall_data = json.loads(recall_resp["result"]["content"][0]["text"])
        self.assertEqual(len(recall_data["cards"]), 1)
        self.assertEqual(recall_data["cards"][0]["card_id"], card_id)

        ev_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "reiji_read_evidence",
                    "arguments": {"card_id": card_id, "pad": 0},
                },
            }
        )
        assert ev_resp is not None
        ev_data = json.loads(ev_resp["result"]["content"][0]["text"])
        self.assertGreaterEqual(len(ev_data["turns"]), 2)

        # 5. Hybrid recall fallback (no reranker plugin -> recall_cards + deep_slice)
        hybrid_fb = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "reiji_hybrid_recall",
                    "arguments": {
                        "query": "sqlite wal",
                        "domain": "proj",
                        "query_tags": ["sqlite"],
                        "top_k": 3,
                    },
                },
            }
        )
        assert hybrid_fb is not None
        self.assertFalse(hybrid_fb["result"]["isError"])
        fb_data = json.loads(hybrid_fb["result"]["content"][0]["text"])
        self.assertEqual(fb_data["mode"], "fallback_lexical")
        self.assertEqual(len(fb_data["cards"]), 1)
        self.assertGreaterEqual(len(fb_data["deep_hits"]), 1)

        # 6. Hybrid recall delegating to reranker plugin provider
        class _DummyReranker:
            def __init__(self) -> None:
                self.calls: list[dict] = []

            def hybrid_recall(self, *, query: str, domain: str | None = None, top_k: int = 5) -> dict:
                self.calls.append({"query": query, "domain": domain, "top_k": top_k})
                return {"items": [{"card_id": card_id, "score": 0.99}]}

        dummy = _DummyReranker()
        with mock.patch.object(
            self.engine.kernel,
            "get_provider",
            side_effect=lambda role: dummy if role == "reranker" else None,
        ):
            hybrid_plugin = server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_hybrid_recall",
                        "arguments": {"query": "mcp framing", "domain": "proj", "top_k": 2},
                    },
                }
            )
        assert hybrid_plugin is not None
        self.assertFalse(hybrid_plugin["result"]["isError"])
        plugin_data = json.loads(hybrid_plugin["result"]["content"][0]["text"])
        self.assertEqual(plugin_data["mode"], "reranker_plugin")
        self.assertEqual(plugin_data["items"][0]["card_id"], card_id)
        self.assertEqual(dummy.calls, [{"query": "mcp framing", "domain": "proj", "top_k": 2}])

        # 7. Swarm pulse & security audit tools
        pulse_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "reiji_swarm_pulse", "arguments": {"format": "both"}},
            }
        )
        assert pulse_resp is not None
        self.assertFalse(pulse_resp["result"]["isError"])
        pulse_data = json.loads(pulse_resp["result"]["content"][0]["text"])
        self.assertIn("summary", pulse_data)
        self.assertIn("banner", pulse_data)

        sec_resp = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "reiji_security_audit", "arguments": {"include_entries": True}},
            }
        )
        assert sec_resp is not None
        self.assertFalse(sec_resp["result"]["isError"])
        sec_data = json.loads(sec_resp["result"]["content"][0]["text"])
        self.assertTrue(sec_data["ok"])
        self.assertTrue(sec_data["audit_chain"]["ok"])
        self.assertTrue(sec_data["card_seals"]["ok"])

    # ------------------------------------------------------------------
    # Read-Only Gate
    # ------------------------------------------------------------------

    def test_read_only_hides_and_blocks_reiji_update_pool(self) -> None:
        server = ReijiMcpServer(engine=self.engine, read_only=True)
        self.assertTrue(server.read_only)

        listed = server.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        assert listed is not None
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertNotIn("reiji_update_pool", names)
        self.assertNotIn("reiji_scout_deep", names)
        self.assertIn("reiji_pool_snapshot", names)
        self.assertIn("reiji_hybrid_recall", names)
        self.assertEqual(len(names), 6)

        blocked = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "create",
                        "title": "Should Fail",
                        "step": "Blocked",
                        "span": {"episode_id": "ep_mcp_01", "turn_start": 1, "turn_end": 1},
                    },
                },
            }
        )
        assert blocked is not None
        self.assertIn("error", blocked)
        self.assertEqual(blocked["error"]["code"], ERR_FORBIDDEN_READ_ONLY)
        self.assertEqual(self.engine.status()["counts"]["pool_total"], 0)

        # Read-only tools still work cleanly.
        snap = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "reiji_pool_snapshot", "arguments": {}},
            }
        )
        assert snap is not None
        self.assertFalse(snap["result"]["isError"])

    def test_hybrid_recall_reranker_plugin_merges_deep_hits_and_records_roi(self) -> None:
        from reiji_maigo.pool.active_pool import estimate_tokens

        server = ReijiMcpServer(engine=self.engine)
        created = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "create",
                        "title": "SQLite 中文记忆卡片",
                        "step": "已启用 WAL 模式",
                        "span": {"episode_id": "ep_mcp_01", "turn_start": 1, "turn_end": 1},
                    },
                },
            }
        )
        assert created is not None
        event_id = json.loads(created["result"]["content"][0]["text"])["event"]["event_id"]

        state_obj = {"决策": "启用WAL模式"}
        archived = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "archive",
                        "event_id": event_id,
                        "domain": "proj",
                        "tags": ["sqlite", "wal"],
                        "state": state_obj,
                    },
                },
            }
        )
        assert archived is not None
        card_id = json.loads(archived["result"]["content"][0]["text"])["card"]["card_id"]

        zh_evidence = "我们决定在生产环境全面启用异步写入与持久化检查点机制，同时保留完整的对话证据溯源链路以确保可审计性。" * 4
        actual_card = self.engine.cards.get_card(card_id)
        assert actual_card is not None
        state_text = json.dumps(actual_card.state, ensure_ascii=False)
        expected_saved = estimate_tokens(zh_evidence) - estimate_tokens(state_text)
        naive_div4_saved = (len(zh_evidence) // 4) - (len(state_text) // 4)
        self.assertGreater(expected_saved, naive_div4_saved)

        class _PluginReranker:
            def hybrid_recall(self, *, query: str, domain: str | None = None, top_k: int = 5) -> dict:
                return {"items": [{"card_id": card_id, "score": 0.98}]}

        roi_events: list[dict] = []
        orig_emit = self.engine.kernel.hooks.emit

        def _capture_emit(event_name: str, payload: dict) -> list:
            if event_name == "roi.window_saved":
                roi_events.append(dict(payload))
            return orig_emit(event_name, payload)

        with (
            mock.patch.object(
                self.engine.kernel,
                "get_provider",
                side_effect=lambda role: _PluginReranker() if role == "reranker" else None,
            ),
            mock.patch.object(
                self.engine.cards,
                "read_evidence_level2",
                return_value=[{"turns": [{"content": zh_evidence}]}],
            ),
            mock.patch.object(self.engine.kernel.hooks, "emit", side_effect=_capture_emit),
        ):
            resp = server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_hybrid_recall",
                        "arguments": {
                            "query": "sqlite wal",
                            "domain": "proj",
                            "top_k": 3,
                            "include_deep_slice": True,
                        },
                    },
                }
            )
            assert resp is not None
            self.assertFalse(resp["result"]["isError"])
            data = json.loads(resp["result"]["content"][0]["text"])
            self.assertEqual(data["mode"], "reranker_plugin")
            self.assertEqual(data["items"][0]["card_id"], card_id)
            self.assertGreaterEqual(len(data["deep_hits"]), 1)
            self.assertIsNotNone(data["deep_hits"][0]["backfill_id"])

            # Verify include_deep_slice=False suppresses deep_hits merge
            resp_no_deep = server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_hybrid_recall",
                        "arguments": {
                            "query": "sqlite wal",
                            "domain": "proj",
                            "top_k": 3,
                            "include_deep_slice": False,
                        },
                    },
                }
            )
            assert resp_no_deep is not None
            data_no_deep = json.loads(resp_no_deep["result"]["content"][0]["text"])
            self.assertNotIn("deep_hits", data_no_deep)

        self.assertEqual(len(roi_events), 1)
        self.assertEqual(roi_events[0]["episode_id"], "recall:hybrid_recall")
        self.assertEqual(roi_events[0]["saved_tokens"], expected_saved)
        self.assertGreater(roi_events[0]["saved_tokens"], naive_div4_saved)

    def test_read_only_queries_have_zero_sqlite_write_side_effects(self) -> None:
        # Prepare one archived card using a writable server, then clear credited cache & backfills
        rw_server = ReijiMcpServer(engine=self.engine, read_only=False)
        created = rw_server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "create",
                        "title": "ReadOnly Test Card",
                        "step": "WAL enabled",
                        "span": {"episode_id": "ep_mcp_01", "turn_start": 1, "turn_end": 1},
                    },
                },
            }
        )
        assert created is not None
        event_id = json.loads(created["result"]["content"][0]["text"])["event"]["event_id"]
        archived = rw_server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {
                        "action": "archive",
                        "event_id": event_id,
                        "domain": "proj",
                        "tags": ["sqlite"],
                        "state": {"wal": True},
                    },
                },
            }
        )
        assert archived is not None
        card_id = json.loads(archived["result"]["content"][0]["text"])["card"]["card_id"]
        self.engine._credited_card_ids.clear()
        self.assertEqual(self.engine.cards.list_pending_backfills(status=None), [])

        ro_server = ReijiMcpServer(engine=self.engine, read_only=True)
        roi_events: list[dict] = []
        orig_emit = self.engine.kernel.hooks.emit

        def _capture_emit(event_name: str, payload: dict) -> list:
            if event_name == "roi.window_saved":
                roi_events.append(dict(payload))
            return orig_emit(event_name, payload)

        class _PluginReranker:
            def hybrid_recall(self, *, query: str, domain: str | None = None, top_k: int = 5) -> dict:
                return {"items": [{"card_id": card_id, "score": 0.95}]}

        with mock.patch.object(self.engine.kernel.hooks, "emit", side_effect=_capture_emit):
            # 1. reiji_recall_cards hitting MemoryCard
            rc_card = ro_server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_recall_cards",
                        "arguments": {"domain": "proj", "query_tags": ["sqlite"]},
                    },
                }
            )
            assert rc_card is not None
            self.assertFalse(rc_card["result"]["isError"])
            rc_card_data = json.loads(rc_card["result"]["content"][0]["text"])
            self.assertEqual(len(rc_card_data["cards"]), 1)

            # 2. reiji_recall_cards falling back to Level-3 FTS5 deep_slice
            rc_l3 = ro_server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_recall_cards",
                        "arguments": {
                            "domain": "proj",
                            "query_tags": ["nonexistent_tag_xyz"],
                            "query": "sqlite wal",
                            "fallback_level3": True,
                        },
                    },
                }
            )
            assert rc_l3 is not None
            self.assertFalse(rc_l3["result"]["isError"])
            rc_l3_data = json.loads(rc_l3["result"]["content"][0]["text"])
            self.assertGreaterEqual(len(rc_l3_data["deep_hits"]), 1)
            self.assertIsNone(rc_l3_data["deep_hits"][0]["backfill_id"])

            # 3. reiji_hybrid_recall fallback mode
            hr_fb = ro_server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": 12,
                    "method": "tools/call",
                    "params": {
                        "name": "reiji_hybrid_recall",
                        "arguments": {
                            "query": "sqlite wal",
                            "domain": "proj",
                            "query_tags": ["sqlite"],
                            "include_deep_slice": True,
                        },
                    },
                }
            )
            assert hr_fb is not None
            self.assertFalse(hr_fb["result"]["isError"])
            hr_fb_data = json.loads(hr_fb["result"]["content"][0]["text"])
            self.assertEqual(len(hr_fb_data["cards"]), 1)
            self.assertGreaterEqual(len(hr_fb_data["deep_hits"]), 1)
            self.assertIsNone(hr_fb_data["deep_hits"][0]["backfill_id"])

            # 4. reiji_hybrid_recall reranker plugin mode
            with mock.patch.object(
                self.engine.kernel,
                "get_provider",
                side_effect=lambda role: _PluginReranker() if role == "reranker" else None,
            ):
                hr_plug = ro_server.handle_rpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 13,
                        "method": "tools/call",
                        "params": {
                            "name": "reiji_hybrid_recall",
                            "arguments": {
                                "query": "sqlite wal",
                                "domain": "proj",
                                "include_deep_slice": True,
                            },
                        },
                    }
                )
            assert hr_plug is not None
            self.assertFalse(hr_plug["result"]["isError"])
            hr_plug_data = json.loads(hr_plug["result"]["content"][0]["text"])
            self.assertGreaterEqual(len(hr_plug_data["deep_hits"]), 1)
            self.assertIsNone(hr_plug_data["deep_hits"][0]["backfill_id"])

        self.assertEqual(roi_events, [])
        self.assertEqual(len(self.engine._credited_card_ids), 0)
        self.assertEqual(self.engine.cards.list_pending_backfills(status=None), [])

    # ------------------------------------------------------------------
    # Read-Only Resources
    # ------------------------------------------------------------------

    def test_resources_list_and_read(self) -> None:
        server = ReijiMcpServer(engine=self.engine, read_only=True)
        listed = server.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        assert listed is not None
        uris = {r["uri"] for r in listed["result"]["resources"]}
        self.assertEqual(
            uris,
            {
                "reiji://pool/snapshot",
                "reiji://swarm/pulse",
                "reiji://security/summary",
            },
        )

        for req_id, uri, expected_mime in (
            (2, "reiji://pool/snapshot", "text/plain"),
            (3, "reiji://swarm/pulse", "application/json"),
            (4, "reiji://security/summary", "application/json"),
        ):
            resp = server.handle_rpc_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "resources/read",
                    "params": {"uri": uri},
                }
            )
            assert resp is not None
            contents = resp["result"]["contents"]
            self.assertEqual(len(contents), 1)
            self.assertEqual(contents[0]["uri"], uri)
            self.assertEqual(contents[0]["mimeType"], expected_mime)
            self.assertIsInstance(contents[0]["text"], str)
            if expected_mime == "application/json":
                parsed = json.loads(contents[0]["text"])
                self.assertTrue(parsed["ok"])

        missing = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "resources/read",
                "params": {"uri": "reiji://does/not/exist"},
            }
        )
        assert missing is not None
        self.assertEqual(missing["error"]["code"], ERR_RESOURCE_NOT_FOUND)

    # ------------------------------------------------------------------
    # Error Codes & Tool Execution Error Handling
    # ------------------------------------------------------------------

    def test_jsonrpc_error_codes_and_tool_execution_is_error(self) -> None:
        server = ReijiMcpServer(engine=self.engine)

        # Invalid Request: wrong jsonrpc version
        bad_ver = server.handle_rpc_message({"jsonrpc": "1.0", "id": 1, "method": "ping"})
        assert bad_ver is not None
        self.assertEqual(bad_ver["error"]["code"], ERR_INVALID_REQUEST)

        # Invalid Request: bool id
        bad_id = server.handle_rpc_message({"jsonrpc": "2.0", "id": True, "method": "ping"})
        assert bad_id is not None
        self.assertEqual(bad_id["error"]["code"], ERR_INVALID_REQUEST)

        # Method not found
        unknown_method = server.handle_rpc_message({"jsonrpc": "2.0", "id": 2, "method": "no/such_method"})
        assert unknown_method is not None
        self.assertEqual(unknown_method["error"]["code"], ERR_METHOD_NOT_FOUND)

        # Invalid params: non-object params
        bad_params = server.handle_rpc_message({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": []})
        assert bad_params is not None
        self.assertEqual(bad_params["error"]["code"], ERR_INVALID_PARAMS)

        # Invalid params: unknown tool
        unknown_tool = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "reiji_nonexistent", "arguments": {}},
            }
        )
        assert unknown_tool is not None
        self.assertEqual(unknown_tool["error"]["code"], ERR_INVALID_PARAMS)

        # Invalid params: arguments is not object
        bad_args = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "reiji_pool_snapshot", "arguments": "not-an-object"},
            }
        )
        assert bad_args is not None
        self.assertEqual(bad_args["error"]["code"], ERR_INVALID_PARAMS)

        # Invalid params: resources/read missing uri
        missing_uri = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "resources/read",
                "params": {},
            }
        )
        assert missing_uri is not None
        self.assertEqual(missing_uri["error"]["code"], ERR_INVALID_PARAMS)

        # Tool runtime exception -> result with isError=True
        tool_err = server.handle_rpc_message(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "reiji_update_pool",
                    "arguments": {"action": "unsupported_action"},
                },
            }
        )
        assert tool_err is not None
        self.assertIn("result", tool_err)
        self.assertTrue(tool_err["result"]["isError"])
        err_payload = json.loads(tool_err["result"]["content"][0]["text"])
        self.assertFalse(err_payload["ok"])
        self.assertIn("Unsupported action", err_payload["error"])

    # ------------------------------------------------------------------
    # White-Hat Zero-Dependency Hygiene Check
    # ------------------------------------------------------------------

    def test_mcp_stdio_module_is_zero_dependency_and_clean(self) -> None:
        source_path = (
            Path(__file__).resolve().parent.parent / "reiji_maigo" / "bridges" / "mcp_stdio.py"
        )
        text = source_path.read_text(encoding="utf-8")

        # Verify no forbidden literals or machine paths
        forbidden_tokens = (
            "App" + "Data",
            "C:\\" + "Users\\",
            "/" + "Users/",
            "acerola" + "_orion",
            "orion" + "_private",
            "shinobu" + "_private",
        )
        for forbidden in forbidden_tokens:
            self.assertNotIn(forbidden, text)

        # Verify all imports are standard library or reiji_maigo
        tree = ast.parse(text)
        import sys as _sys

        stdlib_names = set(getattr(_sys, "stdlib_module_names", ()))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertTrue(
                        top == "reiji_maigo" or top in stdlib_names,
                        f"Unexpected non-stdlib import: {alias.name}",
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertTrue(
                    top == "reiji_maigo" or top in stdlib_names,
                    f"Unexpected non-stdlib import: {node.module}",
                )


if __name__ == "__main__":
    unittest.main()
