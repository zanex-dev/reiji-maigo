"""Zero-dependency duck-typed plugin bridge for ShinobuKernel.

Never imports ``shinobu_core`` at module top level so ``reiji_maigo`` stays
100% standalone when ``shinobu_core`` is not installed.
"""

from __future__ import annotations

from collections.abc import Mapping
import copy
from dataclasses import dataclass, fields as dataclass_fields, is_dataclass
import json
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable

from reiji_maigo.core.contracts import LOCKED_DOMAINS, SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.security import ORIGIN_TRUST_LEVELS
from reiji_maigo.swarm.coordinator import SwarmCoordinator
from reiji_maigo.swarm.runner import SwarmModelRunner, SwarmRunnerError

_ROLE_ORIGIN_TRUST: dict[str, str] = {
    "user": "user_verified",
    "human": "user_verified",
    "assistant": "assistant",
    "system": "assistant",
    "tool": "untrusted_external",
    "function": "untrusted_external",
    "external": "untrusted_external",
}


def _resolve_origin_trust(role: str, explicit: Any = None) -> str:
    """Map host speaker role (or explicit override) to a locked origin_trust tier."""
    if isinstance(explicit, str) and explicit.strip():
        candidate = explicit.strip().lower()
        if candidate in ORIGIN_TRUST_LEVELS:
            return candidate
    return _ROLE_ORIGIN_TRUST.get(str(role or "").strip().lower(), "assistant")


@dataclass(slots=True)
class _DuckToolSpec:
    """Fallback ToolSpec-compatible carrier used when shinobu_core is absent."""

    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., str]

    def to_schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": dict(self.parameters),
        }


def _resolve_tool_spec_cls() -> type[Any]:
    """Lazily import shinobu_core.protocol.engine.ToolSpec if available."""
    try:
        from shinobu_core.protocol.engine import ToolSpec  # type: ignore[import-not-found]
    except ImportError:
        return _DuckToolSpec
    return ToolSpec


def _coerce_span(raw: Any) -> SourceSpan:
    if isinstance(raw, SourceSpan):
        return raw
    if isinstance(raw, dict):
        return SourceSpan.from_dict(raw)
    raise TypeError("span must be a SourceSpan or mapping with episode_id/turn_start/turn_end")


class ReijiShinobuPlugin:
    """Duck-typed ShinobuPlugin exposing Reiji-Maigo tools, CLI, and hooks."""

    name: str = "reiji_maigo"
    superseded_builtin_tools: tuple[str, ...] = ("recall_memory", "note_memory")

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
        engine: ReijiMemoryEngine | None = None,
        runner: SwarmModelRunner | None = None,
        coordinator: SwarmCoordinator | None = None,
        async_scribe: bool | None = None,
        debounce_sec: float = 2.0,
        load_plugins: bool = True,
        prefer_global_home: bool = False,
        read_only: bool = False,
    ) -> None:
        self._read_only: bool = bool(read_only)
        self._home: Path | str | None = home
        self._db_path: Path | str | None = db_path
        self._engine: ReijiMemoryEngine | None = (
            engine if engine is not None else (coordinator.engine if coordinator is not None else None)
        )
        self._owns_engine: bool = engine is None and coordinator is None
        self._runner: SwarmModelRunner | None = runner
        self._coordinator: SwarmCoordinator | None = coordinator
        self._owns_coordinator: bool = coordinator is None
        self._async_scribe: bool = (
            (runner is None and coordinator is None)
            if async_scribe is None
            else bool(async_scribe)
        )
        self._debounce_sec: float = float(debounce_sec)
        self._load_plugins: bool = bool(load_plugins)
        self._prefer_global_home: bool = bool(prefer_global_home)
        self._lifecycle_lock = threading.RLock()
        self._bg_lock = threading.Lock()
        self._bg_threads: list[threading.Thread] = []
        self._closed: bool = False

    def get_engine(self, kernel: Any = None, *, read_only: bool | None = None) -> ReijiMemoryEngine:
        """Lazily initialize or return the bound ReijiMemoryEngine."""
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("ReijiShinobuPlugin is closed")
            if self._engine is None:
                resolved_home = self._home
                env_home = os.environ.get("REIJI_MAIGO_HOME", "").strip()
                if resolved_home is None and not env_home:
                    if self._prefer_global_home:
                        resolved_home = Path.home() / ".reiji_maigo"
                    elif kernel is not None:
                        kernel_home = getattr(kernel, "home", None)
                        if kernel_home is not None:
                            isolated = (
                                os.environ.get("SHINOBU_ISOLATED_PLUGIN_HOMES", "")
                                .strip()
                                .lower()
                                in {"1", "true", "yes", "on"}
                            )
                            try:
                                is_prod_shinobu = (
                                    Path(kernel_home).expanduser().resolve()
                                    == (Path.home() / ".shinobu").resolve()
                                )
                            except OSError:
                                is_prod_shinobu = False
                            if is_prod_shinobu and not isolated:
                                resolved_home = None
                            else:
                                resolved_home = Path(kernel_home) / "reiji_maigo"
                self._engine = ReijiMemoryEngine(
                    home=resolved_home,
                    db_path=self._db_path,
                    load_plugins=self._load_plugins,
                    read_only=self._read_only if read_only is None else bool(read_only),
                )
                self._owns_engine = True
            return self._engine

    def get_coordinator(self, kernel: Any = None, *, read_only: bool | None = None) -> SwarmCoordinator:
        """Lazily initialize or return the bound SwarmCoordinator."""
        with self._lifecycle_lock:
            if self._closed:
                raise RuntimeError("ReijiShinobuPlugin is closed")
            if self._coordinator is None:
                effective_ro = self._read_only if read_only is None else bool(read_only)
                engine = self.get_engine(kernel, read_only=effective_ro)
                self._coordinator = SwarmCoordinator(
                    engine,
                    runner=self._runner,
                    async_scribe=self._async_scribe,
                    debounce_sec=self._debounce_sec,
                    read_only=effective_ro,
                )
                self._owns_coordinator = True
            return self._coordinator

    def _spawn_archive_curate(
        self,
        coordinator: SwarmCoordinator,
        *,
        now_iso: str | None = None,
    ) -> dict[str, Any] | None:
        if not coordinator.is_configured:
            return None

        def _run_archive_curate() -> None:
            try:
                coordinator.auto_curate(force=True, now_iso=now_iso)
            except Exception:
                logging.getLogger(__name__).exception("Background archive curation failed")
            finally:
                with self._bg_lock:
                    self._bg_threads = [t for t in self._bg_threads if t is not threading.current_thread() and t.is_alive()]
                    cleanup = self._closed and not self._bg_threads
                if cleanup:
                    self.close(timeout=0)

        with self._bg_lock:
            if self._closed:
                return None
            self._bg_threads = [t for t in self._bg_threads if t.is_alive()]
            worker = threading.Thread(
                target=_run_archive_curate,
                name="reiji-episode-archive-curate",
                daemon=True,
            )
            self._bg_threads.append(worker)
            worker.start()

        return {"scheduled": True, "mode": "background"}

    def close(self, *, timeout: float = 20.0) -> None:
        """Close managed coordinator and engine if owned by this plugin."""
        budget = max(0.0, float(timeout))
        deadline = (time.monotonic() + budget) if budget > 0.0 else None
        with self._lifecycle_lock, self._bg_lock:
            self._closed = True
            pending_threads = list(self._bg_threads)
            coordinator = self._coordinator if self._owns_coordinator else None
            engine = self._engine
            idle = not any(t.is_alive() for t in pending_threads) and getattr(coordinator, "async_worker", None) is None
            if idle:  # Locals retain cleanup ownership.
                if self._owns_coordinator:
                    self._coordinator = None
                if self._owns_engine:
                    self._engine = None
        current = threading.current_thread()
        for thread in pending_threads:
            if thread is not current and thread.is_alive():
                thread.join(timeout=0.0 if deadline is None else max(0.0, deadline - time.monotonic()))
        exited = idle
        try:
            remaining = budget if idle else (0.0 if deadline is None else max(0.0, deadline - time.monotonic()))
            exited = coordinator is None or coordinator.close(timeout=remaining) is not False
        finally:
            with self._lifecycle_lock, self._bg_lock:
                if idle and not exited:
                    self._coordinator, self._engine = coordinator, engine
                if exited and not any(t.is_alive() for t in self._bg_threads):
                    if not idle:
                        engine = self._engine if self._owns_engine else None
                    if self._owns_engine:
                        self._engine = None
                    if self._owns_coordinator:
                        self._coordinator = None
                    self._bg_threads.clear()
                else:
                    engine = None
                    worker_thread = getattr(getattr(coordinator, "async_worker", None), "_thread", None)
                    if (not exited and not any(t.is_alive() for t in self._bg_threads)
                            and isinstance(worker_thread, threading.Thread)):
                        def wait_for_scribe() -> None:
                            worker_thread.join()
                            current = threading.current_thread()
                            with self._bg_lock:
                                self._bg_threads = [t for t in self._bg_threads if t is not current]
                                cleanup = self._closed and not self._bg_threads
                            if cleanup:
                                self.close(timeout=0)
                        waiter = threading.Thread(target=wait_for_scribe, name="reiji-async-scribe-waiter", daemon=True)
                        self._bg_threads = [waiter]
                        waiter.start()
            if engine is not None and self._owns_engine:
                engine.close()

    def __del__(self) -> None:
        try:
            if (
                getattr(self, "_closed", True)
                and not getattr(self, "_bg_threads", None)
                and getattr(self, "_coordinator", None) is None
                and getattr(self, "_engine", None) is None
            ):
                return
            self.close(timeout=0)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Tool builders
    # ------------------------------------------------------------------

    def build_tools(self, kernel: Any = None, *, read_only: bool = False) -> list[Any]:
        """Construct the four tail-end memory tools as ToolSpec-compatible objects."""
        spec_cls = _resolve_tool_spec_cls()
        read_only = self._read_only or read_only
        engine = self.get_engine(kernel, read_only=read_only)

        def handle_pool_snapshot(
            *,
            include_undigested: bool = True,
            now_iso: str | None = None,
        ) -> str:
            snapshot = engine.pool_snapshot(
                now_iso=now_iso,
                include_undigested=bool(include_undigested),
            )
            return json.dumps({"ok": True, "snapshot": snapshot}, ensure_ascii=False)

        def handle_update_pool(
            *,
            action: str,
            event_id: str | None = None,
            title: str | None = None,
            step: str | None = None,
            span: dict[str, Any] | SourceSpan | None = None,
            scope: str = "quest",
            status: str | None = None,
            checkpoint_summary: str | None = None,
            keep_last: int = 2,
            domain: str | None = None,
            tags: list[str] | None = None,
            state: dict[str, Any] | None = None,
            card_id: str | None = None,
            now_iso: str | None = None,
        ) -> str:
            act = str(action).strip().lower()
            if act == "create":
                if not title or not step or span is None:
                    raise ValueError("action='create' requires title, step, and span")
                ev = engine.pool.create_event(
                    title,
                    step,
                    _coerce_span(span),
                    scope=scope,
                    now_iso=now_iso,
                )
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            if act == "append":
                if not event_id or not step or span is None:
                    raise ValueError("action='append' requires event_id, step, and span")
                ev = engine.pool.append_step(
                    event_id,
                    step,
                    _coerce_span(span),
                    status=status,
                    now_iso=now_iso,
                )
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            if act == "touch":
                if not event_id:
                    raise ValueError("action='touch' requires event_id")
                ev = engine.pool.touch_event(event_id, now_iso=now_iso)
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            if act == "status":
                if not event_id or not status:
                    raise ValueError("action='status' requires event_id and status")
                ev = engine.pool.update_status(event_id, status, now_iso=now_iso)
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            if act == "compact":
                if not event_id or not checkpoint_summary:
                    raise ValueError("action='compact' requires event_id and checkpoint_summary")
                ev = engine.pool.compact_chain(
                    event_id,
                    checkpoint_summary,
                    keep_last=int(keep_last),
                )
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            if act in ("archive", "hibernate"):
                if not event_id or not domain:
                    raise ValueError(f"action={act!r} requires event_id and domain")
                card = engine.archive_pool_event(
                    event_id,
                    domain=domain,
                    tags=tags or [],
                    state=dict(state or {}),
                    hibernate=(act == "hibernate"),
                    now_iso=now_iso,
                )
                return json.dumps({"ok": True, "action": act, "card": card.to_dict()}, ensure_ascii=False)

            if act == "wake":
                if not card_id or not step or span is None:
                    raise ValueError("action='wake' requires card_id, step, and span")
                ev = engine.wake_hibernated_card(
                    card_id,
                    step,
                    _coerce_span(span),
                    scope=scope if scope else None,
                    now_iso=now_iso,
                )
                return json.dumps({"ok": True, "action": act, "event": ev.to_dict()}, ensure_ascii=False)

            raise ValueError(
                f"Unsupported action {action!r}; expected create/append/touch/status/compact/archive/hibernate/wake"
            )

        def handle_recall_cards(
            *,
            query_tags: list[str] | None = None,
            domain: str | None = None,
            query: str | None = None,
            min_tag_hits: int = 1,
            top_k: int = 3,
            fallback_level3: bool = True,
            pad: int = 3,
        ) -> str:
            cards = (
                engine.recall_cards(
                    domain,
                    query_tags or [],
                    min_tag_hits=int(min_tag_hits),
                    top_k=int(top_k),
                    record_saving=not read_only,
                )
                if query_tags
                else []
            )
            deep_hits: list[dict[str, Any]] = []
            if not cards and fallback_level3 and query:
                deep_hits = engine.deep_slice(query, limit=int(top_k), pad=int(pad), enqueue_backfill=not read_only)
            return json.dumps(
                {
                    "ok": True,
                    "cards": [c.to_dict() for c in cards],
                    "deep_hits": deep_hits,
                },
                ensure_ascii=False,
            )

        def handle_read_evidence(
            *,
            card_id: str,
            pad: int = 1,
        ) -> str:
            turns = engine.read_evidence(card_id, pad=int(pad))
            return json.dumps(
                {"ok": True, "card_id": card_id, "turns": turns},
                ensure_ascii=False,
            )

        def handle_scout_deep(
            *,
            query: str,
            domain: str | None = None,
            hint_tags: list[str] | None = None,
        ) -> str:
            coordinator = self.get_coordinator()
            try:
                briefing = coordinator.dispatch_scout(
                    query,
                    domain=domain,
                    hint_tags=hint_tags or (),
                )
            except SwarmRunnerError as exc:
                return json.dumps(
                    {
                        "ok": False,
                        "error": str(exc),
                        "found": False,
                        "abstained": True,
                        "tail_block": "",
                    },
                    ensure_ascii=False,
                )
            return json.dumps(
                {
                    "ok": True,
                    "query": briefing.query,
                    "found": briefing.found,
                    "abstained": briefing.abstained,
                    "briefing_text": briefing.briefing_text,
                    "tail_block": briefing.to_tail_block(),
                    "cited_card_ids": list(briefing.cited_card_ids),
                    "cited_spans": [sp.to_dict() for sp in briefing.cited_spans],
                    "rounds_used": briefing.rounds_used,
                    "raw_turns_scanned": briefing.raw_turns_scanned,
                    "distilled_tokens": briefing.distilled_tokens,
                    "compression_ratio": briefing.compression_ratio,
                },
                ensure_ascii=False,
            )

        def handle_swarm_pulse(*, format: str = "both") -> str:
            coordinator = self.get_coordinator(read_only=read_only)
            fmt = str(format).strip().lower()
            payload: dict[str, Any] = {"ok": True}
            if fmt in ("summary", "both"):
                payload["summary"] = coordinator.pulse_summary(read_only=read_only)
            if fmt in ("banner", "both"):
                payload["banner"] = coordinator.render_pulse_banner(read_only=read_only)
            if fmt not in ("summary", "banner", "both"):
                raise ValueError(f"Unsupported format {format!r}; expected summary/banner/both")
            return json.dumps(payload, ensure_ascii=False)

        def handle_hybrid_recall(
            *,
            query: str,
            domain: str | None = None,
            query_tags: list[str] | None = None,
            top_k: int = 5,
        ) -> str:
            hits = engine.hybrid_recall(
                str(query),
                domain=domain,
                query_tags=query_tags or (),
                top_k=max(1, int(top_k)),
                record_saving=not read_only,
            )
            items = [
                h.to_dict() if hasattr(h, "to_dict") and callable(h.to_dict) else h
                for h in hits
            ]
            return json.dumps(
                {"ok": True, "query": str(query), "hits": items},
                ensure_ascii=False,
            )

        def handle_security_audit(
            *,
            include_entries: bool = False,
            limit: int = 20,
        ) -> str:
            engine = self.get_engine()
            safe_limit = max(0, int(limit))
            seals = engine.verify_card_seals()
            if read_only:
                with engine.db.read_connection() as conn:
                    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    actions = dict(conn.execute("SELECT action, COUNT(*) FROM audit_chain GROUP BY action")) if "audit_chain" in tables else {}
                    details = conn.execute("SELECT detail_json FROM audit_chain WHERE action='turn_sanitized'").fetchall() if "audit_chain" in tables else []
                    redacted = blindfolded = 0
                    for row in details:
                        try:
                            detail = json.loads(row[0] or '{}')
                        except json.JSONDecodeError:
                            detail = {}
                        redacted += int(detail.get('redaction_count') or 0)
                        blindfolded += int(detail.get('blindfold_count') or 0)
                    pending = conn.execute("SELECT COUNT(*) FROM mutation_reviews WHERE status='pending'").fetchone()[0] if "mutation_reviews" in tables else 0
                blocked = sum(count for action, count in actions.items() if action.lower().startswith('mutation_blocked:'))
                summary = {
                    'redactions': redacted + blindfolded,
                    'redacted_secrets': redacted,
                    'blindfolded_paths': blindfolded,
                    'sanitized_turns': len(details),
                    'poison_detected': actions.get('poison_detected', 0),
                    'l2_blocked': blocked,
                    'poison_blocked': actions.get('poison_detected', 0) + blocked,
                    'pending_l1': pending,
                    'audit_chain': engine.audit.verify_chain(),
                    'card_seals': {
                        'ok': seals['ok'], 'checked': seals['checked'], 'sealed': seals['sealed'],
                        'tampered_count': len(seals['tampered']),
                        'unsealed_count': len(seals['unsealed']),
                        'orphan_count': len(seals['orphan_seals']),
                    },
                }
            else:
                summary = engine.security_summary()
            pending_reviews = engine.approval_gate.list_reviews(
                status="pending",
                limit=safe_limit,
            )
            payload: dict[str, Any] = {
                "ok": bool(summary["audit_chain"]["ok"] and seals["ok"]),
                "security": summary,
                "audit_chain": summary["audit_chain"],
                "card_seals": seals,
                "pending_reviews": pending_reviews,
            }
            if include_entries:
                payload["audit_entries"] = engine.audit.list_entries(limit=safe_limit)
            return json.dumps(payload, ensure_ascii=False)

        return [
            spec_cls(
                name="reiji_pool_snapshot",
                description="Render the current Reiji-Maigo ActivePool working-memory snapshot.",
                parameters={
                    "type": "object",
                    "properties": {
                        "include_undigested": {"type": "boolean", "default": True},
                        "now_iso": {"type": "string"},
                    },
                },
                handler=handle_pool_snapshot,
            ),
            spec_cls(
                name="reiji_update_pool",
                description="Create, append, compact, archive, hibernate, or wake Reiji-Maigo pool events.",
                parameters={
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": [
                                "create",
                                "append",
                                "touch",
                                "status",
                                "compact",
                                "archive",
                                "hibernate",
                                "wake",
                            ],
                        },
                        "event_id": {"type": "string"},
                        "title": {"type": "string"},
                        "step": {"type": "string"},
                        "span": {"type": "object"},
                        "scope": {"type": "string", "enum": ["quest", "micro"]},
                        "status": {"type": "string"},
                        "checkpoint_summary": {"type": "string"},
                        "keep_last": {"type": "integer", "default": 2},
                        "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                        "tags": {"type": "array", "items": {"type": "string"}},
                        "state": {"type": "object"},
                        "card_id": {"type": "string"},
                        "now_iso": {"type": "string"},
                    },
                },
                handler=handle_update_pool,
            ),
            spec_cls(
                name="reiji_recall_cards",
                description="Recall long-term Reiji-Maigo memory cards (Level-1 PPR + optional Level-3 FTS fallback).",
                parameters={
                    "type": "object",
                    "properties": {
                        "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                        "query_tags": {"type": "array", "items": {"type": "string"}},
                        "query": {"type": "string"},
                        "min_tag_hits": {"type": "integer", "default": 1},
                        "top_k": {"type": "integer", "default": 3},
                        "fallback_level3": {"type": "boolean", "default": True},
                        "pad": {"type": "integer", "default": 3},
                    },
                },
                handler=handle_recall_cards,
            ),
            spec_cls(
                name="reiji_read_evidence",
                description="Read Level-2 verbatim raw conversation evidence bound to a Reiji-Maigo memory card.",
                parameters={
                    "type": "object",
                    "required": ["card_id"],
                    "properties": {
                        "card_id": {"type": "string"},
                        "pad": {"type": "integer", "default": 1},
                    },
                },
                handler=handle_read_evidence,
            ),
            spec_cls(
                name="reiji_scout_deep",
                description="Dispatch read-only ScoutAgent for 3-layer deep memory reconnaissance and compact cited briefing.",
                parameters={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                        "hint_tags": {"type": "array", "items": {"type": "string"}},
                    },
                },
                handler=handle_scout_deep,
            ),
            spec_cls(
                name="reiji_swarm_pulse",
                description="Return Reiji-Maigo memory swarm pulse telemetry summary and/or industrial banner.",
                parameters={
                    "type": "object",
                    "properties": {
                        "format": {
                            "type": "string",
                            "enum": ["summary", "banner", "both"],
                            "default": "both",
                        },
                    },
                },
                handler=handle_swarm_pulse,
            ),
            spec_cls(
                name="reiji_hybrid_recall",
                description="Natural-language hybrid memory search fusing tag projection, Level-1 PPR, and Level-3 FTS5 slices.",
                parameters={
                    "type": "object",
                    "required": ["query"],
                    "properties": {
                        "query": {"type": "string"},
                        "domain": {"type": "string", "enum": list(LOCKED_DOMAINS)},
                        "query_tags": {"type": "array", "items": {"type": "string"}},
                        "top_k": {"type": "integer", "default": 5},
                    },
                },
                handler=handle_hybrid_recall,
            ),
            spec_cls(
                name="reiji_security_audit",
                description="Read-only security audit returning hash-chain integrity, card HMAC seals, and pending L1 reviews.",
                parameters={
                    "type": "object",
                    "properties": {
                        "include_entries": {"type": "boolean", "default": False},
                        "limit": {"type": "integer", "default": 20},
                    },
                },
                handler=handle_security_audit,
            ),
        ]

    # ------------------------------------------------------------------
    # ShinobuPlugin duck-typed hooks
    # ------------------------------------------------------------------

    def register_tools(self, kernel: Any) -> list[Any]:
        """Register the four Reiji-Maigo tools onto a host kernel."""
        tools = self.build_tools(kernel)
        if hasattr(kernel, "register_tools") and callable(kernel.register_tools):
            kernel.register_tools(tools)
        elif hasattr(kernel, "register_tool") and callable(kernel.register_tool):
            for tool in tools:
                kernel.register_tool(tool)
        return tools

    def register_cli(self, subparsers: Any) -> Any:
        """Register a `reiji` subcommand on a host argparse subparsers group."""
        if subparsers is None or not hasattr(subparsers, "add_parser"):
            return None
        parser = subparsers.add_parser(
            "reiji",
            help="Inspect Reiji-Maigo two-tier memory engine status or snapshot.",
        )
        parser.add_argument(
            "action",
            nargs="?",
            choices=("status", "pool", "swarm"),
            default="status",
            help="Sub-action to execute (default: status).",
        )
        parser.add_argument("--json", action="store_true", help="Emit JSON output.")

        def _dispatch(args: Any) -> int:
            engine = self.get_engine()
            action = getattr(args, "action", "status")
            if action == "pool":
                snap = engine.pool_snapshot()
                if getattr(args, "json", False):
                    print(json.dumps({"snapshot": snap}, ensure_ascii=False))
                else:
                    print(snap)
            elif action == "swarm":
                coordinator = self.get_coordinator()
                if getattr(args, "json", False):
                    print(json.dumps(coordinator.pulse_summary(), ensure_ascii=False, indent=2))
                else:
                    print(coordinator.render_pulse_banner())
            else:
                info = engine.status()
                if getattr(args, "json", False):
                    print(json.dumps(info, ensure_ascii=False, indent=2))
                else:
                    print(f"Reiji-Maigo Home: {info['home']}")
            return 0

        parser.set_defaults(func=_dispatch)
        return parser

    def inject_trailing_memory(
        self,
        messages: list[dict[str, Any]] | tuple[dict[str, Any], ...] | Any,
        *,
        query: str | None = None,
        domain: str | None = None,
        top_k: int = 2,
        include_pool: bool = True,
    ) -> list[dict[str, Any]]:
        """Deep-copy messages and append a trailing memory block without mutating L0 prefix."""
        copied: list[dict[str, Any]] = copy.deepcopy(list(messages or []))
        engine = self.get_engine()

        effective_query = ""
        if query is not None:
            effective_query = str(query).strip()
        else:
            for msg in reversed(copied):
                if (
                    isinstance(msg, Mapping)
                    and msg.get("role") == "user"
                    and msg.get("name") != "reiji_memory"
                    and isinstance(msg.get("content"), str)
                    and msg["content"].strip()
                ):
                    effective_query = msg["content"].strip()
                    break

        sections: list[str] = []
        if include_pool:
            snapshot = engine.pool_snapshot(include_undigested=True).strip()
            if snapshot and snapshot not in ("[ActivePool]", "[ActivePool]\n(empty)"):
                sections.append(snapshot)

        effective_top_k = max(0, int(top_k))
        if effective_query and effective_top_k > 0:
            try:
                hits = engine.hybrid_recall(
                    effective_query,
                    domain=domain,
                    top_k=effective_top_k,
                )
            except Exception:
                hits = []
            card_lines = _format_hybrid_recall_lines(hits)
            if card_lines:
                sections.append("[RecalledMemory]\n" + "\n".join(card_lines))

        if sections:
            copied.append(
                {
                    "role": "user",
                    "name": "reiji_memory",
                    "content": "\n\n".join(sections),
                    "metadata": {
                        "source": "reiji_maigo",
                        "kind": "trailing_memory",
                    },
                }
            )
        return copied

    def register_hooks(self, bus: Any, kernel: Any = None) -> list[Any]:
        """Attach turn-recording, snapshot, trailing-memory, Scribe, and Archivist hooks onto a host HookBus."""

        def _resolve_kernel() -> Any:
            return kernel if kernel is not None else getattr(bus, "kernel", None)

        def _get_engine() -> ReijiMemoryEngine:
            return self.get_engine(_resolve_kernel())

        def _get_coordinator() -> SwarmCoordinator:
            return self.get_coordinator(_resolve_kernel())

        def _extract_data(payload: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
            return _extract_event_data(payload, kwargs)

        def _on_before_turn(payload: Any = None, **kwargs: Any) -> list[dict[str, Any]] | None:
            data = _extract_data(payload, kwargs)
            raw_messages = data.get("messages")
            if not isinstance(raw_messages, (list, tuple)):
                return None
            query = data.get("query") or data.get("user_message") or data.get("prompt")
            if query is not None and not isinstance(query, str):
                query = str(query)
            domain = data.get("domain")
            if domain is not None and not isinstance(domain, str):
                domain = None
            raw_top_k = data.get("top_k", 2)
            try:
                top_k = int(raw_top_k)
            except (TypeError, ValueError):
                top_k = 2
            include_pool = bool(data.get("include_pool", True))
            _get_engine()
            return self.inject_trailing_memory(
                raw_messages,
                query=query,
                domain=domain,
                top_k=top_k,
                include_pool=include_pool,
            )

        def _on_turn_recorded(payload: Any = None, **kwargs: Any) -> int | None:
            data = _extract_data(payload, kwargs)
            episode_id = data.get("episode_id")
            role = data.get("role")
            content = data.get("content")
            if isinstance(episode_id, str) and isinstance(role, str) and isinstance(content, str):
                trust = _resolve_origin_trust(role, data.get("origin_trust"))
                return _get_coordinator().on_turn_completed(
                    episode_id,
                    role,
                    content,
                    record_turn=True,
                    origin_trust=trust,
                )
            return None

        def _on_session_start(*_args: Any, **_kwargs: Any) -> str:
            return _get_engine().pool_snapshot()

        def _on_done(payload: Any = None, **kwargs: Any) -> dict[str, Any]:
            coordinator = _get_coordinator()
            data = _extract_data(payload, kwargs)
            episode_id = str(
                data.get("episode_id")
                or data.get("session_id")
                or "default_episode"
            )
            record_turn = bool(data.get("record_turn", True))
            recorded_ids: list[int] = []

            raw_turns = data.get("turns")
            if isinstance(raw_turns, list):
                for item in raw_turns:
                    if isinstance(item, dict):
                        r = item.get("role")
                        c = item.get("content")
                        if isinstance(r, str) and isinstance(c, str) and c.strip():
                            trust = _resolve_origin_trust(
                                r,
                                item.get("origin_trust", data.get("origin_trust")),
                            )
                            recorded_ids.append(
                                coordinator.on_turn_completed(
                                    episode_id,
                                    r,
                                    c,
                                    record_turn=record_turn,
                                    origin_trust=trust,
                                )
                            )
            else:
                user_msg = data.get("user_message") or data.get("prompt")
                asst_msg = (
                    data.get("assistant_message")
                    or data.get("response")
                    or data.get("reply")
                )
                if (
                    not (isinstance(asst_msg, str) and asst_msg.strip())
                    and isinstance(user_msg, str)
                    and user_msg.strip()
                    and str(data.get("role") or "").strip().lower() != "user"
                ):
                    asst_msg = data.get("text") or data.get("content")
                if isinstance(user_msg, str) and user_msg.strip():
                    recorded_ids.append(
                        coordinator.on_turn_completed(
                            episode_id,
                            "user",
                            user_msg,
                            record_turn=record_turn,
                            origin_trust=_resolve_origin_trust("user", data.get("user_origin_trust")),
                        )
                    )
                if isinstance(asst_msg, str) and asst_msg.strip():
                    recorded_ids.append(
                        coordinator.on_turn_completed(
                            episode_id,
                            "assistant",
                            asst_msg,
                            record_turn=record_turn,
                            origin_trust=_resolve_origin_trust("assistant", data.get("assistant_origin_trust")),
                        )
                    )
                if not recorded_ids:
                    role = data.get("role")
                    content = data.get("content") or data.get("text")
                    if isinstance(content, str) and content.strip():
                        resolved_role = role if isinstance(role, str) and role.strip() else "assistant"
                        recorded_ids.append(
                            coordinator.on_turn_completed(
                                episode_id,
                                resolved_role,
                                content,
                                record_turn=record_turn,
                                origin_trust=_resolve_origin_trust(resolved_role, data.get("origin_trust")),
                            )
                        )

            scribe_report: Any = None
            auto_digest = bool(data.get("auto_digest", True))
            if (
                auto_digest
                and coordinator.is_configured
                and coordinator.async_worker is None
            ):
                try:
                    scribe_report = coordinator.run_scribe_now(now_iso=data.get("now_iso"))
                except SwarmRunnerError:
                    scribe_report = None

            return {
                "turn_ids": recorded_ids,
                "scribe_report": scribe_report,
            }

        def _on_episode_consolidated(payload: Any = None, **kwargs: Any) -> Any:
            coordinator = _get_coordinator()
            data = _extract_data(payload, kwargs)
            if not coordinator.is_configured:
                return None
            try:
                return coordinator.run_midnight_archivist(now_iso=data.get("now_iso"))
            except SwarmRunnerError:
                return None

        def _on_episode_archived(payload: Any = None, **kwargs: Any) -> Any:
            coordinator = _get_coordinator()
            data = _extract_data(payload, kwargs)
            now_iso = data.get("now_iso")
            resolved_now = now_iso if isinstance(now_iso, str) and now_iso.strip() else None
            return self._spawn_archive_curate(coordinator, now_iso=resolved_now)

        def _on_fact_upserted(payload: Any = None, **kwargs: Any) -> int | None:
            data = _extract_data(payload, kwargs)
            nested = data.get("fact") if isinstance(data.get("fact"), Mapping) else {}
            raw_key = data.get("key")
            if raw_key is None:
                raw_key = nested.get("key")
            raw_value = data.get("value")
            if raw_value is None:
                raw_value = nested.get("value")
            if raw_key is None or raw_value is None:
                return None
            key_str = str(raw_key).strip()
            val_str = str(raw_value).strip()
            if not key_str or not val_str:
                return None
            raw_ep = data.get("episode_id")
            if not (isinstance(raw_ep, str) and raw_ep.strip()):
                raw_ep = nested.get("episode_id")
            if not (isinstance(raw_ep, str) and raw_ep.strip()):
                raw_ep = nested.get("source_episode")
            episode_id = (
                raw_ep.strip()
                if isinstance(raw_ep, str) and raw_ep.strip()
                else "shinobu:facts"
            )
            record_turn = bool(data.get("record_turn", True))
            return _get_coordinator().on_turn_completed(
                episode_id,
                "user",
                f"{key_str}: {val_str}",
                record_turn=record_turn,
                origin_trust="user_verified",
            )

        def _on_memory_search(payload: Any = None, **kwargs: Any) -> list[dict[str, Any]]:
            data = _extract_data(payload, kwargs)
            raw_query = data.get("query")
            if not isinstance(raw_query, str) or not raw_query.strip():
                return []
            raw_limit = data.get("limit", data.get("top_k", 5))
            try:
                limit = int(raw_limit)
            except (TypeError, ValueError):
                limit = 5
            if limit <= 0:
                return []
            domain = data.get("domain")
            if not isinstance(domain, str) or not domain.strip():
                domain = None
            try:
                hits = _get_engine().hybrid_recall(
                    raw_query.strip(),
                    domain=domain,
                    top_k=limit,
                )
            except Exception:
                return []

            import json

            results: list[dict[str, Any]] = []
            for item in hits:
                card = item.get("card") if isinstance(item, Mapping) else getattr(item, "card", None)
                src = card if card is not None else item
                if isinstance(src, Mapping):
                    c_id = src.get("card_id") or src.get("id") or ""
                    dom = src.get("domain") or "general"
                    title = src.get("title") or ""
                    summary = src.get("summary") or src.get("content") or ""
                    state = src.get("state")
                else:
                    c_id = getattr(src, "card_id", None) or getattr(src, "id", None) or ""
                    dom = getattr(src, "domain", None) or "general"
                    title = getattr(src, "title", None) or ""
                    summary = getattr(src, "summary", None) or getattr(src, "content", None) or ""
                    state = getattr(src, "state", None)
                summary_text = str(summary).strip() if summary is not None else ""
                if not summary_text and state:
                    if isinstance(state, Mapping):
                        state_summary = state.get("summary")
                        if state_summary is not None and str(state_summary).strip():
                            summary_text = str(state_summary).strip()
                        elif state:
                            summary_text = json.dumps(
                                dict(state),
                                ensure_ascii=False,
                                separators=(",", ":"),
                                sort_keys=True,
                                default=str,
                            )[:180]
                    elif isinstance(state, str):
                        summary_text = state.strip()[:180]
                    else:
                        summary_text = json.dumps(
                            state,
                            ensure_ascii=False,
                            separators=(",", ":"),
                            default=str,
                        )[:180]
                if not c_id:
                    c_id = (
                        (item.get("card_id") or item.get("id") or "")
                        if isinstance(item, Mapping)
                        else (getattr(item, "card_id", None) or getattr(item, "id", None) or "")
                    )
                results.append(
                    {
                        "source": "reiji_card",
                        "id": str(c_id),
                        "content": f"[{dom}] {title}: {summary_text}",
                    }
                )
            return results

        hook_bindings = (
            ("reiji.turn.recorded", _on_turn_recorded),
            ("reiji.session.start", _on_session_start),
            ("before_turn", _on_before_turn),
            ("done", _on_done),
            ("episode_consolidated", _on_episode_consolidated),
            ("episode_archived", _on_episode_archived),
            ("fact_upserted", _on_fact_upserted),
            ("memory_search", _on_memory_search),
        )

        registrations: list[Any] = []
        if hasattr(bus, "on") and callable(bus.on):
            for event_name, fn in hook_bindings:
                registrations.append(bus.on(event_name, fn))
        elif hasattr(bus, "register") and callable(bus.register):
            for event_name, fn in hook_bindings:
                bus.register(event_name, fn, plugin_name=self.name)
        return registrations


def _extract_event_data(payload: Any, kwargs: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Unpack Mapping, Event-like `.payload` objects, or dataclass instances while preserving top-level metadata."""
    merged: dict[str, Any] = {}
    if isinstance(payload, Mapping):
        merged.update(payload)
    elif payload is not None:
        inner_payload = getattr(payload, "payload", None)
        if isinstance(inner_payload, Mapping):
            merged.update(inner_payload)
            if is_dataclass(payload) and not isinstance(payload, type):
                for field_info in dataclass_fields(payload):
                    if field_info.name == "payload":
                        continue
                    val = getattr(payload, field_info.name, None)
                    if val not in (None, "") and (
                        field_info.name not in merged or merged[field_info.name] in (None, "")
                    ):
                        merged[field_info.name] = val
            else:
                for attr in ("episode_id", "ts", "kind"):
                    val = getattr(payload, attr, None)
                    if val not in (None, "") and (attr not in merged or merged[attr] in (None, "")):
                        merged[attr] = val
        elif is_dataclass(payload) and not isinstance(payload, type):
            for field_info in dataclass_fields(payload):
                merged[field_info.name] = getattr(payload, field_info.name)
    if kwargs:
        merged.update(kwargs)
    return merged


def _format_hybrid_recall_lines(hits: Any) -> list[str]:
    """Format hybrid_recall hits (dict entries or MemoryCard instances) into compact summary lines."""
    if not hits:
        return []
    lines: list[str] = []
    for item in hits:
        card_dict: dict[str, Any] | None = None
        warning = ""
        if isinstance(item, Mapping):
            inner = item.get("card")
            if isinstance(inner, Mapping):
                card_dict = dict(inner)
            elif hasattr(inner, "to_dict") and callable(inner.to_dict):
                card_dict = dict(inner.to_dict())
            else:
                card_dict = dict(item)
            if item.get("foresight_warning"):
                warning = str(item["foresight_warning"]).strip()
        elif hasattr(item, "to_dict") and callable(item.to_dict):
            card_dict = dict(item.to_dict())
        if not card_dict:
            continue
        cid = str(card_dict.get("card_id") or "").strip()
        dom = str(card_dict.get("domain") or "").strip()
        title = str(card_dict.get("title") or "").strip()
        if not (cid or title):
            continue
        header = f"- [{dom}] {title}" if dom else f"- {title}"
        if cid:
            header += f" ({cid})"
        details: list[str] = []
        state = card_dict.get("state")
        if isinstance(state, Mapping) and state:
            state_summary = json.dumps(dict(state), ensure_ascii=False, sort_keys=True)
            if len(state_summary) > 180:
                state_summary = state_summary[:177] + "..."
            details.append(f"state={state_summary}")
        foresight_note = str(card_dict.get("foresight_note") or "").strip()
        if foresight_note:
            details.append(f"foresight={foresight_note}")
        if warning:
            details.append(warning)
        lines.append(f"{header}: " + "; ".join(details) if details else header)
    return lines


def create_plugin(
    home: Path | str | None = None,
    *,
    db_path: Path | str | None = None,
    engine: ReijiMemoryEngine | None = None,
    runner: SwarmModelRunner | None = None,
    coordinator: SwarmCoordinator | None = None,
    async_scribe: bool | None = None,
    debounce_sec: float = 2.0,
    load_plugins: bool = True,
    prefer_global_home: bool = False,
    read_only: bool = False,
) -> ReijiShinobuPlugin:
    """Factory creating a standalone, duck-typed Reiji-Maigo plugin for ShinobuKernel."""
    return ReijiShinobuPlugin(
        home=home,
        db_path=db_path,
        engine=engine,
        runner=runner,
        coordinator=coordinator,
        async_scribe=async_scribe,
        debounce_sec=debounce_sec,
        load_plugins=load_plugins,
        prefer_global_home=prefer_global_home,
        read_only=read_only,
    )


__all__ = [
    "ReijiShinobuPlugin",
    "create_plugin",
]
