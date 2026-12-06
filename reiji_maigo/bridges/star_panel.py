"""Zero top-level UI coupling bridge mounting Reiji-Maigo onto a desktop star panel.

Uses pure duck-typing against any host exposing optional UI registration hooks:
  - ``add_tab(tab_id, title, build_tab, *, on_select=..., on_refresh=...)``
  - ``format_header_badge(fn)``
  - ``add_radar_markers(fn)``
  - ``on_radar_state_changed(fn)``

``tkinter`` is strictly imported lazily inside ``build_tab`` so headless CLI,
server, and unit-test environments never incur a GUI import overhead.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
import json
import logging
from pathlib import Path
from typing import Any

from reiji_maigo.core.contracts import LOCKED_DOMAINS, validate_domain
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.plugins.epoch_vault import (
    EpochColdVault,
    resolve_epoch_vault_dir,
)
from reiji_maigo.plugins.roi_ledger import RoiLedger
from reiji_maigo.swarm.coordinator import SwarmCoordinator

logger = logging.getLogger(__name__)

PLUGIN_NAME: str = "reiji_maigo"
PLUGIN_DESCRIPTION: str = "Reiji-Maigo temporal memory & L1 audit deck"

TAB_ID: str = "reiji"
TAB_TITLE: str = "🕰️ 零时迷子"

RADAR_COOLDOWN_SEC: float = 60.0
RADAR_TTL_SEC: float = 250.0
RADAR_COOLDOWN_FRACTION: float = RADAR_COOLDOWN_SEC / RADAR_TTL_SEC

# Black / Amber-Gold / Crimson palette for the temporal memory deck
THEME: dict[str, str] = {
    "bg_root": "#141210",
    "bg_card": "#1e1b18",
    "bg_panel": "#26211d",
    "fg_primary": "#f5f5f4",
    "fg_muted": "#a8a29e",
    "accent_gold": "#f59e0b",
    "accent_crimson": "#dc2626",
    "accent_emerald": "#22c55e",
    "border": "#3f3730",
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _table_exists(engine: ReijiMemoryEngine, table_name: str) -> bool:
    with engine.db.read_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1",
            (table_name,),
        ).fetchone()
    return row is not None


def _collect_pool_snapshot(engine: ReijiMemoryEngine) -> dict[str, Any]:
    """Collect active pool snapshot without assuming a single rigid helper signature."""
    max_events = int(getattr(engine.pool, "max_events", 8))
    max_tokens = int(getattr(engine.pool, "max_tokens", 900))
    events_summary: list[dict[str, Any]] = []
    active_count = 0
    total_count = 0

    list_events_fn = getattr(engine.pool, "list_events", None)
    if callable(list_events_fn):
        try:
            active_events = list(list_events_fn(include_inactive=False))
            all_events = list(list_events_fn(include_inactive=True))
            for ev in active_events:
                events_summary.append(
                    {
                        "event_id": str(getattr(ev, "event_id", "")),
                        "title": str(getattr(ev, "title", "")),
                        "scope": str(getattr(ev, "scope", "")),
                        "status": str(getattr(ev, "status", "active")),
                        "hit_count": int(getattr(ev, "hit_count", 0)),
                        "checkpoint_summary": str(
                            getattr(ev, "checkpoint_summary", "")
                        ),
                    }
                )
            return {
                "active_count": len(active_events),
                "total_count": len(all_events),
                "max_events": max_events,
                "max_tokens": max_tokens,
                "events": events_summary,
            }
        except Exception:  # noqa: BLE001 — fallback to generic probe below
            pass

    for method_name in ("list_events", "list_active_events", "get_active_events"):
        fn = getattr(engine.pool, method_name, None)
        if not callable(fn):
            continue
        try:
            raw_events = list(fn())
        except TypeError:
            try:
                raw_events = list(fn(status=None))
            except Exception:  # noqa: BLE001
                continue
        except Exception:  # noqa: BLE001
            continue

        total_count = len(raw_events)
        for ev in raw_events:
            status = str(getattr(ev, "status", "active"))
            if status == "active":
                active_count += 1
            events_summary.append(
                {
                    "event_id": str(getattr(ev, "event_id", "")),
                    "title": str(getattr(ev, "title", "")),
                    "scope": str(getattr(ev, "scope", "")),
                    "status": status,
                    "hit_count": int(getattr(ev, "hit_count", 0)),
                    "checkpoint_summary": str(getattr(ev, "checkpoint_summary", "")),
                }
            )
        return {
            "active_count": active_count,
            "total_count": total_count,
            "max_events": max_events,
            "max_tokens": max_tokens,
            "events": events_summary,
        }

    # SQLite fallback when pool table is queried directly
    with engine.db.read_connection() as conn:
        table_row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE '%pool%' LIMIT 1"
        ).fetchone()
        if table_row is not None:
            tbl = str(table_row["name"])
            rows = conn.execute(
                f"SELECT * FROM {tbl} ORDER BY updated_at DESC LIMIT 32"  # noqa: S608
            ).fetchall()
            cols = set(rows[0].keys()) if rows else set()
            total_count = len(rows)
            for row in rows:
                status = str(row["status"]) if "status" in cols else "active"
                if status == "active":
                    active_count += 1
                events_summary.append(
                    {
                        "event_id": str(row["event_id"]) if "event_id" in cols else "",
                        "title": str(row["title"]) if "title" in cols else "",
                        "scope": str(row["scope"]) if "scope" in cols else "",
                        "status": status,
                        "hit_count": int(row["hit_count"]) if "hit_count" in cols else 0,
                        "checkpoint_summary": (
                            str(row["checkpoint_summary"])
                            if "checkpoint_summary" in cols
                            else ""
                        ),
                    }
                )

    return {
        "active_count": active_count,
        "total_count": total_count,
        "max_events": max_events,
        "max_tokens": max_tokens,
        "events": events_summary,
    }


def _collect_cards_snapshot(engine: ReijiMemoryEngine) -> dict[str, Any]:
    counts: dict[str, int] = {
        "active": 0,
        "superseded": 0,
        "revoked": 0,
        "total": 0,
        "cold_stubs": 0,
    }
    if not _table_exists(engine, "memory_cards"):
        return counts

    with engine.db.read_connection() as conn:
        rows = conn.execute(
            "SELECT lifecycle_status, COUNT(*) AS cnt FROM memory_cards GROUP BY lifecycle_status"
        ).fetchall()
        for row in rows:
            status = str(row["lifecycle_status"])
            cnt = int(row["cnt"])
            counts["total"] += cnt
            if status in counts:
                counts[status] = cnt

        stub_row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM memory_cards
            WHERE state_json LIKE '%"_cold_stub": true%'
               OR state_json LIKE '%"_cold_stub":true%'
            """
        ).fetchone()
        if stub_row is not None:
            counts["cold_stubs"] = int(stub_row["cnt"])

    return counts


def _collect_swarm_snapshot(engine: ReijiMemoryEngine) -> dict[str, Any]:
    snapshot: dict[str, Any] = {"calls_count": 0, "by_role": {}}
    if not _table_exists(engine, "swarm_telemetry"):
        return snapshot

    with engine.db.read_connection() as conn:
        rows = conn.execute(
            "SELECT role, COUNT(*) AS cnt FROM swarm_telemetry GROUP BY role"
        ).fetchall()
        by_role: dict[str, int] = {}
        total = 0
        for row in rows:
            role = str(row["role"])
            cnt = int(row["cnt"])
            by_role[role] = cnt
            total += cnt
        snapshot["calls_count"] = total
        snapshot["by_role"] = by_role
    return snapshot


def _collect_roi_snapshot(engine: ReijiMemoryEngine) -> dict[str, Any]:
    ledger = RoiLedger(engine.db)
    if _table_exists(engine, "swarm_telemetry"):
        try:
            ledger.sync_from_swarm_telemetry()
        except Exception as exc:  # noqa: BLE001
            logger.debug("ROI telemetry sync skipped: %s", exc)
    return ledger.summary()


def _collect_vault_snapshot(
    engine: ReijiMemoryEngine,
    *,
    cold_stubs_count: int,
) -> dict[str, Any]:
    vault_dir = resolve_epoch_vault_dir(engine)
    index_db = vault_dir / "epoch_index.db"
    if not index_db.exists():
        return {
            "vault_dir": str(vault_dir),
            "exists": False,
            "epochs_count": 0,
            "archived_cards_count": 0,
            "archived_turns_count": 0,
            "cold_stubs_count": cold_stubs_count,
        }
    try:
        vault = EpochColdVault(vault_dir)
        summary = dict(vault.vault_summary(engine))
        for target, source in (("epochs_count", "epoch_count"), ("archived_cards_count", "sealed_cards"),
                               ("archived_turns_count", "sealed_turns")):
            summary[target] = summary.get(source, summary.get(target, 0))
        summary.setdefault("vault_dir", str(vault_dir))
        summary.setdefault("exists", True)
        summary.setdefault("cold_stubs_count", cold_stubs_count)
        return summary
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to inspect epoch cold vault: %s", exc)
        return {
            "vault_dir": str(vault_dir),
            "exists": True,
            "epochs_count": 0,
            "archived_cards_count": 0,
            "archived_turns_count": 0,
            "cold_stubs_count": cold_stubs_count,
            "error": f"{type(exc).__name__}: {exc}",
        }


def _normalize_review_result(result: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(result)
    rc = out.get("result_card")
    if rc is not None and callable(getattr(rc, "to_dict", None)):
        out["result_card_id"] = getattr(rc, "card_id", None)
        out["result_card"] = rc.to_dict()
    return out


def register_workbench_commands(
    subparsers: Any, *, parents: Sequence[argparse.ArgumentParser] = (),
) -> tuple[argparse.ArgumentParser, argparse.ArgumentParser]:
    """Expose the same workbench arguments in the desktop host and native CLI."""
    cards = subparsers.add_parser("cards", parents=parents, help="List or search memory cards")
    cards.add_argument("query", nargs="?", default="")
    cards.add_argument("--domain", choices=LOCKED_DOMAINS)
    cards.add_argument("--include-inactive", action="store_true")
    cards.add_argument("--limit", type=int, default=50)
    cards.set_defaults(reiji_action="cards")

    curate = subparsers.add_parser("curate", parents=parents, help="Run memory curation")
    curate.add_argument("--force", action=argparse.BooleanOptionalAction, default=True)
    curate.set_defaults(reiji_action="curate")

    if not parents:
        for parser in (cards, curate):
            parser.add_argument("--json", action="store_true", dest="as_json")
    return cards, curate


class StarPanelBridgePlugin:
    """Duck-typed desktop panel bridge for Reiji-Maigo temporal memory & L1 audit."""

    name: str = PLUGIN_NAME
    description: str = PLUGIN_DESCRIPTION

    def __init__(
        self,
        *,
        home: Path | str | None = None,
        db_path: Path | str | None = None,
        engine: ReijiMemoryEngine | None = None,
        load_plugins: bool = True,
    ) -> None:
        self._home = home
        self._db_path = db_path
        self._load_plugins = bool(load_plugins)
        self._engine: ReijiMemoryEngine | None = engine
        self._owns_engine: bool = engine is None
        self._closed = False
        self._last_radar_state: dict[str, Any] = {}
        self._in_radar_tick = False
        self._ui_refresh_hooks: list[Callable[[], None]] = []
        self._audit_signature: tuple[int, int] | None = None
        self._audit_report: dict[str, Any] = {}

    def _get_engine(self) -> ReijiMemoryEngine:
        if self._closed:
            raise RuntimeError("StarPanelBridgePlugin is closed")
        if self._engine is None:
            self._engine = ReijiMemoryEngine(
                home=self._home,
                db_path=self._db_path,
                load_plugins=self._load_plugins,
            )
            self._owns_engine = True
        return self._engine

    @property
    def engine(self) -> ReijiMemoryEngine:
        return self._get_engine()

    def close(self) -> None:
        """Close the owned ReijiMemoryEngine instance if created by this bridge."""
        self._closed = True
        self._ui_refresh_hooks.clear()
        if self._engine is not None and self._owns_engine:
            self._engine.close()
            self._engine = None
            self._audit_signature = None
            self._audit_report = {}

    def _trigger_ui_refresh(self) -> None:
        if self._closed:
            return
        alive: list[Callable[[], None]] = []
        for cb in list(self._ui_refresh_hooks):
            try:
                cb()
                alive.append(cb)
            except Exception:  # noqa: BLE001 — widget may have been destroyed
                continue
        self._ui_refresh_hooks = alive

    # ------------------------------------------------------------------
    # State aggregation & L1 audit controls
    # ------------------------------------------------------------------

    def collect_deck_state(self) -> dict[str, Any]:
        """Collect pool, cards, swarm, 7-decimal ROI, cold vault, L1 queue & radar state."""
        engine = self._get_engine()
        pool_info = _collect_pool_snapshot(engine)
        cards_info = _collect_cards_snapshot(engine)
        swarm_info = _collect_swarm_snapshot(engine)
        roi_info = _collect_roi_snapshot(engine)
        vault_info = _collect_vault_snapshot(
            engine,
            cold_stubs_count=int(cards_info.get("cold_stubs", 0)),
        )
        pending_reviews = engine.approval_gate.list_reviews(
            status="pending",
            limit=100,
        )
        audit_info = self._verify_audit_chain()

        return {
            "home": str(engine.home),
            "collected_at": _utc_now_iso(),
            "pool": pool_info,
            "cards": cards_info,
            "swarm": swarm_info,
            "roi": roi_info,
            "vault": vault_info,
            "l1_reviews": {
                "pending_count": len(pending_reviews),
                "pending": pending_reviews,
            },
            "audit": {
                "ok": bool(audit_info.get("ok", False)),
                "checked": int(
                    audit_info.get("checked", audit_info.get("count", 0))
                ),
            },
            "radar": {
                "cooldown_sec": RADAR_COOLDOWN_SEC,
                "ttl_sec": RADAR_TTL_SEC,
                "cooldown_fraction": RADAR_COOLDOWN_FRACTION,
                "last_state": dict(self._last_radar_state),
            },
        }

    def _verify_audit_chain(self, *, force: bool = False) -> dict[str, Any]:
        engine = self._get_engine()
        with engine.db.read_connection() as conn:
            row = conn.execute(
                """
                SELECT COALESCE((SELECT MAX(seq) FROM audit_chain), 0),
                       (SELECT COUNT(*) FROM audit_chain)
                """
            ).fetchone()
            signature = (int(row[0]), int(row[1]))
            if force or signature != self._audit_signature:
                self._audit_report = engine.audit.verify_chain()
                self._audit_signature = signature
            return dict(self._audit_report)

    def verify_security(self) -> dict[str, Any]:
        """Recheck the full audit chain and card seals on demand."""
        audit = self._verify_audit_chain(force=True)
        seals = self._get_engine().verify_card_seals()
        return {"ok": audit["ok"] and seals["ok"], "audit_chain": audit, "card_seals": seals}

    def query_cards(
        self,
        query: str = "",
        *,
        domain: str | None = None,
        include_inactive: bool = False,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Return ranked card payloads for a query, or the most recently updated cards."""
        if domain is not None:
            validate_domain(domain)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValueError("limit must be a non-negative int")
        if limit == 0:
            return []

        engine = self._get_engine()
        query = query.strip()
        results: list[dict[str, Any]] = []
        filters: list[str] = []
        params: list[str | int] = []
        if query:
            for hit in engine.hybrid_recall(
                query, domain=domain, top_k=limit, record_saving=False,
            ):
                # The built-in reranker wraps a card payload, while bare recall returns MemoryCard.
                card = hit.get("card", hit) if isinstance(hit, Mapping) else hit.to_dict()
                results.append(dict(card))
            if not include_inactive or len(results) >= limit:
                return results[:limit]
            filters.append("lifecycle_status != 'active'")
        elif not include_inactive:
            filters.append("lifecycle_status = 'active'")
        if domain is not None:
            filters.append("domain = ?")
            params.append(domain)

        where = " WHERE " + " AND ".join(filters) if filters else ""
        sql = "SELECT * FROM memory_cards" + where + " ORDER BY updated_at DESC, card_id ASC"
        terms = query.casefold().split()
        if not terms:
            sql += " LIMIT ?"
            params.append(limit)

        with engine.db.read_connection() as conn:
            for row in conn.execute(sql, params):
                card = engine.cards._row_to_card(conn, row)
                if terms:
                    searchable = (
                        f"{card.title} {card.foresight_note} {' '.join(card.tags)} "
                        f"{json.dumps(card.state, ensure_ascii=False)}"
                    ).casefold()
                    if not all(term in searchable for term in terms):
                        continue
                results.append(card.to_dict())
                if len(results) == limit:
                    break
        return results

    def inspect_card(self, card_id: str, *, pad: int = 1) -> dict[str, Any]:
        engine = self._get_engine()
        card = engine.cards.get_card(card_id)
        if card is None:
            raise KeyError(f"Card not found: {card_id}")
        return {"card": card.to_dict(), "evidence": engine.read_evidence(card_id, pad=pad)}

    def revoke_card_safe(
        self, card_id: str, *, reason: str = "revoked_from_star_panel",
    ) -> dict[str, Any]:
        engine = self._get_engine()
        result = engine.approval_gate.guard_supersede_or_revoke(
            engine.cards,
            actor="star_panel",
            op_kind="revoke",
            target_card_id=card_id,
            origin_trust="user_verified",
            reason=reason,
        )
        self._trigger_ui_refresh()
        return _normalize_review_result(result)

    def archive_pool_item(
        self, event_id: str, *, domain: str = "proj", hibernate: bool = False,
    ) -> dict[str, Any]:
        card = self._get_engine().archive_pool_event(
            event_id, domain=domain, tags=(), state={}, hibernate=hibernate,
        )
        self._trigger_ui_refresh()
        return card.to_dict()

    def run_auto_curate(self, *, force: bool = True) -> dict[str, Any]:
        with SwarmCoordinator(self._get_engine()) as coordinator:
            result = coordinator.auto_curate(force=force)
        self._trigger_ui_refresh()
        return result

    def approve_l1(
        self,
        review_id: str,
        approver: str = "panel_admin",
    ) -> dict[str, Any]:
        """Approve and atomically apply a pending L1 mutation review."""
        engine = self._get_engine()
        raw = engine.approval_gate.approve_review(
            review_id,
            engine.cards,
            approver=approver,
        )
        result = _normalize_review_result(raw)
        engine.kernel.hooks.emit(
            "star_panel.l1_approved",
            {
                "review_id": result.get("review_id"),
                "target_card_id": result.get("target_card_id"),
                "approved_by": result.get("approved_by"),
            },
        )
        self._trigger_ui_refresh()
        return result

    def reject_l1(
        self,
        review_id: str,
        reason: str = "",
        reviewer: str = "panel_admin",
    ) -> dict[str, Any]:
        """Reject a pending L1 mutation review without mutating the protected card."""
        engine = self._get_engine()
        raw = engine.approval_gate.reject_review(
            review_id,
            reason=reason,
            reviewer=reviewer,
        )
        result = _normalize_review_result(raw)
        engine.kernel.hooks.emit(
            "star_panel.l1_rejected",
            {
                "review_id": result.get("review_id"),
                "target_card_id": result.get("target_card_id"),
                "rejected_by": result.get("rejected_by"),
                "reason": result.get("reason", ""),
            },
        )
        self._trigger_ui_refresh()
        return result

    # ------------------------------------------------------------------
    # CLI & Kernel Hook integration
    # ------------------------------------------------------------------

    def register_cli(self, subparsers: Any) -> None:
        """Register CLI commands against either an argparse SubParsersAction or ReijiKernel."""
        if callable(getattr(subparsers, "register_cli_command", None)):
            # Loaded directly into ReijiKernel
            def _kernel_handler(args: Any, *_rest: Any) -> int:
                code = self.handle_cli(args)
                return 0 if code is None else int(code)

            subparsers.register_cli_command(
                "panel",
                _kernel_handler,
                help="Inspect Reiji-Maigo star panel deck state and manage L1 approvals",
            )
            return

        add_parser = getattr(subparsers, "add_parser", None)
        if not callable(add_parser):
            return

        parser = add_parser(
            "reiji",
            help="Reiji-Maigo temporal memory deck & L1 approval commands",
        )
        parser.set_defaults(_reiji_plugin=self, reiji_action="status")
        nested = parser.add_subparsers(dest="reiji_action")

        p_status = nested.add_parser("status", help="Show deck state snapshot")
        p_status.add_argument("--json", action="store_true", dest="as_json")
        p_status.set_defaults(_reiji_plugin=self, reiji_action="status")

        p_list = nested.add_parser("l1-list", help="List pending L1 reviews")
        p_list.add_argument("--json", action="store_true", dest="as_json")
        p_list.set_defaults(_reiji_plugin=self, reiji_action="l1-list")

        p_approve = nested.add_parser("l1-approve", help="Approve a pending L1 review")
        p_approve.add_argument("review_id")
        p_approve.add_argument("--approver", default="panel_admin")
        p_approve.add_argument("--json", action="store_true", dest="as_json")
        p_approve.set_defaults(_reiji_plugin=self, reiji_action="l1-approve")

        p_reject = nested.add_parser("l1-reject", help="Reject a pending L1 review")
        p_reject.add_argument("review_id")
        p_reject.add_argument("--reason", default="")
        p_reject.add_argument("--reviewer", default="panel_admin")
        p_reject.add_argument("--json", action="store_true", dest="as_json")
        p_reject.set_defaults(_reiji_plugin=self, reiji_action="l1-reject")

        register_workbench_commands(nested)

    def handle_cli(self, cmd_or_args: Any, maybe_args: Any = None) -> int | None:
        """Handle parsed CLI args belonging to this plugin; return None if unclaimed."""
        if maybe_args is None:
            args = cmd_or_args
            cmd = getattr(args, "command", None)
        else:
            cmd = cmd_or_args
            args = maybe_args
        owner = getattr(args, "_reiji_plugin", None)
        action = getattr(args, "reiji_action", None)
        if owner is not self and cmd not in ("reiji", "panel") and action is None:
            return None

        resolved_action = str(action or "status")
        as_json = bool(getattr(args, "as_json", getattr(args, "json", False)))

        try:
            if resolved_action == "status":
                payload = self.collect_deck_state()
            elif resolved_action == "l1-list":
                payload = self.collect_deck_state()["l1_reviews"]
            elif resolved_action == "l1-approve":
                payload = self.approve_l1(
                    str(getattr(args, "review_id", "")),
                    approver=str(getattr(args, "approver", "panel_admin")),
                )
            elif resolved_action == "l1-reject":
                payload = self.reject_l1(
                    str(getattr(args, "review_id", "")),
                    reason=str(getattr(args, "reason", "")),
                    reviewer=str(getattr(args, "reviewer", "panel_admin")),
                )
            elif resolved_action == "cards":
                payload = self.query_cards(
                    args.query, domain=args.domain, include_inactive=args.include_inactive,
                    limit=args.limit,
                )
            elif resolved_action == "curate":
                payload = self.run_auto_curate(force=args.force)
            else:
                print(f"Unknown reiji action: {resolved_action}")
                return 2
        except Exception as exc:  # noqa: BLE001
            err_payload = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if as_json:
                print(json.dumps(err_payload, ensure_ascii=False, indent=2))
            else:
                print(f"Error: {err_payload['error']}")
            return 1

        if as_json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            if resolved_action == "status":
                badge = self._format_badge_from_state(payload)
                print(badge["text"])
            else:
                print(json.dumps(payload, ensure_ascii=False))
        return 0

    def register_hooks(self, kernel: Any) -> None:
        """Bind ReijiKernel events and the host CLI status hook."""
        bind_fn: Callable[..., Any] | None = None
        if callable(getattr(kernel, "register_hooks", None)) and hasattr(kernel, "hooks"):
            bind_fn = kernel.register_hooks
        elif callable(getattr(kernel, "register_hook", None)):
            bind_fn = kernel.register_hook
        else:
            hooks_obj = getattr(kernel, "hooks", None)
            if hooks_obj is not None:
                for name in ("register", "on"):
                    candidate = getattr(hooks_obj, name, None)
                    if callable(candidate):
                        bind_fn = candidate
                        break
            if bind_fn is None:
                for name in ("register", "on"):
                    candidate = getattr(kernel, name, None)
                    if callable(candidate):
                        bind_fn = candidate
                        break
        if bind_fn is None:
            return

        def _on_thermal(payload: Any, **_kwargs: Any) -> None:
            self._on_radar_state_changed(payload)

        def _on_pool_changed(_payload: Any, **_kwargs: Any) -> None:
            self._trigger_ui_refresh()

        bind_fn("thermal.handoff_ready", _on_thermal)
        bind_fn("pool.archived", _on_pool_changed)
        bind_fn("render_status_lines", self.render_status_lines)

    # ------------------------------------------------------------------
    # Duck-typed desktop UI host registration
    # ------------------------------------------------------------------

    @staticmethod
    def _format_badge_from_state(state: Mapping[str, Any]) -> dict[str, str]:
        pool_count = int(state.get("pool", {}).get("active_count", 0))
        l1_count = int(state.get("l1_reviews", {}).get("pending_count", 0))
        roi_net = str(state.get("roi", {}).get("net_roi_usd", "0.0000000"))
        return {
            "text": f"🕰️ Pool {pool_count} · L1:{l1_count} · ROI ${roi_net}",
            "fg": THEME["accent_gold"],
            "bg": THEME["bg_card"],
        }

    def _header_badge_callback(self, *_args: Any, **_kwargs: Any) -> dict[str, str]:
        if self._closed:
            return {}
        state = self.collect_deck_state()
        return self._format_badge_from_state(state)

    def render_status_lines(self, *_args: Any, **_kwargs: Any) -> list[str]:
        if self._closed:
            return []
        return [self._header_badge_callback()["text"]]

    @staticmethod
    def _radar_markers_callback(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
        return [
            {
                "fraction": RADAR_COOLDOWN_FRACTION,
                "color": THEME["accent_gold"],
                "width": 1.5,
                "dash": (3, 2),
                "tag": "reiji_cooldown",
            }
        ]

    def _on_radar_state_changed(self, state: Any) -> None:
        if self._closed:
            return
        if isinstance(state, Mapping):
            snapshot = dict(state)
        elif callable(getattr(state, "to_dict", None)):
            snapshot = dict(state.to_dict())
        elif is_dataclass(state) and not isinstance(state, type):
            snapshot = asdict(state)
        else:
            snapshot = {"raw": repr(state)}
        if "remaining_sec" in snapshot:
            snapshot.setdefault("remaining_ttl_sec", snapshot["remaining_sec"])
        self._last_radar_state = snapshot
        was_in_radar_tick = self._in_radar_tick
        self._in_radar_tick = True
        try:
            self._trigger_ui_refresh()
        finally:
            self._in_radar_tick = was_in_radar_tick

    def _build_tk_tab(self, parent: Any) -> Any:
        """Lazily import tkinter and construct the Black/Gold/Crimson memory deck."""
        import tkinter as tk  # noqa: PLC0415 — lazy UI import
        from tkinter import ttk  # noqa: PLC0415 — lazy UI import

        root_frame = tk.Frame(parent, bg=THEME["bg_root"], padx=10, pady=10)
        root_frame.pack(fill="both", expand=True)

        # Header row
        header = tk.Frame(root_frame, bg=THEME["bg_root"])
        header.pack(fill="x", pady=(0, 8))

        tk.Label(
            header,
            text="🕰️ 零时迷子 · Temporal Memory & L1 Audit Deck",
            fg=THEME["accent_gold"],
            bg=THEME["bg_root"],
            font=("Segoe UI", 11, "bold"),
        ).pack(side="left")

        status_var = tk.StringVar(value="就绪")

        # KPI cards row
        kpi_row = tk.Frame(root_frame, bg=THEME["bg_root"])
        kpi_row.pack(fill="x", pady=(0, 8))

        pool_var = tk.StringVar(value="Pool: 0/8")
        roi_var = tk.StringVar(value="ROI: $0.0000000 | Flash: $0.0000000")
        vault_var = tk.StringVar(value="Vault: 0 epochs / 0 cards")
        radar_var = tk.StringVar(value="Radar: 60s/250s cooldown | idle")

        def _make_kpi(title: str, var: Any, accent: str) -> Any:
            card = tk.Frame(
                kpi_row,
                bg=THEME["bg_card"],
                highlightbackground=THEME["border"],
                highlightthickness=1,
                padx=8,
                pady=6,
            )
            card.pack(side="left", fill="both", expand=True, padx=3)
            tk.Label(
                card,
                text=title,
                fg=accent,
                bg=THEME["bg_card"],
                font=("Segoe UI", 9, "bold"),
                anchor="w",
            ).pack(fill="x")
            tk.Label(
                card,
                textvariable=var,
                fg=THEME["fg_primary"],
                bg=THEME["bg_card"],
                font=("Consolas", 9),
                anchor="w",
                justify="left",
            ).pack(fill="x", pady=(2, 0))
            return card

        _make_kpi("活跃记忆池", pool_var, THEME["accent_gold"])
        _make_kpi("蜂群 & 7位小数 ROI", roi_var, THEME["accent_emerald"])
        _make_kpi("纪元冷库", vault_var, THEME["accent_gold"])
        _make_kpi("250s 缓存余温", radar_var, THEME["accent_crimson"])

        workspace = tk.Frame(root_frame, bg=THEME["bg_root"])
        workspace.pack(fill="both", expand=True)
        operations = tk.Frame(workspace, bg=THEME["bg_root"])
        operations.pack(side="left", fill="both", expand=True, padx=(0, 8))

        # Active pool snapshot box
        pool_box = tk.Frame(
            operations,
            bg=THEME["bg_card"],
            highlightbackground=THEME["border"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        pool_box.pack(fill="x", pady=(0, 8))
        tk.Label(
            pool_box,
            text="活跃事件快照",
            fg=THEME["accent_gold"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill="x")
        pool_listbox = tk.Listbox(
            pool_box,
            height=4,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            selectbackground=THEME["accent_gold"],
            selectforeground=THEME["bg_root"],
            exportselection=False,
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 9),
        )
        pool_listbox.pack(fill="x", pady=(4, 0))
        pool_controls = tk.Frame(pool_box, bg=THEME["bg_card"])
        pool_controls.pack(fill="x", pady=(4, 0))
        ttk.Label(pool_controls, text="归档域").pack(side="left")
        archive_domain = ttk.Combobox(
            pool_controls, values=LOCKED_DOMAINS, state="readonly", width=10,
        )
        archive_domain.set("proj")
        archive_domain.pack(side="left", padx=4)

        # L1 pending reviews audit panel
        l1_box = tk.Frame(
            operations,
            bg=THEME["bg_card"],
            highlightbackground=THEME["accent_crimson"],
            highlightthickness=1,
            padx=8,
            pady=6,
        )
        l1_box.pack(fill="both", expand=True)

        l1_header = tk.Frame(l1_box, bg=THEME["bg_card"])
        l1_header.pack(fill="x")
        l1_title_var = tk.StringVar(value="L1 受保护记忆待审队列 (0)")
        tk.Label(
            l1_header,
            textvariable=l1_title_var,
            fg=THEME["accent_crimson"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")

        l1_listbox = tk.Listbox(
            l1_box,
            height=6,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            selectbackground=THEME["accent_crimson"],
            selectforeground=THEME["fg_primary"],
            exportselection=False,
            borderwidth=0,
            highlightthickness=0,
            font=("Consolas", 9),
        )
        l1_listbox.pack(fill="both", expand=True, pady=(4, 6))

        controls = tk.Frame(l1_box, bg=THEME["bg_card"])
        controls.pack(fill="x")

        tk.Label(
            controls,
            text="驳回原因:",
            fg=THEME["fg_muted"],
            bg=THEME["bg_card"],
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(0, 4))

        reason_entry = tk.Entry(
            controls,
            bg=THEME["bg_panel"],
            fg=THEME["fg_primary"],
            insertbackground=THEME["accent_gold"],
            relief="flat",
            width=26,
        )
        reason_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))

        cards_box = tk.Frame(workspace, bg=THEME["bg_card"], padx=8, pady=6)
        cards_box.pack(side="right", fill="both", expand=True)
        search_controls = tk.Frame(cards_box, bg=THEME["bg_card"])
        search_controls.pack(fill="x")
        ttk.Label(search_controls, text="记忆卡检索").pack(side="left")
        query_entry = ttk.Entry(search_controls, width=16)
        query_entry.pack(side="left", fill="x", expand=True, padx=4)
        search_domain = ttk.Combobox(
            search_controls, values=("全部域", *LOCKED_DOMAINS), state="readonly", width=10,
        )
        search_domain.current(0)
        search_domain.pack(side="left")
        include_inactive = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            search_controls, text="含失效卡", variable=include_inactive,
        ).pack(side="left", padx=4)

        card_listbox = tk.Listbox(
            cards_box, height=5, bg=THEME["bg_panel"], fg=THEME["fg_primary"],
            selectbackground=THEME["accent_gold"], selectforeground=THEME["bg_root"],
            exportselection=False, borderwidth=0, highlightthickness=0,
        )
        card_listbox.pack(fill="both", expand=True, pady=(4, 0))
        card_controls = tk.Frame(cards_box, bg=THEME["bg_card"])
        card_controls.pack(fill="x", pady=4)

        def _readonly_text(parent: Any, *, height: int) -> Any:
            frame = tk.Frame(parent, bg=THEME["bg_panel"])
            frame.pack(fill="x")
            view = tk.Text(
                frame, height=height, width=38, wrap="word", state="disabled",
                bg=THEME["bg_panel"], fg=THEME["fg_primary"], relief="flat", padx=6, pady=4,
            )
            scrollbar = ttk.Scrollbar(frame, orient="vertical", command=view.yview)
            scrollbar.pack(side="right", fill="y")
            view.configure(yscrollcommand=scrollbar.set)
            view.pack(side="left", fill="both", expand=True)
            return view

        evidence_text = _readonly_text(cards_box, height=6)
        security_text = _readonly_text(root_frame, height=2)

        def _set_text(view: Any, value: str) -> None:
            view.configure(state="normal")
            view.delete("1.0", tk.END)
            view.insert("1.0", value)
            view.configure(state="disabled")

        pool_ids: list[str] = []
        pending_ids: list[str] = []
        card_ids: list[str] = []
        applied_search: tuple[str, str | None, bool] = ("", None, False)
        inspected_id: str | None = None
        seal_status = ""

        def _selected_id(listbox: Any, ids: list[str]) -> str | None:
            selection = listbox.curselection()
            return ids[selection[0]] if selection else None

        def _update_list(listbox: Any, ids: list[str], rows: list[tuple[str, str]]) -> None:
            selected = _selected_id(listbox, ids)
            new_ids = [item_id for item_id, _ in rows]
            labels = tuple(label for _, label in rows)
            if new_ids == ids and labels == listbox.get(0, tk.END):
                return
            ids[:] = new_ids
            listbox.delete(0, tk.END)
            if labels:
                listbox.insert(tk.END, *labels)
            if selected in ids:
                index = ids.index(selected)
                listbox.selection_set(index)
                listbox.see(index)

        def _refresh_radar() -> None:
            radar = self._last_radar_state
            phase = radar.get("phase", "idle")
            ttl = radar.get("remaining_ttl_sec", RADAR_TTL_SEC)
            radar_var.set(f"Phase: {phase} | TTL: {ttl}s (cooldown 60s)")

        def _clear_evidence(_event: Any = None) -> None:
            nonlocal inspected_id
            if inspected_id is not None and inspected_id != _selected_id(card_listbox, card_ids):
                inspected_id = None
                _set_text(evidence_text, "")

        def _refresh_cards(search: tuple[str, str | None, bool]) -> None:
            query, domain, inactive = search
            cards = self.query_cards(query, domain=domain, include_inactive=inactive)
            _update_list(card_listbox, card_ids, [
                (card["card_id"], f"[{card['domain']} · {card['lifecycle_status']}] {card['title']}")
                for card in cards
            ])
            _clear_evidence()

        def _search_cards(_event: Any = None) -> None:
            nonlocal applied_search
            domain = None if search_domain.current() == 0 else search_domain.get()
            search = (query_entry.get(), domain, include_inactive.get())
            try:
                _refresh_cards(search)
            except Exception as exc:  # noqa: BLE001 — surface recoverable UI errors
                status_var.set(f"检索失败：{exc}")
                return
            applied_search = search
            status_var.set(f"显示 {len(card_ids)} 张记忆卡")

        def _refresh() -> None:
            if self._closed:
                return
            if not root_frame.winfo_exists():
                raise RuntimeError("tab widget destroyed")
            _refresh_radar()
            if self._in_radar_tick:
                return
            state = self.collect_deck_state()

            pool = state["pool"]
            pool_var.set(
                f"Active: {pool['active_count']}/{pool['max_events']} (Total: {pool['total_count']})"
            )

            roi = state["roi"]
            swarm = state["swarm"]
            alert_tag = " [TAX ALERT]" if roi.get("tax_alert") else ""
            roi_var.set(
                f"Net: ${roi.get('net_roi_usd', '0.0000000')} | "
                f"Flash: ${roi.get('flash_cost_usd', '0.0000000')} | "
                f"Swarm: {swarm.get('calls_count', 0)}{alert_tag}"
            )

            vault = state["vault"]
            vault_var.set(
                f"Epochs: {vault.get('epochs_count', 0)} | "
                f"Archived: {vault.get('archived_cards_count', 0)} | "
                f"Stubs: {state['cards'].get('cold_stubs', 0)}"
            )

            _update_list(pool_listbox, pool_ids, [
                (ev["event_id"], f"[{ev['status']}] {ev['event_id']} · {ev['title']}")
                for ev in pool["events"]
            ])

            pending_items = state["l1_reviews"].get("pending", [])
            l1_title_var.set(f"L1 受保护记忆待审队列 ({len(pending_items)})")
            _update_list(l1_listbox, pending_ids, [
                (
                    item["review_id"],
                    f"{item['review_id']} | {item['op_kind']} → {item['target_card_id']} "
                    f"by {item['actor']} ({item['reason']})",
                )
                for item in pending_items
            ])
            audit = state["audit"]
            audit_status = "通过" if audit["ok"] else "异常"
            _set_text(security_text, f"审计链{audit_status} · 已查 {audit['checked']} 条{seal_status}")
            try:
                _refresh_cards(applied_search)
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"记忆卡列表刷新失败：{exc}")

        def _inspect_selected(_event: Any = None) -> None:
            nonlocal inspected_id
            card_id = _selected_id(card_listbox, card_ids)
            if not card_id:
                status_var.set("请先选择一张记忆卡")
                return
            try:
                report = self.inspect_card(card_id)
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"读取证据失败：{exc}")
                return
            card = report["card"]
            lines = [f"{card['title']} · {card_id}"]
            for span in card["spans"]:
                lines.append(f"{span['episode_id']} · #{span['turn_start']}–{span['turn_end']}")
            if not report["evidence"]:
                lines.append("当前账本无可读证据")
            for turn in report["evidence"]:
                lines.append(f"\n#{turn['turn_id']} · {turn['role']}\n{turn['content']}")
            _set_text(evidence_text, "\n".join(lines))
            inspected_id = card_id

        def _revoke_selected() -> None:
            card_id = _selected_id(card_listbox, card_ids)
            if not card_id:
                status_var.set("请先选择一张记忆卡")
                return
            try:
                decision = self.revoke_card_safe(card_id)
                if decision["status"] == "pending_approval":
                    status_var.set(f"撤销请求已提交 L1 待审 · {decision['review_id']}")
                elif decision.get("revoked"):
                    status_var.set(f"已撤销 {card_id}")
                else:
                    status_var.set(f"未撤销 {card_id} · {decision['status']}")
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"撤销失败：{exc}")

        def _archive_selected(*, hibernate: bool = False) -> None:
            event_id = _selected_id(pool_listbox, pool_ids)
            if not event_id:
                status_var.set("请先选择一条活跃事件")
                return
            action = "休眠" if hibernate else "归档"
            try:
                card = self.archive_pool_item(event_id, domain=archive_domain.get(), hibernate=hibernate)
                status_var.set(f"已{action} · {card['card_id']}")
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"{action}失败：{exc}")

        def _curate() -> None:
            try:
                report = self.run_auto_curate()
                if report.get("skipped") and report.get("reason") == "runner_unconfigured":
                    status_var.set("馆长整备已跳过 · 当前未配置模型")
                elif report.get("skipped"):
                    status_var.set(f"馆长整备已跳过 · {report.get('reason', '')}")
                else:
                    status_var.set("馆长整备完成" if report.get("ok") else "馆长整备失败")
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"馆长整备失败：{exc}")

        def _verify() -> None:
            nonlocal seal_status
            try:
                report = self.verify_security()
                seals = report["card_seals"]
                result = "通过" if seals["ok"] else "异常"
                seal_status = f" · 上次封签校验{result}（{seals['checked']} 张）"
                _refresh()
                audit = report["audit_chain"]
                if report["ok"]:
                    status_var.set("安全校验通过")
                elif not audit["ok"]:
                    status_var.set(f"审计链异常 · {audit['reason']}")
                else:
                    status_var.set("记忆卡封签校验发现异常")
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"安全校验失败：{exc}")

        def _approve_selected() -> dict[str, Any] | None:
            rid = _selected_id(l1_listbox, pending_ids)
            if not rid:
                status_var.set("请先选择一条待审 L1 记录")
                return None
            try:
                res = self.approve_l1(rid, approver="panel_admin")
                status_var.set(f"已批准 {rid} (audit #{res.get('audit_seq')})")
                return res
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"批准失败: {exc}")
                return None

        def _reject_selected() -> dict[str, Any] | None:
            rid = _selected_id(l1_listbox, pending_ids)
            if not rid:
                status_var.set("请先选择一条待审 L1 记录")
                return None
            reason_text = reason_entry.get().strip()
            try:
                res = self.reject_l1(rid, reason=reason_text, reviewer="panel_admin")
                reason_entry.delete(0, tk.END)
                status_var.set(f"已驳回 {rid} (audit #{res.get('audit_seq')})")
                return res
            except Exception as exc:  # noqa: BLE001
                status_var.set(f"驳回失败: {exc}")
                return None

        ttk.Button(search_controls, text="检索", command=_search_cards).pack(side="left")
        query_entry.bind("<Return>", _search_cards)
        card_listbox.bind("<<ListboxSelect>>", _clear_evidence)
        card_listbox.bind("<Double-Button-1>", _inspect_selected)
        ttk.Button(card_controls, text="查看证据", command=_inspect_selected).pack(side="left")
        ttk.Button(card_controls, text="撤销卡片", command=_revoke_selected).pack(side="left", padx=4)
        ttk.Button(pool_controls, text="归档", command=_archive_selected).pack(side="left")
        ttk.Button(
            pool_controls, text="休眠", command=lambda: _archive_selected(hibernate=True),
        ).pack(side="left", padx=4)
        ttk.Button(header, text="馆长整备", command=_curate).pack(side="right", padx=4)
        ttk.Button(header, text="安全校验", command=_verify).pack(side="right")

        tk.Button(
            controls,
            text="✓ 批准 L1",
            command=_approve_selected,
            bg=THEME["accent_emerald"],
            fg=THEME["bg_root"],
            activebackground=THEME["accent_gold"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left", padx=(0, 4))

        tk.Button(
            controls,
            text="✕ 驳回 L1",
            command=_reject_selected,
            bg=THEME["accent_crimson"],
            fg=THEME["fg_primary"],
            activebackground="#991b1b",
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="left")

        tk.Button(
            header,
            text="↻ 刷新",
            command=_refresh,
            bg=THEME["bg_panel"],
            fg=THEME["accent_gold"],
            activebackground=THEME["accent_gold"],
            activeforeground=THEME["bg_root"],
            relief="flat",
            padx=8,
            pady=2,
        ).pack(side="right")

        tk.Label(
            root_frame,
            textvariable=status_var,
            fg=THEME["fg_muted"],
            bg=THEME["bg_root"],
            font=("Segoe UI", 8),
            anchor="w",
        ).pack(fill="x", pady=(6, 0))

        self._ui_refresh_hooks.append(_refresh)
        _refresh()

        # Expose lightweight handles for deterministic testing & host refreshes
        root_frame._reiji_refresh = _refresh  # type: ignore[attr-defined]
        root_frame._reiji_approve_selected = _approve_selected  # type: ignore[attr-defined]
        root_frame._reiji_reject_selected = _reject_selected  # type: ignore[attr-defined]
        root_frame._reiji_l1_listbox = l1_listbox  # type: ignore[attr-defined]
        root_frame._reiji_reason_entry = reason_entry  # type: ignore[attr-defined]
        root_frame._reiji_status_var = status_var  # type: ignore[attr-defined]
        root_frame._reiji_radar_var = radar_var  # type: ignore[attr-defined]
        root_frame._reiji_card_listbox = card_listbox  # type: ignore[attr-defined]
        root_frame._reiji_inspect_selected = _inspect_selected  # type: ignore[attr-defined]
        root_frame._reiji_evidence_text = evidence_text  # type: ignore[attr-defined]
        root_frame._reiji_status_text = security_text  # type: ignore[attr-defined]
        return root_frame

    def register_ui(self, ui_host: Any) -> dict[str, bool]:
        """Safely attach UI surfaces to any duck-typed host exposing optional slots."""
        mounted: dict[str, bool] = {
            "add_tab": False,
            "format_header_badge": False,
            "add_radar_markers": False,
            "on_radar_state_changed": False,
        }

        add_tab = getattr(ui_host, "add_tab", None)
        if callable(add_tab):
            add_tab(
                TAB_ID,
                TAB_TITLE,
                self._build_tk_tab,
                on_select=self._trigger_ui_refresh,
                on_refresh=self._trigger_ui_refresh,
            )
            mounted["add_tab"] = True

        format_header_badge = getattr(ui_host, "format_header_badge", None)
        if callable(format_header_badge):
            format_header_badge(self._header_badge_callback)
            mounted["format_header_badge"] = True

        add_radar_markers = getattr(ui_host, "add_radar_markers", None)
        if callable(add_radar_markers):
            add_radar_markers(self._radar_markers_callback)
            mounted["add_radar_markers"] = True

        on_radar_state_changed = getattr(ui_host, "on_radar_state_changed", None)
        if callable(on_radar_state_changed):
            on_radar_state_changed(self._on_radar_state_changed)
            mounted["on_radar_state_changed"] = True

        return mounted


def create_plugin(
    *,
    home: Path | str | None = None,
    db_path: Path | str | None = None,
    engine: ReijiMemoryEngine | None = None,
    load_plugins: bool = True,
) -> StarPanelBridgePlugin:
    """Factory returning a configured :class:`StarPanelBridgePlugin` instance."""
    return StarPanelBridgePlugin(
        home=home, db_path=db_path, engine=engine, load_plugins=load_plugins,
    )


__all__ = [
    "PLUGIN_DESCRIPTION",
    "PLUGIN_NAME",
    "RADAR_COOLDOWN_FRACTION",
    "RADAR_COOLDOWN_SEC",
    "RADAR_TTL_SEC",
    "StarPanelBridgePlugin",
    "TAB_ID",
    "TAB_TITLE",
    "THEME",
    "create_plugin",
]
