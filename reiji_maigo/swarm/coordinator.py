"""Unified memory swarm coordinator and industrial-grade telemetry pulse panel.

``SwarmCoordinator`` wires together the three physically isolated swarm workers:
  - **Scribe** (速记蜂): shadow digestion of undigested turns into ActivePool
    and Level-2 staging notes, optionally via a non-blocking ``AsyncScribeWorker``.
  - **Scout** (侦察蜂): strictly read-only 3-layer deep reconnaissance returning
    compact, source-cited ``ScoutBriefing`` payloads.
  - **Archivist** (子夜馆长蜂): midnight curation, chain compaction, card archival,
    TEPA bitemporal conflict resolution, and Level-3 backfill distillation.

When no LLM runner is configured (e.g. missing ``REIJI_FLASH_API_KEY`` /
``REIJI_FLASH_BASE_URL`` and no kernel ``extractor`` provider), ``status`` /
``pulse_summary`` / ``render_pulse_banner`` remain 100% operational with
``runner=unconfigured`` and live local SQLite telemetry.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import ctypes
from datetime import UTC, datetime
import json
import logging
import os
from pathlib import Path
import threading
import time
from typing import TYPE_CHECKING, Any
import uuid

from reiji_maigo.security.vault import _file_lock
from reiji_maigo.swarm.archivist import (
    ARCHIVIST_L0_PREFIX,
    ArchivistAgent,
    ArchivistReport,
)
from reiji_maigo.swarm.guards import (
    ArchivistCapabilities,
    ScoutCapabilities,
    ScribeCapabilities,
    ensure_swarm_tables,
)
from reiji_maigo.swarm.runner import (
    ENV_FLASH_API_KEY,
    ENV_FLASH_BASE_URL,
    CallableFlashRunner,
    HttpFlashRunner,
    SwarmModelRunner,
    SwarmRunnerError,
    compute_prefix_sha256,
)
from reiji_maigo.swarm.scout import (
    SCOUT_L0_PREFIX,
    ScoutAgent,
    ScoutBriefing,
)
from reiji_maigo.swarm.scribe import (
    DEFAULT_WATERMARK_KEY,
    SCRIBE_L0_PREFIX,
    AsyncScribeWorker,
    ScribeAgent,
    ScribeDigestReport,
)

if TYPE_CHECKING:
    from reiji_maigo.engine import ReijiMemoryEngine


def _resolve_runner(
    engine: ReijiMemoryEngine,
    explicit_runner: SwarmModelRunner | Any | None,
    *,
    env: Mapping[str, str] | None = None,
    read_only: bool = False,
) -> tuple[SwarmModelRunner | None, str]:
    """Resolve a SwarmModelRunner from explicit arg, env vars, or kernel extractor."""
    if explicit_runner is not None:
        if callable(getattr(explicit_runner, "run_shadow_json", None)):
            return explicit_runner, "explicit"
        if callable(explicit_runner):
            return CallableFlashRunner(explicit_runner), "explicit"
        raise TypeError(
            "runner must implement run_shadow_json(...) or be a callable compatible with CallableFlashRunner"
        )

    source_env: Mapping[str, str] = os.environ if env is None else env
    base_url = source_env.get(ENV_FLASH_BASE_URL, "").strip()
    api_key = source_env.get(ENV_FLASH_API_KEY, "").strip()
    if base_url and api_key:
        return HttpFlashRunner(env=source_env), "env"

    vault = getattr(engine, "vault", None)
    if vault is not None and callable(getattr(vault, "load", None)):
        try:
            vault_data = vault.load(strict=read_only)
        except Exception:
            vault_data = {}
        if isinstance(vault_data, Mapping):
            v_base = str(vault_data.get("flash_base_url") or "").strip()
            v_key = str(vault_data.get("flash_api_key") or "").strip()
            merged_base = base_url or v_base
            merged_key = api_key or v_key
            if merged_base and merged_key:
                merged_env = dict(source_env)
                merged_env[ENV_FLASH_BASE_URL] = merged_base
                merged_env[ENV_FLASH_API_KEY] = merged_key
                v_model = str(vault_data.get("flash_model") or "").strip()
                if v_model and not merged_env.get("REIJI_FLASH_MODEL", "").strip():
                    merged_env["REIJI_FLASH_MODEL"] = v_model
                return HttpFlashRunner(env=merged_env), "vault"

    kernel = getattr(engine, "kernel", None)
    if kernel is not None and callable(getattr(kernel, "get_provider", None)):
        try:
            extractor = kernel.get_provider("extractor")
        except Exception:
            extractor = None
        if extractor is not None:
            if callable(getattr(extractor, "run_shadow_json", None)):
                return extractor, "kernel_extractor"
            if callable(extractor):
                return CallableFlashRunner(extractor), "kernel_extractor"

    return None, "unconfigured"


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


_CURATE_STATE_FILENAME = "swarm_curate_state.json"
_CURATE_LOCK_FILENAME = "swarm_curate.lock"
_CURATE_LOCK_STALE_SEC = 600.0


def _parse_iso_to_epoch(now_iso: str | None) -> tuple[float, str]:
    if now_iso is not None and str(now_iso).strip():
        raw = str(now_iso).strip()
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp(), raw
    now_dt = datetime.now(UTC)
    return now_dt.timestamp(), now_dt.isoformat()


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            open_process = kernel32.OpenProcess
            open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            open_process.restype = wintypes.HANDLE

            get_exit_code = kernel32.GetExitCodeProcess
            get_exit_code.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            get_exit_code.restype = wintypes.BOOL

            close_handle = kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL

            process_query_limited = 0x1000
            still_active = 259
            handle = open_process(process_query_limited, False, int(pid))
            if not handle:
                err = ctypes.get_last_error()
                # ERROR_ACCESS_DENIED (5) means process exists but we lack query rights.
                return err == 5
            try:
                exit_code = wintypes.DWORD(0)
                if get_exit_code(handle, ctypes.byref(exit_code)):
                    return int(exit_code.value) == still_active
                return True
            finally:
                close_handle(handle)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _is_curate_lock_stale(lock_path: Path, *, stale_sec: float = _CURATE_LOCK_STALE_SEC) -> bool:
    if not lock_path.exists():
        return True
    now_wall = time.time()
    created_epoch: float | None = None
    pid: int | None = None
    try:
        raw = lock_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if isinstance(data, Mapping):
            raw_epoch = data.get("heartbeat_epoch", data.get("created_epoch"))
            if isinstance(raw_epoch, (int, float)) and not isinstance(raw_epoch, bool):
                created_epoch = float(raw_epoch)
            raw_pid = data.get("pid")
            if isinstance(raw_pid, int) and not isinstance(raw_pid, bool):
                pid = raw_pid
    except (OSError, ValueError):
        created_epoch = None
    if pid is not None and not _is_pid_alive(pid):
        return True
    if created_epoch is None:
        try:
            created_epoch = float(lock_path.stat().st_mtime)
        except OSError:
            return True
    return now_wall - created_epoch >= stale_sec


def _acquire_curate_lock(
    lock_path: Path, *, stale_sec: float = _CURATE_LOCK_STALE_SEC, owner_token: str | None = None,
) -> bool:
    try:
        with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
            if not _is_curate_lock_stale(lock_path, stale_sec=stale_sec):
                return False
            now = time.time()
            _save_curate_state(lock_path, {
                "pid": os.getpid(), "owner_token": owner_token or uuid.uuid4().hex,
                "created_epoch": now, "heartbeat_epoch": now,
            })
            return True
    except OSError:
        return False


def _refresh_curate_lock_heartbeat(lock_path: Path, owner_token: str) -> bool:
    try:
        with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
            data = _load_curate_state(lock_path)
            if data.get("owner_token") != owner_token:
                return False
            data["heartbeat_epoch"] = time.time()
            _save_curate_state(lock_path, data)
            return True
    except OSError:
        return False


def _save_curate_state_if_owned(
    lock_path: Path, owner_token: str, state_path: Path, state: Mapping[str, Any],
) -> bool:
    with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
        if _load_curate_state(lock_path).get("owner_token") != owner_token:
            return False
        _save_curate_state(state_path, state)
        return True


def _release_curate_lock(lock_path: Path, *, owner_token: str | None = None) -> None:
    with _file_lock(lock_path.with_name(f"{lock_path.name}.guard")):
        data = _load_curate_state(lock_path)
        if (data.get("owner_token") != owner_token if owner_token is not None
                else data.get("pid") != os.getpid()):
            return
        lock_path.unlink(missing_ok=True)


def _load_curate_state(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return dict(data) if isinstance(data, Mapping) else {}
    except Exception:
        return {}


def _save_curate_state(state_path: Path, state: Mapping[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = state_path.with_name(f"{state_path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(dict(state), ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, state_path)
    finally:
        tmp.unlink(missing_ok=True)


class SwarmCoordinator:
    """Unified controller for Reiji-Maigo's headless three-worker memory swarm."""

    def __init__(
        self,
        engine: ReijiMemoryEngine,
        runner: SwarmModelRunner | None = None,
        *,
        async_scribe: bool = False,
        debounce_sec: float = 2.0,
        read_only: bool = False,
    ) -> None:
        if engine is None or not hasattr(engine, "db"):
            raise TypeError("engine must be a ReijiMemoryEngine instance")
        if isinstance(debounce_sec, bool) or not isinstance(debounce_sec, (int, float)) or debounce_sec < 0:
            raise ValueError("debounce_sec must be a non-negative number")

        self._engine: ReijiMemoryEngine = engine
        self._debounce_sec: float = float(debounce_sec)
        self._async_scribe_requested: bool = bool(async_scribe)
        self._scribe_lock = threading.Lock()
        self._curate_guard_tls = threading.local()

        self._scribe_caps = ScribeCapabilities(engine, ensure_tables=not read_only)
        self._scout_caps = ScoutCapabilities(engine, ensure_tables=not read_only)
        self._archivist_caps = ArchivistCapabilities(engine, ensure_tables=not read_only)

        resolved_runner, runner_source = _resolve_runner(engine, runner, read_only=read_only)
        self._runner: SwarmModelRunner | None = resolved_runner
        self._runner_source: str = runner_source

        self._scribe: ScribeAgent | None = None
        self._scout: ScoutAgent | None = None
        self._archivist: ArchivistAgent | None = None
        self._async_worker: AsyncScribeWorker | None = None

        if self._runner is not None:
            self._scribe = ScribeAgent(self._scribe_caps, self._runner)
            self._scout = ScoutAgent(self._scout_caps, self._runner)
            self._archivist = ArchivistAgent(self._archivist_caps, self._runner)
            if self._async_scribe_requested and not read_only:
                self._async_worker = AsyncScribeWorker(
                    self._scribe,
                    debounce_sec=self._debounce_sec,
                )

    @property
    def engine(self) -> ReijiMemoryEngine:
        return self._engine

    @property
    def runner(self) -> SwarmModelRunner | None:
        return self._runner

    @property
    def is_configured(self) -> bool:
        return self._runner is not None

    @property
    def runner_source(self) -> str:
        return self._runner_source

    @property
    def scribe(self) -> ScribeAgent | None:
        return self._scribe

    @property
    def scout(self) -> ScoutAgent | None:
        return self._scout

    @property
    def archivist(self) -> ArchivistAgent | None:
        return self._archivist

    @property
    def async_worker(self) -> AsyncScribeWorker | None:
        return self._async_worker

    def _require_configured_runner(self, action: str) -> SwarmModelRunner:
        if self._runner is None:
            raise SwarmRunnerError(
                f"Cannot execute swarm {action!r}: runner is unconfigured. "
                f"Set {ENV_FLASH_BASE_URL} and {ENV_FLASH_API_KEY} or register a kernel 'extractor' provider."
            )
        return self._runner

    def _latest_turn_id(self, episode_id: str | None = None) -> int:
        with self._engine.db.read_connection() as conn:
            if episode_id:
                row = conn.execute(
                    "SELECT COALESCE(MAX(turn_id), 0) AS max_id FROM raw_turns WHERE episode_id = ?",
                    (episode_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COALESCE(MAX(turn_id), 0) AS max_id FROM raw_turns"
                ).fetchone()
        return int(row["max_id"]) if row is not None else 0

    def on_turn_completed(
        self,
        episode_id: str,
        role: str,
        content: str,
        *,
        record_turn: bool = True,
        origin_trust: str = "user_verified",
    ) -> int:
        """Record a completed turn (optional) and notify the async Scribe worker if active."""
        if record_turn:
            turn_id = self._engine.append_turn(
                episode_id,
                role,
                content,
                origin_trust=origin_trust,
            )
        else:
            turn_id = self._latest_turn_id(episode_id)
            if turn_id == 0:
                turn_id = self._latest_turn_id(None)

        if self._async_worker is not None and turn_id > 0:
            self._async_worker.notify(episode_id, turn_id)

        return int(turn_id)

    def flush_scribe(self, *, timeout: float | None = 5.0) -> bool:
        """Wait for any pending debounced async Scribe batch to drain."""
        if self._async_worker is None:
            return True
        return self._async_worker.flush(timeout=timeout)

    def run_scribe_now(self, *, now_iso: str | None = None) -> ScribeDigestReport:
        """Synchronously digest pending raw turns into ActivePool via ScribeAgent."""
        self._require_configured_runner("scribe")
        assert self._scribe is not None
        with self._scribe_lock:
            return self._scribe.digest_once(
                now_iso=now_iso, before_commit=getattr(self._curate_guard_tls, "before_commit", None),
            )

    def dispatch_scout(
        self,
        query: str,
        *,
        domain: str | None = None,
        hint_tags: Iterable[str] = (),
    ) -> ScoutBriefing:
        """Dispatch the read-only ScoutAgent for 3-layer deep reconnaissance."""
        self._require_configured_runner("scout")
        assert self._scout is not None
        return self._scout.investigate(query, domain=domain, hint_tags=hint_tags)

    def run_midnight_archivist(self, *, now_iso: str | None = None) -> ArchivistReport:
        """Drain pending async scribe batches (if any) and execute midnight curation."""
        self._require_configured_runner("midnight")
        assert self._archivist is not None
        if self._async_worker is not None:
            self._async_worker.flush(timeout=5.0)
        return self._archivist.curate_midnight(
            now_iso=now_iso, before_commit=getattr(self._curate_guard_tls, "before_commit", None),
        )

    def _count_undigested_turns(self) -> tuple[int, int]:
        watermark = int(self._scribe_caps.get_watermark(DEFAULT_WATERMARK_KEY))
        with self._engine.db.read_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM raw_turns WHERE turn_id > ?",
                (watermark,),
            ).fetchone()
        undigested = int(row["cnt"]) if row is not None else 0
        return watermark, undigested

    def auto_curate(
        self,
        *,
        min_undigested: int = 12,
        max_batches: int = 2,
        scribe_cooldown_sec: float = 300.0,
        midnight_cooldown_sec: float = 43200.0,
        force: bool = False,
        now_iso: str | None = None,
    ) -> dict[str, Any]:
        """Throttled, single-instance auto-curation for Scribe backlog and midnight triage."""
        if isinstance(min_undigested, bool) or not isinstance(min_undigested, int) or min_undigested < 0:
            raise ValueError("min_undigested must be a non-negative int")
        if isinstance(max_batches, bool) or not isinstance(max_batches, int) or max_batches < 1:
            raise ValueError("max_batches must be an int >= 1")
        if (
            isinstance(scribe_cooldown_sec, bool)
            or not isinstance(scribe_cooldown_sec, (int, float))
            or scribe_cooldown_sec < 0
        ):
            raise ValueError("scribe_cooldown_sec must be a non-negative number")
        if (
            isinstance(midnight_cooldown_sec, bool)
            or not isinstance(midnight_cooldown_sec, (int, float))
            or midnight_cooldown_sec < 0
        ):
            raise ValueError("midnight_cooldown_sec must be a non-negative number")

        if not self.is_configured:
            return {"ok": True, "skipped": True, "reason": "runner_unconfigured"}

        home = Path(self._engine.home)
        lock_path = home / _CURATE_LOCK_FILENAME
        state_path = home / _CURATE_STATE_FILENAME

        owner_token = uuid.uuid4().hex
        if not _acquire_curate_lock(lock_path, stale_sec=_CURATE_LOCK_STALE_SEC, owner_token=owner_token):
            return {"ok": True, "skipped": True, "reason": "locked"}

        stop_event, lock_lost = threading.Event(), threading.Event()
        class _CurateLockLostError(RuntimeError):
            pass

        def _ensure_lock_owned() -> None:
            if lock_lost.is_set() or not _refresh_curate_lock_heartbeat(lock_path, owner_token):
                lock_lost.set()
                raise _CurateLockLostError("Curation lock ownership lost")

        def heartbeat() -> None:
            while not stop_event.wait(max(0.05, min(_CURATE_LOCK_STALE_SEC / 3.0, 60.0))):
                if not _refresh_curate_lock_heartbeat(lock_path, owner_token):
                    lock_lost.set()
                    return
        hb_thread = threading.Thread(target=heartbeat, daemon=True)
        started = time.monotonic()
        self._curate_guard_tls.before_commit = _ensure_lock_owned
        try:
            hb_thread.start()
            now_epoch, effective_now_iso = _parse_iso_to_epoch(now_iso)
            state = _load_curate_state(state_path)
            watermark_before, undigested_before = self._count_undigested_turns()

            last_scribe_epoch = _safe_float(state.get("last_scribe_epoch"), 0.0)
            scribe_elapsed = (now_epoch - last_scribe_epoch) if last_scribe_epoch > 0 else float("inf")
            scribe_in_cooldown = (
                (not force)
                and (scribe_cooldown_sec > 0)
                and (scribe_elapsed < float(scribe_cooldown_sec))
            )
            scribe_threshold_met = (undigested_before >= min_undigested) or (force and undigested_before > 0)
            should_run_scribe = scribe_threshold_met and (not scribe_in_cooldown)

            batches_run = 0
            turns_digested = 0
            created_ids: list[str] = []
            updated_ids: list[str] = []
            watermark_after = watermark_before

            if should_run_scribe:
                for _ in range(max_batches):
                    if lock_lost.is_set() or not _refresh_curate_lock_heartbeat(lock_path, owner_token):
                        return {"ok": False, "skipped": True, "reason": "lock_lost"}
                    try:
                        report = self.run_scribe_now(now_iso=now_iso)
                    except _CurateLockLostError:
                        raise
                    except Exception:
                        state["last_scribe_epoch"] = round(now_epoch, 3)
                        state["last_scribe_iso"] = effective_now_iso
                        if lock_lost.is_set() or not _save_curate_state_if_owned(lock_path, owner_token, state_path, state):
                            return {"ok": False, "skipped": True, "reason": "lock_lost"}
                        raise
                    batches_run += 1
                    turns_digested += int(report.turns_digested)
                    created_ids.extend(report.created_ids)
                    updated_ids.extend(report.updated_ids)
                    watermark_after = int(report.watermark_after)
                    _, remaining = self._count_undigested_turns()
                    if report.turns_digested <= 0 or remaining <= 0:
                        break
                state["last_scribe_epoch"] = round(now_epoch, 3)
                state["last_scribe_iso"] = effective_now_iso
                state["last_watermark"] = watermark_after

            last_midnight_epoch = _safe_float(state.get("last_midnight_epoch"), 0.0)
            midnight_elapsed = (now_epoch - last_midnight_epoch) if last_midnight_epoch > 0 else float("inf")
            midnight_due = force or (midnight_elapsed >= float(midnight_cooldown_sec))

            midnight_ran = False
            midnight_summary: dict[str, Any] | None = None
            if midnight_due:
                triage = self._archivist_caps.plan_midnight_triage(now_iso=now_iso)
                has_triage_work = isinstance(triage, Mapping) and any(bool(items) for items in triage.values())
                if has_triage_work or self._archivist_caps.list_pending_backfills():
                    if lock_lost.is_set() or not _refresh_curate_lock_heartbeat(lock_path, owner_token):
                        return {"ok": False, "skipped": True, "reason": "lock_lost"}
                    arch_report = self.run_midnight_archivist(now_iso=now_iso)
                    midnight_ran = True
                    midnight_summary = {
                        "dropped_micro": len(arch_report.dropped_micro),
                        "compacted_events": len(arch_report.compacted_events),
                        "archived_cards": len(arch_report.archived_cards),
                        "hibernated_cards": len(arch_report.hibernated_cards),
                        "superseded_cards": len(arch_report.superseded_cards),
                        "revoked_cards": len(arch_report.revoked_cards),
                        "backfilled_cards": len(arch_report.backfilled_cards),
                        "elapsed_ms": int(arch_report.elapsed_ms),
                    }
                    state["last_midnight_epoch"] = round(now_epoch, 3)
                    state["last_midnight_iso"] = effective_now_iso

            watermark_final, undigested_after = self._count_undigested_turns()
            elapsed_ms = int((time.monotonic() - started) * 1000)

            if lock_lost.is_set() or not _refresh_curate_lock_heartbeat(lock_path, owner_token):
                return {"ok": False, "skipped": True, "reason": "lock_lost"}
            if batches_run == 0 and not midnight_ran:
                if (not force) and (undigested_before < min_undigested):
                    reason = "below_threshold"
                elif scribe_in_cooldown:
                    reason = "cooldown"
                else:
                    reason = "nothing_to_curate"
                return {
                    "ok": True,
                    "skipped": True,
                    "reason": reason,
                    "undigested_before": undigested_before,
                    "undigested_after": undigested_after,
                    "watermark_before": watermark_before,
                    "watermark_after": watermark_final,
                    "scribe_batches": 0,
                    "turns_digested": 0,
                    "midnight_ran": False,
                    "elapsed_ms": elapsed_ms,
                }

            if lock_lost.is_set() or not _save_curate_state_if_owned(lock_path, owner_token, state_path, state):
                return {"ok": False, "skipped": True, "reason": "lock_lost"}
            return {
                "ok": True,
                "skipped": False,
                "reason": "curated",
                "undigested_before": undigested_before,
                "undigested_after": undigested_after,
                "watermark_before": watermark_before,
                "watermark_after": watermark_final,
                "scribe_batches": batches_run,
                "turns_digested": turns_digested,
                "created_ids": created_ids,
                "updated_ids": updated_ids,
                "midnight_ran": midnight_ran,
                "midnight_summary": midnight_summary,
                "elapsed_ms": elapsed_ms,
            }
        except _CurateLockLostError:
            return {"ok": False, "skipped": True, "reason": "lock_lost"}
        finally:
            del self._curate_guard_tls.before_commit
            stop_event.set()
            hb_thread.join(timeout=2.0)
            _release_curate_lock(lock_path, owner_token=owner_token)

    def close(self, *, flush: bool = True, timeout: float | None = 5.0) -> bool:
        """Gracefully stop the background AsyncScribeWorker if running."""
        if self._async_worker is not None:
            exited = self._async_worker.close(flush=flush, timeout=timeout)
            if exited is not True:
                return False
            self._async_worker = None
        return True

    def __enter__(self) -> SwarmCoordinator:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def pulse_summary(self, *, read_only: bool = False) -> dict[str, Any]:
        """Collect structured telemetry across L0 prefix lock, ActivePool, and all three workers."""
        if not read_only:
            ensure_swarm_tables(self._engine.db)
        with self._engine.db.read_connection() as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            if read_only:
                counts = {key: int(conn.execute(f"SELECT COUNT(*) FROM {table} {where}").fetchone()[0])
                          if table in tables else 0 for key, (table, where) in {
                    "raw_turns": ("raw_turns", ""), "pool_total": ("pool_events", ""),
                    "pool_visible": ("pool_events", "WHERE status IN ('active','blocked','done','aborted')"),
                    "cards_total": ("memory_cards", ""), "tags": ("memory_tags", ""),
                    "cards_active": ("memory_cards", "WHERE lifecycle_status = 'active'"),
                    "pending_backfills": ("pending_backfills", "WHERE status = 'pending'"),
                }.items()}
                status_info = {"home": str(self._engine.home), "db_path": self._engine.db.db_path,
                               "counts": counts, "security": {
                    "audit_chain": self._engine.audit.verify_chain(),
                    "card_seals": self._engine.verify_card_seals(),
                    "pending_l1": conn.execute("SELECT COUNT(*) FROM mutation_reviews WHERE status = 'pending'").fetchone()[0] if "mutation_reviews" in tables else 0,
                }}
            else:
                status_info = self._engine.status()
                counts = dict(status_info.get("counts", {}))
            watermark = int(self._scribe_caps.get_watermark(DEFAULT_WATERMARK_KEY))
            event_notes_count = int(conn.execute("SELECT COUNT(*) FROM pool_event_notes").fetchone()[0]) if "pool_event_notes" in tables else 0
            undigested_count = int(conn.execute("SELECT COUNT(*) FROM raw_turns WHERE turn_id > ?", (watermark,)).fetchone()[0])
            rows = [dict(r) for r in conn.execute("SELECT * FROM swarm_telemetry ORDER BY id DESC")] if "swarm_telemetry" in tables else []
        telemetry_total = len(rows)
        prefixes = {"scribe": compute_prefix_sha256(SCRIBE_L0_PREFIX),
                    "scout": compute_prefix_sha256(SCOUT_L0_PREFIX),
                    "archivist": compute_prefix_sha256(ARCHIVIST_L0_PREFIX)}
        for row in rows:
            row["metrics"] = json.loads(row["metrics_json"])
        mismatch_count = sum(1 for r in rows if r["role"] in prefixes
                             and r["metrics"].get("prefix_sha256") is not None
                             and r["metrics"]["prefix_sha256"] != prefixes[r["role"]])
        rows = rows[:500]

        scribe_stats: dict[str, Any] = {
            "runs": 0,
            "turns_digested": 0,
            "created_events": 0,
            "updated_events": 0,
            "skipped_banter": 0,
            "clamped_spans": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "last_run_at": None,
        }
        scout_stats: dict[str, Any] = {
            "runs": 0,
            "found_runs": 0,
            "abstained_runs": 0,
            "raw_turns_scanned": 0,
            "scanned_raw_tokens": 0,
            "distilled_tokens": 0,
            "avg_compression_ratio": 0.0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "last_raw_turns_scanned": 0,
            "last_distilled_tokens": 0,
            "last_compression_ratio": 0.0,
            "last_run_at": None,
        }
        archivist_stats: dict[str, Any] = {
            "runs": 0,
            "dropped_micro": 0,
            "compacted_events": 0,
            "archived_cards": 0,
            "hibernated_cards": 0,
            "superseded_cards": 0,
            "revoked_cards": 0,
            "backfilled_cards": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "last_run_at": None,
        }

        scout_ratios: list[float] = []

        for row in rows:
            role = row["role"]
            metrics = row.get("metrics") or {}
            created_at = row.get("created_at")

            if role == "scribe":
                scribe_stats["runs"] += 1
                scribe_stats["turns_digested"] += _safe_int(metrics.get("turns_digested"))
                scribe_stats["created_events"] += _safe_int(metrics.get("created_count"))
                scribe_stats["updated_events"] += _safe_int(metrics.get("updated_count"))
                scribe_stats["skipped_banter"] += _safe_int(metrics.get("skipped_banter"))
                scribe_stats["clamped_spans"] += _safe_int(metrics.get("clamped_spans"))
                scribe_stats["prompt_tokens"] += _safe_int(metrics.get("prompt_tokens"))
                scribe_stats["completion_tokens"] += _safe_int(metrics.get("completion_tokens"))
                if scribe_stats["last_run_at"] is None:
                    scribe_stats["last_run_at"] = created_at

            elif role == "scout":
                scout_stats["runs"] += 1
                if bool(metrics.get("found")):
                    scout_stats["found_runs"] += 1
                if bool(metrics.get("abstained")):
                    scout_stats["abstained_runs"] += 1
                scanned = _safe_int(metrics.get("raw_turns_scanned"))
                scanned_tok = _safe_int(metrics.get("scanned_raw_tokens"))
                distilled = _safe_int(metrics.get("distilled_tokens"))
                ratio = _safe_float(metrics.get("compression_ratio"))
                scout_stats["raw_turns_scanned"] += scanned
                scout_stats["scanned_raw_tokens"] += scanned_tok
                scout_stats["distilled_tokens"] += distilled
                scout_stats["prompt_tokens"] += _safe_int(metrics.get("prompt_tokens"))
                scout_stats["completion_tokens"] += _safe_int(metrics.get("completion_tokens"))
                if ratio > 0.0:
                    scout_ratios.append(ratio)
                if scout_stats["last_run_at"] is None:
                    scout_stats["last_run_at"] = created_at
                    scout_stats["last_raw_turns_scanned"] = scanned
                    scout_stats["last_distilled_tokens"] = distilled
                    scout_stats["last_compression_ratio"] = round(ratio, 2)

            elif role == "archivist":
                archivist_stats["runs"] += 1
                archivist_stats["dropped_micro"] += _safe_int(metrics.get("dropped_micro"))
                archivist_stats["compacted_events"] += _safe_int(metrics.get("compacted_events"))
                archivist_stats["archived_cards"] += _safe_int(metrics.get("archived_cards"))
                archivist_stats["hibernated_cards"] += _safe_int(metrics.get("hibernated_cards"))
                archivist_stats["superseded_cards"] += _safe_int(metrics.get("superseded_cards"))
                archivist_stats["revoked_cards"] += _safe_int(metrics.get("revoked_cards"))
                archivist_stats["backfilled_cards"] += _safe_int(metrics.get("backfilled_cards"))
                archivist_stats["prompt_tokens"] += _safe_int(metrics.get("prompt_tokens"))
                archivist_stats["completion_tokens"] += _safe_int(metrics.get("completion_tokens"))
                if archivist_stats["last_run_at"] is None:
                    archivist_stats["last_run_at"] = created_at

        if scout_ratios:
            scout_stats["avg_compression_ratio"] = round(sum(scout_ratios) / len(scout_ratios), 2)
        elif scout_stats["scanned_raw_tokens"] > 0 and scout_stats["distilled_tokens"] > 0:
            scout_stats["avg_compression_ratio"] = round(
                scout_stats["scanned_raw_tokens"] / scout_stats["distilled_tokens"],
                2,
            )

        runner_model = getattr(self._runner, "model", None) if self._runner is not None else None
        runner_type = type(self._runner).__name__ if self._runner is not None else None

        raw_sec = status_info.get("security")
        if not isinstance(raw_sec, Mapping):
            sec_fn = getattr(self._engine, "security_summary", None)
            raw_sec = sec_fn() if callable(sec_fn) and not read_only else {}
        chain_info = raw_sec.get("audit_chain") if isinstance(raw_sec, Mapping) else None
        chain_ok = bool(chain_info.get("ok", True)) if isinstance(chain_info, Mapping) else True
        chain_checked = _safe_int(chain_info.get("checked")) if isinstance(chain_info, Mapping) else 0
        chain_broken_seq = chain_info.get("broken_seq") if isinstance(chain_info, Mapping) else None
        chain_status = "VERIFIED" if chain_ok else f"BROKEN@{chain_broken_seq}"
        seals_info = raw_sec.get("card_seals") if isinstance(raw_sec, Mapping) else None
        seals_ok = bool(seals_info.get("ok", True)) if isinstance(seals_info, Mapping) else True
        seals_checked = _safe_int(seals_info.get("checked")) if isinstance(seals_info, Mapping) else 0

        security_stats: dict[str, Any] = {
            "redactions": _safe_int(raw_sec.get("redactions")) if isinstance(raw_sec, Mapping) else 0,
            "redacted_secrets": _safe_int(raw_sec.get("redacted_secrets")) if isinstance(raw_sec, Mapping) else 0,
            "blindfolded_paths": _safe_int(raw_sec.get("blindfolded_paths")) if isinstance(raw_sec, Mapping) else 0,
            "sanitized_turns": _safe_int(raw_sec.get("sanitized_turns")) if isinstance(raw_sec, Mapping) else 0,
            "poison_blocked": _safe_int(raw_sec.get("poison_blocked")) if isinstance(raw_sec, Mapping) else 0,
            "pending_l1": _safe_int(raw_sec.get("pending_l1")) if isinstance(raw_sec, Mapping) else 0,
            "chain_ok": chain_ok,
            "chain_checked": chain_checked,
            "chain_status": chain_status,
            "seals_ok": seals_ok,
            "seals_checked": seals_checked,
        }

        economics_stats: dict[str, Any] = {
            "flash_cost_usd": "0.0000000",
            "gross_saved_usd": "0.0000000",
            "net_roi_usd": "0.0000000",
            "roi_multiple": "0.00x",
            "tax_alert": False,
            "entries_count": 0,
        }
        kernel = self._engine.kernel
        if not kernel.plugins_disabled and "roi_ledger" not in kernel.disabled_plugins:
            try:
                if read_only:
                    if "roi_ledger_entries" in tables:
                        from reiji_maigo.plugins.roi_ledger import _format_usd, _nano_to_usd_decimal

                        with self._engine.db.read_connection() as conn:
                            n, cost, saved = conn.execute("SELECT COUNT(*), COALESCE(SUM(flash_cost_nano),0), COALESCE(SUM(gross_saved_nano),0) FROM roi_ledger_entries").fetchone()
                        economics_stats.update(entries_count=n, tax_alert=cost > saved)
                        economics_stats.update({key: _format_usd(_nano_to_usd_decimal(value)) for key, value in
                                               (("flash_cost_usd", cost), ("gross_saved_usd", saved), ("net_roi_usd", saved-cost))})
                        economics_stats["roi_multiple"] = _format_usd(_nano_to_usd_decimal(saved) / _nano_to_usd_decimal(cost)) if cost else "0.0000000"
                else:
                    from reiji_maigo.plugins.roi_ledger import RoiLedger

                    ledger = RoiLedger(self._engine.db)
                    ledger.sync_from_swarm_telemetry()
                    economics_stats = dict(ledger.summary())
            except Exception as exc:  # optional plugin telemetry fallback
                logging.getLogger(__name__).warning("ROI telemetry unavailable: %s", exc)

        cold_vault_stats: dict[str, Any] = {
            "vault_dir": str(self._engine.home / "epoch_vault"),
            "exists": False,
            "epoch_count": 0,
            "sealed_cards": 0,
            "sealed_turns": 0,
            "total_bytes": 0,
            "latest_epoch_id": None,
            "latest_sealed_at": None,
            "hot_stub_cards": 0,
        }
        if not kernel.plugins_disabled and "epoch_vault" not in kernel.disabled_plugins:
            try:
                from reiji_maigo.plugins.epoch_vault import resolve_epoch_vault_dir

                vault_dir = resolve_epoch_vault_dir(self._engine)
                if read_only:
                    import sqlite3

                    cold_vault_stats["vault_dir"] = str(vault_dir)
                    index = vault_dir / "epoch_index.db"
                    if index.is_file():
                        cold_vault_stats["exists"] = True
                        conn = sqlite3.connect(index.as_uri() + "?mode=ro&immutable=1", uri=True)
                        try:
                            if conn.execute("SELECT 1 FROM sqlite_master WHERE name='epochs'").fetchone():
                                n, cards, turns = conn.execute("SELECT COUNT(*), COALESCE(SUM(card_count),0), COALESCE(SUM(turn_count),0) FROM epochs").fetchone()
                                cold_vault_stats.update(epoch_count=n, sealed_cards=cards, sealed_turns=turns)
                        finally:
                            conn.close()
                    with self._engine.db.read_connection() as conn:
                        cold_vault_stats["hot_stub_cards"] = sum(json.loads(r[0]).get("_cold_stub") is True for r in conn.execute("SELECT state_json FROM memory_cards"))
                else:
                    from reiji_maigo.plugins.epoch_vault import EpochColdVault

                    cold_vault_stats = dict(EpochColdVault(vault_dir).vault_summary(self._engine))
            except Exception as exc:  # optional plugin telemetry fallback
                logging.getLogger(__name__).warning("Cold vault telemetry unavailable: %s", exc)

        return {
            "home": status_info.get("home"),
            "db_path": status_info.get("db_path"),
            "l0_cache": {
                "locked": mismatch_count == 0,
                "status": "DRIFT DETECTED" if mismatch_count else "100% LOCKED",
                "mismatch_count": mismatch_count,
                "prefixes": {role: value[:12] for role, value in prefixes.items()},
            },
            "runner": {
                "configured": self._runner is not None,
                "status": "configured" if self._runner is not None else "unconfigured",
                "source": self._runner_source,
                "type": runner_type,
                "model": runner_model,
                "async_scribe": self._async_worker is not None,
            },
            "storage": counts,
            "active_pool": {
                "visible": _safe_int(counts.get("pool_visible")),
                "total": _safe_int(counts.get("pool_total")),
                "watermark": watermark,
                "undigested_turns": undigested_count,
                "event_notes": event_notes_count,
                "cards_active": _safe_int(counts.get("cards_active")),
                "cards_total": _safe_int(counts.get("cards_total")),
                "pending_backfills": _safe_int(counts.get("pending_backfills")),
            },
            "scribe": scribe_stats,
            "scout": scout_stats,
            "archivist": archivist_stats,
            "security": security_stats,
            "economics": economics_stats,
            "cold_vault": cold_vault_stats,
            "telemetry_total": telemetry_total,
        }

    def render_pulse_banner(self, *, read_only: bool = False) -> str:
        """Render the industrial-grade swarm pulse telemetry banner."""
        summary = self.pulse_summary(read_only=read_only)
        l0 = summary["l0_cache"]
        runner_info = summary["runner"]
        pool = summary["active_pool"]
        storage = summary["storage"]
        scribe = summary["scribe"]
        scout = summary["scout"]
        archivist = summary["archivist"]
        security = summary["security"]
        economics = summary.get("economics") or {}
        cold_vault = summary.get("cold_vault") or {}

        raw_mult = economics.get("roi_multiple")
        if isinstance(raw_mult, (int, float)):
            roi_mult_str = f"{raw_mult:.2f}x"
        elif isinstance(raw_mult, str) and raw_mult.strip():
            roi_mult_str = raw_mult.strip()
            if not roi_mult_str.lower().endswith("x"):
                try:
                    roi_mult_str = f"{float(roi_mult_str):.2f}x"
                except ValueError:
                    pass
        else:
            roi_mult_str = "N/A"

        cv_epochs = _safe_int(
            cold_vault.get(
                "epoch_count",
                cold_vault.get("epochs_count", cold_vault.get("epochs", 0)),
            )
        )
        cv_cards = _safe_int(
            cold_vault.get(
                "sealed_cards",
                cold_vault.get("archived_cards_count", cold_vault.get("cards_count", 0)),
            )
        )
        cv_turns = _safe_int(
            cold_vault.get(
                "sealed_turns",
                cold_vault.get("archived_turns_count", cold_vault.get("turns_count", 0)),
            )
        )
        cv_stubs = _safe_int(
            cold_vault.get(
                "hot_stub_cards",
                cold_vault.get(
                    "cold_stubs_count",
                    cold_vault.get("hot_cold_stubs", cold_vault.get("cold_stubs", 0)),
                ),
            )
        )

        if runner_info["configured"]:
            model_tag = runner_info["model"] or runner_info["type"] or "custom"
            runner_label = f"runner={runner_info['source']}({model_tag})"
        else:
            runner_label = "runner=unconfigured"

        mode_label = "async" if runner_info["async_scribe"] else "sync"
        prefixes = l0["prefixes"]

        lines = [
            f"[REIJI-MAIGO SWARM PULSE] L0 Cache: {l0['status']} | {runner_label} | mode={mode_label}",
            (
                f"  Prefixes    : scribe={prefixes['scribe']} "
                f"scout={prefixes['scout']} archivist={prefixes['archivist']}"
            ),
            (
                f"  Active Pool : visible={pool['visible']}/{pool['total']} | "
                f"watermark={pool['watermark']} | undigested={pool['undigested_turns']} | "
                f"notes={pool['event_notes']} | turns={_safe_int(storage.get('raw_turns'))} | "
                f"cards={pool['cards_active']}/{pool['cards_total']} | "
                f"backfills={pool['pending_backfills']}"
            ),
            (
                f"  Scribe      : runs={scribe['runs']} | digested={scribe['turns_digested']} turns | "
                f"+{scribe['created_events']}/~{scribe['updated_events']} events | "
                f"banter_filtered={scribe['skipped_banter']}"
            ),
            (
                f"  Scout       : runs={scout['runs']} | "
                f"{scout['raw_turns_scanned']} raw turns -> {scout['distilled_tokens']} distilled tok "
                f"(ratio={scout['avg_compression_ratio']:.2f}x, abstained={scout['abstained_runs']})"
            ),
            (
                f"  Archivist   : runs={archivist['runs']} | "
                f"revoked={archivist['revoked_cards']}/archived={archivist['archived_cards']}/"
                f"compacted={archivist['compacted_events']} | "
                f"hibernated={archivist['hibernated_cards']} | "
                f"superseded={archivist['superseded_cards']} | "
                f"backfilled={archivist['backfilled_cards']} | "
                f"dropped_micro={archivist['dropped_micro']}"
            ),
            (
                f"  Security    : redactions={security['redactions']} | "
                f"poison_blocked={security['poison_blocked']} | "
                f"pending_l1={security['pending_l1']} | "
                f"chain={security['chain_status']}({security['chain_checked']})"
            ),
            (
                f"  Economics   : flash=${economics.get('flash_cost_usd', '0.0000000')} | "
                f"saved=${economics.get('gross_saved_usd', '0.0000000')} | "
                f"net=${economics.get('net_roi_usd', '0.0000000')} | "
                f"roi={roi_mult_str} | "
                f"tax_alert={'ALERT' if economics.get('tax_alert') else 'ok'} | "
                f"entries={_safe_int(economics.get('entries_count'))}"
            ),
            (
                f"  Cold Vault  : epochs={cv_epochs} | "
                f"cards={cv_cards} | "
                f"turns={cv_turns} | "
                f"stubs={cv_stubs}"
            ),
        ]
        return "\n".join(lines)


__all__ = [
    "SwarmCoordinator",
]
