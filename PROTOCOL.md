# Reiji-Maigo (`reiji-maigo`) Integration Protocol & Contract Specification

<p align="center">
  <strong>English</strong> · <a href="PROTOCOL_ZH.md">简体中文</a> · <a href="README.md">README</a> · <a href="AGENTS.md">Architecture &amp; Agent Map</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="LICENSE">License</a>
</p>

> **Contract Baseline**: `reiji-maigo` **`v0.4.0`** · **Author**: [`zanex-dev`](https://github.com/zanex-dev) · **Repo**: [`zanex-dev/reiji-maigo`](https://github.com/zanex-dev/reiji-maigo) · **Runtime**: Python `>=3.15` (`dependencies = []`, optional Win32 `ctypes`) · **CLI**: `reiji` (`python -m reiji_maigo`)
> **License Boundary**: Public protocol specifications (`*PROTOCOL*.md`) are licensed under [MIT](https://spdx.org/licenses/MIT.html); retain the copyright and permission notice when copying or redistributing this specification, its templates, or substantial portions thereof. Except for this whitelist and third-party materials with their own notices, all other files remain under the **`PolyForm-Noncommercial-1.0.0`** Noncommercial Source-Available license ([`LICENSE`](LICENSE)); uses outside its Permitted Purpose require prior written authorization from zanex-dev.
> **MIT Notice**: Copyright (c) 2026 zanex-dev. Retain the copyright and permission notice when redistributing.

| Property | Value |
|---|---|
| **Plugin Entry-Point Group** | `entry_points("reiji_maigo.plugins")` (7 built-in optional plugins) |
| **SQLite Schema Version** | `CURRENT_SCHEMA_VERSION = 3` (`PRAGMA user_version` + `schema_migrations`) |

> **Scope of this specification**: This document defines the architectural boundaries, runtime contracts, state machines, extension mount points, fault-degradation guarantees, candid V1 limitations, and reserved Gen-2 `Filter / Denoiser` extension slots for **`reiji-maigo` v0.4.0**. Every symbol, default parameter, event name, and error code is verified against the `v0.4.0` source tree.

---

## 1. Responsibility Boundaries & Unidirectional Dependency Direction

### 1.1 Positioning: Zero-Dependency White-Hat Memory Microkernel

`reiji-maigo` is a standalone, local-first, two-tier working memory and bitemporal state microkernel:

- **Front-Row Working Memory (`ActivePool`)**: Bounded prefrontal workspace with 4D Zeigarnik unfinished-task decay, lossless `SourceSpan` chain compaction, and token-budgeted snapshot rendering (`[ActivePool]` + `[Undigested Tail]`).
- **Back-Row Bitemporal Archive (`CardStore` + `MemoRRF`)**: Single-file SQLite WAL store with full-Unicode NFKD + CJK-Bigram `FTS5` indexing, locked 5-domain taxonomy (`LOCKED_DOMAINS`), controlled L2 tag vocabulary, 12-iteration stdlib `Personalized PageRank`, and `TEPA` bitemporal supersede/revoke transitions.
- **Headless Three-Bee Swarm (`reiji_maigo/swarm/`)**: Physically capability-isolated single-turn Flash workers (`ScribeAgent`, `ScoutAgent`, `ArchivistAgent`) running under byte-locked `L0` system prefixes (`X-Reiji-Prefix-SHA256`).
- **Four-Layer Zero-Trust Security Armor (`reiji_maigo/security/`)**: Ingress secret/media sanitizer & `origin_trust` anti-poisoning gate, tamper-evident `HMAC` audit chain + `L0/L1/L2` approval gate, encrypted `SecretVault` & `HMAC-SHA256` card seals, and exclusive `127.0.0.1` loopback guard.

### 1.2 In-Scope vs. Explicit Non-Goals

| In-Scope (`reiji-maigo` Owns) | Explicit Non-Goals (`reiji-maigo` Does NOT Own) |
|---|---|
| Single-file SQLite WAL + CJK-Bigram `FTS5` ledger & forward-only Schema `v3` migrations | Flagship multi-turn conversation orchestration or chat UI ownership |
| Bounded `ActivePool` working memory & bitemporal `MemoryCard` lifecycle (`active`/`superseded`/`revoked`) | In-place mutation of host `L0` system prompts (`MemGPT`-style header edits) |
| Asynchronous debounced digestion (`AsyncScribeWorker`) & throttled curation (`auto_curate`) | Synchronous per-turn LLM rewriting or heavy online three-bee execution on the hot chat path |
| Deterministic `FTS5` + `MeMo` tag projection + 12-iter `PPR` + `RRF` retrieval | Dense vector databases (Chroma/Qdrant/FAISS) or external embedding APIs inside core |
| Zero-dependency `Stdio MCP`, loopback HTTP guard, and duck-typed host bridges | Hard top-level imports of external host frameworks or private closed-source packages |

### 1.3 Unidirectional Dependency Topology

`reiji-maigo` sits at the bottom of the dependency graph and **never** imports external host frameworks (`shinobu_core`, `acerola_orion`, `tkinter`, or third-party packages) at module top level. All integration flows unidirectionally:

```text
  External Plugins / Providers               External Host Runtimes
  (e.g., custom reranker/extractor)          (MCP Client / Companion / Star-Panel)
                |                                      |
   entry_points("reiji_maigo.plugins")        Stdio JSON-RPC 2.0  OR  duck-typed bridges:
   [register_cli / register_hooks /           - entry_points("shinobu.plugins")
    register_providers]                       - entry_points("acerola_orion.plugins")
                |                                      |
                v                                      v
  +------------------------------------------------------------------------+
  |                  reiji_maigo Microkernel (dependencies = [])           |
  |  core/contracts.py · core/kernel.py (ReijiKernel + HookBus)            |
  |  storage/ · pool/ · cards/ · security/ · swarm/ · engine.py            |
  |  plugins/ (7 optional self-bootstrapping built-ins, toggleable)        |
  +------------------------------------------------------------------------+
```

### 1.4 Environment Variables & Directory Isolation

| Environment Variable | Default | Purpose & Semantics |
|---|---|---|
| `REIJI_MAIGO_HOME` | `~/.reiji_maigo` | Root local state directory (`reiji_maigo.db`, `.reiji_vault.json`, `swarm_curate.lock`, `swarm_curate_state.json`). Overridden by explicit `home=...` or `--home`. |
| `REIJI_MAIGO_DISABLE_PLUGINS` | unset (`false`) | When set to `1`, `true`, `yes`, or `on` (case-insensitive), globally disables both `entry_points` and the 7 built-in plugins (bare-kernel mode). |
| `REIJI_MAIGO_DISABLED_PLUGINS` | unset (`""`) | Comma- or semicolon-separated plugin names to skip (case-insensitive, e.g., `thermal_sync,bench_harness`). |
| `REIJI_MAIGO_EPOCH_VAULT_DIR` | `<home>/epoch_vault` | Override target directory for the append-only `EpochColdVault` (`epoch_vault` plugin). |
| `REIJI_COMPANION_CONFIG_DIR` | `~/.gemini/config` | Target root directory for `CompanionInstaller` (`companion` plugin) `hooks.json` / skill installation. |
| `REIJI_FLASH_BASE_URL` | unset | OpenAI-compatible Chat Completions endpoint for `HttpFlashRunner` (optional; overrides vault). |
| `REIJI_FLASH_API_KEY` | unset | Bearer token for `HttpFlashRunner` (optional; overrides vault). |
| `REIJI_FLASH_MODEL` | `gemini-2.5-flash` | Flash model identifier for headless three-bee calls (`DEFAULT_FLASH_MODEL`). |
| `SHINOBU_ISOLATED_PLUGIN_HOMES` | unset (`false`) | When `1`/`true`/`yes`/`on`, forces `ReijiShinobuPlugin` under a production `~/.shinobu` host home to isolate into `<kernel.home>/reiji_maigo` instead of sharing global `~/.reiji_maigo`. |

---

## 2. Applicability Boundaries, Known Long-Tail Caveats & Gen-2 `Filter / Denoiser` Slots

### 2.1 Asynchronous Background Assistant Positioning (Core Non-Goal & Call Cadence)

Generation-1 `reiji-maigo` (`v0.4.0`) is architected specifically as an **asynchronous background curation and on-demand shallow-recall assistant**.

> **Explicit Non-Goal**: Do **not** drive `reiji-maigo` as a synchronous per-turn context flooding engine or invoke the three-bee swarm (`ScribeAgent` / `ScoutAgent` / `ArchivistAgent`) synchronously on every turn inside ultra-long working sessions.

This asynchronous pacing is hard-encoded in the runtime primitives:

- **Throttled Auto-Curation (`SwarmCoordinator.auto_curate`)**:
  - `min_undigested: int = 12` — skips Scribe digestion until at least 12 undigested turns accumulate (unless `force=True` with `undigested > 0`).
  - `max_batches: int = 2` — caps Scribe batches per invocation to bound latency and token spend.
  - `scribe_cooldown_sec: float = 300.0` — 5-minute cooldown between automatic Scribe sweeps.
  - `midnight_cooldown_sec: float = 43200.0` — 12-hour cooldown between automatic `ArchivistAgent` midnight triage sweeps.
  - Cross-process lock file `swarm_curate.lock` (`_CURATE_LOCK_STALE_SEC = 600.0`) + state file `swarm_curate_state.json`.
- **Debounced Non-Blocking Scribe Queue (`AsyncScribeWorker`)**:
  - `SwarmCoordinator(..., async_scribe=True, debounce_sec=2.0)` and `ReijiShinobuPlugin(..., debounce_sec=2.0)` coalesce burst turn notifications over a `2.0s` debounce window; `notify(episode_id, turn_id)` performs only an `O(1)` in-memory condition update (`< 0.1 ms`) and returns immediately. *(Direct unit instantiation of `AsyncScribeWorker` alone defaults to `debounce_sec=0.05`.)*

#### Recommended Integration Call Cadence

| Lifecycle Phase | Recommended API / Tool | Execution Mode | Target Budget / Frequency |
|---|---|---|---|
| **Per-Turn Pre-Inference (Hot Path)** | `ReijiShinobuPlugin.inject_trailing_memory(..., top_k=2)` or MCP `reiji_pool_snapshot` + `reiji_hybrid_recall(top_k=2..5)` | Synchronous retrieval, zero L0 mutation; default recall can emit ROI bookkeeping events. Strict zero-write access requires `read_only=True` / MCP `--read-only`. | Low Top-K (`2–5`), local SQLite only (no Flash calls) |
| **Turn Completion** | `SwarmCoordinator.on_turn_completed(...)` / `ReijiMemoryEngine.append_turn(...)` + `done` hook | Synchronous SQLite append + `O(1)` async queue enqueue | Every substantive turn; `debounce_sec=2.0` coalesces bursts |
| **Escalation (Shallow Recall Miss)** | `reiji_read_evidence` (Level 2) → `reiji_scout_deep` (Level 3 / 3-drawer Flash recon) | On-demand only | Rare; never auto-invoked on every turn |
| **Background / Session Archive / Idle** | `SwarmCoordinator.auto_curate()` / `reiji swarm auto-curate` / `episode_archived` hook | Asynchronous background thread or scheduled CLI | Threshold (`>= 12` undigested turns, `300s` cooldown) & midnight/archive (`43200s` cooldown or `force=True`) |

### 2.2 Known Long-Tail Caveats & Unfixed V1 Limitations

The following verified V1 edge behaviors are intentionally disclosed for host integrators:

1. **Unknown Role Fallback & `fact_upserted` Trust Hardcoding in `bridges/shinobu.py`**:
   - `_ROLE_ORIGIN_TRUST` maps `"user"`/`"human"` → `"user_verified"`, `"assistant"`/`"system"` → `"assistant"`, and `"tool"`/`"function"`/`"external"` → `"untrusted_external"`. However, `_resolve_origin_trust(role, explicit)` defaults any **unknown** `role` string to `"assistant"`, which belongs to `_AUTHORITATIVE_MUTATION_TRUST = frozenset(("user_verified", "assistant"))`.
   - `_on_fact_upserted` hardcodes `role="user"` and `origin_trust="user_verified"` without checking whether the upstream fact originated from an untrusted source.
   - **Host Mitigation**: Always normalize speaker roles or pass explicit `origin_trust="untrusted_external"` for non-user/external tool payloads, and gate `fact_upserted` upstream.
2. **Process-Local ROI Credit Deduplication (`ReijiMemoryEngine._credited_card_ids`)**:
   - `_credited_card_ids: set[str]` lives only in process memory (`engine.py`). After a process restart — or across repeated short-lived CLI calls — recalling the same active card re-emits `roi.window_saved`.
3. **Cross-Process `swarm_curate.lock` 600-Second Stale Window**:
   - `_is_curate_lock_stale` checks PID liveness first (`_is_pid_alive`), so a cleanly exited or crashed holder is reclaimed immediately. However, if a live process hangs/deadlocks (or if OS permissions prevent PID inspection, causing liveness to default to `True`), competing callers receive `{"ok": True, "skipped": True, "reason": "locked"}` until `_CURATE_LOCK_STALE_SEC = 600.0` expires. Conversely, if a single curation step stalls past `600s` without heartbeat refresh, the holder aborts with `{"ok": False, "skipped": True, "reason": "lock_lost"}`.
4. **Silent Filtering of Stale/Inactive Custom `reranker` Hits (`ReijiMemoryEngine._filter_hybrid_results`)**:
   - `hybrid_recall()` unconditionally post-filters custom `reranker` output through `_filter_hybrid_results(..., as_of=effective_as_of)`, silently discarding any item whose `card_id` is missing, non-`active` (`superseded`/`revoked`), or outside `[valid_from, valid_to]`. No exception or warning counter is emitted, so callers may receive fewer than `top_k` results (or `[]`) if a custom reranker fails to pre-filter by lifecycle status and effective time.
5. **Deterministic-Only Retrieval in V1 Core (Zero Dense Vectors)**:
   - Core retrieval uses zero dense vector embeddings. Pure semantic paraphrases with zero shared controlled tags, aliases, or lexical overlap depend on `MemDream` alias backfilling or an externally registered `reranker` provider.
6. **OS-Specific Security/IO Capabilities & Read-Only Ephemeral Key Fallback**:
   - Win32 `DPAPI` (`dpapi_v2`), Win32 shared-mode tail reading (`_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE` + reparse-point check), and `SO_EXCLUSIVEADDRUSE` degrade to POSIX `0600` (`posix_0600_v2`) / standard file I/O on non-Windows hosts.
   - Opening `ReijiMemoryEngine(..., read_only=True)` against a directory that lacks `.reiji_vault.json` (or `signing_key_hex`) creates a random in-memory 32-byte key to guarantee zero disk writes; verifying existing HMAC `audit_chain` / `card_seals` therefore requires an existing vault file or an explicit `signing_key=...` argument.

### 2.3 Gen-2 `Filter / Denoiser` Reserved Extension Slots (V1 Zero Code Changes · Identity Pass-Through)

Generation-1 (`v0.4.0`) ships **zero** built-in Filter/Denoiser code changes — all three reserved slots operate as **identity pass-through (`f(x) = x`)** by default. Generation-2 denoising and budget-compaction modules integrate without breaking V1 contracts through these three slots:

- **Slot A — Ingress Pre-Denoising**: Pre-processor ahead of `ReijiMemoryEngine.append_turn(...)` or an `extractor` Provider (`register_providers("extractor", ...)`) wrapping `SwarmModelRunner.run_shadow_json(...)` to strip redundant logs/tool noise prior to Scribe distillation.
- **Slot B — Recall Denoising & Reranking**: Reuses the existing `ReijiKernel.register_providers("reranker", name, provider, default=True)` slot. Every output remains subject to mandatory post-filtering by `ReijiMemoryEngine._filter_hybrid_results(...)` enforcing `lifecycle_status == "active"` and `[valid_from, valid_to]` validity.
- **Slot C — Trailing Injection Compaction**: Pre-assembly deduplication and token-budget compaction stage executed right before `ReijiShinobuPlugin.inject_trailing_memory(...)` concatenates `[ActivePool]` and `[RecalledMemory]` into the trailing `role="user", name="reiji_memory"` block.

```text
  Raw Host Turn / Event
         |
         v
  [ Slot A: Ingress Pre-Denoiser ]  (V1 default: identity pass-through)
         |  (optional wrapper before append_turn / extractor provider)
         v
  sanitize_for_memory() -> raw_turns (SQLite WAL) -> AsyncScribeWorker / Archivist
         |                                                    |
         |                                                    v
         |                                         CardStore (PPR / FTS5 / TEPA)
         |                                                    |
         |                                                    v
         |                                  [ Slot B: Recall Denoiser / Reranker ]
         |                                  (register_providers("reranker", ...))
         |                                                    |
         |                                                    v
         |                                  _filter_hybrid_results() [HARD GATE]
         |                                                    |
         v                                                    v
  ActivePool Snapshot ([ActivePool]) ------------> [ Slot C: Tail Compactor ]
                                                   (V1 default: identity pass-through)
                                                              |
                                                              v
                                         inject_trailing_memory() -> Tail Message
                                         (role="user", name="reiji_memory"; L0 FROZEN)
```

#### Three Mandatory Security Invariants for Gen-2 Filters

1. **Invariant 1 — Zero Trust Escalation & Zero Sanitizer Bypass**: A Filter/Denoiser must never elevate `origin_trust` (e.g., rewriting `"untrusted_external"` into `"assistant"` or `"user_verified"`) and must never bypass `sanitize_for_memory()`, `AuditChainLedger`, or `MutationApprovalGate`.
2. **Invariant 2 — Zero Bitemporal Resurrection & Lossless Provenance**: A Slot B reranker/denoiser cannot override `_filter_hybrid_results()` to surface `superseded`, `revoked`, or out-of-window cards, nor may any slot fabricate or strip mandatory `SourceSpan` turn coordinates.
3. **Invariant 3 — Absolute L0 Prefix Immutability**: Slot C compaction may only transform the trailing `reiji_memory` payload; it must never rewrite system prompts or earlier conversation turns, preserving 100% L0 KV cache lock (`X-Reiji-Prefix-SHA256`).

---

## 3. Core Data Contracts, Events, State Machines, L0 Freeze & SemVer Guarantees

### 3.1 Immutable Core Data Contracts (`reiji_maigo/core/contracts.py`)

All three core transfer objects are `@dataclass(frozen=True, slots=True)` with strict `__post_init__` validation and `.to_dict()` / `.from_dict()` serialization:

- **Locked Domain Taxonomy**:
  - `LOCKED_DOMAINS: tuple[str, ...] = ("proj", "infra", "research", "companion", "life")`
  - `validate_domain(domain: str) -> str` raises `ValueError` for any domain outside `LOCKED_DOMAINS`.
- **`SourceSpan`**:
  - Fields: `episode_id: str` (non-empty), `turn_start: int` (`>= 0`, non-bool), `turn_end: int` (`>= turn_start`, non-bool).
- **`PoolEvent`**:
  - Fields: `event_id: str`, `title: str`, `scope: str`, `status: str`, `steps: tuple[str, ...]`, `checkpoint_summary: str`, `spans: tuple[SourceSpan, ...]`, `hit_count: int` (`>= 0`), `created_at: str`, `last_touched_at: str`, `dormant_nights: int = 0` (`>= 0`).
- **`MemoryCard`**:
  - Fields: `card_id: str`, `domain: str` (validated against `LOCKED_DOMAINS`), `card_type: str`, `title: str`, `state: dict[str, Any]`, `lifecycle_status: str`, `valid_from: str`, `valid_to: str | None`, `superseded_by: str | None`, `tags: tuple[str, ...]`, `spans: tuple[SourceSpan, ...]`, `foresight_note: str = ""`, `foresight_until: str | None = None`.

### 3.2 Storage Schema & Migration Contract (`reiji_maigo/storage/`)

- **Schema Version**: `CURRENT_SCHEMA_VERSION: int = 3`, tracked via SQLite `PRAGMA user_version` and `schema_migrations(version, name, applied_at)`.
- **Pre-Upgrade Backup & Atomicity**: Before applying forward migrations on a file-backed DB with existing business rows, `migrations.py` creates a consistent online snapshot `<db>.bak-v<old>` (with UTC timestamp suffix on collision) via `sqlite3.Connection.backup()`, and wraps schema upgrades in `SAVEPOINT`-safe transactions (`SchemaMigrationError` on failure).
- **Full-Unicode Tokenizer (`v3`)**: NFKD accent folding with Latin, Hangul, Kana, Cyrillic, and CJK-Bigram tokenization feeding `FTS5`.
- **True Read-Only Mode**: `ReijiMemoryEngine(..., read_only=True)` opens `ReijiDatabase(..., read_only=True)` with zero SQLite disk/DDL writes (unlike tool-list-only read-only filters in other kernels) and suppresses `roi.window_saved` / `pending_backfills` side effects.

### 3.3 ActivePool & Bitemporal MemoryCard State Machines

#### ActivePool (`reiji_maigo/pool/active_pool.py`)

- **Scopes**: `VALID_SCOPES = ("quest", "micro")`
- **Visible Statuses**: `POOL_VISIBLE_STATUSES = ("active", "blocked", "done", "aborted")`
- **Off-Pool Statuses**: `OFF_POOL_STATUSES = ("archived", "hibernated", "dropped")`
- **Defaults**: `max_events = 8`, `max_tokens = 900` (with reserved undigested-tail floor budget in `render_snapshot`).
- **4D Zeigarnik Retention Score (`compute_retention_score`)**:
  $$\text{score} = \frac{W_{\text{status}} \cdot P_{\text{scope}} \cdot \exp\left(-\frac{\ln 2 \cdot \Delta t_{\text{hours}}}{H_{\text{scope}}}\right) \cdot \left(1 + 0.3 \ln(1 + \text{hit\_count})\right)}{\max(20, \text{est\_tokens})}$$
  - $W_{\text{status}}$: `active`/`blocked` = `1.5`, `done`/`aborted` = `0.35`, `hibernated` = `0.2`, `archived`/`dropped` = `0.1`.
  - $P_{\text{scope}}$ & half-life $H_{\text{scope}}$: `quest` = `2.0` / `168.0h` (7 days); `micro` = `0.8` / `12.0h`.
- **Midnight Triage Buckets (`plan_midnight_triage`)**: Non-destructively classifies visible events into four buckets:
  1. `to_archive_done`: `quest` events with status `done` or `aborted`.
  2. `to_compact`: surviving hot events whose `len(steps) > max_steps`.
  3. `to_hibernate`: `quest` events with `effective_dormant >= max_dormant_nights` (default `7`) or evicted beyond `max_events`.
  4. `to_drop_micro`: `micro` events that are `done`/`aborted`, `>= 24.0h` idle, `effective_dormant >= 2`, or over capacity.

#### Bitemporal MemoryCard & Recall Ladder (`reiji_maigo/cards/`)

- **Lifecycle States**: `VALID_LIFECYCLE_STATUSES = frozenset({"active", "superseded", "revoked"})`.
- **TEPA Conflict Resolution (`supersede_card` / `revoke_card`)**: Atomic SQLite transactions with CAS guard (`AND lifecycle_status = 'active'`). Superseding sets `lifecycle_status = 'superseded'`, `valid_to = ts`, and `superseded_by = new_card.card_id` while enforcing mandatory non-empty `SourceSpan` bindings.
- **Personalized PageRank (`cards/ppr.py`)**: `personalized_pagerank(adj, seeds, damping=0.85, iters=12)` with strict finiteness and non-negative weight validation, teleportation, and dangling-node mass redistribution.
- **Four-Level Recall Ladder**: `Level 0` banter bypass → `Level 1` controlled L2 tag projection + `PPR` (`recall_level1` / `MemoRRF`) → `Level 2` verbatim `SourceSpan` window slicing (`read_evidence`) → `Level 3` CJK-Bigram `FTS5` deep slice (`deep_slice`) with automatic `pending_backfills` queueing (suppressed in `read_only=True`).

### 3.4 Four-Layer Zero-Trust Security Contracts (`reiji_maigo/security/`)

| Layer | Module | Locked Contract / Primitives |
|---|---|---|
| **L1 Ingress Sanitizer** | `security/sanitizer.py` | `ORIGIN_TRUST_LEVELS = ("user_verified", "assistant", "untrusted_external")`; `_AUTHORITATIVE_MUTATION_TRUST = ("user_verified", "assistant")`. Scrubs 9 secret patterns (`PEM_PRIVATE_KEY`, `KISSSHOT_TICKET`, `GITHUB_PAT`, `GITHUB_TOKEN`, `API_KEY`, `HF_TOKEN`, `GOOGLE_API_KEY`, `AWS_ACCESS_KEY`, `BEARER_TOKEN`), blindfolds personal media/home directories, and flags forged `[Scout Briefing ...]` / `[Undigested Tail ...]` poison headers. |
| **L2 Audit & Approval Gate** | `security/audit_gate.py` | `MutationTier`: `L0_AUTO ("L0")`, `L1_APPROVAL ("L1")`, `L2_FORBIDDEN ("L2")`. `PROTECTED_CARD_TYPES = {"core_rule", "persona_anchor", "decision", "companion_bond"}`; `VALID_OP_KINDS = {"supersede", "revoke"}`. `AuditChainLedger` links `audit_chain` entries via HMAC + persists an external `0600` `<db>.audit_anchor` sidecar post-commit so `verify_chain()` catches tail truncation/deletions (treat DB snapshot, `.reiji_vault.json`, and `<db>.audit_anchor` as one recovery point; if a crash leaves anchor mismatch, preserve evidence and alert rather than auto-resigning). `approve_review()` / `reject_review()` enforce admin actor authorization (`PermissionError`). |
| **L3 Vault & Seals** | `security/vault.py` | `SecretVault` (`.reiji_vault.json`) encrypts with Win32 `DPAPI` (`dpapi_v2`) or POSIX `0600` (`posix_0600_v2`) and refuses silent overwrite of corrupted JSON (`strict=True`). Every card gets a domain-separated `HMAC-SHA256` seal in `card_seals`. Portable bundles (`export_safe_bundle` / `import_safe_bundle`) enforce `ZIP_STORED`, `64 MiB` cap (`DEFAULT_MAX_BUNDLE_BYTES`), and integrity signature verification. |
| **L4 Loopback Guard** | `security/loopback_guard.py` | `ExclusiveLoopbackHTTPServer` binds exclusively to `127.0.0.1` (`SO_EXCLUSIVEADDRUSE` on Windows), rejects cross-origin / DNS-rebinding / duplicate `Host`/`Origin`/`Sec-Fetch-Site` headers (`403`), and enforces bounded request-ID anti-replay via `ReplayGuard` (`DEFAULT_REPLAY_CACHE_SIZE = 4096`). |

### 3.5 L0 Prefix Freeze Protocol

1. **Headless Swarm L0 Lock (`reiji_maigo/swarm/runner.py`)**:
   - Every `SwarmModelRunner.run_shadow_json(role=..., locked_system_prefix=..., user_payload=...)` invocation is a stateless Turn-1 call (`messages = [system(locked_system_prefix), user(user_payload)]`).
   - `HttpFlashRunner` computes `compute_prefix_sha256(locked_system_prefix)` and sends HTTP headers `X-Reiji-Swarm-Role` and `X-Reiji-Prefix-SHA256`.
   - If the remote endpoint returns a response header `X-Reiji-Prefix-SHA256` that does not match the locally computed digest, `HttpFlashRunner` immediately raises `SwarmRunnerError("Flash L0 prefix SHA-256 mismatch")`.
2. **Host Conversation Tail Injection (`reiji_maigo/bridges/shinobu.py`)**:
   - `ReijiShinobuPlugin.inject_trailing_memory(messages, ...)` deep-copies `messages` without touching index `0..N-1` and appends a single tail message:
     ```python
     {
         "role": "user",
         "name": "reiji_memory",
         "content": "<[ActivePool] and/or [RecalledMemory]>",
         "metadata": {"source": "reiji_maigo", "kind": "trailing_memory"},
     }
     ```
   - Zero bytes of the host system prompt or prior turns are mutated, guaranteeing byte-identical L0 prefixes (actual KV cache hit rates remain governed by the inference backend). Note: when a host flattens tail message `content` into a plain user prompt string, downstream write/approval decisions must rely on trusted call context rather than text tags.

### 3.6 Emitted Kernel Events Catalog

All 8 events actively emitted on `ReijiKernel.hooks` (`HookBus.emit`) in `v0.4.0`:

| Event Name | Emitter Module | Payload Keys |
|---|---|---|
| `pool.archived` | `reiji_maigo/engine.py` | `event_id`, `card_id`, `hibernated`, `domain` |
| `card.woken` | `reiji_maigo/engine.py` | `card_id`, `event_id`, `title` |
| `turn.appended` | `reiji_maigo/engine.py` | `turn_id`, `episode_id`, `role`, `origin_trust`, `redaction_count`, `blindfold_count`, `poison_detected` |
| `roi.window_saved` | `reiji_maigo/engine.py` | `db`, `episode_id`, `saved_tokens` |
| `thermal.handoff_ready` | `reiji_maigo/plugins/thermal_sync.py` | thermal handoff state payload |
| `thermal.scribe_requested` | `reiji_maigo/plugins/thermal_sync.py` | thermal handoff state payload |
| `star_panel.l1_approved` | `reiji_maigo/bridges/star_panel.py` | `review_id`, `target_card_id`, `approved_by` |
| `star_panel.l1_rejected` | `reiji_maigo/bridges/star_panel.py` | `review_id`, `target_card_id`, `rejected_by`, `reason` |

### 3.7 SemVer & Compatibility Policy

- `reiji-maigo` follows **Semantic Versioning 2.0.0** (currently `0.4.0` Alpha).
- **Additive Stability**: Core immutable contract fields (`SourceSpan`, `PoolEvent`, `MemoryCard`), `LOCKED_DOMAINS`, `PLUGIN_ENTRY_POINT_GROUP`, `PROVIDER_KINDS`, and the 8 `Stdio MCP` tool names follow additive-first evolution across `0.x` minor releases.
- **Database Forward Compatibility**: SQLite schema changes increment `CURRENT_SCHEMA_VERSION`, write a `.bak-v<old>` backup first, and execute idempotently; downgrades are not supported automatically.

---

## 4. Extension Mount Points & Fault-Degradation Matrix

### 4.1 `ReijiKernel` Plugin Architecture (`reiji_maigo/core/kernel.py`)

- **Discovery Group**: `PLUGIN_ENTRY_POINT_GROUP = "reiji_maigo.plugins"`.
- **7 Built-In Self-Bootstrapping Plugins (`BUILTIN_PLUGIN_FACTORIES`)**:
  `roi_ledger` · `epoch_vault` · `thermal_sync` · `companion` · `hybrid_reranker` · `bootstrap_importer` · `bench_harness`.
- **Three Optional Plugin Slots** (invoked in order during `ReijiKernel.register_plugin`):
  1. `register_cli(kernel)` → calls `kernel.register_cli(name, handler, help_text=...)`
  2. `register_hooks(kernel)` → calls `kernel.register_hooks(event, handler, priority=...)`
  3. `register_providers(kernel)` → calls `kernel.register_providers(kind, name, provider, default=...)` where `kind` is restricted to `PROVIDER_KINDS = ("reranker", "extractor")`.
- **Atomic Registration Rollback & Teardown**:
  - If any slot raises during `register_plugin`, `ReijiKernel` immediately calls `_rollback_plugin(plugin_name)` (removing partial hooks, CLI commands, and providers) and `_close_plugin(plugin, plugin_name)`, then records `PluginRecord(name=..., status="failed", error=...)` without crashing the kernel.
  - `kernel.close()` rolls back and closes loaded plugins in reverse registration order.
- **Fault-Isolated `HookBus`**:
  - Handlers execute in deterministic `(priority, registration_order)` order.
  - Exceptions are caught per handler, logged as warnings, and returned in `HookEmitResult(event, results, errors)` (`result.ok` is `False` when `errors` is non-empty); sibling handlers always execute.

### 4.2 External Bridges, Native Stdio MCP & CLI Surface

| Surface | Entry / Class | Capabilities & Constraints |
|---|---|---|
| **Native Stdio MCP** | `reiji mcp` / `ReijiMcpServer` (`bridges/mcp_stdio.py`) | Pure stdlib JSON-RPC 2.0 over `stdin/stdout` (`stderr`-only diagnostics); MCP versions `("2025-03-26", "2024-11-05")`; framing `auto` / `ndjson` / `lsp`; `MAX_MESSAGE_BYTES = 16 MiB`. Exposes **8 tools** (`reiji_pool_snapshot`, `reiji_update_pool`, `reiji_recall_cards`, `reiji_hybrid_recall`, `reiji_read_evidence`, `reiji_scout_deep`, `reiji_swarm_pulse`, `reiji_security_audit`) and **3 read-only resources** (`reiji://pool/snapshot`, `reiji://swarm/pulse`, `reiji://security/summary`). `--read-only` hides and rejects `MUTATING_TOOL_NAMES = {"reiji_update_pool", "reiji_scout_deep"}` with JSON-RPC error **`-32003`** (`ERR_FORBIDDEN_READ_ONLY`). |
| **Companion Bridge** | `ReijiShinobuPlugin` (`bridges/shinobu.py`, `entry_points("shinobu.plugins")`) | Duck-typed (zero top-level `shinobu_core` import); declares `superseded_builtin_tools = ("recall_memory", "note_memory")`; exposes **8 tools** (matching MCP tool names), `reiji` CLI (`status`/`pool`/`swarm`), `inject_trailing_memory(...)`, and **8 host hooks**: 6 native `shinobu-public` bus events (`before_turn`, `done`, `episode_consolidated`, `episode_archived`, `fact_upserted`, `memory_search`) + 2 optional caller/orchestrator-emitted triggers (`reiji.turn.recorded`, `reiji.session.start`). |
| **Star-Panel Bridge** | `StarPanelBridgePlugin` (`bridges/star_panel.py`, `entry_points("acerola_orion.plugins")`) | Zero top-level `tkinter` import; mounts `🕰️ 零时迷子` tab, header badge, radar cooldown marker, CLI (`reiji status\|l1-list\|l1-approve\|l1-reject\|cards\|curate`), subscribes to `thermal.handoff_ready`, `pool.archived`, `render_status_lines`, and emits `star_panel.l1_approved` / `star_panel.l1_rejected`. |
| **CLI (`reiji`)** | `reiji_maigo/cli.py` | Core subcommands: `status`, `pool`, `recall`, `turn`, `swarm` (including `auto-curate`), `audit`, `vault`, `serve`, `mcp`; plus 7 plugin subcommands (`roi`, `epoch`, `radar`, `companion`, `rerank`, `import`, `bench`) when plugins are enabled. |

### 4.3 Fault-Degradation Matrix

| Fault / Constraint Scenario | Kernel / Runtime Behavior | Caller-Visible Guarantee |
|---|---|---|
| `REIJI_MAIGO_DISABLE_PLUGINS=1` (Bare Kernel) | Skips `entry_points` and all 7 built-in plugins; no `reranker:memo_rrf` registered. | `engine.hybrid_recall()` transparently falls back to `recall_cards()` + `db.search_turns_fts()` lexical/span scoring and returns `list[MemoryCard]`. |
| Plugin throws during `register_*` | `_rollback_plugin()` + `_close_plugin()` clean up partial state. | Recorded in `kernel.load_errors` (`status="failed"`); kernel and other plugins remain healthy. |
| Hook handler raises exception | Caught inside `HookBus.emit()` and recorded in `HookEmitResult.errors`. | Sibling handlers still execute; caller operation is not aborted. |
| Flash runner unconfigured (no env/vault/extractor) | `SwarmCoordinator.is_configured` is `False`. | `status`/`pulse_summary`/`render_pulse_banner` stay 100% live; `auto_curate()` returns `{"ok": True, "skipped": True, "reason": "runner_unconfigured"}`; explicit `run_scribe_now`/`dispatch_scout`/`run_midnight_archivist` raise `SwarmRunnerError`. |
| MCP `--read-only` receives mutating tool call | `reiji_update_pool` & `reiji_scout_deep` hidden from `tools/list` and blocked in `tools/call`. | Returns JSON-RPC error `-32003` (`ERR_FORBIDDEN_READ_ONLY`); SQLite opened strictly read-only (`zero writes`). |
| Flash endpoint returns mismatched `X-Reiji-Prefix-SHA256` or exceeds `max_response_bytes` | `HttpFlashRunner.run_shadow_json()` aborts immediately. | Raises `SwarmRunnerError`; no unverified L0 output is written to pool or cards. |
| Concurrent `auto_curate()` or stalled lock holder | Cross-process `swarm_curate.lock` prevents overlap; heartbeat thread monitors ownership. | Contender returns `{"ok": True, "skipped": True, "reason": "locked"}`; lost ownership returns `{"ok": False, "skipped": True, "reason": "lock_lost"}`. |
| Custom `reranker` returns revoked/superseded/expired card | `engine._filter_hybrid_results(..., as_of=...)` validates each card against live `CardStore`. | Inactive or out-of-window cards are silently stripped before returning to caller. |
| Corrupted `.reiji_vault.json` | `SecretVault.load(strict=True)` / `for_update=True` refuses overwrite. | Raises `ValueError` instead of destroying existing signing keys or credentials. |

---

## 5. Minimal Runnable Composition Examples & Quick Troubleshooting

### 5.1 Standalone Bare-Kernel Usage in a Temporary Directory

Runs with **zero external dependencies**, **zero network calls**, and **zero residue** (`load_plugins=False`):

```python
import tempfile
from pathlib import Path

from reiji_maigo import SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.swarm.coordinator import SwarmCoordinator

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "reiji_home"
    with ReijiMemoryEngine(home=home, load_plugins=False) as engine:
        # 1. Record sanitized conversation turns
        t1 = engine.append_turn(
            "ep_proto",
            "user",
            "Adopt SQLite WAL and keep L0 prefix cache locked.",
            origin_trust="user_verified",
        )
        t2 = engine.append_turn(
            "ep_proto",
            "assistant",
            "Confirmed: SQLite WAL + trailing memory injection only.",
            origin_trust="assistant",
        )

        # 2. Track an active working-memory quest in ActivePool
        ev = engine.pool.create_event(
            "Protocol Verification",
            "Drafted core contracts and L0 freeze rules",
            SourceSpan("ep_proto", t1, t2),
            scope="quest",
        )
        snapshot = engine.pool_snapshot()
        assert ev.event_id in snapshot

        # 3. Mint a sealed bitemporal MemoryCard bound to verbatim SourceSpan
        card = engine.cards.create_card(
            domain="proj",
            card_type="decision",
            title="L0 Prefix Freeze Policy",
            state={"summary": "Never mutate system prompt; append trailing memory only."},
            tags=["architecture", "l0_cache"],
            spans=[SourceSpan("ep_proto", t1, t2)],
        )

        # 4. Bare-kernel hybrid_recall fallback + Level-2 verbatim evidence read
        hits = engine.hybrid_recall("L0 Prefix Freeze", domain="proj", top_k=3)
        assert hits and hits[0].card_id == card.card_id
        evidence = engine.read_evidence(card.card_id, pad=0)
        assert len(evidence) >= 1

        # 5. Graceful auto_curate degradation when no Flash runner is configured
        with SwarmCoordinator(engine) as coord:
            curate_res = coord.auto_curate()
            assert curate_res == {
                "ok": True,
                "skipped": True,
                "reason": "runner_unconfigured",
            }

        # 6. Verify HMAC audit chain & card seals
        assert engine.audit.verify_chain()["ok"] is True
        assert engine.verify_card_seals()["ok"] is True

    print("Example 5.1 OK")
```

### 5.2 External Custom Plugin (`reranker` + Hook) & Duck-Typed Host Bridge Mounting

Demonstrates mounting a custom Gen-2 Slot-B `reranker` + hook listener into `ReijiKernel`, and attaching `ReijiShinobuPlugin` to a minimal duck-typed host without installing `shinobu_core`:

```python
import tempfile
from pathlib import Path
from typing import Any

from reiji_maigo import ReijiKernel, SourceSpan
from reiji_maigo.bridges.shinobu import ReijiShinobuPlugin
from reiji_maigo.engine import ReijiMemoryEngine


class CustomDemoPlugin:
    """Example external plugin registering a hook listener and a Slot-B reranker."""

    name = "custom_demo"

    def __init__(self) -> None:
        self.seen_events: list[dict[str, Any]] = []

    def register_hooks(self, kernel: ReijiKernel) -> None:
        kernel.register_hooks("turn.appended", self.seen_events.append, priority=10)

    def register_providers(self, kernel: ReijiKernel) -> None:
        def custom_reranker(
            engine: ReijiMemoryEngine,
            query: str,
            *,
            domain: str | None = None,
            query_tags: tuple[str, ...] = (),
            top_k: int = 3,
            now_iso: str | None = None,
        ) -> list[dict[str, Any]]:
            # Delegate to Level-1 recall and return scored envelopes;
            # engine._filter_hybrid_results() still enforces active + valid window.
            cards = engine.recall_cards(
                domain,
                query_tags or tuple(query.split()),
                min_tag_hits=1,
                top_k=top_k,
                record_saving=False,
                as_of=now_iso,
            )
            return [{"card": c, "score": 1.0, "provider": "custom_demo"} for c in cards]

        kernel.register_providers(
            "reranker", "custom_demo", custom_reranker, default=True
        )


class MinimalHostBus:
    def __init__(self) -> None:
        self.handlers: dict[str, list[Any]] = {}

    def on(self, event: str, handler: Any) -> tuple[str, Any]:
        self.handlers.setdefault(event, []).append(handler)
        return (event, handler)


class MinimalHostKernel:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def register_tools(self, specs: list[Any]) -> None:
        for spec in specs:
            self.tools[spec.name] = spec


with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "reiji_host"
    kernel = ReijiKernel(home=home, disable_plugins=False)
    demo_plugin = CustomDemoPlugin()
    rec = kernel.register_plugin(demo_plugin, source="direct")
    assert rec.status == "loaded"

    with ReijiMemoryEngine(home=home, kernel=kernel, load_plugins=False) as engine:
        t1 = engine.append_turn("ep_ext", "user", "Use custom reranker for cache protocol.")
        assert len(demo_plugin.seen_events) == 1

        card = engine.cards.create_card(
            domain="infra",
            card_type="note",
            title="Custom Reranker Slot",
            state={"summary": "Mounted via register_providers('reranker', ...)."},
            tags=["reranker", "cache"],
            spans=[SourceSpan("ep_ext", t1, t1)],
        )

        # Hybrid recall dispatches to CustomDemoPlugin's default reranker
        reranked = engine.hybrid_recall("reranker", domain="infra", top_k=2)
        assert len(reranked) == 1
        assert reranked[0]["provider"] == "custom_demo"
        assert reranked[0]["card"].card_id == card.card_id

        # Mount ReijiShinobuPlugin onto a duck-typed host without shinobu_core
        host_kernel = MinimalHostKernel()
        host_bus = MinimalHostBus()
        bridge = ReijiShinobuPlugin(engine=engine, load_plugins=False)
        try:
            bridge.register_tools(host_kernel)
            bridge.register_hooks(host_bus, kernel=host_kernel)
            assert len(host_kernel.tools) == 8
            assert "before_turn" in host_bus.handlers

            original = [
                {"role": "system", "content": "LOCKED L0 SYSTEM PROMPT"},
                {"role": "user", "content": "reranker"},
            ]
            augmented = bridge.inject_trailing_memory(original, domain="infra", top_k=2)
            assert augmented[0] == original[0]  # L0 prefix strictly untouched
            assert augmented[-1]["name"] == "reiji_memory"
            assert "[RecalledMemory]" in augmented[-1]["content"]
        finally:
            bridge.close()

    print("Example 5.2 OK")
```

### 5.3 Quick Troubleshooting & Integration Pitfall Cheat Sheet

| Symptom / Error | Root Cause | Resolution / Verification |
|---|---|---|
| `auto_curate()` returns `{"ok": True, "skipped": True, "reason": "runner_unconfigured"}` | No `REIJI_FLASH_BASE_URL` + `REIJI_FLASH_API_KEY`, no vault Flash config, and no `extractor` provider. | Expected in local-only mode. Configure via `reiji vault set-flash`, env vars, or `kernel.register_providers("extractor", ...)`. |
| `auto_curate()` returns `reason="locked"` or `{"ok": False, "skipped": True, "reason": "lock_lost"}` | Another process holds `swarm_curate.lock`, or a live holder stalled within the `600s` stale window (`_CURATE_LOCK_STALE_SEC`). | Wait for the active worker to finish or expire (`600s`); inspect `<home>/swarm_curate.lock` PID before manual intervention. Avoid calling `auto_curate` synchronously per turn. |
| MCP `tools/call` returns JSON-RPC error `-32003` (`ERR_FORBIDDEN_READ_ONLY`) | Server launched with `--read-only` and client called `reiji_update_pool` or `reiji_scout_deep`. | Remove `--read-only` if write/recon operations are intended, or switch to read-only tools (`reiji_pool_snapshot`, `reiji_hybrid_recall`, `reiji_read_evidence`). |
| `SwarmRunnerError: Flash L0 prefix SHA-256 mismatch` | Upstream proxy/endpoint echoed an `X-Reiji-Prefix-SHA256` header that differs from `compute_prefix_sha256(locked_system_prefix)`. | Inspect intermediary gateway/proxy for system-prompt injection or header rewriting; keep L0 prefix byte-identical. |
| Custom `reranker` returns fewer than `top_k` items (or `[]`) | `engine._filter_hybrid_results()` silently removed cards that are `superseded`, `revoked`, missing, or outside `[valid_from, valid_to]`. | Pre-filter candidate cards on `lifecycle_status == "active"` and effective `as_of` window inside the custom reranker. |
| Untrusted external tool output mutates memory through `ReijiShinobuPlugin` | Unknown `role` defaulted to `"assistant"` in `_ROLE_ORIGIN_TRUST`, or untrusted data was emitted via `fact_upserted` (hardcoded `user_verified`). | Explicitly pass `origin_trust="untrusted_external"` on `done`/`reiji.turn.recorded` payloads and filter untrusted sources before emitting `fact_upserted`. |
| `ResourceWarning: unclosed database` in tests or scripts | `ReijiMemoryEngine`, `SwarmCoordinator`, or `ReijiShinobuPlugin` was not closed. | Always use `with ReijiMemoryEngine(...) as engine:` / `with SwarmCoordinator(...) as coord:` and `try ... finally: plugin.close()`. Verify with `python -B -W error::ResourceWarning`. |
| `verify_card_seals()` / `verify_chain()` fails under `read_only=True` | Target `--home` lacked `.reiji_vault.json`, causing `read_only=True` to generate an ephemeral in-memory signing key. | Ensure `.reiji_vault.json` exists in `--home` or pass the persisted `signing_key=...` explicitly. |
