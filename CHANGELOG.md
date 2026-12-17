# Changelog

**English** | [简体中文](./CHANGELOG_ZH.md)

All notable changes to **`reiji-maigo`** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added & Documentation
- **Bilingual Integration Protocol Contracts (`PROTOCOL.md`, `PROTOCOL_ZH.md`)**: Published authoritative bilingual integration contracts defining clean-room boundaries, plugin hooks, and extension slots.
- **License, Metadata & Bilingual README Polish (`LICENSE`, `pyproject.toml`, `README.md`, `README_ZH.md`)**: Aligned PolyForm NC 1.0 core + MIT protocol boundary declarations with PEP 639 metadata, added plain-language bilingual intros, Gen-1 multi-window noise boundaries, AI reading guides, and live GitHub Actions CI badges.

### Fixed & CI
- **Bridge Close Boundary & CI Reliability**: Avoided redundant monotonic clock calls on zero-budget `shinobu` bridge close, isolated GC and monotonic mocks in deadline tests, resolved relative SQLite URI temp directories across OSes, and added `workflow_dispatch` to `.github/workflows/ci.yml`.

## [0.4.0] - 2026-12-07 — Python 3.15+ Baseline, Full-Stack Wave 1–5 Hardening, Thermal Sync Flight State Machine & De-Hardcoded Bench Ablation

Elevates **`reiji-maigo`** to a modern **Python `>= 3.15` zero-dependency (`dependencies = []`)** baseline (GitHub Actions `v7`), completes a six-wave end-to-end audit across transactional atomicity, zero-write read-only paths, and swarm/bridge safety, and ships **Wave 6A/6B** upgrades to `thermal_sync` and `bench_harness` (**`441` dual-mode tests passing with `-W error::ResourceWarning`**).

### Baseline & Tooling
- **Python 3.15+ Native Baseline (`pyproject.toml`, `.github/workflows/ci.yml`)**:
  - Upgraded `requires-python` to `>=3.15` and CI workflows to Actions `v7`, removing legacy compatibility shims while keeping zero third-party dependencies.

### Wave 6A / 6B Functional Upgrades
- **Thermal Sync Shared Tail Window & Flight State Machine (`reiji_maigo/plugins/thermal_sync.py`)**:
  - Upgraded Win32 shared-mode tail reading (`_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE`) with reparse-point checks, an `in_flight` streaming state machine, 4-layer nested token unwrapping, and strict `origin_trust` normalization.
- **De-Hardcoded Bench Harness & Real `hybrid_recall` Ablation (`reiji_maigo/plugins/bench_harness.py`)**:
  - Replaced hardcoded benchmark fixtures with generic subject-bound extraction (`_DeterministicBenchRunner`), wired real `hybrid_recall` foresight ablation verification (`verify_foresight_ablation()`), and integrated read-only encrypted `SecretVault` credential resolution.

### Full-Stack Wave 1–5 Transactional, Security & Bridge Hardening
- **Kernel, Storage & Nested Transactions (`core/kernel.py`, `storage/sqlite_engine.py`, `cards/card_store.py`)**:
  - Added clean kernel plugin teardown, `SAVEPOINT`-safe nested transactions, strict contract validation, bitemporal validity & reranker alignment, atomic supersede DB state transitions, and PPR finiteness guards.
- **Zero-Trust Armor & Post-Commit Sidecars (`security/audit_gate.py`, `security/vault.py`, `security/sanitizer.py`)**:
  - Enforced atomic audit/approval transactions, post-commit external sidecar updates, strict `origin_trust` enforcement, and `SecretVault` initialization locking.
- **Swarm & Plugin Hardening (`swarm/*`, `plugins/epoch_vault.py`, `plugins/roi_ledger.py`, `plugins/bootstrap_importer.py`, `plugins/hybrid_reranker.py`)**:
  - Enforced runner limits & L0 prefix checks, atomic `ScribeAgent` writes with strict `SourceSpan` validation, grounded `ScoutAgent` citations, same-domain atomic `ArchivistAgent` transactions, OS-locked `SwarmCoordinator` heartbeats, read-only pulse paths, `EpochColdVault` CAS stub restore, `RoiLedger` pricing snapshots, BOM-safe atomic imports, and batched reranker queries.
- **True Zero-Write Read-Only Bridges (`bridges/mcp_stdio.py`, `bridges/shinobu.py`, `bridges/star_panel.py`, `cli.py`)**:
  - Enforced true zero-write `--read-only` MCP/DB paths, bounded wire framing, clean resource close across Shinobu/CLI/StarPanel bridges (zero `ResourceWarning`), and aligned StarPanel KPI telemetry.

## [0.3.0] - 2026-11-29 — Tri-System Cognitive Unification, Auto-Curate, Unicode v3 FTS & Adversarial Security Hardening

Breaks down the runtime isolation wall between **`reiji-maigo`**, **`shinobu-core` (忍野忍)**, and **`rasen-fuukin` (螺旋风琴)** while preserving **zero hard cross-dependencies (`dependencies = []`)** and a **100% locked `L0` Prompt KV Cache**, alongside full-Unicode `v3` indexing and four-layer adversarial security hardening.

### Tri-System Cognitive Spine Unification (`Shinobu × Reiji-Maigo × Rasen-Fuukin`)
- **Zero-Coupling Companion Spine & Tail Memory Injection (`reiji_maigo/bridges/shinobu.py`)**:
  - Defaults `ReijiShinobuPlugin` to global home (`~/.reiji_maigo`) in production `Shinobu` hosts so CLI, MCP, and companion runtimes share one unified bitemporal memory spine; cleanly supersedes legacy built-in memory tools, injects recalled working-memory context strictly at the message tail on `before_turn` (zero `L0` cache mutation), and dispatches `done` / `episode_consolidated` / `episode_archived` swarm hooks asynchronously without blocking chat latency.
- **Throttled Cross-Process `auto_curate`, Auto-ROI Credit & Bare-Kernel Fallback (`swarm/coordinator.py`, `engine.py`, `cli.py`)**:
  - Added cross-process file-locked, cooldown-throttled `SwarmCoordinator.auto_curate()` (`reiji swarm auto-curate`), automatic deduplicated `roi.window_saved` emission on active card recall hits, and graceful bare-kernel fallback for `hybrid_recall` when optional reranker plugins are disabled.
  - Synchronized foresight lifecycle states bidirectionally with `rasen-fuukin` so revoked/superseded/expired cards never trigger stale prospective pins and enacted intentions write resolution evidence back automatically.

### Adversarial Four-Layer Security, Concurrency & Schema `v3` Hardening
- **External Anti-Truncation Audit Anchor & Admin-Gated `L1` Reviews (`security/audit_gate.py`, `security/vault.py`, `security/loopback_guard.py`)**:
  - Added `audit_chain_anchor` plus an external `0600` `HMAC-SHA256` sidecar (`<db>.audit_anchor`, preserved across `import_safe_bundle`) so `verify_chain()` detects tail truncation or row deletion immediately; enforced `_admin_actors` authorization on `approve_review()` / `reject_review()` (`PermissionError` on unauthorized actors) with atomic `pending` rollback on malformed replacement JSON; blocked duplicate `Host` / `Origin` / `Sec-Fetch-Site` / auth / replay headers (`403`) on loopback HTTP and capped `Stdio MCP` frames at `16 MiB`.
- **Ingress Sanitizer, Importer Origin Trust & Swarm State Integrity (`security/sanitizer.py`, `plugins/bootstrap_importer.py`, `swarm/*.py`)**:
  - Extended `_MEDIA_PATH_RE` to cover CJK/non-ASCII/quoted paths and blocked forged `[Scout Briefing ...]` / `[Undigested Tail ...]` headers; hardened `bootstrap_importer` (`transcript` & `sqlite`) so `tool` / `function` / `external` / `system` roles never launder into `user_verified`; prevented `ArchivistAgent` from falsely reporting `L1`-held cards as superseded/revoked, barred `ScribeAgent` from mutating off-pool events, and hardened `ScoutAgent` domain/tag validation.
- **Schema `v3` Full-Unicode Tokenizer, `CAS` Card Transitions & Balanced `read_span` (`storage/tokenizer.py`, `migrations.py`, `sqlite_engine.py`, `cards/card_store.py`, `plugins/thermal_sync.py`)**:
  - Upgraded FTS tokenization to Schema `v3` (`CURRENT_SCHEMA_VERSION = 3`) with NFKD accent folding and full Unicode script coverage (Latin, Hangul, Kana, Cyrillic, and CJK bigrams); preserved `core_rows` first in `read_span()`, closed DB handles on constructor failures, added `AND lifecycle_status = 'active'` `CAS` guards to `revoke_card()` / `supersede_card()`, and protected `ThermalSyncManager` cursors with cross-process locks and newline-aligned offsets.
- **Verification**: Expanded dual-mode (`REIJI_MAIGO_DISABLE_PLUGINS=1` bare kernel and `=0` full 7-plugin suite) and clean-room static verification to **`330/330` passing tests**.

## [0.2.1] - 2026-11-27 — Packaging & Entry-Points Patch

### Fixed
- Exposed the `register_cli(kernel)` slot on `companion` and `thermal_sync` plugins so installed `entry_points("reiji_maigo.plugins")` discovery succeeds cleanly alongside `register_builtin_plugins(kernel)` across multi-OS CI (`d4d9d7b`).
- Aligned `reiji_maigo.__version__` (reported by `reiji mcp` `serverInfo`) with package metadata `0.2.1`.

## [0.2.0] - 2026-11-27 — Midnight Flagship (Stdio MCP, MemoRRF Self-Probing, 7-Decimal Anti-MemoryTax Suite & Six-Dimensional Adversarial Harness)

> *"At the stroke of midnight, the vessel restores itself whole — zero broken caches, zero forgotten truths, and zero third-party bloat."*

### Added
- **Zero-Dependency Dual-Frame Stdio MCP Server (`reiji_maigo/bridges/mcp_stdio.py`, `reiji mcp`)**:
  - Pure Python stdlib JSON-RPC 2.0 Model Context Protocol server auto-negotiating both newline-delimited JSON (`NDJSON`) and `Content-Length` LSP framing over `stdin/stdout` with strict `stderr`-only diagnostics.
  - Exposes 8 tail-mounted memory tools (`reiji_pool_snapshot`, `reiji_update_pool`, `reiji_recall_cards`, `reiji_hybrid_recall`, `reiji_read_evidence`, `reiji_scout_deep`, `reiji_swarm_pulse`, `reiji_security_audit`) and 3 live resources (`reiji://pool/snapshot`, `reiji://swarm/pulse`, `reiji://security/summary`), plus `--read-only` mutation gating.
- **Official `MemoRRF` Hybrid Reranker, Foresight Expiry & `MemDream` Sleep Self-Probe (`reiji_maigo/plugins/hybrid_reranker.py`, `reiji rerank`)**:
  - Registers the default `reranker:memo_rrf` provider on `ReijiKernel`, projecting natural-language queries onto controlled L2 tag vocabularies and fusing Level-1 `PPR` graph scores, CJK-Bigram card lexical ranks, and `FTS5` evidence hits via Reciprocal Rank Fusion (`RRF`).
  - Adds `Foresight` temporal expiry sweeping (`[EXPIRED_FORESIGHT]` demotion & warnings) and `MemDream` sleep-time self-probing that automatically backfills missed colloquial synonyms into `memory_tags.aliases_json`.
- **Idempotent Schema Migration Gate & Cold-Start Bootstrap Importer (`reiji_maigo/storage/migrations.py`, `reiji_maigo/plugins/bootstrap_importer.py`, `reiji import`)**:
  - Tracks SQLite `PRAGMA user_version` (`CURRENT_SCHEMA_VERSION = 2`) with `schema_migrations` ledgering and automatic pre-upgrade `.bak-v<old>` SQLite online backups for file-backed databases.
  - Adds `SHA-256`-fingerprinted idempotent cold-start ingestion across JSONL conversation transcripts (`import transcript`), read-only legacy SQLite stores (`import sqlite`), and Markdown handoff checkpoints with sealed seed-card minting (`import checkpoints`).
- **Six-Dimensional Adversarial Benchmark & Chaos Harness (`reiji_maigo/plugins/bench_harness.py`, `reiji bench`)**:
  - Evaluates `single_hop`, `multi_hop`, `temporal_foresight`, `tepa_reversal` (3-step `A -> B -> A'` cascading override with zero ghost leakage), `abstention`, and `anti_poison_banter` in an isolated sandbox (`--mode deterministic` or `--mode live` against real Flash APIs), rendering JSON and Markdown scorecards with P50/P95 latency and 7-decimal Net ROI.
- **Four Operational Self-Bootstrapping Plugins & Desktop Star-Panel UI Bridge (`reiji_maigo/plugins/*`, `reiji_maigo/bridges/star_panel.py`)**:
  - `roi_ledger` (`reiji roi`): 7-decimal USD compute-economics ledger tracking Flash spend (with L0 cache discount) vs avoided flagship & 200K 2x-cliff tokens, complete with `1e-7` USD reconciliation and negative-ROI `MemoryTax` alerts.
  - `epoch_vault` (`reiji epoch`): Append-only cold epoch vault with `.staging` atomic commits, bidirectional `SHA-256` verification, compact hot-DB tombstone stubs with refreshed `card_seals` HMACs, and lossless `restore`.
  - `thermal_sync` (`reiji radar`): Win32 `FILE_SHARE_READ | WRITE | DELETE` lock-free 16KB tail reader, symlink/reparse-point blocker, and calibrated `250s` KV-cache warmth + `180K/200K` cliff state machine.
  - `companion` (`reiji companion`): Cross-process file-locked, `.corrupt-*.bak`-protected reversible installer for `hooks.json`, `reiji-memory/SKILL.md`, and `mcp-config` snippets.
  - `star_panel`: Zero-top-level-`tkinter` duck-typed desktop UI bridge mounting the dark-gold-crimson `🕰️ 零时迷子` deck tab, header badge, radar cooldown marker, and one-click `L1` mutation Approve/Reject controls.

### Security & Verification
- Expanded the dual-mode (`REIJI_MAIGO_DISABLE_PLUGINS=1` bare kernel and `=0` full 7-plugin suite) verification matrix and clean-room static leak scanner to **`224/224` passing tests**, alongside GitHub Actions multi-OS CI (`Ubuntu` / `Windows` / `macOS` × Python `3.10`–`3.12`).

## [0.1.0] - 2026-11-27 — Foundation (Two-Tier Microkernel, Three-Bee Swarm & Four-Layer Zero-Trust Armor)

### Added
- **Zero-Dependency Microkernel & Immutable Contracts (`reiji_maigo/core/`)**:
  - Fault-isolated `ReijiKernel` (`register_cli`, `register_hooks`, `register_providers`), priority `HookBus`, `entry_points("reiji_maigo.plugins")` loader, locked 5-domain taxonomy (`proj`, `infra`, `research`, `companion`, `life`), and `@dataclass(frozen=True, slots=True)` `SourceSpan`, `PoolEvent`, and `MemoryCard` contracts.
- **Two-Tier Memory Engine (`reiji_maigo/storage/`, `pool/`, `cards/`, `engine.py`)**:
  - Single-file SQLite WAL storage with CJK-Bigram + Latin `unicode61` `FTS5` virtual indexing, `ActivePool` 4D Zeigarnik retention decay & lossless-span chain compaction, `CardStore` controlled L2 tags, 12-iteration stdlib `Personalized PageRank`, `TEPA` bitemporal supersede/revoke, and Level 1–3 progressive recall.
- **Headless Three-Bee Memory Swarm (`reiji_maigo/swarm/`)**:
  - `HttpFlashRunner` / `CallableFlashRunner` with `SHA-256` L0 prefix locking, physical capability proxies (`ScribeCapabilities`, `ScoutCapabilities`, `ArchivistCapabilities`), debounced `ScribeAgent`, read-only 3-drawer `ScoutAgent` with honest abstention, midnight `ArchivistAgent`, and `SwarmCoordinator` pulse banner.
- **Four-Layer Zero-Trust Security Armor & Companion Bridge (`reiji_maigo/security/`, `bridges/shinobu.py`)**:
  - Zero-latency secret/ticket redaction, media/private path blindfold, `ORIGIN_TRUST_LEVELS` anti-poisoning gate, Win32 `DPAPI` / POSIX `0600` `SecretVault`, domain-separated `HMAC-SHA256` card seals, anti-bomb `ZIP_STORED` bundle export/import, `AuditChainLedger`, `L0/L1/L2` `MutationApprovalGate`, `127.0.0.1` `ExclusiveLoopbackHTTPServer` with `ReplayGuard`, and zero-coupling `ReijiShinobuPlugin` (`129/129` tests passing).
