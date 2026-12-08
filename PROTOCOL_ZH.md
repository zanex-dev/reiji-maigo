# 零时迷子（`reiji-maigo`）集成协议与核心契约规范

<p align="center">
  <a href="PROTOCOL.md">English</a> · <strong>简体中文</strong> · <a href="README_ZH.md">中文自述</a> · <a href="AGENTS.md">架构与模块导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a> · <a href="LICENSE">许可证</a>
</p>

> **契约基线**：`reiji-maigo` **`v0.4.0`** · **作者**：[`琢玹 (zanex-dev)`](https://github.com/zanex-dev) · **源仓**：[`zanex-dev/reiji-maigo`](https://github.com/zanex-dev/reiji-maigo) · **运行环境**：Python `>=3.15`（`dependencies = []`，可选原生 Win32 `ctypes`） · **CLI**：`reiji`（`python -m reiji_maigo`）
> **双许可边界**：本仓公开协议规范文档（`*PROTOCOL*.md`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。除上述白名单及自带声明的第三方材料外，其余全部文件均受 **`PolyForm-Noncommercial-1.0.0`** 非商业源码可见许可（[`LICENSE`](LICENSE)）约束；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。
> **MIT 署名**：Copyright (c) 2026 zanex-dev。再分发时须保留版权与许可声明。

| 属性 | 规范值 |
|---|---|
| **插件入口点组** | `entry_points("reiji_maigo.plugins")`（内置 7 大可选自举插件） |
| **SQLite Schema 版本** | `CURRENT_SCHEMA_VERSION = 3`（`PRAGMA user_version` + `schema_migrations` 台账） |

> **规范适用范围**：本文档定义 **`reiji-maigo` v0.4.0** 的架构职责边界、运行态契约、状态机、扩展挂载点、容错降级矩阵、初代已知长尾限制，以及二代 `Filter / Denoiser` 预留插槽契约。文中全部符号名、默认参数、事件名与错误码均以 `v0.4.0` 源码实证核实。

---

## 1. 职责边界与单向依赖方向

### 1.1 核心定位：零依赖白帽记忆微内核

`reiji-maigo` 是独立运行的本地优先双层工作记忆与双时态状态机微内核：

- **前排工作记忆（`ActivePool`）**：有界前额叶热工作台，内置四维蔡加尼克（Zeigarnik）未竟留存衰减、长链无损 `SourceSpan` 压实与按 Token 预算截断的快照渲染（`[ActivePool]` + `[Undigested Tail]`）。
- **后排双时态档案库（`CardStore` + `MemoRRF`）**：单文件 SQLite WAL 存储，集成全 Unicode NFKD + CJK 双字 `FTS5` 索引、锁定五大一级域（`LOCKED_DOMAINS`）、受控 L2 标签词典、12 轮标准库 `Personalized PageRank` 以及 `TEPA` 双时态覆写/撤销状态机。
- **无头三蜂异步记忆蜂群（`reiji_maigo/swarm/`）**：物理隔离能力沙箱下的单轮无状态 Flash 工作蜂（`ScribeAgent`、`ScoutAgent`、`ArchivistAgent`），全部运行在字节级锁定的 `L0` 系统前缀之下（`X-Reiji-Prefix-SHA256`）。
- **四层零信任安全装甲（`reiji_maigo/security/`）**：入库凭据/媒体路径脱敏与 `origin_trust` 反投毒闸门、防篡改 `HMAC` 链式审计与 `L0/L1/L2` 审批闸门、系统级加密保险箱 `SecretVault` 与 `HMAC-SHA256` 卡片封签、以及独占 `127.0.0.1` 回环防重放守卫。

### 1.2 职责内边界 vs. 显式 Non-Goals

| 职责内（`reiji-maigo` 负责） | 显式 Non-Goals（`reiji-maigo` 不负责） |
|---|---|
| 单文件 SQLite WAL + CJK 双字 `FTS5` 账本及只进不退的 Schema `v3` 迁移 | 旗舰多轮对话主控编排或聊天 UI 宿主归属 |
| 有界 `ActivePool` 工作记忆与双时态 `MemoryCard` 生命周期（`active`/`superseded`/`revoked`） | 原地改写宿主 `L0` System Prompt（`MemGPT` 式头部编辑） |
| 异步去抖消化（`AsyncScribeWorker`）与跨进程冷却节流整备（`auto_curate`） | 在线热路径每轮同步调大模型重写上下文或高频同步触发三蜂 |
| 确定性 `FTS5` + `MeMo` 受控标签投影 + 12 轮 `PPR` + `RRF` 检索 | 在核心内核内置稠密向量库（Chroma/Qdrant/FAISS）或外部 Embedding API |
| 零依赖原生 `Stdio MCP`、独占回环守卫与鸭子类型外部宿主桥接 | 顶层硬依赖任何外部宿主框架或私有闭源扩展包 |

### 1.3 单向依赖拓扑

`reiji-maigo` 位于依赖图最底层，模块顶层**严禁**导入外部宿主框架（`shinobu_core`、`acerola_orion`、`tkinter` 或第三方包）。全部外部能力与宿主集成均保持严格单向注入或鸭子类型桥接：

```text
  外部自定义插件 / Provider                   外部宿主运行态
  （例如自定义 reranker / extractor）        （MCP 客户端 / 伴侣宿主 / 桌面星盘）
                |                                      |
   entry_points("reiji_maigo.plugins")        Stdio JSON-RPC 2.0  或  鸭子类型桥接：
   [register_cli / register_hooks /           - entry_points("shinobu.plugins")
    register_providers]                       - entry_points("acerola_orion.plugins")
                |                                      |
                v                                      v
  +------------------------------------------------------------------------+
  |                reiji_maigo 微内核底座 (dependencies = [])              |
  |  core/contracts.py · core/kernel.py (ReijiKernel + HookBus)            |
  |  storage/ · pool/ · cards/ · security/ · swarm/ · engine.py            |
  |  plugins/（7 大可选自举内置插件，支持全局或按名开关）                  |
  +------------------------------------------------------------------------+
```

### 1.4 环境变量与目录隔离矩阵

| 环境变量 | 默认值 | 作用与语义 |
|---|---|---|
| `REIJI_MAIGO_HOME` | `~/.reiji_maigo` | 本地数据根目录（存放 `reiji_maigo.db`、`.reiji_vault.json`、`swarm_curate.lock`、`swarm_curate_state.json`）。显式传入 `home=...` 或 `--home` 时优先覆盖。 |
| `REIJI_MAIGO_DISABLE_PLUGINS` | 未设（`false`） | 设为 `1`/`true`/`yes`/`on`（大小写不敏感）时，全局禁用 `entry_points` 与全部 7 大内置插件（纯裸核模式）。 |
| `REIJI_MAIGO_DISABLED_PLUGINS` | 未设（`""`） | 逗号或分号分隔的禁用插件名列表（大小写不敏感，如 `thermal_sync,bench_harness`）。 |
| `REIJI_MAIGO_EPOCH_VAULT_DIR` | `<home>/epoch_vault` | 覆盖只增不删纪元冷库 `EpochColdVault`（`epoch_vault` 插件）的落盘路径。 |
| `REIJI_COMPANION_CONFIG_DIR` | `~/.gemini/config` | 覆盖伴侣装配器 `CompanionInstaller`（`companion` 插件）写入 `hooks.json` 与技能文件的目标根目录。 |
| `REIJI_FLASH_BASE_URL` | 未设 | `HttpFlashRunner` 使用的 OpenAI 兼容 Chat Completions 接口地址（可选；优先级高于保险箱配置）。 |
| `REIJI_FLASH_API_KEY` | 未设 | `HttpFlashRunner` 的 Bearer 鉴权密钥（可选；优先级高于保险箱配置）。 |
| `REIJI_FLASH_MODEL` | `gemini-2.5-flash` | 无头三蜂调用的 Flash 模型标识（`DEFAULT_FLASH_MODEL`）。 |
| `SHINOBU_ISOLATED_PLUGIN_HOMES` | 未设（`false`） | 设为 `1`/`true`/`yes`/`on` 时，强制生产态 `~/.shinobu` 宿主下的 `ReijiShinobuPlugin` 隔离到 `<kernel.home>/reiji_maigo`，不共享全局 `~/.reiji_maigo`。 |

---

## 2. 适用边界、已知长尾清单与二代 `Filter / Denoiser` 预留接入位

### 2.1 异步后台记忆助手定位（核心 Non-Goal 与推荐调用粒度）

初代 `reiji-maigo`（`v0.4.0`）的核心工程定位是**后台异步记忆整理与按需浅检索助手**。

> **核心 Non-Goal 警示**：初代 `reiji-maigo` **不适合**在超长同步工作窗口内每轮大水漫灌全量记忆，也**严禁**在每轮对话热路径中高频同步调用无头三蜂（`ScribeAgent` / `ScoutAgent` / `ArchivistAgent`）。

该异步节流定位在源码中由以下硬参数直接约束：

- **跨进程冷却节流自动整备（`SwarmCoordinator.auto_curate`）**：
  - `min_undigested: int = 12` — 积压未消化轮次未达 12 条时不触发速记蜂（除非 `force=True` 且存在未消化轮次）。
  - `max_batches: int = 2` — 单次自动整备最多执行 2 批速记消化，防止延迟与 Token 账单失控。
  - `scribe_cooldown_sec: float = 300.0` — 速记蜂自动批消化默认 5 分钟冷却窗口。
  - `midnight_cooldown_sec: float = 43200.0` — 子夜馆长蜂自动巡检默认 12 小时冷却窗口。
  - 跨进程文件锁 `swarm_curate.lock`（`_CURATE_LOCK_STALE_SEC = 600.0`）与节流状态文件 `swarm_curate_state.json`。
- **非阻塞去抖队列（`AsyncScribeWorker`）**：
  - `SwarmCoordinator(..., async_scribe=True, debounce_sec=2.0)` 与 `ReijiShinobuPlugin(..., debounce_sec=2.0)` 默认以 `2.0s` 去抖窗口合并高频突发轮次通知；`notify(episode_id, turn_id)` 仅做 `O(1)` 内存状态更新（`< 0.1 ms`）立即返回。（*单独直接实例化 `AsyncScribeWorker` 时其默认 `debounce_sec=0.05` 以便单测快速收敛。*）

#### 推荐集成调用粒度表

| 生命周期阶段 | 推荐 API / 工具 | 执行模式 | 预算与频率建议 |
|---|---|---|---|
| **每轮推理前（在线热路径）** | `ReijiShinobuPlugin.inject_trailing_memory(..., top_k=2)` 或 MCP `reiji_pool_snapshot` + `reiji_hybrid_recall(top_k=2..5)` | 同步检索、零改 L0；默认召回可能发射 ROI 记账事件，严格零写须使用 `read_only=True` / MCP `--read-only` | 低 Top-K（`2–5`），仅本地 SQLite 浅检索（零 Flash 外联） |
| **每轮对话结束** | `SwarmCoordinator.on_turn_completed(...)` / `ReijiMemoryEngine.append_turn(...)` + `done` 钩子 | 同步落盘 SQLite + `O(1)` 异步队列入队 | 每轮有效发言落盘；由 `debounce_sec=2.0` 自动合并突发批次 |
| **按需深潜升级（浅检索未命中时）** | `reiji_read_evidence`（L2 原文切片）→ `reiji_scout_deep`（L3 / 只读三抽屉 Flash 侦察） | 按需显式调用 | 低频触发；严禁每轮自动挂载 |
| **达阈值 / 空闲 / 会话归档期** | `SwarmCoordinator.auto_curate()` / `reiji swarm auto-curate` / `episode_archived` 钩子 | 异步后台线程或定时 CLI 调度 | 达阈值批消化（`>= 12` 轮、`300s` 冷却）与子夜/归档整理（`43200s` 冷却或 `force=True`） |

### 2.2 已知长尾问题与初代暂未修复清单（坦诚披露）

以下为 `v0.4.0` 源码实测确认的边界限制与已知长尾项，供外部宿主集成时提前规避：

1. **`bridges/shinobu.py` 中未知角色默认映射与 `fact_upserted` 硬编码信任级别**：
   - `_ROLE_ORIGIN_TRUST` 将 `"user"`/`"human"` 映射为 `"user_verified"`，`"assistant"`/`"system"` 映射为 `"assistant"`，`"tool"`/`"function"`/`"external"` 映射为 `"untrusted_external"`；但 `_resolve_origin_trust(role, explicit)` 对**未登记的未知 `role`**默认回退为 `"assistant"`（属于 `_AUTHORITATIVE_MUTATION_TRUST = frozenset(("user_verified", "assistant"))`，具备改写权威记忆权限）。
   - `_on_fact_upserted` 硬编码以 `role="user"`、`origin_trust="user_verified"` 写入，不复核上游事实是否源自不可信外部输入。
   - **宿主规避要求**：宿主在触发 `done` / `reiji.turn.recorded` 时须显式传入规范化角色或明确指定 `origin_trust="untrusted_external"`，并对 `fact_upserted` 做前置来源审查。
2. **ROI 召回省词去重仅限单进程内存（`ReijiMemoryEngine._credited_card_ids`）**：
   - `_credited_card_ids: set[str]` 仅保存在进程内存中（`engine.py`）。进程重启或通过短生命周期 CLI 多次召回同一张活跃卡片时，会重新发射 `roi.window_saved` 事件。
3. **跨进程锁 `swarm_curate.lock` 存在 600 秒陈旧回收窗口**：
   - `_is_curate_lock_stale` 优先检测持锁 PID 存活状态（`_is_pid_alive`），进程崩溃退出后下次抢锁即可立即回收；但若持锁进程活锁/死锁（或受操作系统权限限制导致 PID 探活默认返回 `True`），其余并发调用方会在 `_CURATE_LOCK_STALE_SEC = 600.0` 超时前持续收到 `{"ok": True, "skipped": True, "reason": "locked"}`。反过来，若单步整备阻塞超过 `600s` 未能续签心跳，原持锁方会主动中止并返回 `{"ok": False, "skipped": True, "reason": "lock_lost"}`。
4. **自定义 `reranker` 返回非活跃/过期卡片时被静默剔除（`ReijiMemoryEngine._filter_hybrid_results`）**：
   - `hybrid_recall()` 会将自定义 `reranker` 的返回值无条件送入 `_filter_hybrid_results(..., as_of=effective_as_of)` 做二次硬校验，凡库内缺失、非 `active`（`superseded`/`revoked`）或不在 `[valid_from, valid_to]` 有效窗口内的卡片会被静默剔除，不抛异常也不输出告警计数；若自定义重排器未提前按状态和时效过滤，最终返回条目数可能少于 `top_k` 甚至为空。
5. **初代底座仅使用确定性检索（零稠密向量）**：
   - 内核不包含任何稠密向量 Embedding；完全不含共同受控标签、别名或字面词重合的纯语义同义改写，需依赖 `MemDream` 睡眠别名回填或外部挂载的 `reranker` 插件弥补。
6. **跨平台 OS 能力差异与只读模式临时签名密钥回退**：
   - Win32 `DPAPI`（`dpapi_v2`）、Win32 共享尾读（`_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE` 与重解析点校验）及 `SO_EXCLUSIVEADDRUSE` 在非 Windows 平台降级为 POSIX `0600`（`posix_0600_v2`）与常规文件 I/O。
   - 若以 `ReijiMemoryEngine(..., read_only=True)` 打开尚无 `.reiji_vault.json`（或缺少 `signing_key_hex`）的目录，引擎为确保零磁盘写入会在内存中随机生成临时 32 字节密钥；此时校验既有 `audit_chain` / `card_seals` 必须保证保险箱文件已存在或显式传入 `signing_key=...`。

### 2.3 二代 `Filter / Denoiser` 预留接入位（初代零代码改动 · 默认恒等透传）

初代（`v0.4.0`）**零业务源码改动**——下列三个预留插槽默认均按**恒等透传（`f(x) = x`）**运行。二代降噪、去重与预算压实模块可无侵入挂接于此：

- **Slot A（摄入预去噪位）**：位于 `ReijiMemoryEngine.append_turn(...)` 前置拦截层，或通过 `register_providers("extractor", ...)` 包装 `SwarmModelRunner.run_shadow_json(...)`，在速记蜂蒸馏前剔除模板废话与工具冗余噪音。
- **Slot B（召回降噪重排位）**：直接复用既有 `ReijiKernel.register_providers("reranker", name, provider, default=True)` 插槽；其全部输出仍强制经过 `ReijiMemoryEngine._filter_hybrid_results(...)` 二次硬校 `lifecycle_status == "active"` 与双时态有效区间。
- **Slot C（尾部注入压实位）**：位于 `ReijiShinobuPlugin.inject_trailing_memory(...)` 拼接 `[ActivePool]` 与 `[RecalledMemory]` 之前，按宿主上下文预算执行去重、裁剪与压实，再统一追加至尾部 `role="user", name="reiji_memory"` 消息块。

```text
  宿主原始轮次 / 事件输入
         |
         v
  [ Slot A：摄入预去噪位 ]  （V1 默认：恒等透传）
         |  （append_turn 前置过滤 或 extractor Provider 包装层）
         v
  sanitize_for_memory() -> raw_turns (SQLite WAL) -> AsyncScribeWorker / Archivist
         |                                                    |
         |                                                    v
         |                                         CardStore (PPR / FTS5 / TEPA)
         |                                                    |
         |                                                    v
         |                                  [ Slot B：召回降噪重排位 ]
         |                                  (register_providers("reranker", ...))
         |                                                    |
         |                                                    v
         |                                  _filter_hybrid_results() [强制硬闸门]
         |                                                    |
         v                                                    v
  ActivePool 快照 ([ActivePool]) ----------------> [ Slot C：尾部注入压实位 ]
                                                   （V1 默认：恒等透传）
                                                              |
                                                              v
                                         inject_trailing_memory() -> 尾部追加消息
                                         (role="user", name="reiji_memory"；L0 绝对冻结)
```

#### 二代 `Filter / Denoiser` 必须遵守的三条安全不变量

1. **不变量一（严禁提权与绕过净水闸）**：任何 Filter/Denoiser 均不得将 `origin_trust` 向上洗白（例如把 `"untrusted_external"` 改写为 `"assistant"` 或 `"user_verified"`），亦不得绕过 `sanitize_for_memory()`、`AuditChainLedger` 或 `MutationApprovalGate`。
2. **不变量二（严禁双时态诈尸与丢失溯源坐标）**：Slot B 重排/降噪器不得穿透 `_filter_hybrid_results()` 复活 `superseded`、`revoked` 或过期窗口卡片；任一插槽均不得伪造或剥离强制绑定的 `SourceSpan` 原文坐标。
3. **不变量三（绝对冻结 L0 系统前缀）**：Slot C 压实仅允许作用于尾部追加的 `reiji_memory` 消息内容，严禁改写系统提示词或历史前缀消息，确保 L0 Prompt KV 缓存 100% 锁定（`X-Reiji-Prefix-SHA256`）。

---

## 3. 核心数据、事件、状态机与 L0 冻结 / SemVer 契约

### 3.1 不可变核心数据契约（`reiji_maigo/core/contracts.py`）

三大核心数据模型均声明为 `@dataclass(frozen=True, slots=True)`，内置严格 `__post_init__` 校验与 `.to_dict()` / `.from_dict()` 序列化方法：

- **锁定记忆域（`LOCKED_DOMAINS`）**：
  - `LOCKED_DOMAINS: tuple[str, ...] = ("proj", "infra", "research", "companion", "life")`
  - `validate_domain(domain: str) -> str` 对锁定域外的值立即抛出 `ValueError`。
- **`SourceSpan`**：
  - 字段：`episode_id: str`（非空）、`turn_start: int`（`>= 0`，禁布尔值）、`turn_end: int`（`>= turn_start`，禁布尔值）。
- **`PoolEvent`**：
  - 字段：`event_id: str`、`title: str`、`scope: str`、`status: str`、`steps: tuple[str, ...]`、`checkpoint_summary: str`、`spans: tuple[SourceSpan, ...]`、`hit_count: int`（`>= 0`）、`created_at: str`、`last_touched_at: str`、`dormant_nights: int = 0`（`>= 0`）。
- **`MemoryCard`**：
  - 字段：`card_id: str`、`domain: str`（须通过 `validate_domain`）、`card_type: str`、`title: str`、`state: dict[str, Any]`、`lifecycle_status: str`、`valid_from: str`、`valid_to: str | None`、`superseded_by: str | None`、`tags: tuple[str, ...]`、`spans: tuple[SourceSpan, ...]`、`foresight_note: str = ""`、`foresight_until: str | None = None`。

### 3.2 存储 Schema 与迁移契约（`reiji_maigo/storage/`）

- **Schema 版本**：`CURRENT_SCHEMA_VERSION: int = 3`，通过 SQLite `PRAGMA user_version` 与 `schema_migrations(version, name, applied_at)` 联合记账。
- **升级前在线备份与原子事务**：文件型数据库存在既有业务数据时，执行正向迁移前先调用 `sqlite3.Connection.backup()` 生成一致快照 `<db>.bak-v<old>`（重名时附加 UTC 时间戳），并在 `SAVEPOINT` 嵌套安全事务内升级（失败抛 `SchemaMigrationError`）。
- **全 Unicode 分词器（`v3`）**：支持 NFKD 重音折叠及 Latin、Hangul、Kana、Cyrillic 与 CJK 双字切片，驱动 `FTS5` 检索。
- **真零写只读模式**：`ReijiMemoryEngine(..., read_only=True)` 以只读模式打开 `ReijiDatabase`，零 SQLite 磁盘/DDL 写入（区别于仅过滤工具表的只读模式），并自动屏蔽 `roi.window_saved` 记账与 `pending_backfills` 入队副作用。

### 3.3 ActivePool 与双时态 MemoryCard 状态机

#### ActivePool（`reiji_maigo/pool/active_pool.py`）

- **作用域**：`VALID_SCOPES = ("quest", "micro")`
- **可见态**：`POOL_VISIBLE_STATUSES = ("active", "blocked", "done", "aborted")`
- **离池态**：`OFF_POOL_STATUSES = ("archived", "hibernated", "dropped")`
- **默认容量水位**：`max_events = 8`、`max_tokens = 900`（`render_snapshot` 自动为 `[Undigested Tail]` 预留保底预算）。
- **四维蔡加尼克留存衰减公式（`compute_retention_score`）**：
  $$\text{score} = \frac{W_{\text{status}} \cdot P_{\text{scope}} \cdot \exp\left(-\frac{\ln 2 \cdot \Delta t_{\text{hours}}}{H_{\text{scope}}}\right) \cdot \left(1 + 0.3 \ln(1 + \text{hit\_count})\right)}{\max(20, \text{est\_tokens})}$$
  - 状态权重 $W_{\text{status}}$：`active`/`blocked` = `1.5`，`done`/`aborted` = `0.35`，`hibernated` = `0.2`，`archived`/`dropped` = `0.1`。
  - 作用域权重 $P_{\text{scope}}$ 与半衰期 $H_{\text{scope}}$：`quest` = `2.0` / `168.0h`（7 天）；`micro` = `0.8` / `12.0h`。
- **子夜分桶规划（`plan_midnight_triage`）**：无损将池内可见事件划分为四个待处置桶：
  1. `to_archive_done`：已完成或中止（`done`/`aborted`）的 `quest` 事件，准备归档制卡。
  2. `to_compact`：留存热事件中步数超过 `max_steps` 的长链，需无损压实（100% 保留 `SourceSpan`）。
  3. `to_hibernate`：`effective_dormant >= max_dormant_nights`（默认 `7`）或超出 `max_events` 上限的低分 `quest` 事件。
  4. `to_drop_micro`：已完成/中止、闲置 `>= 24.0h`、`effective_dormant >= 2` 或超容的临时 `micro` 事件。

#### 双时态 MemoryCard 与四级召回阶梯（`reiji_maigo/cards/`）

- **生命周期态**：`VALID_LIFECYCLE_STATUSES = frozenset({"active", "superseded", "revoked"})`。
- **TEPA 冲突消解（`supersede_card` / `revoke_card`）**：原子事务内执行 `AND lifecycle_status = 'active'` CAS 守卫；覆写时置旧卡为 `superseded`、填充 `valid_to` 与 `superseded_by = new_card.card_id`，并强制新卡绑定非空 `SourceSpan`。
- **海马体 PPR 图扩散（`cards/ppr.py`）**：`personalized_pagerank(adj, seeds, damping=0.85, iters=12)`，带有限性及非负边权校验、随机跳转与悬挂节点质量回流。
- **四级缺页召回阶梯**：`Level 0` 闲聊旁路 → `Level 1` 受控 L2 标签投影 + `PPR`（`recall_level1` / `MemoRRF`）→ `Level 2` 原文 `SourceSpan` 上下文切片（`read_evidence`）→ `Level 3` CJK 双字 `FTS5` 深搜切片（`deep_slice`）并登记 `pending_backfills` 睡眠自愈（`read_only=True` 时关闭入队）。

### 3.4 四层零信任安全防线契约（`reiji_maigo/security/`）

| 防线层级 | 模块 | 锁定契约与核心原语 |
|---|---|---|
| **L1 入库净水闸** | `security/sanitizer.py` | `ORIGIN_TRUST_LEVELS = ("user_verified", "assistant", "untrusted_external")`，`_AUTHORITATIVE_MUTATION_TRUST = ("user_verified", "assistant")`。内置 9 类凭据实时擦除（`PEM_PRIVATE_KEY`、`KISSSHOT_TICKET`、`GITHUB_PAT`、`GITHUB_TOKEN`、`API_KEY`、`HF_TOKEN`、`GOOGLE_API_KEY`、`AWS_ACCESS_KEY`、`BEARER_TOKEN`）、个人媒体/主目录盲罩，并拦截伪造 `[Scout Briefing ...]` / `[Undigested Tail ...]` 投毒标头。 |
| **L2 审计链与审批闸** | `security/audit_gate.py` | `MutationTier`：`L0_AUTO ("L0")`、`L1_APPROVAL ("L1")`、`L2_FORBIDDEN ("L2")`；`PROTECTED_CARD_TYPES = {"core_rule", "persona_anchor", "decision", "companion_bond"}`；`VALID_OP_KINDS = {"supersede", "revoke"}`。`AuditChainLedger` 维护 `HMAC` 哈希链并在提交后写入外部 `0600` 边车 `<db>.audit_anchor`（使 `verify_chain()` 可当场捕获尾部截断或删行；备份/恢复须将数据库快照、`.reiji_vault.json` 与 `<db>.audit_anchor` 视为同一恢复点，崩后出现锚不一致时仅保留现场并告警，禁止自动重签）；`approve_review()` / `reject_review()` 强制校验管理员角色（越权抛 `PermissionError`）。 |
| **L3 保险箱与卡片封签** | `security/vault.py` | `SecretVault`（`.reiji_vault.json`）采用 Win32 `DPAPI`（`dpapi_v2`）或 POSIX `0600`（`posix_0600_v2`）原子落盘，`strict=True` / `for_update=True` 拒绝静默覆盖损坏文件。每张记忆卡在 `card_seals` 独立加盖域分离 `HMAC-SHA256` 封签。便携包（`export_safe_bundle` / `import_safe_bundle`）强制 `ZIP_STORED`、`64 MiB` 上限（`DEFAULT_MAX_BUNDLE_BYTES`）与整包验签。 |
| **L4 独占回环守卫** | `security/loopback_guard.py` | `ExclusiveLoopbackHTTPServer` 硬绑定 `127.0.0.1`（Windows 启用 `SO_EXCLUSIVEADDRUSE`），校验 `Host`/`Origin`/`Sec-Fetch-Site` 并拦截重复请求头（返回 `403`），配合有界反重放守卫 `ReplayGuard`（`DEFAULT_REPLAY_CACHE_SIZE = 4096`）。 |

### 3.5 L0 前缀冻结协议

1. **无头三蜂 L0 锁定校验（`reiji_maigo/swarm/runner.py`）**：
   - 所有 `SwarmModelRunner.run_shadow_json(role=..., locked_system_prefix=..., user_payload=...)` 均为无状态单轮调用（`messages = [system(locked_system_prefix), user(user_payload)]`）。
   - `HttpFlashRunner` 计算 `compute_prefix_sha256(locked_system_prefix)` 并发送请求头 `X-Reiji-Swarm-Role` 与 `X-Reiji-Prefix-SHA256`。
   - 若远端响应回传的 `X-Reiji-Prefix-SHA256` 与本地摘要不一致，立即抛出 `SwarmRunnerError("Flash L0 prefix SHA-256 mismatch")`。
2. **宿主对话尾部追加注入（`reiji_maigo/bridges/shinobu.py`）**：
   - `ReijiShinobuPlugin.inject_trailing_memory(messages, ...)` 深拷贝输入消息列表且零改写 `0..N-1` 任一条目，仅在末尾追加单条消息：
     ```python
     {
         "role": "user",
         "name": "reiji_memory",
         "content": "<[ActivePool] 与/或 [RecalledMemory]>",
         "metadata": {"source": "reiji_maigo", "kind": "trailing_memory"},
     }
     ```
   - 宿主 System Prompt 与既有历史前缀零字节变动，保障 L0 前缀字节严格不变（实际 KV 缓存命中率由推理服务端决定）。注：当宿主将尾消息 `content` 扁平拼接进纯文本用户提示时，下游写入与审批须依据可信调用上下文而非文本标签判定来源。

### 3.6 内核实发事件清单

`v0.4.0` 全仓在 `ReijiKernel.hooks`（`HookBus.emit`）上实际发射的 8 个事件：

| 事件名 | 发射模块 | Payload 核心字段 |
|---|---|---|
| `pool.archived` | `reiji_maigo/engine.py` | `event_id`, `card_id`, `hibernated`, `domain` |
| `card.woken` | `reiji_maigo/engine.py` | `card_id`, `event_id`, `title` |
| `turn.appended` | `reiji_maigo/engine.py` | `turn_id`, `episode_id`, `role`, `origin_trust`, `redaction_count`, `blindfold_count`, `poison_detected` |
| `roi.window_saved` | `reiji_maigo/engine.py` | `db`, `episode_id`, `saved_tokens` |
| `thermal.handoff_ready` | `reiji_maigo/plugins/thermal_sync.py` | 热感知交接状态载荷 |
| `thermal.scribe_requested` | `reiji_maigo/plugins/thermal_sync.py` | 热感知速记触发载荷 |
| `star_panel.l1_approved` | `reiji_maigo/bridges/star_panel.py` | `review_id`, `target_card_id`, `approved_by` |
| `star_panel.l1_rejected` | `reiji_maigo/bridges/star_panel.py` | `review_id`, `target_card_id`, `rejected_by`, `reason` |

### 3.7 SemVer 与兼容性承诺

- 遵循 **Semantic Versioning 2.0.0**（当前 `0.4.0` Alpha 探索阶段）。
- **增量演进优先**：`SourceSpan` / `PoolEvent` / `MemoryCard` 核心字段、`LOCKED_DOMAINS`、`PLUGIN_ENTRY_POINT_GROUP`、`PROVIDER_KINDS` 与 8 个 `Stdio MCP` 工具名在 `0.x` 小版本内保持向后兼容演进。
- **数据库正向迁移**：SQLite 结构变更递增 `CURRENT_SCHEMA_VERSION` 并在升级前自动落盘 `.bak-v<old>` 备份；不提供自动降级。

---

## 4. 嵌合挂载点与异常降级矩阵

### 4.1 `ReijiKernel` 插件体系（`reiji_maigo/core/kernel.py`）

- **插件发现组**：`PLUGIN_ENTRY_POINT_GROUP = "reiji_maigo.plugins"`。
- **7 大内置可选自举插件（`BUILTIN_PLUGIN_FACTORIES`）**：
  `roi_ledger` · `epoch_vault` · `thermal_sync` · `companion` · `hybrid_reranker` · `bootstrap_importer` · `bench_harness`。
- **三大可选插件插槽**（`ReijiKernel.register_plugin` 按序调用）：
  1. `register_cli(kernel)` → 注册子命令 `kernel.register_cli(name, handler, help_text=...)`
  2. `register_hooks(kernel)` → 订阅总线事件 `kernel.register_hooks(event, handler, priority=...)`
  3. `register_providers(kernel)` → 注册能力提供方 `kernel.register_providers(kind, name, provider, default=...)`，`kind` 严格限定为 `PROVIDER_KINDS = ("reranker", "extractor")`。
- **注册失败原子回滚与优雅关闭**：
  - 任一插槽在注册期抛异常时，`ReijiKernel` 立即执行 `_rollback_plugin(plugin_name)`（清除已登记的钩子、CLI 命令与 Provider）并调用 `_close_plugin(plugin, plugin_name)`，随后记入 `PluginRecord(name=..., status="failed", error=...)`，绝不拖垮内核与其他插件。
  - `kernel.close()` 按注册逆序逐一清理并释放全部已加载插件。
- **容错事件总线 `HookBus`**：
  - 监听器按 `(priority, registration_order)` 确定性有序执行。
  - 单监听器抛异常会被捕获并记录为 warning 与 `HookEmitResult.errors`（`result.ok == False`），不影响同事件其余监听器执行。

### 4.2 外部宿主桥接、原生 Stdio MCP 与 CLI 面板

| 集成形态 | 入口 / 核心类 | 能力与物理约束 |
|---|---|---|
| **原生 Stdio MCP** | `reiji mcp` / `ReijiMcpServer`（`bridges/mcp_stdio.py`） | 纯标准库 JSON-RPC 2.0 走 `stdin/stdout`（诊断日志严格走 `stderr`）；支持 MCP 版本 `("2025-03-26", "2024-11-05")`、`auto`/`ndjson`/`lsp` 帧封装、`MAX_MESSAGE_BYTES = 16 MiB`。暴露 **8 个工具**（`reiji_pool_snapshot`、`reiji_update_pool`、`reiji_recall_cards`、`reiji_hybrid_recall`、`reiji_read_evidence`、`reiji_scout_deep`、`reiji_swarm_pulse`、`reiji_security_audit`）与 **3 个只读资源**（`reiji://pool/snapshot`、`reiji://swarm/pulse`、`reiji://security/summary`）。启用 `--read-only` 时自动隐藏并拒绝 `MUTATING_TOOL_NAMES = {"reiji_update_pool", "reiji_scout_deep"}`，返回 JSON-RPC 错误码 **`-32003`**（`ERR_FORBIDDEN_READ_ONLY`）。 |
| **伴侣宿主桥接** | `ReijiShinobuPlugin`（`bridges/shinobu.py`，`entry_points("shinobu.plugins")`） | 鸭子类型实现（零顶层 `shinobu_core` 导入）；声明屏蔽旧内置工具 `superseded_builtin_tools = ("recall_memory", "note_memory")`；挂载与 MCP 对齐的 **8 个工具**、`reiji` 子命令（`status`/`pool`/`swarm`）、`inject_trailing_memory(...)` 及 **8 个宿主钩子**：6 个 `shinobu-public` 原生总线事件（`before_turn`、`done`、`episode_consolidated`、`episode_archived`、`fact_upserted`、`memory_search`）+ 2 个可选宿主/编排器自定义触发事件（`reiji.turn.recorded`、`reiji.session.start`）。 |
| **桌面星盘桥接** | `StarPanelBridgePlugin`（`bridges/star_panel.py`，`entry_points("acerola_orion.plugins")`） | 零顶层 `tkinter` 耦合；挂载「🕰️ 零时迷子」页签、顶栏状态徽章、雷达冷却刻度与 CLI（`reiji status\|l1-list\|l1-approve\|l1-reject\|cards\|curate`）；监听 `thermal.handoff_ready`、`pool.archived`、`render_status_lines`，审批后发射 `star_panel.l1_approved` / `star_panel.l1_rejected`。 |
| **本地命令行 (`reiji`)** | `reiji_maigo/cli.py` | 核心子命令：`status`、`pool`、`recall`、`turn`、`swarm`（含 `auto-curate`）、`audit`、`vault`、`serve`、`mcp`；启用插件后自动扩展 7 个内置插件命令（`roi`、`epoch`、`radar`、`companion`、`rerank`、`import`、`bench`）。 |

### 4.3 异常降级矩阵

| 异常 / 受限场景 | 微内核 / 运行态行为 | 调用方可见保障 |
|---|---|---|
| `REIJI_MAIGO_DISABLE_PLUGINS=1`（纯裸核模式） | 跳过 `entry_points` 与 7 大内置插件；未注册 `reranker:memo_rrf`。 | `engine.hybrid_recall()` 自动回退到 `recall_cards()` + `db.search_turns_fts()` 词法与坐标打分，稳定返回 `list[MemoryCard]`。 |
| 某插件在 `register_*` 期抛异常 | 触发 `_rollback_plugin()` + `_close_plugin()` 原子回滚。 | 错误记入 `kernel.load_errors`（`status="failed"`），内核与其余插件照常运行。 |
| 某 Hook 监听器抛异常 | `HookBus.emit()` 隔离捕获并写入 `HookEmitResult.errors`。 | 其余监听器继续执行，主流程不中断。 |
| 未配置 Flash Runner（无 env / 保险箱 / `extractor`） | `SwarmCoordinator.is_configured` 为 `False`。 | `status`/`pulse_summary`/`render_pulse_banner` 100% 正常；`auto_curate()` 返回 `{"ok": True, "skipped": True, "reason": "runner_unconfigured"}`；显式调 `run_scribe_now`/`dispatch_scout`/`run_midnight_archivist` 抛 `SwarmRunnerError`。 |
| MCP `--read-only` 下调用写/深潜工具 | `reiji_update_pool` 与 `reiji_scout_deep` 从 `tools/list` 隐藏并在 `tools/call` 拦截。 | 返回 JSON-RPC 错误 `-32003`（`ERR_FORBIDDEN_READ_ONLY`）；SQLite 严格只读零写入。 |
| Flash 接口回传不一致的 `X-Reiji-Prefix-SHA256` 或超长响应 | `HttpFlashRunner.run_shadow_json()` 当场熔断中止。 | 抛出 `SwarmRunnerError`，绝不把未经 L0 校验的输出写入池或卡片库。 |
| 多进程并发 `auto_curate()` 或持锁进程阻塞失联 | `swarm_curate.lock` 阻断重叠执行；后台心跳线程巡检持锁权。 | 竞争方返回 `{"ok": True, "skipped": True, "reason": "locked"}`；失锁方返回 `{"ok": False, "skipped": True, "reason": "lock_lost"}`。 |
| 自定义 `reranker` 返回已撤销/被覆写/过期卡片 | `engine._filter_hybrid_results(..., as_of=...)` 逐条回查 `CardStore`。 | 非 `active` 或失效窗口卡片被静默剔除，杜绝双时态诈尸。 |
| `.reiji_vault.json` 文件损坏 | `SecretVault.load(strict=True)` / `for_update=True` 拒绝静默覆盖。 | 抛出 `ValueError`，保护既有签名密钥与加密凭据不被清空。 |

---

## 5. 最小可跑拼装范例与快速排障速查

### 5.1 纯裸核临时目录单用

**零第三方依赖**、**零外网请求**、**零磁盘残留**（`load_plugins=False`）：

```python
import tempfile
from pathlib import Path

from reiji_maigo import SourceSpan
from reiji_maigo.engine import ReijiMemoryEngine
from reiji_maigo.swarm.coordinator import SwarmCoordinator

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp) / "reiji_home"
    with ReijiMemoryEngine(home=home, load_plugins=False) as engine:
        # 1. 写入经净水闸脱敏的对话轮次
        t1 = engine.append_turn(
            "ep_proto",
            "user",
            "采用 SQLite WAL 存储并严格锁定 L0 前缀缓存。",
            origin_trust="user_verified",
        )
        t2 = engine.append_turn(
            "ep_proto",
            "assistant",
            "已确认：仅通过尾部追加注入记忆，零修改 L0 系统提示词。",
            origin_trust="assistant",
        )

        # 2. 在前排 ActivePool 中追踪进行中的主线任务
        ev = engine.pool.create_event(
            "协议规范实跑验收",
            "完成核心契约与 L0 冻结边界核验",
            SourceSpan("ep_proto", t1, t2),
            scope="quest",
        )
        snapshot = engine.pool_snapshot()
        assert ev.event_id in snapshot

        # 3. 铸造绑定原文 SourceSpan 的双时态封签记忆卡
        card = engine.cards.create_card(
            domain="proj",
            card_type="decision",
            title="L0 前缀冻结策略",
            state={"summary": "严禁改写系统提示词，仅在消息尾部追加工作记忆。"},
            tags=["architecture", "l0_cache"],
            spans=[SourceSpan("ep_proto", t1, t2)],
        )

        # 4. 纯裸核 hybrid_recall 自动回退召回 + Level-2 原文取证
        hits = engine.hybrid_recall("L0 前缀冻结", domain="proj", top_k=3)
        assert hits and hits[0].card_id == card.card_id
        evidence = engine.read_evidence(card.card_id, pad=0)
        assert len(evidence) >= 1

        # 5. 未配置 Flash Runner 时 auto_curate 优雅降级跳过
        with SwarmCoordinator(engine) as coord:
            curate_res = coord.auto_curate()
            assert curate_res == {
                "ok": True,
                "skipped": True,
                "reason": "runner_unconfigured",
            }

        # 6. 校验 HMAC 审计链与卡片封签完整性
        assert engine.audit.verify_chain()["ok"] is True
        assert engine.verify_card_seals()["ok"] is True

    print("Example 5.1 OK")
```

### 5.2 外部自定义插件（`reranker` + Hook）与宿主鸭子类型挂载

演示向 `ReijiKernel` 注册自定义二代 Slot-B `reranker` 插件与事件监听，并在**不安装 `shinobu_core`** 的前提下将 `ReijiShinobuPlugin` 挂载到最小鸭子类型宿主：

```python
import tempfile
from pathlib import Path
from typing import Any

from reiji_maigo import ReijiKernel, SourceSpan
from reiji_maigo.bridges.shinobu import ReijiShinobuPlugin
from reiji_maigo.engine import ReijiMemoryEngine


class CustomDemoPlugin:
    """示例外部插件：注册 Hook 监听与自定义 Slot-B reranker Provider。"""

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
            # 委派至 Level-1 召回并返回带分数信封；
            # engine._filter_hybrid_results() 仍会强制过滤非 active/过期卡片。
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
        t1 = engine.append_turn("ep_ext", "user", "使用自定义 reranker 执行缓存协议检索。")
        assert len(demo_plugin.seen_events) == 1

        card = engine.cards.create_card(
            domain="infra",
            card_type="note",
            title="自定义重排插槽验证",
            state={"summary": "通过 register_providers('reranker', ...) 外挂注入。"},
            tags=["reranker", "cache"],
            spans=[SourceSpan("ep_ext", t1, t1)],
        )

        # hybrid_recall 自动路由至 CustomDemoPlugin 的默认 reranker
        reranked = engine.hybrid_recall("reranker", domain="infra", top_k=2)
        assert len(reranked) == 1
        assert reranked[0]["provider"] == "custom_demo"
        assert reranked[0]["card"].card_id == card.card_id

        # 无需 shinobu_core，直接鸭子类型挂载 ReijiShinobuPlugin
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
            assert augmented[0] == original[0]  # L0 前缀零修改
            assert augmented[-1]["name"] == "reiji_memory"
            assert "[RecalledMemory]" in augmented[-1]["content"]
        finally:
            bridge.close()

    print("Example 5.2 OK")
```

### 5.3 快速排障与集成避坑速查

| 现象 / 报错 | 根因定位 | 排查与解决方式 |
|---|---|---|
| `auto_curate()` 返回 `{"ok": True, "skipped": True, "reason": "runner_unconfigured"}` | 未配置 `REIJI_FLASH_BASE_URL` + `REIJI_FLASH_API_KEY`、本地保险箱无 Flash 配置且未注册 `extractor` Provider。 | 纯本地无外联模式下的正常降级；如需启用三蜂，执行 `reiji vault set-flash`、配置环境变量或注册 `extractor` Provider。 |
| `auto_curate()` 返回 `reason="locked"` 或 `{"ok": False, "skipped": True, "reason": "lock_lost"}` | 其他进程正持有 `swarm_curate.lock`，或活锁进程正处于 `600s` 陈旧回收窗口内（`_CURATE_LOCK_STALE_SEC`）。 | 等待活动进程结束或超时自动回收；必要时核查 `<home>/swarm_curate.lock` 中的 PID。避免在同步对话热路径频繁调用 `auto_curate`。 |
| MCP `tools/call` 返回 JSON-RPC 错误 `-32003`（`ERR_FORBIDDEN_READ_ONLY`） | 服务端以 `--read-only` 启动，但客户端调用了 `reiji_update_pool` 或 `reiji_scout_deep`。 | 如需写操作或深潜侦察，去掉 `--read-only`；只读客户端改用 `reiji_pool_snapshot`、`reiji_hybrid_recall`、`reiji_read_evidence`。 |
| `SwarmRunnerError: Flash L0 prefix SHA-256 mismatch` | 上游代理/接口回传的 `X-Reiji-Prefix-SHA256` 响应头与 `compute_prefix_sha256(locked_system_prefix)` 不一致。 | 检查网关或代理是否篡改了系统提示词或改写校验头，确保 L0 前缀字节级恒定。 |
| 自定义 `reranker` 返回条数少于 `top_k`（甚至为 `[]`） | `engine._filter_hybrid_results()` 静默剔除了 `superseded`、`revoked`、库内不存在或超出 `[valid_from, valid_to]` 窗口的卡片。 | 在自定义重排器内部提前按 `lifecycle_status == "active"` 与目标 `as_of` 时间过滤候选集。 |
| 外部不可信工具输出经 `ReijiShinobuPlugin` 写入了权威记忆 | 未知 `role` 在 `_ROLE_ORIGIN_TRUST` 中默认回退为 `"assistant"`，或不可信数据走了硬编码 `user_verified` 的 `fact_upserted`。 | 在 `done`/`reiji.turn.recorded` 载荷中显式传 `origin_trust="untrusted_external"`，并在触发 `fact_upserted` 前过滤不可信来源。 |
| 单测或脚本出现 `ResourceWarning: unclosed database` | 未关闭 `ReijiMemoryEngine`、`SwarmCoordinator` 或 `ReijiShinobuPlugin`。 | 始终使用 `with ReijiMemoryEngine(...) as engine:` / `with SwarmCoordinator(...) as coord:`，桥接插件配 `try ... finally: plugin.close()`；用 `python -B -W error::ResourceWarning` 验回归。 |
| `read_only=True` 下 `verify_card_seals()` / `verify_chain()` 校验失败 | 目标 `--home` 缺少 `.reiji_vault.json`，导致只读模式生成了内存临时签名密钥。 | 确保 `--home` 含既有 `.reiji_vault.json`，或在构造引擎时显式传入持久化 `signing_key=...`。 |
