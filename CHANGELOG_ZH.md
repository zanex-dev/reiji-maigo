# 更新日志 (Changelog)

[English](./CHANGELOG.md) | **简体中文**

**`reiji-maigo`（零时迷子）** 的所有重要版本演进均记录于此文件中。

日志格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本 2.0.0 (SemVer)](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### 新增与文档
- **双语集成协议契约（`PROTOCOL.md`、`PROTOCOL_ZH.md`）**：发布中英双语集成协议契约，明确洁净室边界、插件钩子与预留扩展槽位。
- **许可元数据与双语 README 完善（`LICENSE`、`pyproject.toml`、`README.md`、`README_ZH.md`）**：对齐 PolyForm NC 1.0 核心 + MIT 协议边界声明与 PEP 639 元数据，补充双语白话导读、一代多窗噪音边界、AI 阅读指引及实时 GitHub Actions CI 徽章。

### 修复与 CI
- **桥接关闭边界与 CI 稳定性**：避免 `shinobu` 桥在零预算关闭时多余调用单调时钟，隔离截止时间测试中的 GC 与时钟桩，兼容跨平台相对路径 SQLite URI 临时目录测试，并在 `.github/workflows/ci.yml` 增加 `workflow_dispatch` 触发器。

## [0.4.0] - 2026-12-07 — Python 3.15+ 基线升级、Wave 1–5 全栈事务与安全加固、热同步飞行状态机与去硬编码靶场消融

将 **`reiji-maigo`（零时迷子）** 正式升级至现代 **Python `>= 3.15` 零第三方依赖（`dependencies = []`）** 基线（同步升级 GitHub Actions `v7`），完成 Wave 1–5 全链路事务原子性、零写入只读路径与三蜂/桥接安全加固，并交付 **Wave 6A/6B** 能力升级（裸核与全插件双模 **`441` 项单测在 `-W error::ResourceWarning` 下全绿通过**）。

### 运行基线与工程工具链
- **Python 3.15+ 原生基线（`pyproject.toml`, `.github/workflows/ci.yml`）**：
  - 将 `requires-python` 升级至 `>=3.15` 并切换 CI 至 Actions `v7`，清理历史版本兼容胶水，保持零外部依赖。

### Wave 6A / 6B 核心能力升级
- **热同步共享尾读窗口与飞行状态机（`reiji_maigo/plugins/thermal_sync.py`）**：
  - 升级 Win32 共享模式尾读（`_FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE`）与重解析点拦截，引入 `in_flight` 流式状态机、4 层嵌套 Token 解包与严格 `origin_trust` 来源映射。
- **去硬编码对抗靶场与真实 `hybrid_recall` 消融验证（`reiji_maigo/plugins/bench_harness.py`）**：
  - 移除基准靶场硬编码逻辑，升级为通用主体绑定抽取（`_DeterministicBenchRunner`），接入真实 `hybrid_recall` 前瞻消融检验（`verify_foresight_ablation()`）与只读加密 `SecretVault` 凭据解析。

### Wave 1–5 全栈事务、零信任与桥接加固
- **微内核、存储与嵌套事务收敛（`core/kernel.py`, `storage/sqlite_engine.py`, `cards/card_store.py`）**：
  - 补齐插件卸载清理、`SAVEPOINT` 嵌套事务安全回滚、严格契约校验、双时态有效性与重排器对齐、原子覆写状态更新及 `PPR` 数值有限性保护。
- **零信任审计与提交后伴生锚点（`security/audit_gate.py`, `security/vault.py`, `security/sanitizer.py`）**：
  - 强化审计/审批事务原子性、提交后再更新外部伴生锚点、严格 `origin_trust` 来源信任分级与 `SecretVault` 初始化加锁。
- **无头三蜂与内置插件一致性加固（`swarm/*`, `plugins/epoch_vault.py`, `plugins/roi_ledger.py`, `plugins/bootstrap_importer.py`, `plugins/hybrid_reranker.py`）**：
  - 加固模型运行器配额/L0 前缀校验、速记蜂原子落盘与严格 `SourceSpan` 裁剪、侦察蜂证据落地引用、馆长蜂同域原子事务、总控 OS 文件锁心跳与只读脉搏路径、纪元冷库 CAS 墓碑还原、ROI 计价快照、防 BOM 原子导入及重排器批量查询。
- **真零写入只读桥接与零句柄泄漏（`bridges/mcp_stdio.py`, `bridges/shinobu.py`, `bridges/star_panel.py`, `cli.py`）**：
  - 封死 `--read-only` MCP 与数据库只读路径的隐式写入、加固线帧字节上限、统一 Shinobu / CLI / 星盘桥接的资源安全关闭（清零 `ResourceWarning`）并对齐星盘 KPI 指标。

## [0.3.0] - 2026-11-29 — 三大微内核认知互通合体、自动整备、Unicode v3 全语种检索与红队对抗安全加固

在严守**零第三方依赖（`dependencies = []`）**、**仓间零硬耦合**与 **100% 锁定 `L0` Prompt KV 缓存前缀**的前提下，正式打通 **零时迷子（`reiji-maigo`）× 忍野忍（`shinobu-core`）× 螺旋风琴（`rasen-fuukin`）** 的运行时隔离边界，并同步完成全语种 `v3` 分词升级与四层安全装甲对抗加固。

### 三大系统零耦合认知中枢互通 (`Shinobu × Reiji-Maigo × Rasen-Fuukin`)
- **伴侣宿主统一记忆脊柱与 `before_turn` 尾部零污染注入（`reiji_maigo/bridges/shinobu.py`）**：
  - `ReijiShinobuPlugin` 在生产宿主环境默认对齐全局主目录（`~/.reiji_maigo`），使 CLI、MCP 与伴侣运行时共享同一双时态记忆脊柱；挂载时平滑接管旧版内置记忆工具，在 `before_turn` 阶段仅向消息序列尾部按需注入关联工作记忆（零污染 `L0` 前缀），并将 `done` / `episode_consolidated` / `episode_archived` 钩子异步非阻塞派发给三蜂。
- **跨进程冷却节流 `auto_curate`、自动 ROI 记账与螺旋风琴双向闭环（`swarm/coordinator.py`, `engine.py`, `cli.py`）**：
  - 新增带跨进程文件锁与冷却节流的 `SwarmCoordinator.auto_curate()`（`reiji swarm auto-curate`），活跃记忆卡召回命中时按卡去重自动记入 `roi.window_saved` 节省收益，并补齐无插件裸核模式下 `hybrid_recall` 平滑回退；
  - 与螺旋风琴实现双向状态联动：已撤销/覆写/过期的前瞻记忆卡自动停止触发音钉，前瞻意图兑现结单后自动反向回写记忆流水。

### 四层零信任装甲对抗加固、并发一致性与 Schema `v3`
- **外部防截断审计锚点与 `L1` 管理员强鉴权（`security/audit_gate.py`, `security/vault.py`, `security/loopback_guard.py`）**：
  - 新增 `audit_chain_anchor` 与权限 `0600` 的外部 `HMAC-SHA256` 伴生锚点文件 `<db>.audit_anchor`（`import_safe_bundle` 导入同步落盘），彻底阻断审计表尾部截断与自重签篡改；`approve_review()` / `reject_review()` 强制校验 `_admin_actors` 管理员身份并在坏 JSON 异常时原子回退 `pending`；回环网关硬拦截重复 `Host` / `Origin` / `Sec-Fetch-Site` 与鉴权头（`403`），`Stdio MCP` 增加 `16 MiB` 最大帧长硬限。
- **入库净水闸、导入器防权限洗白与三蜂状态机防串扰（`security/sanitizer.py`, `plugins/bootstrap_importer.py`, `swarm/*.py`）**：
  - 扩展媒体路径正则覆盖中日韩/空格引号文件名并拦截伪造 `[Scout Briefing ...]` 系统头；收紧 `bootstrap_importer` 角色映射防止 `tool` / `function` / `external` 输出被洗白为 `user_verified`；修复馆长蜂误将 `L1` 待审拒绝记为已覆写、禁止速记蜂写入已离池事件并加固侦察蜂参数校验。
- **Schema `v3` 全语种分词、卡片 `CAS` 流转与 `read_span` 核心行保活（`storage/tokenizer.py`, `migrations.py`, `sqlite_engine.py`, `cards/card_store.py`, `plugins/thermal_sync.py`）**：
  - 升级至 `CURRENT_SCHEMA_VERSION = 3`，支持 NFKD 重音折叠与拉丁/韩文/日文假名/西里尔文/CJK 双字混合分词并幂等重建 `FTS5`；`read_span()` 优先保活核心命中行并补齐初始化异常句柄回收；`revoke_card()` / `supersede_card()` 增加 `active` 状态 `CAS` 断言；`ThermalSyncManager` 补齐跨进程游标锁与完整换行对齐推进。
- **双模验证**：裸核模式（`REIJI_MAIGO_DISABLE_PLUGINS=1`）与 7 插件全开模式单测及洁净室门禁扩容至 **`330/330` 全绿通过**。

## [0.2.1] - 2026-11-27 — 插件入口与版本元数据补丁

### 修复
- 为 `companion` 与 `thermal_sync` 插件补齐 `register_cli(kernel)` 插槽，确保正式安装态下 `entry_points("reiji_maigo.plugins")` 自动发现与三端跨平台 CI 全绿通过（`d4d9d7b`）。
- 同步 `reiji_maigo.__version__`（供 `reiji mcp` 握手 `serverInfo` 上报）至 `0.2.1`。

## [0.2.0] - 2026-11-27 — 子夜旗舰版（原生 Stdio MCP · MemoRRF 自探针重排 · 7 位小数反 MemoryTax 套件 · 六维对抗靶场）

> **「当零点的钟声敲响，容器内损耗的一切如初复原——零碎裂缓存、零遗忘真相、零第三方臃肿依赖。」**

### 新增功能
- **零依赖双帧自适应 Stdio MCP 服务端（`reiji_maigo/bridges/mcp_stdio.py`，`reiji mcp`）**：
  - 纯 Python 标准库实现 JSON-RPC 2.0 MCP 协议，自动识别并回写 `NDJSON` 行分隔与 `Content-Length` 帧头，诊断日志严格隔离至 `stderr`；
  - 默认暴露 8 项尾部记忆工具（含 `reiji_hybrid_recall`、`reiji_scout_deep`、`reiji_security_audit` 等）与 3 项实时只读资源，支持 `--read-only` 物理隐藏写入工具，即插即用接入 Antigravity、Claude Code、Cursor 等宿主且 100% 保护 L0 前缀缓存。
- **官方首个 `MemoRRF` 混合重排、`Foresight` 时效巡检与 `MemDream` 睡眠自探针插件（`reiji_maigo/plugins/hybrid_reranker.py`，`reiji rerank`）**：
  - 填补微内核默认 `reranker:memo_rrf` 插槽：将自然语言查询语义投影至受控 L2 标签词典，通过倒数秩融合（`RRF`）合流 Level-1 `PPR` 图扩散、卡片 CJK 双字词法分与 `FTS5` 证据轮次命中；
  - 新增 `foresight_until` 时效过期巡检与自动降权提醒（`[EXPIRED_FORESIGHT]`），以及 `MemDream` 子夜口语自探针——对未命中卡片自动抽提口语双字/短语回填至 `memory_tags.aliases_json`。
- **SQLite `user_version` 留底迁移闸门与三源防重冷启动导入器（`reiji_maigo/storage/migrations.py`、`plugins/bootstrap_importer.py`，`reiji import`）**：
  - 维护 `PRAGMA user_version`（`CURRENT_SCHEMA_VERSION = 2`）与 `schema_migrations` 账本，文件型数据库跨版升级前自动执行 SQLite Online Backup 生成 `.bak-v<旧版本>` 安全留底；
  - 支持基于 `SHA-256` 指纹幂等去重的三类存量数据净水导入：会话转录 `JSONL`（`import transcript`）、只读旧版 SQLite 记忆库（`import sqlite`）及 Markdown 阶段交接单目录并铸造带封签种子卡（`import checkpoints`）。
- **对齐 LongMemEval / TEPA 的六维记忆对抗靶场（`reiji_maigo/plugins/bench_harness.py`，`reiji bench`）**：
  - 在隔离沙箱内对 **单跳精确提取、跨窗多跳拼图、时效区间推理、TEPA 三连环冲突覆写（`A -> B -> A'` 零幽灵泄漏）、无证据诚实拒答、玩梗反讽与外部投毒免疫** 六大维度执行端到端检验（支持零成本 `deterministic` 与真实模型 `live` 双模），一键输出 JSON 与 Markdown 跑分成绩单。
- **猎户座四大运维自举插件与桌面星盘 UI 桥接页签（`reiji_maigo/plugins/*`、`bridges/star_panel.py`）**：
  - `roi_ledger`（`reiji roi`）：7 位小数美元精度核算三蜂 Flash 花销（含 L0 缓存命中折扣）对比主窗省下的旗舰 Token 与 `200K` 翻倍档规避收益，支持 `1e-7` 误差对账与负收益熔断告警；
  - `epoch_vault`（`reiji epoch`）：只增不删外部纪元冷库，经 `.staging` 原子落盘与双向 `SHA-256` 核验后在热库替换为轻量墓碑桩并自动重签 `card_seals` HMAC，支持一键无损回灌；
  - `thermal_sync`（`reiji radar`）：Win32 `FILE_SHARE_READ | WRITE | DELETE` 无锁共享读取末尾 `16KB`，拦截软链接/重解析点，内置 `250s` 缓存余温与 `180K/200K` 悬崖同步状态机；
  - `companion`（`reiji companion`）：带跨进程文件锁与 `.corrupt-*.bak` 坏文件保护备份的非破坏性可逆钩子/技能装配器及 `mcp-config` 生成器；
  - `star_panel`：零顶层 `tkinter` 耦合桌面页签桥，鸭子类型挂载黑金绯红「🕰️ 零时迷子」面板、顶栏徽章、250s 雷达冷却刻度线及 `L1` 待审记忆一键批准/驳回按钮。

### 安全自审与测试加固
- 裸核模式（`REIJI_MAIGO_DISABLE_PLUGINS=1`）与 7 插件全开模式（`=0`）双态单元测试扩容至 **`224/224` 全绿**，静态洁净室扫描覆盖全部 `.py`、`README` 与 `AGENTS.md`，并接入 GitHub Actions 三大操作系统跨版本矩阵 CI。

## [0.1.0] - 2026-11-27 — 奠基版（零依赖双层微内核 · 无头三蜂 · 四层零信任安全装甲）

### 新增功能
- **零依赖微内核与不可变契约（`reiji_maigo/core/`）**：实现故障隔离 `ReijiKernel` 三插槽（`register_cli` / `register_hooks` / `register_providers`）、优先级 `HookBus`、五大锁定记忆域（`proj` / `infra` / `research` / `companion` / `life`）及不可变 `SourceSpan`、`PoolEvent`、`MemoryCard` 契约。
- **双层记忆底座（`storage/`、`pool/`、`cards/`、`engine.py`）**：单文件 SQLite WAL + CJK 双字 `FTS5` 全文账本、`ActivePool` 四维蔡加尼克衰减与长链无损压实、`CardStore` 受控二级标签、12 轮纯标准库 `PPR` 多跳扩散、`TEPA` 双时态覆写/撤销与三级渐进召回。
- **无头三蜂记忆蜂群（`reiji_maigo/swarm/`）**：`SHA-256` 锁定 L0 前缀运行器、物理隔离角色能力代理、非阻塞去抖速记蜂 `ScribeAgent`、只读三层抽屉侦察蜂 `ScoutAgent`（含无证据诚实拒答）、子夜馆长蜂 `ArchivistAgent` 与工业级蜂群脉搏遥测面板。
- **四层零信任安全装甲与伴侣桥（`reiji_maigo/security/`、`bridges/shinobu.py`）**：入库凭据擦除与媒体路径盲罩、来源信任反投毒闸门、Win32 `DPAPI` / POSIX `0600` 加密保险箱、域分离 `HMAC-SHA256` 卡片封签、防炸弹 `ZIP_STORED` 便携包、哈希链审计账本、`L0/L1/L2` 变更审批闸门、`127.0.0.1` 独占回环服务与 `ReijiShinobuPlugin` 桥接（`129/129` 单测全绿）。
