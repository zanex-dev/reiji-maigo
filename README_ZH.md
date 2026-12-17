<p align="center">
  <img src="assets/banner.svg" width="100%" alt="Reiji-Maigo (零时迷子) — 双层活跃记忆池 · 双时态 TEPA 撤销 · 无头三蜂蜂群 · 100% L0 缓存锁 · 7 位小数反 MemoryTax 账本" />
</p>

<h1 align="center">Reiji-Maigo (零时迷子)</h1>

<p align="center">
  <a href="https://github.com/zanex-dev/reiji-maigo/actions/workflows/ci.yml"><img src="https://github.com/zanex-dev/reiji-maigo/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/zanex-dev/reiji-maigo/actions/workflows/ci.yml"><img src="https://img.shields.io/badge/tests-441%2F441%20passing-brightgreen" alt="Tests 441/441" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/version-v0.4.0-be123c" alt="Version v0.4.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-e11d48.svg" alt="License: PolyForm Noncommercial 1.0.0" /></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.15%2B%20(0%20deps)-3776AB.svg" alt="Python 3.15+ (0 deps)" /></a>
  <img src="https://img.shields.io/badge/L0%20KV%20Cache-100%25%20Locked-d97706" alt="100% L0 Cache Locked" />
  <img src="https://img.shields.io/badge/network-stdio%20%2F%20127.0.0.1%20only-059669" alt="Loopback and Stdio Only" />
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> · <a href="README_ZH.md"><strong>简体中文</strong></a> · <a href="PROTOCOL_ZH.md">集成协议</a>（<a href="PROTOCOL.md">EN</a>）· <a href="AGENTS.md">架构与模块导览</a> · <a href="CHANGELOG_ZH.md">更新日志</a>
</p>

**Reiji-Maigo（零时迷子）** 给你的 AI 助手配一个**装在自己电脑里的本地长期记忆库**——不靠外部数据库，能记住你以前拍板过的方案、自动覆盖已经推翻的旧决定，而且尽量不打断对话缓存，**越用越省钱**。

- **换窗口不失忆，改主意不串台**：以前聊过的关键结论能跨窗口找回来；如果你后来推翻了旧方案，旧废稿会被自动标为过期，不会和最新定稿混在一起误导 AI。
- **零外部数据库，本地单文件即装即用**：纯靠 Python 自带标准库运行，不用装 Docker、向量库或图数据库，也不用把聊天记录传给第三方云服务。
- **防泄密防投毒，算账明明白白**：入库前自动擦掉密码和 API Key，拦截恶意网页塞进来的假指令，还会精确统计记忆系统到底帮你省了多少钱、而不是反过来多烧 Token。
- **快速上手**：直接跳到下方 [60 秒快速上手](#quick-start) 跑起来，或一键接入 Antigravity、Claude Code、Cursor 等 AI 工具。

> **⚠️ 初代原型说明与使用边界**：
> 1. **初代原型机（Gen-1 · `v0.4.0`）**：目前记忆读写、整理与防投毒全链路已经跑通，但它仍是**第一代摸索原型**，后续会结合真实日常使用数据**大刀阔斧地迭代重构**，并非最终定型版。
> 2. **适用节奏与多窗并发边界**：它定位为异步个人助手的日常节奏，**不适合超长上下文大水漫灌式的工作流**；更重要的是，目前**解决不了同一工作区同时开多个窗口并并行跑执行窗导致的超高过程噪声问题**——大量交错的中间试错和过程碎屑会弄脏、稀释长期记忆的质量。前置清洗不会硬塞进当前内核，而是留给后续独立的**前置降噪过滤器（V2 Filter）**模块处理。
> 3. 技术边界与预留插槽定义见 [集成协议（`PROTOCOL_ZH.md`）](PROTOCOL_ZH.md) 第 2 节。

> 💡 **阅读提示**：分割线以上尽量用大白话讲清它能干嘛、怎么上手；分割线以下是偏深入的原理、架构与安全细节。如果看到任何没看懂的术语或机制，直接把本页或协议文件发给你的 AI 助手，让它用白话给你讲清楚就行。如果你是来接入、审计或二次开发的 **AI 编程助手 / 架构师**，请直接阅读 [AGENTS.md](AGENTS.md) 与 [PROTOCOL_ZH.md](PROTOCOL_ZH.md)。

---

> **技术定位（`v0.4.0`）**：纯 Python 3.15+ 零依赖双层工作记忆与双时态状态机微内核 —— 单文件 SQLite WAL、100% 锁定 L0 前缀缓存、无头三蜂异步蒸馏、四层零信任安全装甲与 7 位小数反 MemoryTax 算力经济学账本。

## 🔒 零信任安全自证（3 秒源码验毒）

记忆库是 AI Agent 最敏感的神经中枢——一旦被恶意外部网页注入“伪造长期指令”或意外录入了明文 API Key，就会造成永久性的跨会话毒化与泄密。`reiji-maigo` 从第一行代码起执行严苛的物理隔离与密码学自证：

1. **100% 零第三方依赖（`dependencies = []`）**：微内核、SQLite WAL + CJK 双字 `FTS5` 引擎、海马体 `PPR` 图扩散、三蜂编排、安全保险箱与原生 `Stdio MCP` 全部构建于 Python `>= 3.15` 标准库（及原生 Win32 `ctypes`），彻底杜绝第三方 `pip` 供应链投毒。
2. **默认零外联与独占回环守卫（`127.0.0.1` / `Stdio`）**：
   - `reiji mcp` 仅走本地标准输入输出流（`stdin/stdout`），零网络端口监听；
   - `reiji serve` 强制绑定 `127.0.0.1`（Windows 下启用 `SO_EXCLUSIVEADDRUSE` 防端口劫持），内置反 DNS 重绑定（校验 `Host`/`Origin`）与有界反重放守卫（`ReplayGuard`）；
   - 仅当用户主动在本地保险箱或环境变量配置外部 Flash 模型接口时，`HttpFlashRunner` 才会按锁定前缀发起受控单轮推理。
3. **四层零信任记忆装甲（`reiji_maigo/security/`）**：
   - **L1 入库净水闸（`sanitizer.py`）**：零延迟擦除私钥/PAT/Bearer/API Key，物理盲罩个人媒体目录与位图/音视频路径，并按 `ORIGIN_TRUST_LEVELS`（`user_verified` / `assistant` / `untrusted_external`）硬性拦截外部不可信工具输出篡改权威记忆（防权限洗白与反记忆投毒）；
   - **L2 防篡改哈希链与高危审批闸（`audit_gate.py`）**：所有敏感操作写入 `HMAC` 链式审计账本；涉及受保护域的覆写/撤销自动进入 `L0/L1/L2` 分级审批队列，未获人工批准绝不落盘；
   - **L3 系统级加密保险箱与防炸弹归档（`vault.py`）**：本机凭据采用 Win32 `DPAPI` / POSIX `0600` 加密存储，每张记忆卡独立加盖域分离 `HMAC-SHA256` 封签（`card_seals`），导出/导入便携包强制采用 `ZIP_STORED` 防解压炸弹与整包签名核验。
4. **3 秒源码自审命令**：

```powershell
# PowerShell — 一键核查全仓网络、子进程与安全边界调用：
Get-ChildItem .\reiji_maigo -Recurse -Filter *.py | Select-String -Pattern "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True"
```

```bash
# Linux / macOS
grep -rnE "HTTPConnection|urlopen|subprocess|socket|0\.0\.0\.0|shell=True" ./reiji_maigo
```

---

## ✨ 为什么叫「零时迷子」？—— 破局 2026 Agent 记忆的两大死穴

在《灼眼的夏娜》中，宝具**「零时迷子」**会在每天午夜零点准时将宿主的消耗与创伤完全复原。而当下的 AI Agent 长期记忆恰恰困在两个死胡同里：

- **死穴一：手写扁平 `MEMORY.md` 或在线改写 System Prompt（`MemGPT` 模式）** —— 每次修改系统块都会**当场击碎 `L0` Prompt KV 缓存**；更致命的是，当项目经历过三次推翻重构后，新旧废案混杂在平面上下文里，注意力机制根本分不清第 3 天的废稿与第 25 天的定稿（`TEPA` 实证准确率甚至跌破无记忆基线）。
- **死穴二：重型向量库 + 图数据库 + 在线每轮 LLM 提炼** —— 不仅要背负 Docker、向量库、Embedding API 的沉重运维，还会掉进严重的 **`MemoryTax`（记忆税陷阱）**：为了省下几百 Token 的遗忘成本，在线读写反而多烧掉数万 Token 与数秒首字延迟（TTFT），算力净收益沦为负数。

**Reiji-Maigo（零时迷子）** 给出了第三种解法：**在线热路径零阻塞、零破缓存，把昂贵的语义反刍、长链压实与冲突消解全部交给异步无头三蜂与“午夜零点”睡眠期**：

| 评估维度 | 手写 `MEMORY.md` / 改系统块 | 重型向量库 + 图数据库堆栈 | **Reiji-Maigo（零时迷子）** |
|---|---|---|---|
| **运行时依赖** | 无，但无结构化检索与生命周期 | Docker + Vector DB + Graph DB + Embedding | **`dependencies = []`（100% Python 标准库）** |
| **存储引擎** | 纯文本易并发写坏、越滚越臃肿 | 多服务异构存储，备份迁移极重 | **单文件 SQLite WAL + CJK 双字 FTS5 + 15 行 PPR** |
| **L0 前缀 KV 缓存** | ❌ 每次改写头部直接整段碎缓存 | ⚠️ 动态头部注入频繁破坏前缀命中 | **✅ `100%` 锁定 L0 前缀（尾部工具按需渐进调取）** |
| **方案推翻与纠错** | ❌ 历史废案残留，反复误导注意力 | ❌ 向量余弦相似度混杂新旧冲突事实 | **✅ `TEPA` 双时态覆写与撤销（旧卡自动移出活跃池）** |
| **防幻觉与玩梗当真** | ❌ 仅剩失真摘要，玩笑吐槽易污染 | ❌ 脱离上下文切片，张冠李戴无从查证 | **✅ 闲聊门禁 + `EnSIMem` 原文坐标溯源 + 诚实拒答** |
| **算力成本账本** | 黑盒无统计 | 隐性 Token 膨胀与负向 `MemoryTax` | **✅ `7` 位小数反 `MemoryTax` 账本（精确核算净 ROI）** |
| **防投毒与权限边界** | 明文裸奔，极易被网页/工具注入 | 缺乏来源信任分级与密码学卡片封签 | **✅ 四层零信任装甲 + 卡片 `HMAC` 封签 + `L1` 审批** |

### 🧪 作者坦诚说明：为什么不用纯稠密向量，以及「初代摸索版」定位

1. **现阶段零向量依赖（可控性优先 + 不懂绝不硬塞黑盒）**：
   - 目前 `reiji-maigo` **完全没有使用任何稠密向量检索（Dense Vectors / Embeddings）**——不接 Chroma/Qdrant/FAISS，也不调外部 Embedding 模型，全靠确定性的 **CJK 双字 `FTS5` + 受控 `L2` 标签词表投影（`MeMo`）+ 15 行标准库 `PPR` 图扩散 + `RRF` 混合重排**。
   - 原因很直接：一是纯稠密向量的余弦相似度在工程实战里**没那么可控**（改过三次的废案和最终定稿语义极近，很容易一起捞出来污染上下文，出了错也极难归因调优）；二是实话实说，**我自己目前对稠密向量检索的深水区也还没彻底摸透**——没吃透的东西绝不为了蹭概念硬塞进核心底座当黑盒。
   - 正因如此，我们在 `ReijiKernel` 里专门预留了干净的 **`register_providers("reranker", ...)` 插件插槽**：底座永远保持 100% 透明可控，未来等真正有把握或有极限语义需求时，随时可以用独立外挂插件把向量重排无损叠加上去。
2. **第一代摸索阶段声明（`v0.4.0` · 起点而非终局形态）**：
   - 当前版本（`v0.4.0`）只是把这套「双层记忆池 + 双时态撤销 + 无头三蜂 + 反记忆税」设想跑通的**第一代试验性原型（Generation 1）**，尚处于边用边收集真实实验数据的摸索阶段，**绝不代表最终定型产物**；后续蒸馏策略、衰减参数乃至局部结构都会根据实战反馈持续大刀阔斧迭代。
3. **多窗并发高噪声边界（预留 V2 独立 `Filter / Denoiser`）**：
   - 初代定位为异步个人助手记忆内核，**目前尚压不住同一工作区多窗口并行开执行窗带来的高并发噪声**（交错的中间轮次与过程日志会稀释 `ActivePool` 热池与归档记忆卡的信噪比）。我们不会把黑盒清洗逻辑硬塞进微内核，该能力已按 [`PROTOCOL_ZH.md`](PROTOCOL_ZH.md) 中的非目标与扩展契约，预留给后续独立的 **V2 `Filter / Denoiser`** 模块解决。

---

## 🧭 全链路架构拓扑

1. **前排热工作台 · `ActivePool`（`reiji_maigo/pool/`）**：模拟人类前额叶工作记忆（硬限事件数与 Token 水位），内置四维蔡加尼克（Zeigarnik）未竟留存衰减与长链无损压实（缩短步骤文本但 100% 保留全部 `SourceSpan` 原文坐标）。
2. **后排双时态档案库 · `CardStore` + `MemoRRF`（`reiji_maigo/cards/` & `plugins/hybrid_reranker.py`）**：
   - 严锁五大一级域（`proj` / `infra` / `research` / `companion` / `life`）与防词表熵增的受控二级标签词典；
   - 通过 **四级缺页中断阶梯** 按需召回：`Level 0` 闲聊零挂载 ➔ `Level 1` `MeMo` 词表投影 + `PPR` 多跳图扩散 + `RRF` 混合重排 ➔ `Level 2` 按卡片绑定 `SourceSpan` 直切原文轮次 ➔ `Level 3` CJK 双字 `FTS5` 打靶切片并登记 `pending_backfills` 睡眠自愈；
   - 支持 `Foresight` 时效预期过期降权（`[EXPIRED_FORESIGHT]`）与 `MemDream` 睡眠自探针自动补全口语同义词别名。
3. **无头三蜂异步记忆蜂群（`reiji_maigo/swarm/`）**：三大角色均运行在物理隔离的能力沙箱（`Capabilities`）与 `SHA-256` 字节级锁定的 `L0` 系统前缀之下：
   - **🐝 速记蜂（`ScribeAgent`）**：非阻塞去抖队列，过滤寒暄玩梗、消解代词、向热池追加进展并将技术细节暂存至 `pool_event_notes`（绝不越权写长期卡）；
   - **🐝 侦察蜂（`ScoutAgent`）**：严格只读沙箱（任何写调用立即抛 `PermissionError`），跨三层抽屉深潜检索并浓缩高信噪比证据简报，无实据时强制触发**诚实拒答**；
   - **🐝 子夜馆长蜂（`ArchivistAgent`）**：零点睡眠期自动丢弃碎屑 `micro` 任务、压实长链、吸收二层笔记铸造双时态记忆卡、执行 `TEPA` 冲突覆写/撤销并消化 `Level 3` 缺页回填队列。

```mermaid
flowchart TB
    subgraph Entry["三端零耦合宿主桥接层 (MCP / CLI / Companion / Star-Panel)"]
        CLI["CLI 终端入口 (reiji)"]
        MCP["原生双帧 Stdio MCP (reiji mcp)"]
        CompBridge["伴侣宿主桥接 (shinobu.py 尾部工具与钩子)"]
        PanelBridge["桌面星盘页签桥 (star_panel.py 面板与 L1 审批)"]
    end

    subgraph Security["四层零信任安全装甲 (reiji_maigo/security)"]
        Sanitizer["L1 净水闸 (凭据脱敏 / 媒体盲罩 / 信任分级 / 反投毒)"]
        AuditGate["L2 审计与审批闸 (防篡改哈希链 & L0/L1/L2 审批)"]
        Vault["L3 加密保险箱 (DPAPI/0600 密钥箱 & 防炸弹签名归档)"]
        Loopback["L4 独占回环守卫 (127.0.0.1 / 反 DNS 重绑定 / 反重放)"]
    end

    subgraph Kernel["微内核与双层记忆底座 (ReijiKernel + ReijiMemoryEngine)"]
        Pool["前排活跃记忆池 (ActivePool: 蔡加尼克衰减 / 长链无损压实)"]
        Cards["后排双时态卡片库 (SQLite WAL + CJK FTS5 + PPR + TEPA)"]
        L0Lock["100% L0 前缀缓存锁 (SHA-256 Prefix Lock & EnSIMem SourceSpan)"]
    end

    subgraph Swarm["无头三蜂记忆蜂群 (SwarmCoordinator & Pulse Telemetry)"]
        Scribe["速记蜂 (ScribeAgent: 去抖队列 / 闲聊门禁 / 代词消解)"]
        Scout["侦察蜂 (ScoutAgent: 只读沙箱 / 三层抽屉 / 诚实拒答)"]
        Archivist["子夜馆长蜂 (ArchivistAgent: 睡眠制卡 / TEPA 覆写 / 缺页回填)"]
    end

    subgraph Plugins["7 大内置可拆自举插件 (entry_points: reiji_maigo.plugins)"]
        ROI["roi_ledger (7 位小数反 MemoryTax 账本)"]
        Epoch["epoch_vault (双向 SHA-256 纪元冷库)"]
        Thermal["thermal_sync (250s 缓存余温 / 200K 悬崖雷达)"]
        CompInst["companion (跨进程锁可逆装配器)"]
        Rerank["hybrid_reranker (MeMo + RRF + Foresight + MemDream)"]
        Importer["bootstrap_importer (三源幂等冷启动迁移器)"]
        Bench["bench_harness (六维对抗评测靶场)"]
    end

    CLI --> Sanitizer
    MCP --> Sanitizer
    CompBridge --> Sanitizer
    PanelBridge --> Loopback
    Loopback --> AuditGate

    Sanitizer --> Pool
    Sanitizer --> AuditGate
    AuditGate --> Cards
    Cards --> Vault

    Pool <--> Scribe
    Pool --> Archivist
    Archivist --> Cards
    Cards <--> Scout
    Cards <--> Rerank
    L0Lock --- Cards
    L0Lock --- Scout

    Scribe -.-> ROI
    Scout -.-> ROI
    Archivist -.-> Epoch
    Pool -.-> Thermal
    Importer -.-> Pool
    Bench -.-> Scout
    CompBridge -.-> CompInst
```

---

<a id="quick-start"></a>

## 🚀 60 秒快速上手

### 1. 零依赖安装与自检

仅需 **Python 3.15+**，无需安装任何第三方包：

```bash
git clone https://github.com/zanex-dev/reiji-maigo.git
cd reiji-maigo
pip install -e . --no-deps
```

查看微内核健康状态、已挂载自举插件与脉搏遥测面板（默认数据目录 `~/.reiji_maigo`，可通过 `REIJI_MAIGO_HOME` 覆盖）：

```bash
reiji status
reiji swarm status
```

写入一轮对话并体验双时态三级召回与混合重排：

```bash
reiji turn --episode ep-demo --role user --content "本项目统一使用 SQLite WAL 模式，禁止引入外部向量库"
reiji recall --query "SQLite WAL"
reiji rerank recall "外部向量库"
```

### 2. 原生 `reiji mcp` 接入主流 IDE / Agent（Antigravity · Claude Code · Cursor）

`reiji mcp` 原生自适应 `NDJSON` 与 `Content-Length` 双帧协议，提供 8 个尾部工具与 3 个只读状态资源，绝不污染系统提示词前缀缓存。

一键生成绑定当前 Python 解释器的标准配置 JSON：

```bash
reiji companion mcp-config --json
```

或将以下片段加入客户端的 MCP 配置文件（支持追加 `--read-only` 物理隐藏写入工具）：

```json
{
  "mcpServers": {
    "reiji-maigo": {
      "command": "reiji",
      "args": ["mcp"],
      "env": {
        "REIJI_MAIGO_HOME": "~/.reiji_maigo"
      }
    }
  }
}
```

### 3. `reiji import` 存量记忆冷启动（幂等防重 · 自动净水）

告别新装空库期——直接把现有阶段交接单、历史会话 `transcript.jsonl` 或旧版 SQLite 记忆库喂入零时迷子（全程 `SHA-256` 指纹防重，重跑百次零重复入库）：

```bash
# 导入阶段交接单目录 (*.md) 并自动铸造带 HMAC 封签的初始种子卡
reiji import checkpoints ./workspace/.agents/checkpoints --domain proj

# 导入对话转录 JSONL 或只读旧版 SQLite 记忆库
reiji import transcript ./session.jsonl
reiji import sqlite ./legacy_memory.db
```

### 4. `reiji bench run` 六维对抗靶场跑分

对齐 `LongMemEval` / `MemoryAgentBench` / `TEPA` 六大试金石（单跳提取、跨窗多跳拼图、时效过期推理、三连环方案反转、无证据诚实拒答、玩梗与外部投毒免疫），一键输出可复现成绩单与 7 位小数净 ROI 报表：

```bash
# 离线零成本确定性回归（<0.1s 沙箱隔离验证全链路）
reiji bench run --markdown

# 挂载加密保险箱内的真实 Flash API 跑实弹评测
reiji vault set-flash --base-url https://api.example.com/v1 --api-key sk-xxx --model gemini-2.5-flash
reiji bench run --mode live --markdown
```

---

## 🛠️ 全量命令与插件矩阵

### 核心微内核命令（9 项）

| 命令 | 说明 | 常用子命令 / 示例 |
|---|---|---|
| `reiji status` | 查看微内核状态、Schema 版本、账本计数与安全摘要 | `reiji status --json` |
| `reiji pool` | 查看前排活跃记忆池快照、事件列表及子夜分诊计划 | `reiji pool` / `reiji pool --triage` |
| `reiji recall` | 执行三级渐进召回（PPR 图扩散 / 原文证据切片 / FTS5 深潜） | `reiji recall --query "SQLite WAL"` |
| `reiji turn` | 追加单轮对话入库并经 L1 净水闸自动脱敏与盲罩 | `reiji turn --episode ep-1 --role user --content "..."` |
| `reiji swarm` | 调度速记/侦察/馆长三蜂并渲染工业级「蜂群脉搏遥测面板」 | `reiji swarm status` / `scribe` / `scout` / `midnight` |
| `reiji audit` | 校验防篡改哈希链与卡片 HMAC 封签，审批 `L1` 高危变更 | `reiji audit verify` / `pending` / `approve` |
| `reiji vault` | 管理 DPAPI/0600 加密保险箱及签名防解压炸弹便携记忆包 | `reiji vault set-flash ...` / `export-key` / `export` / `import` |
| `reiji serve` | 启动独占 `127.0.0.1` 回环 HTTP 服务（反 DNS 重绑定与反重放） | `reiji serve --port 18721` |
| `reiji mcp` | 启动零依赖原生 Stdio MCP 服务器（双帧自适应 + 只读门禁） | `reiji mcp` / `reiji mcp --read-only` |

### 内置自举可选插件（7 项 · 支持逐个热拔插与纯净裸核模式）

| 插件名 | CLI 命令 | 核心子命令 | 能力说明 |
|---|---|---|---|
| `roi_ledger` | `reiji roi` | `status` / `reconcile` / `record-saving` / `set-pricing` | 7 位小数反 `MemoryTax` 算力经济学账本与双向误差对账 |
| `epoch_vault` | `reiji epoch` | `scan` / `seal` / `verify` / `restore` | 双向 `SHA-256` 校验、只增不删纪元冷库外迁与墓碑桩无损回灌 |
| `thermal_sync` | `reiji radar` | `status` / `probe` / `sync` | Win32 无锁共享尾读、250s 缓存余温状态机与 200K 翻倍悬崖同步 |
| `companion` | `reiji companion` | `status` / `install` / `uninstall` / `mcp-config` | 跨进程文件锁、坏 JSON 自动留底备份、可逆钩子/技能装配与 MCP 配置生成 |
| `hybrid_reranker` | `reiji rerank` | `recall` / `foresight` / `dream` | `MeMo` 受控词表投影、`RRF` 三路融合、时效过期巡检与 `MemDream` 自探针 |
| `bootstrap_importer` | `reiji import` | `status` / `transcript` / `sqlite` / `checkpoints` | `SHA-256` 指纹幂等去重的三源历史记忆冷启动迁移器 |
| `bench_harness` | `reiji bench` | `run` / `list-cases` | 六维记忆对抗评测靶场与 Markdown 成绩单渲染器 |

### 环境变量与裸核开关

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `REIJI_MAIGO_HOME` | `~/.reiji_maigo` | 本地 SQLite WAL 账本、审计链与加密保险箱根目录 |
| `REIJI_MAIGO_DISABLE_PLUGINS` | `0` | 设为 `1` / `true` 时一键退回 **0 插件纯净裸核模式** |
| `REIJI_MAIGO_DISABLED_PLUGINS` | 空 | 逗号/分号分隔按需禁用指定插件（如 `roi_ledger,thermal_sync`） |
| `REIJI_MAIGO_EPOCH_VAULT_DIR` | `<HOME>/epoch_vault` | 自定义只增不删纪元冷库落盘目录 |
| `REIJI_COMPANION_CONFIG_DIR` | `~/.gemini/config` | 自定义 `reiji companion` 钩子与技能装配目标目录 |

---

## 📜 许可证与商业授权声明

除 MIT 白名单及自带声明的第三方材料外，全仓其余文件适用 [PolyForm Noncommercial License 1.0.0](LICENSE)（`PolyForm-Noncommercial-1.0.0`，非商业源码可见许可）。非商业用途按其条款开放；超出 Permitted Purpose 的使用须事先取得 zanex-dev 书面授权。

- **免费开放场景**：个人非商业学习与实验、学术研究、非商业源码探索、教育机构与非营利组织均可免费阅读、修改与分发源码。
- **商业授权范围**：上述授权要求仅适用于 PolyForm NC 覆盖材料中超出 Permitted Purpose 的使用，MIT 豁免材料除外。

公开协议规范（`*PROTOCOL*.md`）按纯 [MIT](https://spdx.org/licenses/MIT.html) 条款开放，复制或再分发本协议规范、模板及其实质部分时须保留版权与许可声明。Copyright (c) 2026 zanex-dev。

`Required Notice: Copyright (c) 2026 zanex-dev (https://github.com/zanex-dev) | Source: https://github.com/zanex-dev/reiji-maigo. Licensed under PolyForm Noncommercial License 1.0.0. For PolyForm Noncommercial License 1.0.0 materials only, uses outside its Permitted Purpose require prior written authorization from zanex-dev. MIT materials in Dual-License Scope are excluded.`

**外部贡献**：欢迎通过 Issue 交流与反馈；在未事先签署允许 `zanex-dev` 进行商业双许可的书面贡献者授权协议前，本仓库暂不合并外部代码 PR，也不直接采纳通过 Issue、Discussion 或其他渠道提交的外部可版权代码/文档补丁（无书面协议时仅可基于事实性问题反馈独立实现）。
