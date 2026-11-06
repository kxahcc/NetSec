# Host Agent 轻量化改造进度（活文档）

> 2026-11-06 状态更正：本文件下方 8 月表格保留为历史证据；当前执行形态已由
> `host_target_loop` 的单目标持久会话替代 16 节点 Host stage graph。现行状态以
> `r53-完整收口执行表-20261106.md`、`台账-20260915-问题总账.md` 附录 D/E 和
> `执行底座迁移计划与进度表.md` 为准。
>
> - M1 内存：已有进程 RSS/peak 读数、settle 后 GC + glibc `malloc_trim`；长跑读数由 D8 采集。
> - M2 覆盖：固定矩阵已退出活动路径；模型 applicability、coverage gap 和 evidence bridge 已接；验收门为 DVWA 21+ findings / 8+ classes。
> - M3 报告：异步 report writer、按 ledger generation 缓存、启动预热和 report/ledger 同口径门已接。
> - M4 旧图：产品入口 fail-closed，旧成功路径测试退役；不再作为第二执行源。

> 分支：`dev/v2-host-agent-lightweight`（只在此分支维护；main/dev 不受影响）
> 基线：已快进同步到稳定分支 HEAD `45d87f4b`（2026-08-20）
> 设计依据：`HostAgent轻量化与自主化改造设计.md`（含 0.1 节现状数据与细化实施计划）
> 维护约定：每次改动必须同步更新本文件的“改动清单 / 缺陷台账 / 实测记录”；稳定版共性问题必须追加到 `Agent修复实施跟踪.md` 最底部。

---

## 0. 成熟目标形态（先明确“要到哪里”）

最终 Host 阶段 = **一个自主循环**，不再使用 16 节点强制图：

```
Host Run（单 task 单循环）
  ├─ 证据工作台（≤6K：通道/证据/最近工具/预算/技能知识摘要/收尾标准）
  ├─ 模型每轮：3-6 个工具批量 + 契约工具（autonomous_channel_update / autonomous_finalize）
  ├─ 系统只做护栏：RoE/预算/无进展终止/证据真实性/人工门
  └─ 终态：finalize -> :complete -> Report Writer（结果+审计双报告）
保留（不做轻量化的部分）：ASM、Evidence Judge 独立裁判、OOB/Canary/PoC 契约、Report Writer、RoE/预算/租约。
删除（Phase 4）：16 节点图、per-node 契约字典、deferred/auto_continue、节点级 task 物化。

Phase 验收标准：
| Phase | 内容 | 状态 | 验收 |
|---|---|---|---|
| 0 | 分支同步+设计细化 | 完成 | HEAD=稳定最新；设计文档含删除清单与数据依据 |
| 1 | 自主 Host 循环最小闭环 | 进行中（出结果未达标） | 单 DVWA ≤15min / ≤30 模型调用 / ≤1M token / sqlmap+nuclei+fscan 各至少一次 / 覆盖 SQLi·命令注入·上传·XSS·LFI·默认凭据 |
| 2 | Report Writer 端到端 + 审计时间线 | 未开始 | 报告自动生成；审计显示模型阶段标签+工具调用 |
| 3 | benchmark 全链路（证明通道/判定闭环） | 未开始 | 提交成功且有权威判定回传 |
| 4 | 删除旧图/契约死代码 + 文档一体化 | 未开始 | 多轮稳定；成本/时长显著下降；文档无过时 |
```

---

## 1. 相对稳定版的所有改动与当前效果

| 文件 | 改动（行数） | 目的 | 当前效果（实测） |
|---|---|---|---|
| `agent_worker_runner.py` | +823 | 自主循环接线：`_run_autonomous_host_claim`、契约工具、有界对话、工作台预热、累计预算、`:complete` 调用 | Reg-19 出 8 findings / $0.17 / 28 调用 / 1.06M token；批量 3-7 工具 |
| `host_autonomous_loop.py`（新） | +487 | 工作台/契约校验/护栏/提示词 | 单测 16 项通过；实跑驱动多次修复 |
| `app.py` | +34 | `:complete` 端点 + run_agent 任务 `host_loop` 元数据 | host run 终态接线（待 Reg-24 端到端验证） |
| `agent_worker_daemon.py` | +29 | 空闲项目退避（15s→60s，空闲连退至 300s） | 实测 daemon 轮询稳定；未再被结束项目拖垮 |
| `openai_compatible.py` | +3 | `json_mode`（response_format） | DeepSeek 下正常，失败自动回退无 json_mode |
| `sql_store.py` | +23 | 知识服务 IN 参数分批（5000/批） | 消除 PostgreSQL 65535 参数错误 |
| `watch-control-plane.sh`（新） | +29 | 控制面+msfrpcd 看门狗 | 崩溃自动拉起；msfrpcd 常驻（netsec-pass） |
| tests | +426 | 自主循环/接线/daemon 退避/IN 分批 | Windows+Kali 全过 |

核心能力对比：
- 工具使用：稳定版 sqlmap 因 URL 校验失败被迫 curl；轻量化分支 sqlmap/nuclei/msf RPC（msfrpcd 常驻）可用。
- 编排成本：稳定版 25 次 context assembly / 136 模型调用 / 7.35M token；轻量化 Reg-19 28 模型调用 / 1.06M token / $0.17。
- 智能产出：轻量化首次以“契约工具+模型自主收尾”产出 8 个结构化 findings（含 PoC/证据/诚实降级）。

---

## 2. 缺陷台账（issue tracker，持续维护）

| ID | 缺陷 | 影响 | 根因/方向 | 状态 |
|---|---|---|---|---|
| M1 | 控制面内存增长：Reg-23 约 8GB/8 分钟 | OOM 风险，验收不可靠 | 疑似运行期事件/信封在进程内驻留；已缓解 RSS 约 1.9GB 稳定；看门狗 RSS>7GB 自动重启兜底，根因未根治 | 🟡 已缓解，待根治 |
| M2 | 覆盖未达标：模型行为不稳定（Reg-30 强证据但 0 final findings；Reg-31 4 findings；Reg-32 预算耗尽 0 findings） | Phase 1 验收不通过 | 机制已全链路打通（登录/专用工具/契约落库/报告持久化）；剩余是 deepseek-v4-flash 对 30 轮预算的策略跟随不稳定（侦察过多、升级 evidence_level 不足） | 🔴 待 Phase 4 重构（Strix 式方法论+更强引导）解决 |
| M3 | 报告 writer 端到端 | Phase 2 | Reg-28 `:complete` 后 results/audit 双报告自动生成（已验证）；daemon 同步等待 report-writer:run 曾阻塞全局轮询，已改为 enqueue 异步端点 | ✅ 已验证 |
| M4 | 旧 16 节点图/契约死代码未删除 | 维护成本高 | Phase 4 | ⚪ 待做 |
| M5 | （已解决）工具/预算/双拉/签名等 13 项 | - | 见实测记录 | ✅ |

---

## 3. 修复路径（当前在 Phase 1 尾部）

1. **M1 内存根因**：profiling（tracemalloc/对象计数），优先查事件流、tool envelope、channel journal 驻留；修复后 Reg-24。
2. **M2 覆盖**：工作台加“未确认通道 N 个”并禁止无理由 finalize（护栏而非策略）；提示命令注入/上传/LFI 必须至少一次专用工具。
3. **M3 报告**：Reg-24 后验证 results/audit 自动生成与 UI 双 tab。
4. **Phase 4**：删旧图/契约死代码，前端/审计收尾，benchmark 全链路。

---

## 4. 实测记录（按时间，正序）

| Run | 结果 | 发现/修复 |
|---|---|---|
| Reg-08/09/10 | 未到 Host | message str bug；ASM/daemon 稳定性阻塞 |
| Reg-11/12 | 到 Host 但 0 findings | assistant-tool 顺序、对话裁剪、JSON 契约不被模型遵守 |
| Reg-13/14 | 契约工具落地 | 模型仍 1 工具/轮、不调契约工具 |
| Reg-15/16 | 自主循环稳定 17+ 轮 | 批量/契约/预热/预算尾引导 |
| Reg-17/18 | 报错 | build_workbench 签名未真正更新 |
| Reg-19 | ✅ 8 findings（$0.17/28 调用/1.06M token） | 首次完整产出；发现终态缺失 → `:complete` |
| Reg-20/21/22 | 卡死/内存 | knowledge 预热阻塞；channel-journal 双拉；累计预算跨 claim |
| Reg-23 | 推进正常（3-7 工具/轮）但 RSS 8GB | M1 内存增长（待修） |
| Reg-24/25/26 | 推进与接线逐步修复 | `:complete` 入队、累计预算跨 claim、读取预算 3/15→6/60、上下文窗口调优；M3 报告生成待终态确认 |
| Reg-27 | ❌ 累计 26 轮时消息窗口超上下文：模型调用 HTTPError，失败上报也失败（释放 failed） | 根因：`_bounded_conversation` 12 条 + assistant 长 content 超限；修复：12→8、assistant content 截断 2000 字符 |
| Reg-28 | ✅ Host succeeded（18 轮，RSS≤1.9GB，无上下文溢出）；❌ 0 确认发现 | `:complete`→results/audit 双报告自动生成（M3 过）；根因：8 条消息窗口丢 turn-15 登录证据 + no_progress:3 空手 finalize |
| Reg-29 | ✅ Host succeeded（30 轮，RSS≤2.1GB）；❌ 0 确认发现（18 条候选） | 发现记忆+收割已生效；daemon 报告 writer 同步阻塞→enqueue 异步修复；模型仍只侦察、搜不到契约工具（tool_search 无 synthetic 工具） |
| Reg-30 | ✅ Host succeeded（30 轮）；❌ 0 确认发现，但模型已登录 admin/password、nuclei 扫描、kali_bash 确认 SQLi UNION 读库与命令注入 uid；3 个 channel 确认（evidence_only） | channel 噪声过滤+契约工具可见+认证方法论起效；关键缺口：readback/控制证据未升级为 command_primitive/l4，报告只认这些 refs→0 确认 |
| Reg-31 | ✅ Host succeeded（26 轮）；模型产出 4 final findings 但未持久化 | 修复：`:complete` 携带 final_findings 并落 host_final_finding_recorded 事件，报告管道读取（已提交 410a012a） |
| Reg-32 | ✅ Host succeeded（30 轮）；❌ 预算耗尽 0 findings（模型 30 轮全侦察未落库） | 机制稳定（无崩溃/无上下文溢出/无 daemon 卡死）；模型策略跟随不稳定→Phase 4 重构 |

---

## 5. 维护约定

- 每个改动提交前：更新“改动清单”或“缺陷台账”对应行，并在“实测记录”追加一行。
- 新增缺陷：先写进台账（影响/根因方向/状态），再决定是否立即修；禁止只改代码不留记录。
- 稳定版也面临的问题（空闲项目、内存、IN 参数、msfrpcd、编码等）：同步追加到 `Agent修复实施跟踪.md` 底部。

### 关于“轻量化为什么 Phase 1 反而增加代码”的说明
- 轻量化指运行架构与行为（单循环 + 契约工具 + 护栏），不是 Phase 1 的文件行数。
- Phase 1 采用“新旧并存”：新增自主循环（约 1.4K 运行时代码 + 426 测试）与旧 16 节点图同时存在，旧图由 `NETSEC_HOST_LOOP` 开关保留以便回退，因此总行数暂时上升。
- Phase 4 将删除旧图/契约机器：`host_stage_graph.py`（约 694 行）、runner per-node 契约与 deferred/auto_continue（约 2-3K 行）、app.py 节点物化与节点任务投影（约 1.5-2.5K 行），净减少数千行。
- 真正的“轻量化”验收以 Phase 4 后的总行数、context assembly 次数与 token 成本为准（对照 Reg-07：25 次装配/7.35M token；Reg-19：28 次模型调用/1.06M token/$0.17）。

### 2026-08-20 分支策略确认：共通线与重构分离
- 共通线（稳定版也存在的缺陷：IN 参数、空闲项目退避、控制面内存/OOM 治理、msfrpcd 常驻、大工具输出）已合并回 dev/main（03c72041/8f0a6c79），轻量化分支已 merge dev 保持同步。
- 轻量化分支现在只保留“重构专属”差异：自主循环、契约工具、终态接线、行为调优。
- 后续：先跑 Reg-25 确认基础稳定（含内存缓解），达标后再进入 Phase 4 删除旧图；若重构不理想，回退到稳定分支即可，共通修复已在那里。


## 2026-08-20 晚：当前现状与 0 findings 根因总结（先停止测试，重新审视）

### 分支事实
- 自基线 45d87f4b 起 41 个提交、+2582 行（不含文档）。其中轻量化自主循环本身约 +1200 行 runner + 533 行 loop；共通修复（看门狗/IN 分批/空闲退避/msfrpcd/预算/_ACTIVE_PHASES/report-writer enqueue）为数不多且已同步 dev/main。
- 稳定分支在 DVWA 上可稳定产出 findings、CVE bench 可走到提交通道；代价是 136 次模型调用/7.35M token/约 45 分钟（Reg-07）。

### 0 findings 的真实根因链（按重要性）
1. **渠道更新解析器形状不匹配（最大根因，已修 72b22991）**：模型调用 `autonomous_channel_update` 传的是扁平 `{channel_id,status,...}`，而解析器只接受 `{channel_updates:[...]}` 包装。结果所有更新在生产中静默丢弃——模型明明确认了渠道，系统看到的仍是 candidate。另 `refuted` 不在合法状态集，被回退成 candidate。
2. **执行信封不带 handoff.hypotheses（已修 c5996b59）**：ASM 已产出 15+ 候选漏洞，但循环拿不到，退化成 4 个 URL 渠道，模型被迫重新侦察 → 侦察循环。
3. **渠道状态不跨 claim（已修 cf6d4e52 / 4b77acbb）**：claim 上限/瞬时 HTTPError 释放后，下个 claim 重新播种 candidate，确认状态丢失。
4. **上下文窗口 8 条丢早期证据（已修 55d8466c）**：加了发现记忆 + 收割轮缓解。
5. **模型行为脆弱（未根治）**：deepseek-v4-flash 在自由循环里会陷入 tool_search/tool_detail/resource_read 兔子洞（Reg-38：39 次 resource_read）、只侦察不落库、空手 finalize。为此加了 meta 工具护栏、覆盖提示、finalize 门等——这是“规则补丁”，不是根治。

### 诚实评估
- 一部分修复是真正的根因修复（解析器、信封、跨 claim 持久化、daemon 两个 bug、报告管道）；另一部分（meta 护栏、覆盖 nudge、harvest、finalize 门）是给脆弱自由循环打的补丁，系统变复杂且仍未验证端到端成功。
- Reg-40 证明解析器修复生效（claim 3 应用了 9 次更新），但随后模型调用 HTTPError 导致 claim failed 丢状态（4b77acbb 已加失败前持久化）；Reg-41 未跑完即按用户要求停止。
- 结论：机制问题已基本定位并修完，但**尚未有一次完整 run 验证“确认渠道→跨 claim→finalize→报告 findings”全链路**；且当前循环设计（一个自由循环 + 大量护栏）不符合“大道至简”的目标。

### 下一步选项（待用户决策）
- A：回稳定分支作为可用基线（DVWA findings + bench 提交已通），只保留已同步的共通修复；轻量化分支暂停。
- B：重构轻量化循环为“两阶段 + 每假设契约”：先由 ASM/hypotheses 确定目标清单，再对每个假设做有界验证子循环，要求每个假设必须给出 confirmed/refuted/degraded + 证据引用；禁止/限制 meta 工具；最终按清单汇总 findings。模型仍自主判断，但结构约束替代“规则补丁”。
- C：先跑一次完整验证（Reg-42）确认当前补丁链是否已能产出 findings，再决定 A/B。


### 为什么稳定版没有这些问题、新分支才有（2026-08-20 复盘）
关键认识：这些不是“老代码被改坏”，而是**新架构拆掉了老系统里已经起作用的机制，留下的空洞**。

| 新分支问题 | 稳定版对应机制 | 本质 |
|---|---|---|
| 渠道更新解析器形状不匹配 | 稳定版没有 autonomous_channel_update 契约工具；证据由节点契约 + tool_loop_turn 的 refs 元数据 + Evidence Judge 落库 | 新造的契约工具解析不完整（新机制缺陷） |
| 执行信封无 handoff.hypotheses | L2 hypothesis generation 节点在图上运行，从图状态读 handoff 并写回图状态 | 新循环读了一个按老图装配生成的信封，接缝契约错位 |
| 渠道状态不跨 claim | LangGraph durable checkpointer，节点间状态持久化在图状态里 | 新循环把状态放进程内局部变量，claim 边界即丢失 |
| 8 条消息窗口丢证据 | 每节点一次有界 context assembly（25 次装配/7.35M token），不存在长对话裁剪 | 新架构“长自由循环+消息累积”自己制造的问题 |
| 模型侦察循环/兔子洞/空手 finalize | 16 个预设节点 + 每个节点明确“做什么/用什么工具/输出什么”，Evidence Judge 独立提升 accepted 证据 | 拆掉结构后让 deepseek-v4-flash 自由规划，弱模型撑不住 |

结论：稳定版跑通不是模型强，而是“图结构+持久状态+独立裁判”这套机制托住了弱模型。轻量化应是把 16 个节点替换成“最少但完整”的机制（单循环+每轮 tight 契约+持久状态+裁判落库），而不是“去掉结构+自由循环+事后补丁”。当前分支确实把“大道至简”做成了“越改越复杂”。
