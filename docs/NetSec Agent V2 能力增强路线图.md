# NetSec Agent V2 能力增强路线图（工程计划）

> 本文档是工程推进计划，不是产品文档。产品能力以《系统设计白皮书》《系统说明》《用户使用手册》为准；本文只回答“要建成什么、现在在哪、怎么验收”。

## 1. 目的与原则

NetSec Agent V2 的目标不是复刻任何一个现有的 LLM 渗透测试 Agent，而是把 2025–2026 年该领域最有价值的工程成果吸收为自身能力，并在每个环节形成差异化设计。对标基线：

- **Strix**：完整攻击工具链（HTTP 代理、浏览器、Shell、PoC 沙箱）、多 Agent 图编排、结果落盘、可中途转向的 dashboard。
- **Mulot**：Burp 形态浏览器 harness——流量 journal、repeater、intruder、passive scan、页面内 JS 工具箱、按指纹加载 skill。
- **XBOW**：canary 验证、长攻击链、action rollback、破坏性操作 gating、并行化与 telemetry。
- **PentestGPT v2**：Type A/Type B 失败分类、TDA（任务难度评估）+ EGATS（证据引导攻击树搜索）、外部记忆子系统。

我们的差异化组合（第一性设计，非拼接）：

1. **外部通道状态**：每个攻击通道有一等持久状态（试过什么、为什么失败、有什么证据、下一步做什么），恢复不依赖模型记忆。
2. **失败归因驱动**：不只估“难不难”，还回答“卡在哪个 blocker、怎么换路”（FADE）。
3. **相关性感知**：同一 host/WAF/登录墙下的通道共享 blocker 状态，一次解决、处处复用。
4. **验证独立于模型**：canary 双通道确认 + Evidence Judge 结构化复核，模型自述不作为证据。
5. **可回滚执行**：破坏性动作有指数分级、人工门和补偿动作。
6. **学习闭环**：失败归因 → skill 推荐/蒸馏 → 审核入库，经验跨任务沉淀。

## 2. 能力清单与状态

| 编号 | 能力 | 对标 | 状态 | 依赖 |
|---|---|---|---|---|
| C0 | ChannelTestJournal + FADE | PentestGPT v2 TDA/记忆 | ✅ 已完成 | - |
| C5 | 双通道 Canary 验证 | XBOW canary | ✅ 后端已完成 | C0 |
| C1 | 只读工具并行执行 | XBOW/Strix 并行化 | 🔲 待实现 | - |
| C2 | 语义化流量 journal + Repeater/Intruder | Mulot / Strix | 🔲 待实现 | C1 |
| C3 | 挑战感知浏览器 harness | Mulot / Strix | 🔲 待实现 | C2 |
| C4 | PoC 契约沙箱 | Strix | 🔲 待实现 | C5 |
| C6 | Evidence Judge 独立复核 | Strix PoC 验证 / XBOW canary | 🔲 待实现 | C5 |
| C7 | Action rollback + 破坏性指数 gating | XBOW | 🔲 待实现 | C0 |
| C8 | ChannelGraph 深测看板 + 结构化转向 + 价值调度 | Strix dashboard / XBOW | 🔲 待实现 | C0, C1, C2 |
| C9 | 学习闭环（失败归因 → skill 蒸馏） | Strix 持续学习（理念） | 🔲 待实现 | C0, C6 |
| C10 | Telemetry 阶段漏斗与难度分布 | XBOW telemetry | 🔲 待实现 | C8 |
| C11 | 靶场回归与 Kali 实机验证 | PentestEval / Strix | 🔲 待实现 | C1–C10 |

## 3. 里程碑

### M0：外部状态与验证锚点（已完成）

- C0 ChannelTestJournal + FADE：通道 attempt/verdict/evidence/next_action/failure_modes/correlation_group；难度信号（horizon、evidence confidence、context load、historical success）与 tractability；跨通道 shared blockers；价值评分排优先级；tool-loop 幂等投影；Worker prompt 注入摘要。
- C5 双通道 Canary 验证：canary 生成/嵌入追踪/双通道确认（≥2 独立通道或 OOB 单通道）；文本扫描；过期与撤销；审计事件。

验收记录：`tests/unit/test_channel_journal.py`、`tests/unit/test_canary_validation.py` 全绿。

### M1：工具面（对标 Mulot / Strix）

- C1 只读工具并行执行：同轮独立只读工具调用以 2–3 线程并行，保持结果顺序与事件顺序；EvidenceStore/SessionStore 写入加锁。
- C2 语义化流量 journal + Repeater/Intruder：自持轻量拦截/抓包 → 流量落库；请求编辑/重放；注入点模糊测试内置差分判据（状态码/长度/正则/时间窗/布尔差分）；与 C0 联动自动归因。
- C3 挑战感知浏览器 harness：CDP 抓包免 MITM；持续会话与 cookie 持久化；瑞数/Cloudflare/Akamai 挑战识别与重放；SPA 路由/DOM/API 调用图；页面内 JS 工具箱。
- C4 PoC 契约沙箱：PoC 必须声明输入 + 成功判据（canary 回显/OOB/响应 diff）；脚本版本化可重跑；失败原因自动归因；后台任务资源回收。

### M2：验证面（对标 XBOW）

- C6 Evidence Judge 独立复核：响应状态/长度/字段的结构化 diff + artifact 独立复核；拒绝“模型自述式”证据；canary 双通道确认结果直接作为判据输入。
- C7 Action rollback + 破坏性指数：动作按影响打分；写操作登记补偿动作；高风险动作人工门 + 回滚预案；时间旅行审计快照。

### M3：编排面（差异化拉开处）

- C8 ChannelGraph 深测看板：通道状态 + 多 Agent 图合一；结构化转向指令（换工具/暂停/升级 PoC/调整并行）；按 value_score 动态分配并行 worker。
- C9 学习闭环：dominant failure mode → skill 推荐/蒸馏 → 审核入库；失败经验跨任务沉淀。
- C10 Telemetry 阶段漏斗：资产 → 通道 → 验证 → PoC → 报告的转化率/耗时/成本；FADE 难度分布曲线。

### M4：回归与实机验证

- C11 靶场回归：`deploy/lab` 四靶（Juice Shop / DVWA / WebGoat+WebWolf / Samba CVE）主线回归；Kali 同步重启后按清单验证；再进入真实授权目标。

## 4. 每项验收标准

- **C0**：长任务中断恢复后，planner 能直接读到通道状态与推荐动作；不重复失败尝试；`channel-journal` 端点返回 attempt/verdict/difficulty。
- **C5**：只有 canary 双通道命中（或 OOB 单通道命中）才把 finding 升级为 confirmed；响应扫描与回调扫描均自动匹配；过期 canary 不再参与判定。
- **C1**：同轮 4 个独立只读调用耗时接近单次调用而非串行累加；结果顺序与事件顺序与串行一致；无重复 artifact/证据。
- **C2**：Agent 能对任意已捕获请求编辑并重放；intruder 能按差分判据给出“命中/未命中”；流量自动进 channel attempt。
- **C3**：JS 挑战页面能通过挑战并保持会话；SPA 路由变化后的新 API 面可被发现；浏览器流量与 repeater 会话同源。
- **C4**：每个升级证据都绑定可重跑 PoC 与明确成功判据；PoC 失败原因可归因到 traceback/语法/依赖/超时。
- **C6**：Judge 对“响应差异”的判定基于结构化 diff，而不是模型摘要；对 canary 命中与普通自述的接受率可统计。
- **C7**：破坏性指数分级生效；写操作执行前展示副作用与回滚路径；回滚动作可一键执行并可审计。
- **C8**：看板展示通道状态、难度、共享 blocker 与 agent 位置；转向指令按语义执行；并行 worker 数随价值分数变化。
- **C9**：某失败模式在 N 个通道出现后自动推荐对应 skill；蒸馏草稿带证据引用可进入审核。
- **C10**：每次任务结束产出阶段漏斗与难度分布；系统级瓶颈可识别。
- **C11**：Kali 实机四靶主线跑通；全量回归在 Linux 环境全绿；真实授权目标按清单逐步放行。

## 5. 推进规则

1. 每个里程碑内按“设计确认 → 实现 → 单测 → 前端/契约 → Kali 验证 → 文档同步”的顺序推进。
2. 产品文档（白皮书/系统说明/用户手册）只描述最终成熟设计，不写补丁式过程记录。
3. Kali 上的任何环境/文件/服务变动，先给用户清单确认再操作。
4. 真实授权目标测试放在 C11 之后，不提前。
