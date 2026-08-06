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
7. **情报闭环**：指纹 → CVE 漏洞情报 → 验证，低垂果实不漏。
8. **编排一致性**：多角色/子 Agent 的并行状态、证据命名空间与结果汇总是
   一等设计，不是事后补丁。
9. **前端即操作面**：性能、状态同步、异步操作与深测看板是系统能力的一部
   分，与后端能力同步演进。

## 2. 能力清单与状态

| 编号 | 能力 | 对标 | 状态 | 依赖 |
|---|---|---|---|---|
| C0 | ChannelTestJournal + FADE | PentestGPT v2 TDA/记忆 | ✅ 已完成 | - |
| C5 | 双通道 Canary 验证 | XBOW canary | ✅ 已完成 | C0 |
| C1 | 只读工具并行执行 | XBOW/Strix 并行化 | ✅ 已完成 | - |
| C2 | 语义化流量 journal + Repeater/Intruder | Mulot / Strix | ✅ 已完成（后端 + Agent 工具 + 前端展示） | C1 |
| C3 | 挑战感知浏览器 harness | Mulot / Strix | ✅ 已完成（会话/挑战/SPA 快照/页面内 JS evaluate） | C2 |
| C4 | PoC 契约沙箱 | Strix | ✅ 已完成（后端 + Agent 工具） | C5 |
| C6 | Evidence Judge 独立复核 | Strix PoC 验证 / XBOW canary | ✅ 已完成（差分/复核/判定流程接入） | C5 |
| C7 | Action rollback + 破坏性指数 gating | XBOW | ✅ 已完成（后端 + Agent 门禁工具） | C0 |
| C8 | ChannelGraph 深测看板 + 结构化转向 + 价值调度 | Strix dashboard / XBOW | ✅ 已完成（后端投影 + 深测看板 SVG + 结构化转向） | C0, C1, C2 |
| C9 | 学习闭环（失败归因 → skill 蒸馏） | Strix 持续学习（理念） | ✅ 已完成（推荐 + 队列 + 蒸馏接线） | C0, C6 |
| C10 | Telemetry 阶段漏斗与难度分布 | XBOW telemetry | ✅ 已完成 | C8 |
| C11 | 靶场回归与 Kali 实机验证 | PentestEval / Strix | 🔲 待实现 | C1–C10 |
| C12 | Skills/MCP/Knowledge 使用度遥测与强制触发 | 自研（补机制空转） | ✅ 已完成（遥测 + 未用诊断 + 上下文内 skill 推荐） | C0, C9 |
| C13 | 子 Agent 并行状态一致性 | Codex/Claude 子代理模式 | ✅ 已完成（一致性检查 + 报告） | C1 |
| C14 | 指纹 → CVE 漏洞情报闭环 | CyberSecEval / CVE MCP | ✅ 已完成（本地精选表 + 缓存 + Agent 工具；MCP 适配器可后续挂接） | C2, C5 |
| C15 | 阶段质量门（Stage Gate） | PentestEval 阶段化 | ✅ 已完成 | C0, C6 |
| C16 | 跨主机攻击链编排（Pivot/横向） | XBOW 长链 / 既有 `attack_chains` | ✅ 已完成（显式对象+图投影+回滚） | C6, C13 |
| C17 | 授权边界与 RoE 管理 | XBOW gating | ✅ 已完成 | C7 |
| C18 | 工具矩阵扩充与自建工具面 | pentestMCP / Strix / Postman MCP / Mulot | ✅ 已完成（Kali 部署验证 + 自建工具面 + 13 个 command-template 适配器） | M4 Kali 安装联动 |
| F1 | Web 性能与渲染（虚拟化/懒加载/分块） | Strix dashboard | ✅ 已完成（路由懒加载 + 资产/看板分页） | - |
| F2 | 状态同步一致性（事件驱动实时更新） | Strix dashboard | ✅ 已完成（事件游标轮询 + 聚焦刷新） | C0 |
| F3 | 操作异步化（后台任务 + 进度，不占前端） | - | ✅ 已完成（动作 loading + 索引运行进度面板） | - |
| F4 | 批量操作与设置页工具状态真实性 | - | ✅ 已完成（预检 PATH 修正） | - |
| F5 | 通道状态与 Canary 展示 | - | ✅ 已完成（深测看板面板） | C0, C5 |
| F6 | 深测看板（C8 前端部分） | Strix dashboard steering | ✅ 已完成（SVG 图 + Repeater/Intruder 操作台 + 转向） | C8 |

当前验证状态：后端全量单元 1119 通过 / 26 既有环境性失败（host 门禁、control-plane 顺序依赖、MCP 配置漂移，待 Kali/Linux 复跑定性）；新增全能力 API 冒烟测试通过；前端 typecheck/构建/i18n 校验通过；Kali 工具（ZAP 2.17.0、tlsx/cdncheck/arjun/wfuzz/jwt_tool/phpggc/ysoserial/impacket/ssh-audit/dnsx/SecLists/Playwright）已部署验证。

## 3. 里程碑

### M0：外部状态与验证锚点（已完成）

- C0 ChannelTestJournal + FADE：通道 attempt/verdict/evidence/next_action/failure_modes/correlation_group；难度信号（horizon、evidence confidence、context load、historical success）与 tractability；跨通道 shared blockers；价值评分排优先级；tool-loop 幂等投影；Worker prompt 注入摘要。
- C5 双通道 Canary 验证：canary 生成/嵌入追踪/双通道确认（≥2 独立通道或 OOB 单通道）；文本扫描；过期与撤销；审计事件。

验收记录：`tests/unit/test_channel_journal.py`、`tests/unit/test_canary_validation.py` 全绿。

### M1：工具面（对标 Mulot / Strix）

- C1 只读工具并行执行：同轮独立只读工具调用以 2–3 线程并行，保持结果顺序与事件顺序；EvidenceStore/SessionStore 写入加锁。
- C2 语义化流量 journal + Repeater/Intruder：自持轻量拦截/抓包 → 流量落库；请求编辑/重放；注入点模糊测试内置差分判据（状态码/长度/正则/时间窗/布尔差分）；与 C0 联动自动归因。后端核心（ExchangeIntelligence、模板/重放、Intruder 差分引擎、scope 守卫、端点）已完成；待接线 Agent 工具（http_replay/http_intruder）与通道归因联动。
- C3 挑战感知浏览器 harness：CDP 抓包免 MITM；持续会话与 cookie 持久化；瑞数/Cloudflare/Akamai 挑战识别与重放；SPA 路由/DOM/API 调用图；页面内 JS 工具箱。已完成：browser_verify/challenge_solve 支持加载/保存 cookie jar 与 evaluate 页面内 JS；Agent 可创建/观察/标记/复用浏览器会话；SPA 快照（routes/api_calls/dom_features/js_evaluations）可记录并进 spa-js-surface-mapping 流程。
- C4 PoC 契约沙箱：PoC 必须声明输入 + 成功判据（canary 回显/OOB/状态码/正则/长度）；脚本版本化可重跑；失败原因自动归因；后台任务资源回收。已完成：契约注册/列表/验证端点、canary 有效性校验、Agent 工具（poc_contract_create/verify/list）与执行策略；与 Evidence Judge 的自动复核在 M2 接线。

### M2：验证面（对标 XBOW）

- C6 Evidence Judge 独立复核：响应状态/长度/字段的结构化 diff + artifact 独立复核；拒绝“模型自述式”证据；canary 双通道确认结果直接作为判据输入。已完成并接入 tool-loop 判定流程：accepted 判定必须通过 artifact 独立复核（sha256 + 可读性）与 canary confirmed 校验，可选 baseline/candidate artifact 差分；失败自动降级为 needs_evidence 并记录原因。
- C7 Action rollback + 破坏性指数：动作按影响打分（0 读/1 扫/2 探/3 写/4 持久化，参数内嵌 rm/DROP/关机等自动升级）；写操作登记补偿动作；高风险动作 requires_gate + 回滚审计。后端 + Agent 门禁工具（action_classify/register/mark_executed/rollback、roe_check）已完成；策略要求高风险动作先 RoE 检查再注册执行，补偿走回滚审计。UI 展示归 F5/F6。
- C14 指纹 → CVE 漏洞情报闭环：技术栈/版本指纹自动查 CVE 情报（内置精选表 + 缓存，cve MCP/知识库适配器可挂接），已知漏洞候选进入通道验证队列。Agent 工具 `cve_lookup` 已接线，策略要求指纹识别后先查 CVE 再泛化模糊测试。
- C15 阶段质量门：每个 Stage（资产 → 通道 → 验证 → PoC → 报告）在进入下一阶段前必须满足证据标准（PentestEval 式模块化评测），不满足则停留在本阶段修复。已完成 12 个阶段的证据/覆盖率判据（覆盖比例、work order 覆盖、存在/访问/L3/PoC/L4/L5 证据、报告就绪）、历史存储与求值端点。
- C17 授权边界与 RoE 管理：每个真实目标绑定授权范围、测试账号、canary 使用许可与破坏性等级上限；越界动作在平台层拒绝。已完成 RoE 注册/更新/过期/动作校验端点：scope roots + denied patterns、允许方法、破坏性上限、认证/canary/OOB 许可；无 RoE 时保守默认（仅读/扫）。

### M3：编排面（差异化拉开处）

- C8 ChannelGraph 深测看板：通道状态 + 多 Agent 图合一；结构化转向指令（换工具/暂停/升级 PoC/调整并行）；按 value_score 动态分配并行 worker。
- C9 学习闭环：dominant failure mode → skill 推荐/队列 → 蒸馏草稿 → 审核入库。已完成：跨通道失败归因聚合、带证据引用的 skill 推荐、queue/ignore、`learning/{rec_id}:distill` 复用成熟蒸馏管线生成草稿并进入审核。
- C10 Telemetry 阶段漏斗：资产 → 通道 → 验证 → PoC → 报告的转化率/耗时/成本；FADE 难度分布曲线。
- C12 Skills/MCP/Knowledge 使用度遥测与强制触发：统计每次会话实际用到的 skill/MCP/knowledge 工具（按来源聚合）；对照注册表输出未用组件；Channel Journal 摘要内自动附带 dominant failure mode 对应的 recommended_skills，让模型直接看到可用 skill（在上下文内触发）。
- C13 子 Agent 并行状态一致性：子 Agent 证据命名空间隔离、并发写安全、结果汇总契约、消息收件箱与毒丸自愈；并行运行前可验证。
- C16 跨主机攻击链编排：横向/pivot 路径从“证据继承”升级为显式攻击链对象（源主机 → 凭据/会话 → 目标主机 → 利用 → 纵深），支持分支与回滚。

### 前端专项（与 M1–M3 并行）

- F1 Web 性能与渲染：大列表虚拟化、路由级懒加载、图表分块；切换页面与刷新不再长时间阻塞。
- F2 状态同步一致性：任务中心/会话/资产页以事件驱动更新，消除“任务已暂停 vs 对话等待确认”这类不一致。
- F3 操作异步化：知识库重建/删除、批量操作等一律后台执行 + 进度展示，前端不占用长连接。
- F4 批量操作与设置页工具状态真实性：资产批量选择后统一动作；readiness 探测修正 fscan/rustscan 等“已装却显示缺依赖”的误报。
- F5 通道状态与 Canary 展示：Channel Journal 与 Canary 生命周期可视化（列表/详情/证据链接）。
- F6 深测看板：C8 的交互呈现——通道图、Agent 位置、结构化转向按钮、难度与共享 blocker 面板。

### M4：回归与实机验证

- C11 靶场回归：`deploy/lab` 四靶（Juice Shop / DVWA / WebGoat+WebWolf / Samba CVE）主线回归；Kali 同步重启后按清单验证；再进入真实授权目标。

### M5：工具矩阵扩充（Kali 安装联动）

- C18 工具矩阵扩充与自建工具面，对标近一年成熟 agent（pentestMCP 20+ 工具、Strix 工具链、Postman MCP、Mulot）：
  - **ZAP 集成**：`zaproxy` 守护进程 + API 适配器（被动/主动扫描、spider、AJAX spider、上下文与认证管理、会话复用）；
  - **API 契约测试**：OpenAPI/Swagger/Postman 导入 → 端点矩阵 → 每端点安全测试（认证、IDOR、注入、mass assignment、参数污染）；
  - **自建测试工具面**：动态 payload 生成引擎、时序盲注提取器、布尔差分 harness（已含于 Intruder）、JWT/反序列化构造助手、浏览器页面内 JS 工具箱、OOB 交互（已有）；
  - **代理面**：可选 mitmproxy/Caido 与 ZAP 并列，作为语义化流量 journal 的抓包源；
  - **词库面**：SecLists 接入（目录/参数/子域/弱口令/特殊 payload），供 Intruder 与目录发现工具按需读取；
  - **Kali 安装清单**（进入本里程碑后先列清单确认再安装）：zaproxy、mitmproxy、seclists、wfuzz/arjun、jwt_tool、ysoserial、phpggc、responder 等；
  - 验收：以上工具全部进 Tool Runtime 目录并可由 Agent 按需调用；ZAP/契约测试与 ChannelTestJournal 归因联动。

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
- **C12**：每次会话统计 skill/MCP/knowledge 实际调用；存在“机制在但没用”的组件时能给出可执行原因并自动触发。
- **C13**：3 个以上子 Agent 并行时，证据无串写、结果无丢失、无死锁；毒丸任务可自愈。
- **C14**：指纹识别后自动查询 CVE 情报并生成候选通道；已有 CVE 的版本组件不再漏报。
- **C15**：每个阶段有明确通过判据；不满足时任务停留在本阶段而不是带病推进。
- **C16**：跨主机攻击链有显式对象与可视化；横向步骤可回滚、可审计。
- **C17**：未授权目标/未许可的破坏性动作在平台层被拒绝并记录。
- **F1**：千级资产列表滚动流畅；页面切换 2 秒内可交互。
- **F2**：同一事件流驱动各页面状态，无已知不一致场景。
- **F3**：长操作均为后台任务并展示进度；前端不占长连接。
- **F4**：批量动作对所有选中项生效；工具状态与 Kali 实际安装一致。
- **F5**：通道状态与 canary 生命周期可查、证据可跳转。
- **F6**：看板支持结构化转向并实时反映执行位置与通道价值。

## 5. 推进规则

1. 每个里程碑内按“设计确认 → 实现 → 单测 → 前端/契约 → Kali 验证 → 文档同步”的顺序推进。
2. 产品文档（白皮书/系统说明/用户手册）只描述最终成熟设计，不写补丁式过程记录。
3. Kali 上的任何环境/文件/服务变动，先给用户清单确认再操作。
4. 真实授权目标测试放在 C11 之后，不提前。

## 6. 文档图规划（后续白皮书/系统说明/用户手册统一使用）

正式文档修订时使用 Mermaid 图，保持与实现一致：

### 6.1 系统架构图

```mermaid
flowchart LR
    subgraph Operator
        Web[Web 控制台<br/>资产 - 任务 - 深测看板 - 设置]
    end
    subgraph ControlPlane[控制面]
        API[FastAPI 端点]
        Store[(事件 - SQL 存储)]
        Journal[ChannelTestJournal<br/> -  FADE]
        Canary[双通道 Canary]
        Traffic[语义化流量<br/>Repeater - Intruder]
        Browser[浏览器会话<br/>挑战感知]
        POC[PoC 契约]
        Judge[Evidence Judge<br/>独立复核]
        Actions[动作治理<br/>破坏性指数 - 回滚]
        CVE[CVE 情报闭环]
    end
    subgraph Workers[Agent 运行时]
        LLM[LLM Worker]
        Tools[Tool Runtime<br/>原生工具  -  MCP]
        Skills[Skills]
        Knowledge[Knowledge - RAG]
        Sub[子 Agent]
    end
    Web --> API
    API --> Store
    API --> Journal
    API --> Canary
    API --> Traffic
    API --> Browser
    API --> POC
    API --> Judge
    API --> Actions
    API --> CVE
    Workers --> API
    LLM --> Tools
    LLM --> Skills
    LLM --> Knowledge
    LLM --> Sub
    Tools --> Traffic
    Tools --> Browser
    Tools --> POC
    Tools --> CVE
    Traffic --> Journal
    Browser --> Journal
    POC --> Judge
    Canary --> Judge
    CVE --> Journal
    Judge --> Store
    Actions --> Store
```

### 6.2 Stage 2 状态图（含循环）

```mermaid
stateDiagram-v2
    [*] --> host_context_bootstrap
    host_context_bootstrap --> web_attack_channel_review: 有 Web 通道
    host_context_bootstrap --> l1_service_recheck: 纯 IP/服务
    web_attack_channel_review --> web_existence_validation: 通道已绑定 work order
    web_attack_channel_review --> l1_service_recheck: 无 Web 通道
    web_existence_validation --> web_access_validation: 存在性证据通过
    web_existence_validation --> host_evidence_judge: 通道不可达/否定
    web_access_validation --> poc_strategy_selection: 访问/注入证据通过
    web_access_validation --> host_evidence_judge: 证据不足
    l1_service_recheck --> l2_hypothesis_generation
    l2_hypothesis_generation --> l3_safe_validation: 有假设
    l2_hypothesis_generation --> host_report_recovery: 无假设
    l3_safe_validation --> poc_strategy_selection: 候选成立
    l3_safe_validation --> host_evidence_judge: 证据不足
    poc_strategy_selection --> host_high_risk_gate
    host_high_risk_gate --> command_primitive_verification: 批准
    host_high_risk_gate --> host_report_recovery: 拒绝/停止
    command_primitive_verification --> l4_control_validation: 原语验证
    command_primitive_verification --> host_evidence_judge
    l4_control_validation --> l5_impact_validation: 控制验证
    l4_control_validation --> host_evidence_judge
    l5_impact_validation --> host_evidence_judge
    host_evidence_judge --> web_attack_channel_review: 需补通道
    host_evidence_judge --> web_existence_validation: 重验存在性
    host_evidence_judge --> web_access_validation: 重验访问
    host_evidence_judge --> l1_service_recheck: 重扫服务
    host_evidence_judge --> l2_hypothesis_generation: 新假设
    host_evidence_judge --> l3_safe_validation: 重验候选
    host_evidence_judge --> poc_strategy_selection: 重选 PoC
    host_evidence_judge --> command_primitive_verification
    host_evidence_judge --> l4_control_validation
    host_evidence_judge --> l5_impact_validation
    host_evidence_judge --> host_repair_reflection: 需要修复
    host_evidence_judge --> host_checkpoint_resume: 恢复/分支
    host_evidence_judge --> host_report_recovery: 完成
    host_repair_reflection --> l1_service_recheck
    host_repair_reflection --> l2_hypothesis_generation
    host_repair_reflection --> l3_safe_validation
    host_repair_reflection --> web_attack_channel_review
    host_repair_reflection --> web_existence_validation
    host_repair_reflection --> web_access_validation
    host_repair_reflection --> poc_strategy_selection
    host_repair_reflection --> host_checkpoint_resume
    host_repair_reflection --> host_report_recovery
    host_checkpoint_resume --> host_context_bootstrap: 恢复执行
    host_checkpoint_resume --> host_report_recovery: 停止
    host_report_recovery --> [*]
```

### 6.3 通道级测试状态与验证闭环

```mermaid
flowchart LR
    Probe[Replay - Intruder - 浏览器] --> Exchange[语义化流量]
    Exchange --> Journal[ChannelTestJournal]
    Journal --> FADE[FADE 难度 - 归因]
    FADE --> Planner[Planner 决策]
    Planner --> Probe
    Journal --> PoC[PoC 契约]
    PoC --> Judge[Evidence Judge]
    Canary[Canary 双通道] --> Judge
    Diff[结构化差分 - artifact 复核] --> Judge
    Judge --> Verdict{已确认}
    Verdict -- 否 --> Journal
    Verdict -- 是 --> Report[证据升级 - 报告]
```
