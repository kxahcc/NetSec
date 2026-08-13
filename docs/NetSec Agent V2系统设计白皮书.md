# NetSec Agent V2 系统设计白皮书

## 1. 设计目标与原则

NetSec Agent V2 面向授权安全测试构建一个真正可用的智能 Agent 系统：不是工具脚本集合，而是"决策—执行—证据—推进"每一帧都由 Agent 架构支撑的端到端测试平台。

设计原则：

- 第一性：每个能力组件（工具、技能、知识、图谱、子 Agent）都必须真实参与执行，不是摆设；有真实调用证据与验收标准。
- 分层清晰：基础层（上下文/模型/工具/记忆）→ 编排层（图/契约/重试/证据/报告）→ 增强层（Skills/RAG/图谱/MCP/多 Agent），层间接口稳定。
- 证据驱动：一切结论必须有目标绑定的证据引用，观察、候选、验证、影响严格分级。
- Fail-closed：策略不可知、边界不确定时停止执行，绝不猜测放行。
- 可观测：模型调用、工具执行、Token/缓存、节点推进、报告生命周期全程遥测。

## 2. 总体架构

```mermaid
graph TB
    subgraph 增强层
        SK[Skills 索引与按需加载]
        KB[Knowledge/RAG 检索]
        KG[知识图谱实体/关系]
        MCP[外部 MCP 连接器]
        SA[多角色/子 Agent 协作]
    end
    subgraph 编排层
        LG[LangGraph 状态机]
        LO[工具循环 ReAct]
        CR[输出契约校验/纠正]
        AR[有限自动重试/风暴防护]
        EJ[Evidence Judge]
        RP[报告生命周期]
    end
    subgraph 基础层
        CA[上下文装配/工具目录]
        MP[模型 Provider/路由/缓存]
        PR[提示词与节点契约]
        TC[工具执行/沙箱/策略门]
        ME[记忆/压缩/观察]
        ER[错误分类/恢复]
    end
    CA --> MP --> PR --> TC
    TC --> LO --> LG
    LG --> CR --> AR
    LG --> EJ --> RP
    LG -.-> SK & KB & KG & SA
    TC -.-> MCP
```

### 分层职责

- 基础层：保证每一帧 LLM 调用输入正确、输出可解析、失败可分类。工具目录按节点生成稳定前缀（缓存友好）；模型 Provider 统一路由与用量规范化；工具执行统一经过策略门、沙箱与证据封装。
- 编排层：保证一个节点一个契约、一个失败一条修复路径。LangGraph 一次释放一个节点；worker 提交观察后图推进；契约缺失在 worker 内自动纠正（带明确纠错指令），daemon 兜底重试有防风暴上限。
- 增强层：保证用得上的能力真实可用。Skills 按需加载正文；RAG 检索带引用；知识图谱实体可扩展；MCP 连接器可探测可调用；子 Agent 在独立子任务上并行。

## 3. 一帧完整生命周期

```mermaid
sequenceDiagram
    participant W as Worker
    participant LG as LangGraph
    participant LLM as 模型
    participant T as 工具运行时
    participant E as 证据库
    participant R as 报告
    LG->>W: 释放节点任务（一次一个）
    W->>W: 上下文装配（工具目录稳定前缀 + 记忆 + 契约）
    W->>LLM: 调用模型（工具 schema 完整且唯一）
    LLM-->>W: 工具调用或最终响应
    W->>T: 执行工具（策略门/沙箱/证据封装）
    T-->>W: ToolResultEnvelope（观察、证据、资源提示）
    W->>E: 持久化证据与观察
    W->>LLM: 下一轮（前缀缓存命中）
    LLM-->>W: 结构化最终响应
    W->>W: 契约校验（缺失字段自动纠正重试，上限 3 次）
    W->>LG: 提交节点观察
    LG->>LG: 推进后继节点（连续 advance）
    LG->>EJ: Evidence Judge 评审（聚焦证据子集）
    LG->>R: 报告 Recovery 落库（mission 级草稿）
    R-->>W: 审核→提交→定稿
```

### 逐环节设计

| 环节 | 设计要点 | 成熟度 |
| --- | --- | --- |
| 上下文装配 | 工具目录按节点生成、稳定前缀、观测压缩；契约与 expected_outputs 注入 | 实测通过 |
| 模型调用 | Provider 统一路由、用量规范化（缓存字段）、错误分类（schema/transient/provider） | 实测通过 |
| 工具执行 | 策略门、沙箱、证据封装、输出脱敏、有界超时 | 实测通过 |
| 记忆/压缩 | 观察 envelope 压缩、conversation memory 分级、checkpoint 持久化 | 实测通过 |
| 契约校验 | 节点级 required 键、缺失自动纠正（带明确指令）、次数上限 | 实测通过 |
| 图推进 | 一次一个节点、连续 advance、失败可修复可恢复 | 实测通过 |
| 证据评审 | Judge 聚焦证据子集（不超过 12）、独立复核、等级不混淆 | 实测通过 |
| 报告 | live 摘要→草稿→审核→定稿，mission 级落库 | 实测通过 |

## 4. 基础层

### 4.1 上下文装配

- 每个节点任务从事件/状态派生执行 envelope：目标、Scope、交接包、攻击通道/工单、证据、工具目录、技能目录、记忆。
- 工具目录：内置 bootstrap + knowledge（固定 12 个）→ 产品协调工具（agent/skill/interaction/attack-chain，固定顺序）→ 节点 required 工具（公共 29 个工具固定顺序在前，阶段特有在后）→ MCP/其余。
- 稳定前缀设计：所有 Host 节点共享相同的前 29 个工具顺序，Provider 前缀缓存在节点切换时仍命中（实测缓存命中率 80%+）。
- 观察压缩：工具结果以 ToolResultEnvelope（summary 限长、key_facts/findings 限量、资源提示）进入上下文，减少每轮新增 Token。

### 4.2 模型 Provider 与路由

- 统一 OpenAI-compatible Provider；角色（supervisor/web/host）可独立配置模型、Base URL、密钥、上下文窗口、预算。
- 用量规范化：流式与非流式统一提取缓存字段（cached_prompt_tokens / uncached_prompt_tokens），统计、看板、成本计算一致。
- 错误分类：tool_schema_invalid（schema 重复/非法）、llm_provider_transient_error（超时/网络）、llm_provider_error（密钥/拒绝），分别走自动重试、人工修复或契约纠正。

### 4.3 提示词与输出契约

- 系统提示含政策块（工具选取、技能使用、浏览器会话、PoC 契约、CVE 情报、API 契约、治理、Agent 协调）。
- 节点契约：node_output_contract 定义 required 顶层键、accepted shapes、覆盖要求（如 L3 必须覆盖每个攻击通道）。
- 工具选取提示：简单请求对用 curl；盲注/枚举/JS 页面/已知 CVE/爆破分别引导 sqlmap/ffuf/browser/nuclei/hydra；不重复读已读 artifact；只引用当前 run 证据路径。

### 4.4 工具调用执行

- 统一经过：参数规范化 → 策略/模式门 → 沙箱 → 执行（超时、输出上限）→ 证据封装（Envelope：evidence refs、资源提示、脱敏）。
- 关键执行器：curl_http_probe（GET/POST/body/cookie jar）、kali_bash_exec（默认 run 沙箱 cwd）、nmap/sqlmap/nuclei/ffuf/metasploit 等注册表适配器。
- 失败反馈：明确错误类别（缺依赖/策略门/超时/跨 run 引用），提示替代工具或升级路径。

### 4.5 记忆与压缩

- 观察记忆：工具结果 envelope 压缩后进上下文，原始输出落 artifact（sha256 索引），重复读被抑制。
- 语义记忆：任务结束时生成 memory snapshot（结论、失败原因、修复路径），支持后续 claim 恢复。
- Checkpoint：LangGraph 持久化到 PostgreSQL，支持恢复/分支。

### 4.6 错误分类与恢复

- Worker 侧：模型调用异常分类（schema/provider/transient）、工具失败分类、契约失败分类。
- Daemon 侧：fail-closed 策略（策略不可知不执行）、自动重试一次兜底（防 successor 风暴）、租约过期回收。

## 5. 编排层

### 5.1 LangGraph 状态机

- Host 图：bootstrap → L1 → L2 → L3 → PoC → 高风险门 → Command → L4 → L5 → Evidence Judge → 报告 Recovery。
- 一次释放一个节点；worker 完成观察后图 advance（连续推进最多 3 次，避免 gate 节点后卡死）。
- 累积引用（evidence_refs 等）base 与 checkpoint 合并，不丢失新事实。

### 5.2 节点状态与推进

- 节点任务由 materializer 创建（可见、可重试、可 fork）；worker 认领 ready 节点执行。
- 同一时间一个 host run 一个执行（强制串行，避免节点竞争与事件重复）。

### 5.3 契约校验与自动纠正

- 最终响应校验 required 顶层键（源数组优先于派生 refs，如 hypotheses/work_orders）。
- 缺失时 worker 原地重试（status=ready，带 contract correction 明确指令），上限 3 次。
- L3/Proof 节点要求顶层证据绑定（l3_candidate_refs + evidence_ref_ids），observation_updates 嵌套也宽容解析。

### 5.4 自动重试与风暴防护

- Daemon 自动重试：deferred/failed 可修复任务创建一次 successor（同一源任务最多一个未终态后代），人工门（pause/mode change）绝不自动重试。
- 审计：重试链有 attempt 上限，事件可追溯。

### 5.5 Evidence Judge

- 评审聚焦证据子集（不超过 12 个候选/证明相关引用），避免对全部观察逐条 judgement 导致的输出溢出与无限重试。
- 独立复核：accepted 证据必须存在可验证的 EvidenceReference；等级（observation→l3_candidate→command_primitive→l4→l5）不混淆。

### 5.6 报告生命周期

- live 摘要（统一输出）→ 创建草稿 → 审核（in_review）→ 定稿（final）→ 已发布。
- 落库：Host run 报告 Recovery 时自动创建 mission 级草稿（与审核发布面板一致）。
- 数据一致性：报告引用目标绑定证据 artifact，不内嵌原始敏感输出。

## 6. 增强层

### 6.1 Skills

- 内置技能 + CyberStrike 索引（index.json）按需加载：搜索/建议/链返回元数据，选定后 skill_load 加载正文。
- 工作流强制：搜索后必须 load（系统提示 + 注册表 notes），避免搜到不加载。
- 经验蒸馏：证据验收后才允许草稿，人工审核发布。

### 6.2 Knowledge/RAG

- 文档摄取 → 分块 → 向量化（pgvector/嵌入服务）→ 检索（混合/重排）→ 引用带回。
- 检索策略：指纹后必须检索（must_retrieve），泛探测可选，证据充分禁止重复检索。

### 6.3 知识图谱

- 实体/关系抽取（technology/service/product/version/CVE/工具/证据要求），带 span 与置信度，候选审核门。
- 资产图与知识图谱实体关联，支持图谱扩展（knowledge_graph_expand）。

### 6.4 MCP

- 外部连接器：server 配置、探测、工具注册（external_mcp），调用经治理与证据封装。
- 示例：CVE 查询走外部 MCP（真实调用验证）。

### 6.5 多角色与子 Agent

- 角色：supervisor / web_asset_intelligence / host_pentest / evidence_judge / skill_distiller 等，独立模型与上下文。
- 子 Agent：agent_spawn/agent_wait/agent_finish 图工具，预置 profile（subdomain_recon、sql_injection_validator、xss_validator、evidence_reviewer 等），并行验证独立通道。
- 触发：多独立通道时鼓励并行 spawn；单通道串行正确。

## 7. 两阶段任务模型

### 7.1 Stage 1：资产攻击面识别

- 资产发现（被动 OSINT/证书/DNS）→ Scope 确认/审核 → Web 攻击面探测（URL/技术栈/WAF/入口/候选）。
- 产出：资产、候选发现（channel_type/url/param/method）、交接包。

### 7.2 Stage 2：Host 深测（双入口、分支汇合）

- 入口 A：直连 IP/服务 → L1 服务复检 → L2 假设 → L3 验证。
- 入口 B：URL 交接 → Web 通道梳理（L2 工单传入 L3）→ 存活/访问/注入验证。
- L2 工单对象持久化并合并进 attack_channels，L3 契约强制按通道覆盖（SQLi/XSS/上传/LFI/命令注入）。
- 汇合：PoC 策略 → 命令原语 → L4/L5 → Evidence Judge → 报告。

## 8. 工具体系与治理

- 工具注册表（YAML）：id、binary、phase、min_mode、风险级、schema、策略、重试。
- 工具目录按节点生成，稳定前缀 + 阶段特有。
- 风险模式：safe_mode / manual_review / open_mode；策略门、人工门、破坏性操作补偿/回滚。
- RoE：授权范围、拒绝规则、配额、边界策略全程强制。

## 9. 证据体系

- 证据引用（EvidenceReference）：target-bound、artifact 哈希、等级、来源。
- 观察 → L3 候选 → 命令原语 → L4 反馈控制 → L5 影响；独立 Judge 复核。
- Canary 双通道验证、PoC 契约（canary/status/regex）、OOB Interaction 回调。

## 10. 持久化、恢复与分支

- PostgreSQL（事件/资产/任务/证据/报告）+ pgvector（向量）+ Neo4j（图谱）+ 文件 artifact。
- LangGraph checkpoint 持久化，支持恢复、fork、分支。

## 11. Web 产品结构

- Agent Chat / Task Center / Assets / Host / Deep Test / Reports / Knowledge / Skills / Settings（详见用户使用手册）。
- 前端：React + Ant Design；图表：Cytoscape（图谱）；列表接口响应级缓存。

## 12. 性能与缓存设计

- LLM 前缀缓存：稳定工具目录前缀（29 个公共工具固定顺序）+ 压缩工具结果消息，命中率 80%+；目标 90%+。
- 列表接口：最近事件窗口（200-1000）+ 响应级缓存（10-15 秒），大数据量任务看板缓存后 1 秒内。
- 遥测：模型调用/Token/缓存/工具统计，Worker 维度聚合从持久化事件计算。

## 13. 安全边界

- 仅授权目标；RoE/风险模式/人工门强制。
- 密钥加密存储；证据脱敏；报告不内嵌敏感输出。
- Worker 池策略 fail-closed；工具沙箱；输出上限。

## 14. 工程验证与验收

- 单元/集成测试覆盖：工具注册表 schema 唯一性、契约重试、daemon fail-closed、缓存规范化、报告生命周期。
- 真实验收：授权靶场端到端（完整节点链路、证据评审、报告落库）；以成熟基准对比时间/成本/命中率。
- 每项能力组件（Skills/MCP/Knowledge/子 Agent）有真实调用证据作为验收。