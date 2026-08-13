# NetSec Agent V2 系统说明

## 1. 系统定位

NetSec Agent V2 是一个面向授权安全测试的智能 Agent 平台。它以 LLM 为核心决策者，通过 LangGraph 状态机编排、工具运行时执行、证据体系约束，完成从资产发现、Web 攻击面识别到 Host 深测、漏洞验证与报告生成的端到端流程。

系统不是"把工具串起来的脚本"，而是每一帧决策都经过模型推理、工具执行、证据校验、图状态推进的成熟 Agent 工作流。

## 2. 分层架构

```mermaid
graph TB
    subgraph 增强层
        SK[Skills 按需加载]
        KB[Knowledge/RAG]
        KG[知识图谱]
        MCP[MCP 连接器]
        SA[多角色/子 Agent]
    end
    subgraph 编排层
        LG[LangGraph 状态机]
        LO[工具循环 ReAct]
        CR[契约纠正与重试]
        EG[Evidence Judge]
        RT[报告生命周期]
    end
    subgraph 基础层
        CA[上下文装配]
        MP[模型 Provider]
        PR[提示词组装]
        TC[工具调用执行]
        ME[记忆/压缩]
        ER[错误处理]
    end
    CA --> MP --> PR --> TC
    TC --> LO --> LG --> EG --> RT
    LG -.触发.-> SK
    LG -.检索.-> KB
    LG -.扩展.-> KG
    TC -.连接.-> MCP
    LG -.派生.-> SA
```

- 基础层：上下文装配（工具目录、契约、记忆）、模型 Provider 解析、提示词组装、工具调用执行（前/中/后）、记忆与压缩、错误分类与恢复。
- 编排层：LangGraph 节点状态机、工具循环、结构化输出契约校验与自动纠正、有限自动重试、Evidence Judge 独立评审、报告生命周期。
- 增强层：Skills 按需加载、Knowledge/RAG 检索、知识图谱实体扩展、MCP 外部连接器、多角色与子 Agent 协作。

## 3. 一帧完整生命周期

```mermaid
sequenceDiagram
    participant W as Worker
    participant LG as LangGraph
    participant LLM as 模型
    participant T as 工具运行时
    participant E as 证据库
    participant R as 报告
    LG->>W: 释放节点任务
    W->>LLM: 装配上下文 + 工具目录（稳定前缀）
    LLM-->>W: 工具调用或最终响应
    W->>T: 执行工具（策略门/沙箱）
    T-->>W: ToolResultEnvelope（证据、资源提示）
    W->>E: 持久化证据与观察
    W->>LLM: 下一轮（前缀命中缓存）
    LLM-->>W: 结构化最终响应
    W->>W: 契约校验（缺字段自动纠正重试）
    W->>LG: 提交节点观察
    LG->>E: Evidence Judge 评审（聚焦证据子集）
    LG->>R: 报告 Recovery 落库（mission 级草稿）
    R-->>W: 审核 -> 提交 -> 定稿
```

关键设计：每轮模型调用携带稳定的工具目录前缀，使 Provider 前缀缓存命中率维持在 80%+；工具结果以压缩的观察 envelope 进入上下文；节点契约在 worker 内自动纠正，不产生无限重试链。

## 4. 两阶段任务模型

```mermaid
flowchart LR
    A[创建任务/授权目标] --> B[Stage1 资产发现]
    B --> C[Scope 确认/审核]
    C --> D[Web 攻击面探测]
    D --> E{候选发现}
    E -- 有候选 --> F[Host 交接]
    E -- 仅 URL --> G[直接 URL 交接]
    C -- 直连 IP/服务 --> H[Host 交接]
    F --> I[Stage2 Web 分支]
    G --> I
    H --> J[Stage2 Host 分支]
    I --> K[通道梳理/存活/访问注入验证]
    J --> L[服务复检/假设/安全验证]
    K --> M[PoC 策略/命令原语/L4-L5]
    L --> M
    M --> N[Evidence Judge/报告]
```

- Stage 1：资产发现、Scope 审核、Web 攻击面，产出 Stage 2 交接包。
- Stage 2 双分支：URL 走 Web 漏洞挖掘，IP/服务走端口服务验证；在 PoC 策略与证据评审处汇合。
- 每阶段产出：资产、候选、工单、L3 候选、命令原语、影响证明、证据评审、报告。

## 5. 产品形态（Web 控制台）

| 页面 | 作用 |
| --- | --- |
| Agent Chat | 会话：发起授权目标、查看实时 Agent 执行、发送补充指令 |
| Task Center | 任务状态、运行统计、Worker 维度工具/Token/缓存 |
| Assets & Web Surface | 资产图（可拖动/缩放）、Web 攻击面、候选发现 |
| Host Pentest | Host run 状态、L1-L5 节点推进、恢复/分支 |
| Deep Test Dashboard | 通道看板、Canary、流量工具、关系图、运行分析 |
| Reports & Evidence | 实时摘要（统一输出）、草稿创建、审核发布、证据/审计 |
| Knowledge / Skills | 知识库检索、技能目录与加载状态 |
| Settings | 模型、工具、MCP、运行时配置 |

## 6. 风险模式与安全边界

- 风险模式：safe_mode / manual_review / open_mode，控制工具执行门槛与人工门。
- RoE：授权目标、拒绝规则、配额、边界策略，全程强制。
- 人工门：高风险动作、模式切换请求、Host 启动、报告定稿均需人工确认。
- 工具策略不可知时 fail-closed：daemon 无法读取 worker 池策略时绝不执行任务。

## 7. 文档导航

- 设计细节：见系统设计白皮书
- Web 操作：见用户使用手册
- 部署：见 Kali 部署与人工验证指南