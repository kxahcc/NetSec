# NetSec Agent V2

面向授权安全测试的 Web Agent 平台：用一句话描述目标和测试意图，系统自主完成资产发现、Web 攻击面分析、主机漏洞验证、证据判定、报告与经验沉淀，全程可规划、可执行、可恢复、可追溯。

大模型负责规划与路径决策，LangGraph 负责持久状态与人工中断，Scope、Rules of Engagement、Evidence Judge 与动作治理负责确定性安全边界。仅用于自有资产、明确授权目标、靶场和安全研发环境。

## 核心能力

| 能力 | 说明 |
| --- | --- |
| 自然语言入口 | Plan-then-Execute，中途可追加指令、新目标需确认卡 |
| 两阶段测试模型 | Stage 1 资产攻击面识别 → Stage 2 深测（Web 通道 + Host proof-loop） |
| 通道级状态 | ChannelTestJournal + FADE：尝试/归因/证据/难度，恢复不靠模型记忆 |
| 验证独立于模型 | 双通道 Canary、Evidence Judge 结构化复核、PoC 契约 |
| Web 测试工具面 | Repeater/Intruder、挑战感知浏览器、SPA 快照、OOB 回调 |
| 情报与治理 | 指纹→CVE 闭环、RoE、破坏性指数、阶段质量门 |
| 多 Agent 协作 | 子 Agent 继承授权范围、消息中断、并行执行、一致性检查 |
| 知识沉淀 | Knowledge 混合检索、Skills 按需加载、学习闭环蒸馏 |
| 可观测 | 全程时间线、运行统计、深测看板（ChannelGraph） |
| 长任务可靠 | Pause/Continue/Checkpoint/Fork/跨重启恢复 |

## 工作方式

```text
输入授权目标
  -> 规划与 Scope 确认
  -> Stage 1 资产攻击面识别（发现 -> Web/API 评估 -> 摘要与攻击路径）
  -> 选择目标并交接（Web 通道 / 直接 IP 服务）
  -> Stage 2 深测（通道验证 -> PoC -> 主机 proof-loop -> 跨主机攻击链）
  -> 报告与经验沉淀
```

每个关键节点都由大模型决策、确定性策略约束、人工门禁复核，并持续写入持久状态，因此既具备 Agent 的自主性，又保留安全测试要求的可控性与可审计性。

## 架构概览

```mermaid
flowchart LR
    Web["Web 控制台<br/>会话/资产/Host/报告/设置/深测看板"]
    API[FastAPI 控制面]
    Graph["LangGraph 状态机<br/>Stage1 + Stage2 子图"]
    Worker["Agent Worker<br/>LiteLLM 模型路由 + Tool Runtime + MCP"]
    State["通道状态/Canary/流量/Browser/PoC/治理/遥测"]
    DB[("PostgreSQL / SQLite")]
    KB["知识栈<br/>pgvector + OpenSearch + Neo4j + TEI"]
    Web --> API
    API --> Graph
    Graph --> Worker
    Worker --> API
    API --> State
    API --> DB
    API --> KB
```

## 快速开始

```bash
# 1. 在 Kali 上安装依赖、Kali 工具与知识数据栈（详见部署指南）
# 2. 安装 Python/前端依赖并构建
python -m pip install -e .
npm --prefix apps/web ci && npm --prefix apps/web run build
# 3. 启动控制面（含 Web 与嵌入式 Worker）
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

打开 `http://127.0.0.1:8000/app/`，按首次配置顺序设置模型、风险模式、RoE、Knowledge 与 MCP。

## 文档

- [系统设计白皮书](docs/NetSec%20Agent%20V2系统设计白皮书.md)：设计目标、架构与实现原理（含架构图、Stage 2 状态图、RAG/Skills 技术路线、工具总表）
- [系统说明](docs/NetSec%20Agent%20V2系统说明.md)：产品定位、核心概念与系统组成
- [用户使用手册](docs/NetSec%20Agent%20V2用户使用手册.md)：Web 界面操作与任务流程
- [Kali 部署与人工验证指南](docs/Kali部署与人工验证指南.md)：环境部署、升级、运行维护与验收
- [能力增强路线图](docs/NetSec%20Agent%20V2能力增强路线图.md)：内部开发计划，随增强完成归档

## 界面预览

> 待补充：控制台总览、资产与 Web 攻击面、深测看板（ChannelGraph）、设置中心等截图。

## 安全声明

本系统是安全测试工具，使用前必须确认目标已获得明确授权。系统内置 Scope、风险模式、Rules of Engagement、破坏性分级与人工门禁，但工具的最终使用者仍应对其行为负全部责任。不得在未经授权的目标上使用本系统，也不得把 Knowledge 检索结果当作漏洞成立的现场证据。
