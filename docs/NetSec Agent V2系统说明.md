# NetSec Agent V2 系统说明

## 1. 系统定位

NetSec Agent V2 是一个面向授权安全测试的 Web Agent 平台。它把资产发现、Web 攻击面分析、主机验证、证据判定、报告和经验沉淀放在同一个任务体系内，由大模型负责路径决策，LangGraph 负责状态推进，工具运行时负责实际执行，Web 控制台负责配置、交互和审计。

系统的主要入口是 Web UI。CLI 和部署脚本只用于环境安装、维护、回放和故障诊断。

适用场景包括：

- 自有域名、CIDR、ASN 和 Web/API 资产的授权攻击面测试。
- 明确 IP、端口或服务的主机阶段验证。
- 靶场、实验网络和安全研发环境中的漏洞复现。
- 安全知识、测试方法和成功路径的长期积累。
- 需要人工审核、证据追溯和任务恢复的长时 Agent 工作流。

系统不用于无授权目标，也不把模型输出、公开漏洞资料或工具 banner 直接当作漏洞成立证明。

## 2. 产品形态

V2 的用户界面由八个主要工作区组成：

| 工作区 | 用途 |
| --- | --- |
| Agent | 创建会话和任务，查看模型消息、工具调用、观察结果、人工确认和当前状态 |
| 任务中心 | 管理全部用户任务，执行暂停、继续、Fork 和任务切换 |
| 资产 | 审核候选资产、查看关系与 Web 攻击面、准备 Host Handoff |
| Host | 查看主机阶段 L1-L5、Evidence Judge、Checkpoint 和恢复状态 |
| 报告 | 阅读实时摘要、草稿、审核中和最终报告 |
| Knowledge | 维护文档、URL、检索索引、引用和知识图谱 |
| Skills | 管理技能插件和测试经验，向新任务加载 Skill |
| 设置 | 配置模型、风险模式、数据后端、Embedding、MCP 和工具环境 |

左侧会话列表管理 Conversation，任务中心管理 Mission。两者不是同一个对象：一个任务可以有主会话和多个 Fork 会话，一个 Engagement 可以包含多个 Stage 1 或 Host 任务。

## 3. 核心工作流

```text
授权目标
  -> Agent 理解需求并提出计划
  -> 用户确认 Scope、风险模式和任务配置
  -> Stage 1 资产发现与 Web Surface
  -> 用户审核资产和服务
  -> 选择目标并创建 Host Handoff
  -> Host Agent 执行 L1-L5 验证
  -> Evidence Judge 判定证据等级
  -> 报告草稿、审核和最终版
  -> 成功路径沉淀为 Experience Skill
```

明确 IP、IP:port 或服务可以直接创建 Host 任务，不强制先经过域名资产发现。系统仍会建立 ScopePolicySnapshot，限制工具只能作用于用户批准的目标。

## 4. 两阶段任务模型

### 4.1 Stage 1：资产与 Web 攻击面

Stage 1 处理域名、URL、CIDR、ASN 和 Web/API 入口，主要包括：

- 规范化用户输入并建立授权边界。
- 被动子域、DNS、ASN、证书和公开信息发现。
- CDN、WAF、共享基础设施和第三方 SaaS 边界判断。
- Web 服务、技术栈、路径、API、管理入口和登录面的识别。
- 低风险验证和候选漏洞整理。
- 资产关系图、来源和置信度记录。

发现的资产默认是 candidate。只有用户批准后，系统才允许主动探测或创建 Host Handoff。

### 4.2 Stage 2：Host 验证

Host 阶段围绕一个批准目标运行独立 proof-loop：

| 阶段 | 含义 |
| --- | --- |
| L1 | 复核端口、服务、协议和可达性 |
| L2 | 建立漏洞假设和验证顺序 |
| L3 | 完成低影响、安全验证 |
| PoC Strategy | 选择验证工具、模块、脚本或自定义探针 |
| Command Primitive | 证明目标侧命令、会话、回读或回调能力 |
| L4 | 验证稳定控制能力和目标侧反馈 |
| L5 | 在授权范围内验证有界影响 |

每个层级都需要相应 Evidence。模型可以决定工具和验证路径，但不能绕过 Scope、风险模式、Human Gate 和 Evidence Judge。

## 5. Agent 角色

| 角色 | 主要职责 |
| --- | --- |
| Supervisor | 理解用户目标、编排任务、选择阶段和处理跨阶段决策 |
| Web Asset Intelligence | 资产发现、边界判断和 Web Surface 分析 |
| Host Pentest | 主机服务验证、漏洞假设和 L1-L5 proof-loop |
| Knowledge | Query Rewrite、知识检索和图谱候选提取 |
| Evidence Judge | 判断 attempted、candidate、validated、Command Primitive、L4 和 L5 |
| Skill Distiller | 从成功任务提取可复用测试经验 |
| Skill Reviewer | 辅助检查 Skill 的证据、脱敏、适用条件和发布质量 |

所有角色可以继承默认模型，也可以在 Web 中配置独立 provider、模型和高级参数。模型调用统一经过 LiteLLM 路由。

## 6. 系统对象

| 对象 | 说明 |
| --- | --- |
| Engagement | 一个授权项目，保存 Scope、资产、配额、任务和结果集合 |
| Mission | 用户级任务，类型为 Stage 1 或 Host |
| Conversation | 用户与 Agent 的交互分支，分为主会话和 Fork |
| Graph Run | LangGraph 的一次持久执行 |
| Runtime Task | Graph 释放给 Agent Worker 的单个工作节点 |
| Host Run | 某个 Host Mission 的底层执行记录 |
| Action Request | 等待用户批准或拒绝的操作 |
| Evidence Reference | 指向原始观测、工具产物和判定依据的引用 |
| Report Revision | 报告实时摘要或某个持久版本 |

用户通常只需要理解 Engagement、Mission、Conversation、资产、Gate、报告和 Skill。Graph Run、Runtime Task 和底层事件放在时间线或高级详情中。

## 7. 风险模式

系统只保留三种产品模式：

| 模式 | 行为 |
| --- | --- |
| `safe_mode` | 只执行低风险、低影响操作；高风险动作不执行 |
| `manual_review` | 模型可以提出全部能力，高风险动作必须由用户审核 |
| `open_mode` | Scope 内允许模型自行决定全部行为，保留审计和证据判定 |

模式不会删除模型可见的工具能力。工具是否执行由目标范围、动态风险、当前模式和一次性 Gate 共同决定。

## 8. 工具体系

系统把工具分为四层：

1. Agent 内置工具：Knowledge、Skill、在线访问、资源读取和工具发现。
2. 原生适配器：`configs/tool-registry.yaml` 中的结构化 Tool contract。
3. Kali 二进制：nmap、nuclei、rustscan、fscan、Metasploit 等实际程序。
4. 外部 MCP：独立服务发现的工具，审核 schema 后向指定 Agent 暴露。

当前 Tool Registry 包含 65 个工具契约，覆盖资产发现、Web 枚举、主机枚举、漏洞验证、本地脚本、目标命令、Windows 协议、Metasploit、Knowledge 和 Skills。

工具结果统一进入 ToolResultEnvelope。长输出保存为 artifact，模型上下文只保留摘要、关键事实、Evidence 引用和可按需读取的资源 URI。

## 9. Knowledge 与知识图谱

推荐的 Kali 数据栈为：

| 组件 | 职责 |
| --- | --- |
| PostgreSQL | 文档、版本、chunk、任务、引用和生命周期的权威数据 |
| pgvector | `bge-m3` 1024 维向量和 ANN 检索 |
| OpenSearch | BM25 文本检索，不重复存储向量 |
| Neo4j | 审核通过的实体和关系图投影 |
| 对象存储 | 原始 PDF、Word、Markdown、HTML 和文本文件 |

Knowledge 支持文件上传、URL 抓取、自动刷新、停用、回滚、重新索引和引用验证。检索组合 BM25、pgvector、元数据和图谱通道，并使用 RRF 融合。Knowledge 被标记为 `source=knowledge`，只能辅助推理；工具现场结果标记为 `source=observation`，才能作为目标证据。

## 10. Skills

系统维护两类 Skill：

| 类型 | 来源 | 默认使用方式 |
| --- | --- | --- |
| 技能插件 | 用户创建、外部下载、精选安全 Skill | Agent 搜索 name/description，按需读取正文和资源 |
| 测试经验 | 成功任务自动沉淀 | 用户审核发布后，在新任务开始前显式加载 |

普通插件放在 `skills/<name>/SKILL.md`，无需人工维护总索引。大型集合可以提供 `.netsec-skill-index.json`，先搜索轻量元数据，再懒加载单个正文。当前仓库包含 152 个 CyberStrike 索引 Skill 和 3 个普通精选 Skill。

## 11. MCP

MCP 用于接入系统外部的工具服务。默认 Kali 配置准备 GitHub Security、CVE 和 OSINT 三个 stdio 连接器。

连接器启用后不会立即暴露给模型。系统先执行 probe，导入真实 tool schema，再由用户审核参数、风险、角色和阶段。只有批准的工具才会进入 LLM 工具目录。

每个 MCP 子进程只接收该连接器允许的密钥，模型 API Key 不会被透传。

## 12. 证据与报告

系统区分以下状态：

- 计划调用不等于工具已执行。
- 工具执行不等于漏洞成立。
- banner、版本或 CVE 匹配只形成候选。
- check、目标回读、会话、回调和 before/after 观测对应不同证据等级。
- Knowledge citation 不能代替目标观测。

报告生命周期为：

```text
live_summary -> draft -> in_review -> final
                            -> superseded（被后续最终版本替代）
```

最终报告包含 Scope、资产路径、Web Surface、Host 攻击链、Evidence、工具产物、修复建议和审计记录。

## 13. 恢复和分支

- Pause 停止任务继续领取新节点。
- Continue 从当前 Graph 状态继续。
- Checkpoint 保存可恢复位置。
- Resume 恢复同一任务。
- Fork 从持久 Checkpoint 创建并存 Conversation 分支。
- 控制面重启后从 PostgreSQL 或 SQLite 恢复任务和 LangGraph 状态。

Checkpoint 用于恢复同一个任务，Skill 用于在新任务中复用经验，两者语义不同。

## 14. 配置与部署

产品默认值位于 `configs/runtime.defaults.yaml`，工具契约位于 `configs/tool-registry.yaml`。Web 保存的非秘密配置进入 `runtime/config`，密钥进入 `runtime/secrets`。正常启动不需要预先 export 大量变量。

Windows 用于开发和静态验证，Kali 用于真实模型、数据库、MCP 和安全工具验证。完整安装步骤见 [Kali部署与人工验证指南](./Kali部署与人工验证指南.md)。

## 15. 当前状态

当前版本已经完成 Windows 理论产品级主干收口，可以进入 Kali 实机验证。已通过前端 i18n、TypeScript typecheck、production build、Python compileall 和 371 项 Kali bootstrap 关键测试。

以下内容仍必须在 Kali 验证后才能确认：

- 真实 LiteLLM provider 和角色模型行为。
- PostgreSQL/pgvector、OpenSearch、Neo4j 和 Ollama 的长期稳定性。
- 原生 Kali 工具版本与 parser 兼容性。
- MCP 外部工具真实调用。
- 授权目标上的 Stage 1、Host、报告和 Skill 完整闭环。
- 跨进程重启、长任务和高风险 Gate 的实机表现。

## 16. 相关文档

- [系统设计白皮书](./NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](./NetSec%20Agent%20V2用户使用手册.md)
- [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)
