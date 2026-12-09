# NetSec Agent V2

面向授权安全测试的 Web Agent 平台：用一句话描述目标和测试意图，系统自主完成资产发现、Web 攻击面分析、主机漏洞验证、证据判定、报告与经验沉淀。大模型负责规划与路径决策，LangGraph 负责持久状态与人工中断，Scope、Rules of Engagement、Evidence Judge 与动作治理负责确定性安全边界。仅用于自有资产、明确授权目标、靶场和安全研发环境。

## 功能亮点

**智能编排**

- 自然语言入口 + Plan-then-Execute：先产出执行步骤链，中途可追加/纠正指令，新目标需确认卡。
- 两阶段测试模型：Stage 1 资产攻击面识别 → Stage 2 深测（Web 通道主线 + 直接 IP/服务主线，最终汇合到服务器侧）。
- 通道级状态（ChannelTestJournal + FADE）：每个攻击通道持久记录尝试、失败归因、证据、难度与下一步，恢复不靠模型记忆。
- 多 Agent 协作：子 Agent 继承结构化父上下文与授权范围、拥有独立预算与证据命名空间、完成契约校验与父级证据验收、消息可中断模型调用、并行执行、生命周期一致性自动检查。
- 三层运行时（基础/编排/增强）+ 一帧完整生命周期：每次模型调用前后都有确定性的上下文装配、记忆、预算、证据落库与可观测性收口。
- Worker 池默认启用：认领/租约/心跳原子化，策略 fail-closed；失败节点至多一个后继，杜绝重试风暴。

**验证可信**

- 双通道 Canary：≥2 个独立通道或 OOB 回调命中才确认，模型自述不作为证据；内置 HTTP/LDAP/DNS 三协议 OOB 回调服务（SSRF/XXE/盲 XSS 用 HTTP，JNDI/Log4Shell/Fastjson 用 LDAP），Agent 按漏洞类自主构造回调验证。
- Evidence Judge 独立复核：artifact 哈希复核、canary confirmed 校验、结构化差分；单次聚焦最多 12 个证据引用，跨 Host Run 证据隔离守卫。
- PoC 契约：每个证据升级绑定显式输入与成功判据，判据命中才升级。
- 报告按 Mission 落库：实时摘要与持久化草稿/版本分离，过程视图不会误当最终报告；报告生成 Agent 基于证据生成成熟双报告（测试结果报告 / 过程审计报告），各自独立草稿→审核→定稿。
- 确定性能力探针（少数兜底）+ 学习闭环：弱会话、DOM XSS、安装/配置页未授权三类由控制面按规格执行有界探针兜底（模型可选工具，不扩展规则）；Host 确认发现蒸馏为证据学习、已验证 payload 沉淀为 payload 学习，新漏洞类由 Agent 提议规格、系统校验、人工审核后入库；学习与提议统一在“设置 > 情报治理”审核。

**工具与情报**

- Web 测试工具面：Repeater/Intruder（差分模糊测试）、挑战感知浏览器、SPA 快照、OOB 回调、ZAP、API 契约测试、代理会话与源码密钥扫描。
- 指纹 → CVE 情报闭环：确定性基线（数据文件 + 自动学习沉淀 + admin 审核，系统自维护）+ 外部 CVE MCP 兜底；基线只是本地缓存/加速，能力靠 Agent 通用探索与 `payload_generate`（按漏洞类生成 payload 集）+ 工具面。
- 一键 URL 摄入：创建任务直接给 URL，自动授权/批准/启动 Stage1。
- MCP 服务器级审批接入外部能力。
- 稳定工具前缀与模型路由：Host 节点共享 29 个公共工具稳定前缀，Provider 前缀缓存不因节点切换失效；按角色/节点动态选模型，健康/延迟驱动降权与 fallback。

**治理与安全**

- Rules of Engagement：范围、方法、破坏性上限、认证/Canary/OOB 许可，越界动作平台层拒绝。
- 破坏性指数 0–4、补偿动作、执行/回滚审计；阶段质量门阻止带病推进。
- 治理与自动化：Hooks、定时任务、通知（SSE + 桌面 + Outbox）、密钥加密与轮换、数据保留与清理、配置审计与回滚；Web 认证分级（viewer/admin）。

**可观测与沉淀**

- 全程时间线 + 运行统计 + 深测看板（运行分析总览 KPI/图表、Span 链路回放、探测工作台、ChannelGraph）。
- 学习闭环：失败归因 → skill 推荐/蒸馏 → 审核入库；Pause/Continue/Checkpoint/Fork/跨重启恢复。

## 核心能力

| 能力 | 说明 |
| --- | --- |
| 资产攻击面识别 | 子域/资产发现、归属边界、Web/API 评估、覆盖状态、关联簇、攻击路径 |
| 主机深测 | 通道验证（L1'–L3'）与 L1–L5 proof-loop、跨主机攻击链（顺序门禁/证据继承/回滚） |
| 通道级状态 | ChannelTestJournal + FADE：尝试/归因/证据/难度/推荐 |
| 验证体系 | 双通道 Canary、Evidence Judge 独立复核（聚焦 12 引用）、PoC 契约、OOB 回调、跨 run 证据隔离 |
| Web 工具面 | Repeater/Intruder、浏览器会话、SPA 快照、ZAP、API 契约、代理会话、密钥扫描 |
| 情报与知识 | 指纹→CVE、Knowledge 混合检索、Skills 目录索引+按需加载、MCP（含 resources） |
| 学习闭环与能力提议 | CVE/Payload/证据学习（证据→提炼→审核→复用）、Agent 提议探针规格（校验→审核→YAML 入库）、情报治理统一审核 |
| 治理 | RoE、破坏性指数、补偿/回滚、阶段质量门、治理与自动化（Hooks/定时/通知/密钥/保留/配置审计） |
| 多 Agent | 子 Agent（独立预算/证据命名空间/完成契约/父级证据验收）、消息中断、并行执行、一致性检查 |
| Agent 运行时 | 三层运行时（基础/编排/增强）、一帧生命周期、Worker 池与租约、防重试风暴、稳定工具前缀缓存 |
| 可观测 | 时间线、运行统计、深测看板（分析总览/Span 回放/ChannelGraph/探测工作台） |
| 长任务 | Pause/Continue/Checkpoint/Fork/跨重启恢复 |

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

每个节点内部由 Worker 微循环推进：上下文装配（稳定前缀 + 记忆）→ 模型调用 → 工具批处理（门禁/沙箱/证据封装）→ 契约校验（缺失自动纠正重试，上限 3 次）→ 图推进；Evidence Judge 在节点边界复核聚焦证据子集，报告 Recovery 按 Mission 落库。逐帧说明见白皮书 2.2 节。

## 架构概览

```mermaid
flowchart LR
    Web[Web 控制台<br/>会话 - 资产 - Host - 报告 - 设置 - 深测看板]
    API[FastAPI 控制面]
    Graph[LangGraph 状态机<br/>Stage1 与 Stage2 子图]
    Worker[Agent Worker<br/>LiteLLM 模型路由 与 Tool Runtime 与 MCP]
    State[通道状态 与 Canary 与 流量 与 治理 与 遥测]
    DB[(PostgreSQL 或 SQLite)]
    KB[知识栈<br/>pgvector 与 OpenSearch 与 Neo4j 与 TEI]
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

打开 `http://127.0.0.1:8000/app/`，按首次配置顺序完成：设置模型与角色路由 → 选择风险模式 → 配置 Rules of Engagement → 检查数据库/Embedding/重排/搜索/图谱 → 探测并审核 MCP → 导入 Knowledge → 检查 Skills → 新建会话并创建首个任务。

## 稳定版本与基线复现

发布版本：`v1-final-20260822`（`main`）。基线验收：DVWA（`http://192.168.78.1:9100/login.php`，默认凭据 admin/password）21+ 项确认——含 SQLi 盲注与数据库行回读（UNION 读库）、命令注入、LFI、反射/存储 XSS、上传、CSRF、CSP、默认凭据、弱会话、DOM XSS、安装/配置页未授权、目录列举、phpinfo 等；三项能力（弱会话/DOM XSS/setup 未授权）全部确认。非 DVWA 目标（Python 标准库脆弱应用）12 项确认，无针对性依赖。

- Web 路径：新建任务 → 填目标 URL → `open_mode` → 自动 Stage1 → 批准 Host Handoff → Host 深测自动运行 → 报告页查看/审核/定稿。
- 命令路径：`POST /engagements` 创建项目 → 轮询 `agent-runtime` → （如遇 mode_change 门按说明放行）→ `POST /host-runs/{run_id}:run-capability-probes` 复验 → `POST /report-writer:run?regenerate=true` 生成报告。

详细两条路径见[用户使用手册 §30.1](docs/guides/NetSec%20Agent%20V2用户使用手册.md)。

## 文档

- [Runtime V3 权威方案](最终改进方案.md)：唯一设计与验收权威
- [系统设计白皮书](docs/design/NetSec%20Agent%20V2系统设计白皮书.md)：设计目标、架构与实现原理（含分层架构、一帧生命周期、Stage 2 状态图、RAG/Skills 技术路线、工具总表）
- [系统说明](docs/design/NetSec%20Agent%20V2系统说明.md)：产品定位、核心概念与系统组成
- [用户使用手册](docs/guides/NetSec%20Agent%20V2用户使用手册.md)：Web 界面操作与任务流程
- [Kali 部署与人工验证指南](docs/deployment/Kali部署与人工验证指南.md)：环境部署、升级、运行维护与验收

## 界面预览

![NetSec Agent V2 控制台](docs/assets/screenshot-agent.png)

控制台包含会话（Agent Cockpit）、任务中心、资产与 Web 攻击面、Host 深测、深测看板（运行统计 / ChannelGraph / 探测工作台）、报告、Knowledge、Skills 与设置等工作区；完整操作说明见[用户使用手册](docs/guides/NetSec%20Agent%20V2用户使用手册.md)。

## 安全声明

本系统是安全测试工具，使用前必须确认目标已获得明确授权。系统内置 Scope、风险模式、Rules of Engagement、破坏性分级与人工门禁，但工具的最终使用者仍应对其行为负全部责任。不得在未经授权的目标上使用本系统，也不得把 Knowledge 检索结果当作漏洞成立的现场证据。
