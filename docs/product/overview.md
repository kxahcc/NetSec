# 产品概览

## NetSec 是什么

NetSec Agent Runtime V3 是面向授权安全测试的统一自主 Agent 平台。它把以下能力放进同一套受治理的运行体系：

- 项目与授权边界：Scope、Rules of Engagement、配置快照、项目材料和累计结果；
- Agent 执行：模型自主探索、选择机制、调用工具、委派子 Agent 和提交可验证结果；
- 执行环境：本地/远端 Kali、隔离容器、平台沙箱和 Remote MCP；
- 证据与交付：Observation、Artifact、Evidence、Verdict、Finding、报告与官方 Evaluator；
- 运行治理：审批、预算、恢复、清理证明、审计和可追溯的最终状态。

NetSec 不是把工具按钮包装成固定剧本，也不是让模型绕过审批直接调用操作系统。模型拥有探索和工具选择权，平台拥有
Scope、RoE、审批、证据、清理、终态和交付权威。

## 适合谁

| 读者/角色 | 主要用途 |
| --- | --- |
| 安全工程师与授权测试人员 | 在受控项目中组织 Web/API、侦察、源码、二进制、云和主机任务 |
| 红队/蓝队研究团队 | 在隔离靶场复现流程、比较证据、评估模型与工具组合 |
| CTF/Benchmark 参赛与研发人员 | 用声明式任务和官方 Evaluator 接入统一 Runtime |
| 平台开发者与能力扩展者 | 通过 Capability Pack、Adapter、Role、Skill 和外部 CLI/MCP 扩展系统 |
| 本地运维/安全负责人 | 在单机或远程 VM 上部署可审计、可控成本的本地 Agent 产品 |

## 主要使用场景

- **授权 Web/API 评估**：HTTP/会话流、OpenAPI/GraphQL/gRPC 描述检查、输入与认证边界分析；
- **侦察与资产测绘**：DNS、TLS、TCP/HTTP、RDAP/ASN、端口与应用面观察；
- **白盒与修复协作**：源码图、依赖/构建/测试图、补丁差异、静态扫描与修复证据；
- **Reverse / Binary / Pwn**：格式解析、反编译摘要、符号/ROP/Core 观察与受控运行；
- **Forensics / Incident**：文件、SQLite、磁盘、时间线与可验证 Artifact；
- **Cloud / Supply Chain / Host-AD**：只读导出、资源与关系投影、基线/CVE 证据、身份与协议观察；
- **CTF 与 Benchmark**：隔离目标、挑战会话、可恢复 Run、官方 Evaluator 和严格结果边界。

## 产品特点

### 1. 同一 Runtime 覆盖多种任务

Agent 对话与专业模式使用同一个 Kernel、ToolRuntime、上下文、证据和结算；新增领域主要通过能力包和声明式适配器接入，
不需要为每个靶场或工具修改核心。

### 2. 以授权、证据和清理为硬边界

Scope/RoE、审批队列、副作用分类、baseline/rollback/readback 证明和最终报告都是系统对象，而不是提示词约定。
预算或 Provider 失败不会被改写成成功，缺失工具不会被伪装成可用。

### 3. 模型与执行环境解耦

同一能力可以按项目允许集合运行在本地、SSH VM、隔离 Docker、平台沙箱或 Remote MCP。没有适配器的比赛工具仍可通过
通用 shell/CLI 执行或声明式外部 CLI 接入，不需要逐个写代码。

### 4. 可恢复、可观察、可审计

追加式事件流、checkpoint、租约隔离、跨重启恢复和预算补充让长任务可继续；时间线、Agent Tree、Trace、Evidence、
Artifact 和报告都能从真实来源回查。

### 5. 本地产品优先

默认单管理员本地部署，提供 Web 控制台与 CLI；SQLite 是零外部数据库依赖的默认状态层，Knowledge、模型网关、浏览器和
重型工具按需加载。

## 支持形态

- 已验证开发/控制环境：Windows 与 Ubuntu Linux（Python/Node 命令保持跨平台；macOS 尚未作为独立发布门禁平台验证）；
- 主要运行/验收环境：Kali Linux 或可 SSH 访问的授权 VM；
- 执行边界：本地进程、SSH 远端、Docker 容器、平台沙箱、Remote MCP；
- 界面语言：简体中文 / English；
- 持久状态：本地 SQLite；可选 PostgreSQL/pgvector、Neo4j、OpenSearch、TEI。

