# NetSec Agent Runtime V3

简体中文 | [English](README.en.md)

**面向授权安全测试的统一自主 Agent Runtime 与操作控制台。**

`V3.1.5`（当前稳定版本） · 兼容基线 [`v3.0.0`](CHANGELOG.md) · Python 3.13+ · Node.js 22+

![NetSec Agent V3 操作控制台](docs/assets/v3-agent-chat.png)

## 产品定位

NetSec 把目标探索、专业安全能力、执行环境、证据验证和最终报告收进同一个 Runtime V3。模型负责理解目标、
选择机制和调用能力；平台负责授权范围、Rules of Engagement、审批、证据身份、变更清理、预算、终态和交付。

它适用于授权渗透测试、资产测绘、Web/API 安全评估、白盒源码审计、二进制与移动端分析、密码分析、取证、
云与供应链检查、主机/AD 审阅、CTF 和 Benchmark 研究。系统只允许用于自有资产、明确授权目标、隔离靶场和
安全研发环境。

## 核心能力

- **统一 Agent，而非固定工作流**：Agent 对话与专业模式共享同一 Kernel、ToolRuntime、上下文、证据与结算。
- **授权边界先行**：项目 Scope、RoE、风险模式、审批与清理回读在 Run 启动时冻结。
- **环境真实可替换**：同一能力接口可运行在本地环境、SSH Kali VM、隔离容器、平台沙箱或 Remote MCP。
- **证据绑定结果**：Observation、Artifact、Evidence、Verdict、Finding 与 Report 具有稳定身份和来源。
- **可恢复的长任务**：SQLite 追加式事件、checkpoint、lease/fencing 与预算补充支持跨重启继续。
- **上下文与缓存治理**：稳定前缀、append-only 历史、高水位压缩、证据指针与预算账本避免上下文失控。
- **项目和材料治理**：项目持有授权、配置快照、文件/压缩包/Git 材料和累计结果，Run 启动时冻结输入 manifest。
- **Knowledge 与长期记忆**：默认本地 BM25 + SQL 图扩展；Embedding、重排和外部后端显式启用。
- **模型配置集中化**：系统设置管理 Provider、模型目录、凭据与全局预算；项目、会话和 Run 在边界内选择模型与思考强度。

## 产品展示

### Agent 对话与任务配置

在同一个入口选择项目、模型、思考强度、执行环境、能力包、长期记忆与本次运行预算。未显式覆盖的字段继承上级边界，
启动后冻结到 Run 记录。

![Agent 对话与任务配置](docs/assets/v3-agent-chat.png)

### 系统配置中心

统一管理模型连接、全局预算、角色模型画像、MCP、Knowledge 检索策略、工具与环境、凭据和控制面状态。

![系统配置中心](docs/assets/v3-settings.png)

## 典型使用场景

| 场景 | 典型产物 |
| --- | --- |
| Web/API 与资产测绘 | URL、域名、服务、指纹、认证面与覆盖缺口 |
| 白盒源码与修复 | 源码图、结构化发现、补丁建议与验证证据 |
| Reverse / Binary / Pwn | 反编译摘要、符号/格式结果、运行观察与报告 |
| Forensics / Incident | 时间线、文件/系统事实、可追溯产物 |
| Cloud / Supply Chain / Host-AD | 资源、IAM/依赖/身份关系、覆盖矩阵与边界说明 |
| CTF / Benchmark | 隔离任务、官方 Evaluator、可恢复 Run 与严格交付状态 |

## 快速开始

前置条件：Python 3.13+、Node.js 22+、Git。以下路径只操作本机 `127.0.0.1`。

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[control-plane,model-litellm,capabilities]"
npm --prefix apps/web ci
npm --prefix apps/web run build
netsec init
netsec doctor --probe
netsec serve
```

PowerShell 使用 `.\.venv\Scripts\Activate.ps1` 激活环境。打开 `http://127.0.0.1:8000/app/`，首次访问设置本地
管理员密码；随后在系统设置配置模型 Provider，在项目管理创建授权范围，再从 Agent 对话或专业模式启动 Run。

完整步骤见 [首次本地启动](docs/tutorials/first-local-run.md)。更多场景从 [操作指南](docs/how-to/README.md) 选择。

## 配置入口

| 要配置什么 | 入口 |
| --- | --- |
| 模型供应商、API Key、全局默认与全局预算 | 系统设置 → 默认模型 |
| 角色能力画像与默认路由 | 系统设置 → 角色模型 |
| 执行环境、SSH/Docker/MCP、readiness | 系统设置 → 工具；或 `netsec env` |
| Knowledge、Embedding、重排、图与对象存储 | 系统设置 → 数据 / 知识检索 |
| 项目 Scope、RoE、资源策略、材料 | 项目管理 / 新建项目 |
| 单次会话的模型、思考强度、环境、能力包与预算 | Agent 对话或专业模式的“本次任务配置” |
| 崩溃恢复、持续任务与触发调度 | `netsec worker` 或 `netsec serve` 内置后台服务 |

## 架构概览

```text
Web Console / CLI / Product API
              |
       Runtime V3 Kernel
 Model Decision -> Action Contract -> ToolRuntime
              |
Capability Packs + Roles + Skills + Environments
              |
Append-only Events + Artifacts + Evidence + Verdict + Report
```

核心 Runtime 只依赖抽象端口，不依赖 Kali、Docker、浏览器、Knowledge 或具体安全工具；能力通过外围包和服务接入，
可以独立安装、升级或替换。详见 [产品与架构](docs/explanation/architecture.md) 和
[总体设计与验收规范](docs/design/runtime-v3-authoritative-design.md)。

## 文档

| 需求 | 入口 |
| --- | --- |
| 产品是什么、能做什么、限制在哪里 | [产品概览](docs/product/overview.md) · [能力现状](docs/product/capabilities.md) · [限制与边界](docs/product/limitations.md) |
| 第一次使用 | [教程](docs/tutorials/README.md) |
| 安装、配置、运行和排障 | [操作指南](docs/how-to/README.md) |
| 命令、配置、API、能力与门禁 | [参考资料](docs/reference/README.md) |
| 架构、Agent、上下文、证据和安全原理 | [原理解释](docs/explanation/README.md) |
| 完整文档中心 | [docs/README.md](docs/README.md) |
| 当前路线与设计 | [实施路线](docs/design/r0-implementation-roadmap.md) · [总体设计与验收规范](docs/design/runtime-v3-authoritative-design.md) |
| 关键架构与产品决策 | [决策索引](docs/decisions/README.md) |
| 可执行合同 | [runtime-v3-contracts](docs/runtime-v3-contracts/README.md) |
| 验收与历史证据 | [审计与收口账本](docs/audit/runtime-v3-closure-ledger.md) |

## 构建与验证

```bash
python scripts/build_runtime_v3_distributions.py --output .tmp/wheels
python -m pytest tests/unit/test_docs_layout.py -q
python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json
```

真实模型/目标运行只用于验收，不能替代离线 fail-first 合同、golden replay、fault matrix 与 holdout。详见
[测试与发布门禁](docs/reference/testing-and-release-gates.md)。

## 项目状态与路线

- `v3.0.0`：上一不可变稳定基线；
- `v3.1.5`：当前稳定发布版本，收口 V3.1.2–3.1.5 的挑战级编排、验证进展预算、证明图上下文与受控 benchmark 基线；
- `v3.1.1`：上一不可变基线，补齐 portable headless benchmark、TSecBench 接入模板与通用 Scope/环境边界；
- `v3.1.0`：上一不可变基线，完成 Diátaxis 文档、版本/构建元数据、仓库治理、产品 UI 与真实浏览器走查；
- 历史版本变化见 [CHANGELOG.md](CHANGELOG.md)，分支与标签规则见 [版本与发布](docs/how-to/release-and-versioning.md)。

## 参与开发

- [贡献指南](CONTRIBUTING.md)：开发环境、设计原则、测试分层、文档与提交流程；
- [维护仓库](docs/how-to/maintain-repository.md)：目录归属、durable/generated 状态、清理与发布边界；
- [安全策略](SECURITY.md)：授权使用、保密漏洞报告、凭据与部署建议；
- [AGENTS.md](AGENTS.md)：AI 开发 Agent 必须遵守的当前架构和验收约束。

## 许可证

本项目原创代码与文档采用 [Apache License 2.0](LICENSE)，版权声明见 [NOTICE](NOTICE)。

随仓库提供的第三方 Skill 材料保留各自许可证：`skills/cyberstrike/` 为
[AGPL-3.0-only](skills/cyberstrike/LICENSE)，Trail of Bits 的三个 Skill 包为 CC BY-SA 4.0，
详见 [skills/TRAILOFBITS_NOTICE.md](skills/TRAILOFBITS_NOTICE.md)。
