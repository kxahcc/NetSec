# NetSec Agent Runtime V3

NetSec 是面向授权安全测试的统一自主 Agent 平台。同一套 Runtime V3 内核、能力工具、证据链和验收
体系覆盖 Web/API、侦察、白盒审计、密码、逆向、二进制/Pwn、取证、云、主机/AD、OSINT、综合渗透和
修复任务。

> 仅用于自有资产、明确授权目标、隔离靶场和安全研发环境。系统提供 Scope、RoE、审批、证据绑定、
> 外部 Evaluator 与报告来源，但使用者仍需对授权与操作负责。

## 当前版本

| 项目 | 状态 |
| --- | --- |
| 稳定运行时基线 | **V3.0.0**（不可变标签 `v3.0.0`，`release/v3` 与 `main` 同步） |
| 当前产品化开发线 | **V3.1.0**（文档体系、构建使用与仓库产品化，尚未发布标签） |
| 版本真值 | 根目录 [VERSION](VERSION) 与各分发项目 `pyproject.toml` 一致 |
| 变更记录 | [CHANGELOG.md](CHANGELOG.md) |

V3.0.0 已通过完整 release regression gate、holdout gate、GitHub Actions `main`/`release/v3` 与
Kali 正式服务回读。V3.1 不改变 V3.0 的运行时协议兼容性，先完成产品文档与构建/使用入口。

## 5 分钟了解系统

```text
Web 控制台 / CLI / 产品 API
               |
        Runtime V3 Kernel
 模型决策 -> Action 合同 -> ToolRuntime
               |
Capability Packs + Roles + Skills + Environment
               |
追加式事件 + Artifacts + Evidence/Verdict/Finding + Report
```

- **模型拥有决策**：探索目标、选择机制与工具、提出主张；
- **平台拥有权威**：Scope、RoE、审批、证据、清理、终态、结算和报告；
- **能力外挂**：核心 Runtime 保持轻量；Kali、Docker、浏览器、Knowledge、领域包和控制面都是可替换外围；
- **持久恢复**：SQLite 追加式事件、checkpoint、lease/fencing、可恢复预算与审计；
- **真实可验证**：预算、工具、证据与报告都能从事件和实际环境回读，失败不会被包装成成功。

完整概念见 [产品与架构](docs/explanation/architecture.md)，
[Runtime V3 架构图](docs/runtime-v3-contracts/21-runtime-architecture-map.md) 和
[最终改进方案](最终改进方案.md)。

## 快速开始

前置条件：Python 3.13+、Node.js 22+、Git。下面的路径只操作本机 `127.0.0.1`：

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

PowerShell 激活命令为 `.\.venv\Scripts\Activate.ps1`。打开
`http://127.0.0.1:8000/app/`，首次访问时设置本地管理员密码，再在系统设置中配置模型 Provider。

完整分步教程见 [首次本地启动](docs/tutorials/first-local-run.md)。需要 SSH VM、Docker、Remote MCP、
Knowledge 或 Kali 部署时，从 [操作指南](docs/how-to/README.md) 选择对应任务。

## 文档

文档以 Diátaxis 四类需求组织，入口为 [文档中心](docs/README.md)：

| 需求 | 入口 | 典型内容 |
| --- | --- | --- |
| 学习 | [教程](docs/tutorials/README.md) | 从干净检出到首个可审计 Run |
| 完成任务 | [操作指南](docs/how-to/README.md) | 安装构建、模型、环境、项目、Run、Kali、发布 |
| 查询事实 | [参考资料](docs/reference/README.md) | CLI、配置路径、API、能力、门禁、目录 |
| 理解设计 | [原理解释](docs/explanation/README.md) | 架构、Agent 权威、上下文、证据、安全 |

工程权威文档仍由以下位置维护，用户文档不复制第二套规范：

- [最终改进方案](最终改进方案.md)：V3 根级设计与验收权威；
- [可执行合同](docs/runtime-v3-contracts/README.md)：事件、动作、上下文、证据与 API 合同；
- [工程设计](docs/design/README.md)：模块、产品面与阶段设计；
- [审计与收口账本](docs/audit/README.md)：提交、门禁、Kali 回读与修复证据。

## 构建与验证

8 个独立 wheel 的构建：

```bash
python scripts/build_runtime_v3_distributions.py --output .tmp/wheels
```

常用验证：

```bash
python -m pytest tests/unit/test_docs_layout.py -q
python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json
```

真实模型或目标运行不能替代离线 fail-first 合同、golden replay、fault matrix 与 holdout。详细规则见
[测试与发布门禁](docs/reference/testing-and-release-gates.md)。

## 仓库与产品治理

- [贡献指南](CONTRIBUTING.md)：开发、测试、文档和提交规范；
- [安全策略](SECURITY.md)：授权使用、漏洞报告与秘密处理；
- [变更记录](CHANGELOG.md)：已发布版本与 V3.1 开发线；
- [版本与发布](docs/how-to/release-and-versioning.md)：分支、标签、同步与 CI；
- [维护仓库](docs/how-to/maintain-repository.md)：目录归属、durable/生成物与清理边界。

**核心原则：核心轻、能力多、外围可变，但不让外围把核心拖重。**
