# NetSec Agent Runtime V3

面向授权安全测试场景的统一自主 Agent 平台。目标是让同一套 Runtime 内核、能力工具、证据链和验收体系覆盖 Web/API、侦察、白盒审计、密码分析、逆向、二进制/Pwn、取证、云、主机/AD、OSINT、综合渗透与端到端修复等方向。

仅用于自有资产、明确授权目标、隔离靶场和安全研发环境。系统提供 Scope、Rules of Engagement、审批策略、证据绑定、外部 Evaluator 和报告 lineage 等平台边界，但使用者仍需对授权与操作负责。

## 当前架构

```text
Product API / Web UI / Portable CLI
                 |
          Runtime V3 Kernel
   model decision -> action contract -> tool runtime
                 |
   Capability Packs + Role/Skill + ExecutionEnvironment
                 |
   canonical SQLite events + artifacts + evidence/verdicts/findings
                 |
   Evaluator / Judge authority -> final canonical report
```

- **单一执行面**：`/runtime-v3/runs` 是唯一运行与投影入口；旧 V2 执行、兼容读取和模型侧 DSL 路由已物理删除。
- **模型拥有决策**：模型选择目标探索、机制、工具和语义 claim；平台负责 scope、身份、证据、审批、清理、终止与验收权威。
- **环境无关工具运行时**：同一 capability 接口支持 Local Full Kali、Container Portable、Platform Sandbox 和 Remote MCP。
- **领域情报与知识边界**：`services/web_intel` 负责 URL/域名/Recon/Web/OSINT 解析归一化；Knowledge 默认可启用并使用本地 SQL BM25 + 可选 SQL 图扩展，Embedding/重排/OpenSearch 仅在显式 Hybrid 模式下调用。
- **统一模型网关与上下文底座**：LiteLLM 是 canonical 模型传输和模型目录来源，模型设置展示上下文、价格、缓存与推理能力；角色和委派可配置标准化思考强度。V3 上下文继续使用稳定前缀、append-only 轨迹、artifact/evidence 指针和高水位压缩。
- **项目级输入材料**：项目可持久化文件、源码压缩包和 Git 仓库；Run 创建时冻结材料清单并在 workspace `inputs/` 生成快照，模型通过普通 `workspace.git.*` 与文件/领域能力使用输入，不引入第二套固定流程。
- **声明式扩展**：新增靶场或比赛只增加 Task Adapter、Evaluator、Role/Skill 或 Capability Pack 数据，不改 Kernel、Judge、settlement 或前端业务逻辑。
- **持久且可恢复**：事件 append-only，SQLite 为默认持久层；支持 pause/resume/cancel、checkpoint、租约和跨重启恢复。

## 快速开始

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

打开 `http://127.0.0.1:8000/app/`。首次访问时设置管理员密码并登录；随后在设置页配置模型 Provider、Role 模型路由和控制面凭据，再创建授权 Project 并配置 Scope、Rules of Engagement、环境档位和 WorkSession 目标。认证仅保留单一本机管理员登录，不包含注册、用户角色或租户管理。

完整的跨平台初始化、SSH/Docker/Remote MCP 配置、后台 worker 和诊断流程见
[Runtime V3 Getting Started](docs/guides/getting-started.md)。

默认变量见 `configs/runtime-v3/defaults.yaml`。本地 Kali 开发使用 `kali-full`；容器与比赛运行使用 `configs/runtime-v3/environment-profiles.yaml` 中的受控档位。

## 验收入口

- 独立分发构建：`python scripts/build_runtime_v3_distributions.py --output .tmp/wheels`（8 个独立 wheel；依赖图见 `packages/README.md`）

- 离线完整回归：`python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json`
- Holdout 与反过拟合门：`python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json`
- V3 运行后证据采集：`python tests/tools/runtime_v3_acceptance_report.py --database <sqlite> --run-id <run_id> --output-dir <dir> --required-model deepseek-flash`

真实运行只能用于验收，不能替代离线 fail-first 合同测试、golden replay 或 holdout。验收要求包括成功终态、canonical final report、完整 evidence/verdict/finding 绑定、mutation 已清理、无活跃租约与待审批、明确模型身份，以及缓存/成本/合同失败 ratchet。

## 文档

- [最终改进方案](最终改进方案.md)：根级设计与验收权威
- [Runtime V3 合同索引](docs/runtime-v3-contracts/README.md)
- [Runtime V3 ADR](docs/runtime-v3-contracts/29-runtime-v3-adr.md)
- [Runtime 架构图](docs/runtime-v3-contracts/21-runtime-architecture-map.md)
- [跨平台启动与环境配置](docs/guides/getting-started.md)
- [发布分支与版本管理](docs/guides/release-branching.md)
- [独立分发单元与依赖图](packages/README.md)
- [仓库生命周期与清理规则](docs/guides/repository-lifecycle.md)
- [能力与环境边界](docs/runtime-v3-contracts/04-capability-and-environment.md)
- [R4 模型网关与项目输入基础设计](docs/design/r4.0-model-and-project-input-foundation.md)
- [测试与发布门](docs/runtime-v3-contracts/08-testing-and-release-gates.md)
- [V3-only Cutover](docs/runtime-v3-contracts/19-phase-8-cutover.md)

产品代码不得以某个靶场、比赛或 benchmark 名称作为执行分支；历史记录保持惰性数据，不得重新形成兼容执行路径。
