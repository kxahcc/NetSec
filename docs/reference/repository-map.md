# 仓库目录地图

| 路径 | 职责 |
| --- | --- |
| `agent/kernel/`、`agent/harness/`、`agent/runtime/`、`agent/providers/`、`agent/verification/` | 核心 Runtime、Kernel、模型/工具抽象、上下文、验证与结算 |
| `agent/tools/` | 领域能力包与具体 security adapters |
| `packages/contracts/` | 共享 V3 合同模型与 schema |
| `services/control_plane/` | FastAPI 产品控制面、项目、会话、设置、持久化与编排 |
| `services/execution/` | 执行环境、进程/容器/SSH/浏览器边界 |
| `services/web_intel/` | URL/域名/Recon/Web/OSINT 解析与归一化 |
| `services/knowledge/` | 知识源、文档、检索、图、记忆与可选后端 |
| `services/skills/` | Skill 注册与资源服务 |
| `services/cli/` | `netsec` CLI 与 headless 入口 |
| `apps/web/` | React/Ant Design 操作控制台、i18n 与浏览器测试契约 |
| `configs/runtime-v3/`、`configs/shared/` | 版本控制的只读产品配置 |
| `deploy/` | Kali、便携包、容器沙箱和发布脚本 |
| `scripts/` | 构建、同步、分发与清理工具 |
| `.github/` | CI workflow、Pull Request 模板与 Issue 模板 |
| `docs/product/` | 产品定位、能力现状与已知限制 |
| `docs/tutorials/`、`docs/how-to/`、`docs/reference/`、`docs/explanation/` | Diátaxis 教程、操作指南、参考与原理解释 |
| `docs/design/`、`docs/runtime-v3-contracts/` | 工程设计与可执行合同 |
| `docs/decisions/` | 重要架构/产品决策索引；正文链接权威文档 |
| `docs/audit/` | 历史验收、门禁和回读证据 |
| `README.md`、`README.en.md`、`CHANGELOG.md`、`CONTRIBUTING.md`、`SECURITY.md`、`VERSION` | 产品首页、语言入口、版本与治理入口 |
| `pyproject.toml`、`requirements.txt` | 根开发包、可选依赖与聚合部署依赖；`requirements-dev.txt` 若存在只是本机 ignored 便利文件 |
| `conftest.py` | pytest 在收集测试前初始化 `.tmp/pytest` 的根级钩子 |
| `tests/unit/`、`tests/guard/`、`tests/gates/`、`tests/fixtures/` | 单元、架构 guard、门禁与冻结基线 |
| `skills/`、`knowledge/` | 外部能力源与产品知识输入；不是临时缓存 |
| `runtime/` | 本地 durable 状态与生成物；默认 ignored |
| `artifacts/`、`output/`、`.tmp/` | 构建/验收输出与临时目录；可重建 |
| `ref/` | 本机历史归档；不参与产品运行和测试 |

依赖方向原则：核心 Runtime 不反向依赖控制面、前端、Kali、Docker、浏览器、Knowledge 服务或具体领域工具。
新增能力应挂在能力包、adapter、role/preset 或外部服务边界，而不是继续把核心做重。

