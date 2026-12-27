# NetSec Agent Runtime V3 Kali 部署与人工验证指南

本指南面向单机 Kali 上的 Runtime V3 产品部署与人工验收。Windows 用于本地开发、静态检查、构建和测试；真实模型、工具运行时、Knowledge 栈、MCP 连接器和授权目标验证统一在 Kali 完成。

Runtime V3 的唯一设计与验收权威是根目录 [最终改进方案.md](../../最终改进方案.md)。执行环境与设备无关能力边界见 [04-capability-and-environment.md](../runtime-v3-contracts/04-capability-and-environment.md)，容器/便携形态见 [25-portable-packaging.md](../runtime-v3-contracts/25-portable-packaging.md)，阶段路线见 [r0-implementation-roadmap.md](../design/r0-implementation-roadmap.md)。

## 1. 部署形态

| 组件 | 默认形态 | 说明 |
| --- | --- | --- |
| 控制面与 Web | `bash deploy/scripts/kali/start-control-plane.sh` | FastAPI 控制面、预构建 Web `/app/`、Runtime V3 API |
| Runtime V3 数据库 | SQLite（默认） | `runtime/state/netsec-runtime-v3.sqlite3`；事件、Run、证据、报告和记忆同源 |
| V3 工作区 | `runtime/runtime-v3-workspaces/` | 每个 Run 的受控工作目录与产物 |
| 项目材料库 | `runtime/runtime-v3-project-materials/` | 项目上传文件、源码压缩包和 Git 仓库的不可变来源；Run 启动时冻结并物化到 `inputs/` |
| 产物目录 | `artifacts/runtime-v3/` | artifact、日志摘录和导出文件；不提交 Git |
| Knowledge 栈 | Docker Compose + Ollama | PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama（可选但推荐） |
| 安全工具 | Kali 原生 + 固定 release / go / cargo | 由已审核 adapter 与 capability pack 调用 |
| MCP | 固定版本 stdio 连接器 | 服务器级批准，发现 schema 后仍按审批策略暴露 |
| 授权与配置 | `runtime/config/`、`runtime/secrets/` | Web 管理的运行配置与只写密钥；不提交 Git |

所有服务默认只监听回环地址。远程访问通过 SSH tunnel，例如 `ssh -L 8000:127.0.0.1:8000 kali@<host>`，然后打开 `http://127.0.0.1:8000/app/`。不要在未启用登录认证时把控制面暴露到公网。

## 2. 配置归属

| 路径 | 职责 | 是否可提交 |
| --- | --- | --- |
| `configs/runtime-v3/defaults.yaml` | 环境默认、数据库、工作区、artifact、上下文与默认 capability packs | 只读产品定义，可提交 |
| `configs/runtime-v3/control-plane.yaml` | 控制面基础设施默认值、Knowledge 后端初始值与外部 MCP 连接器目录 | 只读产品定义，可提交 |
| `configs/runtime-v3/environment-profiles.yaml` | Local Full / Container Portable / Platform Sandbox 等执行环境档位 | 只读产品定义，可提交 |
| `configs/runtime-v3/presets.yaml` | main / general / assessment / ctf / benchmark 等起始工作姿态 | 只读产品定义，可提交 |
| `configs/runtime-v3/domain-agents.yaml` | 领域 Role、兼容别名、能力映射与委派边界 | 只读产品定义，可提交 |
| `configs/runtime-v3/adapters.yaml` | 比赛/benchmark Adapter 与官方 Evaluator 声明 | 只读产品定义，可提交 |
| `configs/shared/` | V3 模型定价与 Provider 探测等共享运营数据 | 只读产品定义，可提交 |
| `runtime/config/` | Web 保存的系统、模型、MCP 当前配置 | 不提交 |
| `runtime/secrets/` | 数据库、模型、MCP 和集成密钥 | 不提交 |
| `runtime/state/` | SQLite 与运行时状态 | 不提交 |
| `artifacts/` | Run 产物与导出证据 | 不提交 |
| `knowledge/objects/` | Knowledge 原始对象 | 不提交 |
| `ref/` | 本机参考与历史归档，不参与运行和门禁 | 不提交 |

测试专用清单和基线位于 `tests/fixtures/runtime-v3/`，不得混入生产配置目录。

## 3. 全新部署

### 3.1 基础依赖

Kali 需要：

- Python 3.13+
- Node.js 22+ 与 npm
- Docker Engine 与 Compose 插件
- git、curl、jq、build-essential
- Ollama（Knowledge embedding 推荐）

OpenSearch 需要 `vm.max_map_count >= 262144` 并持久化到 `/etc/sysctl.conf`。

### 3.2 一次性 bootstrap

```bash
cd /home/kali/netsec
bash deploy/scripts/kali/bootstrap-kali-product.sh
```

该脚本按顺序完成：Python 虚拟环境、依赖安装、Web 构建、聚焦 smoke 检查、Knowledge 栈与固定版本 MCP 连接器准备。

如使用发布包，先执行只读校验：

```bash
unzip <package>.zip -d netsec-agent-runtime-v3
cd netsec-agent-runtime-v3
bash deploy/scripts/kali/verify-package.sh --strict-clean
```

### 3.3 启动与停止

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
source .venv/bin/activate
bash deploy/scripts/kali/start-control-plane.sh
```

或直接运行：

```bash
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

日常停止顺序：先在 Web 中暂停或取消活跃 Run，再停止控制面，最后按需停止 Knowledge 栈。重启后控制面从 SQLite 事件流和 checkpoint 恢复，不重放已完成动作。

认证默认启用。首次启动尚未设置本地 `admin` 密码时，部署脚本会明确跳过仓库知识同步而不会
以 401 阻断启动；在浏览器完成首次管理员设置后，可用一次性的环境变量执行同步（脚本不把
凭据写入磁盘或日志）：

```bash
NETSEC_ADMIN_PASSWORD='<admin password>' python deploy/scripts/kali/sync_repo_knowledge.py
unset NETSEC_ADMIN_PASSWORD
```

也可以由受控部署注入短期 `NETSEC_AUTH_TOKEN` 代替密码；登录后的同步请求使用 Bearer
session，不需要把会话 cookie 写入配置文件。

## 4. 工具与执行环境预检

```bash
bash scripts/kali-tool-preflight.sh
bash deploy/scripts/kali/check-tooling.sh --json
```

常用工具包括 `nmap`、`sqlmap`、`ffuf`、`gobuster`、`feroxbuster`、`arjun`、`katana`、`nuclei`、`whatweb`、`hydra`、`r2`、`gdb`、`subfinder`、`amass`、`pd-httpx`、`z3`、`playwright` 等。二进制存在不等于模型自动可调用：V3 只通过声明式 capability pack 和审核过的 adapter 暴露工具能力。

## 5. Web 首次配置顺序

### 5.1 模型与密钥

在“设置”中配置 Provider、Base URL、模型 ID 与 API Key，执行连接测试，再配置 Role 模型路由。API Key 写入 `runtime/secrets/`，不会回显。

### 5.2 Knowledge 与 MCP

默认 Knowledge 检索策略是本地 SQL BM25 + 可选 SQL 图扩展，不调用 Embedding 或重排模型；
Embedding、OpenSearch、TEI 与 Neo4j 都是显式选择 Hybrid/外部后端后才启用。设置页的
“检索策略” tab 会展示当前实际生效的通道。

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe
```

完成连接测试和索引重建后，再在设置中按需启用 Knowledge 与 MCP 能力。发现到的 MCP 工具必须经过服务器和 schema 审核才会进入模型可见目录。

### 5.3 项目、授权与任务

1. 在“项目管理”创建授权项目：目标、Scope、RoE、风险模式、配额与资源策略。
2. 在项目中创建 `agent_chat` 或 `professional_task` WorkSession，并在需要时选择 `single_run` / `sustained` 连续性模式、目标与交付合同。
3. 从 WorkSession 启动 Runtime V3 Run：选择 Preset、Role、执行环境档位、能力包与 Adapter；如需比赛/靶场，再声明 Evaluator 与提交通道。
4. 在 Run 页面观察时间线、Agent Tree、上下文与记忆、工具调用、证据、审批、artifact 和最终报告。

主对话是自由入口：模型根据需求识别任务类型并创建或加入项目、发起委派。专业模式是显式指定起点 Preset/Role/交付契约的入口；两者共享同一套 Kernel、工具运行时、证据和验收体系。

## 6. 人工验收清单

打开 `http://127.0.0.1:8000/app/` 后至少完成：

1. `/health` 与页面状态正常，无 5xx 或缺失资源。
2. 设置页显示 V3 Role 目录（而非旧 V2 8 个流水线角色），模型连接测试通过。
3. 创建授权项目并保存 Scope/RoE/配额；范围扩展会生成配置快照与审计原因。
4. 创建 WorkSession 并启动一个 bounded Run；时间线、Agent Tree、工具调用和状态实时更新。
5. 需要审批的动作进入审批队列，批准/拒绝后状态与证据一致。
6. 产生 artifact 和 evidence，并可从 Run 页面读取原文与摘要。
7. 需要外部判定的任务通过交付合同选择 Evaluator Adapter 与提交通道，并消费 pending/rejected/accepted 反馈；不再使用项目级 Benchmark 开关。
8. 正常终止或取消时无活跃 lease、未清理 mutation 和悬挂审批；最终报告与证据绑定一致。

浏览器验收结果应记录在 `output/playwright/`，机器可读验收由以下命令生成：

```bash
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/runtime_v3_r1_gate.py
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
```

真实模型或目标运行只能作为验收，不得替代离线契约测试、golden replay、fault matrix 和 holdout。

## 7. 故障排查

- **控制面启动失败**：检查 Python 3.13 虚拟环境、依赖安装和端口占用；查看控制面 stderr。
- **Web 缺失或空白**：确认执行过 `npm --prefix apps/web run build`，且 `apps/web/dist/index.html` 存在。
- **Knowledge 不可用**：检查 Docker、`vm.max_map_count`、Ollama 模型与 Compose 日志。
- **工具不可调用**：执行 `bash deploy/scripts/kali/check-tooling.sh --json` 和 `bash scripts/kali-tool-preflight.sh`；确认该 capability 对应的 adapter 已审核并进入当前环境档位。
- **重启后 Run 未继续**：检查事件库与 checkpoint、lease 状态、模型凭据与 Scope/审批是否仍有效。
- **模型调用失败**：核对 Provider、Base URL、模型名、密钥与网关可达性；失败会被记录为真实失败，不会解释成任务成功。

## 8. 升级与回滚

升级只替换代码与只读配置，保留 `runtime/`、`artifacts/`、`knowledge/objects/`。升级前记录当前提交、执行 gate、备份 SQLite 与运行配置；升级后按“基础服务 → 控制面与 Web → Knowledge → 工具面 → 端到端任务”的顺序分层验证。

生产配置与测试资产必须分离：`configs/runtime-v3/` 只放运行时声明；门禁工具放 `tests/gates/`，验收工具放 `tests/tools/`，门禁清单、基线及机器可读验收产物统一放 `tests/fixtures/runtime-v3/`。

## 9. 临时产物清理与磁盘巡检

每个较大阶段完成后，以及大批量测试、同步、live acceptance、打包后，执行安全清理脚本：

```bash
# 默认 dry-run，先看会清理哪些内容
python3 scripts/cleanup_dev_tmp.py --older-than-hours 24

# 确认后只清理 NETSec 已知临时产物
python3 scripts/cleanup_dev_tmp.py --apply --older-than-hours 24
```

脚本只匹配仓库 `.pytest-tmp-*`、`.tmp/*` 及系统临时目录中 NETSec bundle/patch/R4 fixture/
旧同步仓库等已知模式；不会触碰 `netsec-control.log`、`netsec-control.pid`、`runtime/` 状态、
`output/` 审计证据、`skills/`、`knowledge/` 或未知用户文件。同一条命令可在本机与 Kali
执行（Kali 上指定 `--root /home/kali/netsec --system-temp /tmp`）。

- 预警线：本机 C 盘 < 20 GB、Kali `/` < 10 GB、Kali `/tmp` < 1 GB 时，暂停大型测试/安装，
  先清理并检查磁盘。
- 不设置常驻定时任务；由阶段收口者在本机与 Kali 各执行一次清理巡检并记录空间状态。
- 重型工具安装前确认目标根盘 ≥ 15 GB 且临时目录 ≥ 3 GB；无候选包的工具保持
  `unavailable`（如当前 Kali 的 SageMath）。
- 终态 Run 的旧 workspace/artifacts 仍由 `scripts/runtime_v3_retention.py` 显式 dry-run/
  `--apply` 管理，事件真值和证据身份不自动删除。
