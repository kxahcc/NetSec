# NetSec Agent V2

NetSec Agent V2 是一个面向授权安全测试的 Web Agent 平台。系统把自然语言任务、资产发现、Web 攻击面分析、Host L1-L5 验证、人工审核、证据判定、报告和测试经验沉淀组织为同一条可恢复工作流。

大模型负责规划、工具选择、观察分析和路径修正；LangGraph 负责持久状态、条件路由、人工中断、Checkpoint、Resume 和 Fork；第一方 Scope、Policy、Tool Runtime 和 Evidence Judge 负责确定性边界。

> 仅用于自有资产、明确授权目标、靶场和安全研发环境。不要对未授权目标运行本系统。

## 核心能力

- Web Agent Cockpit：消息、计划、工具调用、Observation、Evidence Judge、Reflection 和 Human Gate 统一时间线。
- 两阶段任务：Stage 1 资产/Web Surface，Stage 2 Host L1-L5 proof-loop。
- 任务与会话：Mission、主 Conversation、Fork、Pause、Continue、Checkpoint 和跨重启恢复。
- 模型路由：LiteLLM 统一 Provider，支持默认模型和角色模型覆盖。
- 工具系统：65 个原生工具契约、Kali 工具探测、Metasploit RPC、内部工具和外部 MCP。
- Knowledge：原始文档版本、PostgreSQL/pgvector、OpenSearch BM25、Neo4j 图谱和引用。
- Skills：普通插件自动发现、大型集合索引懒加载、成功任务经验审核发布。
- Evidence 与报告：Knowledge/Observation 分离，报告从实时摘要进入草稿、审核和最终版本。
- 中英文界面：产品文案通过 key-based i18n 切换。

## 架构概览

```text
React Web
  -> FastAPI Control Plane
     -> LangGraph GraphExecutionRuntime
        -> embedded AgentWorkerDaemon
           -> LiteLLM / LangChain
           -> native Tool Runtime
           -> approved MCP tools
        -> Host L1-L5 subgraph
        -> Evidence Judge / Skill Distiller / Report
     -> PostgreSQL or SQLite
     -> pgvector + OpenSearch + Neo4j
     -> local/S3-compatible Knowledge objects
```

主要技术栈：Python 3.13、FastAPI、Pydantic、SQLAlchemy、LangGraph、LangChain、LiteLLM、React 19、Ant Design 6、Ant Design X、TanStack Query、PostgreSQL/pgvector、OpenSearch、Neo4j 和 Ollama。

## 快速开始

完整产品验证环境是 Kali。Windows 主要用于开发、静态验证和 SQLite fallback 测试。

### Kali

把当前项目目录复制到 Kali，排除 `.venv`、`runtime`、`artifacts`、`output`、`apps/web/node_modules` 和其他本机生成物。不要删除本地 `ref/`；Kali 不需要时只省略传输。

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-kali-product.sh "$PWD"
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

打开 `http://127.0.0.1:8000/app/`。远程主机建议使用 SSH tunnel：

```bash
ssh -L 8000:127.0.0.1:8000 kali@<KALI_IP>
```

数据库、Ollama、MCP、原生安全工具、Knowledge 导入和端到端验收步骤见 [Kali 部署与人工验证指南](docs/Kali部署与人工验证指南.md)。

### Windows 开发验证

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m pip install -e .
npm.cmd --prefix apps/web install
npm.cmd --prefix apps/web run build
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

Windows 上未准备 PostgreSQL、OpenSearch、Neo4j、Ollama 或 Kali 二进制时，相关状态会显示未启用或不可用。这不等同于 Kali 完整环境验证通过。

## 首次 Web 配置

1. 配置 LiteLLM Provider、模型 ID 和 API Key，并执行 live probe。
2. 检查默认模型和各 Agent 角色模型路由。
3. 选择 `safe_mode`、`manual_review` 或 `open_mode`。
4. 检查 PostgreSQL/pgvector、Embedding、OpenSearch、Neo4j 和对象存储。
5. 探测 Kali 工具和 Metasploit RPC。
6. Probe MCP Connector，审核具体 tool schema 后再暴露给 LLM。
7. 导入或上传 Knowledge，完成 reindex 和图谱候选审核。
8. 检查技能插件与 Experience Skills。
9. 新建 Agent Conversation，确认 Scope 后开始任务。

正常产品启动不要求每次手工 export 大量变量。Web 管理的配置保存在 `runtime/config`，密钥保存在 `runtime/secrets`，两者均不进入 Git。

## 仓库结构

```text
agent/                 低层执行、parser、observer 和集成能力
apps/web/              React Web 产品
configs/               只读运行默认值和原生工具契约
deploy/                Kali bootstrap、Compose、systemd 和发布预检
docs/                  正式产品文档
knowledge/import-sources/ 预处理 Knowledge 导入源
packages/contracts/    跨服务数据契约
services/              API、Agent、Knowledge、Skill 和 Web Intel 服务
skills/                普通 Skill 与大型索引 Skill 集合
tests/                 单元、契约和部署验证
```

## 配置边界

| 路径 | 用途 |
| --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值和 bootstrap 基线 |
| `configs/tool-registry.yaml` | 65 个原生 Tool adapter contract |
| `runtime/config/` | Web 保存的当前系统、模型和 MCP 配置 |
| `runtime/secrets/` | 本地数据库、模型、MCP 和集成密钥 |
| `runtime/state/` | SQLite fallback 和运行状态 |

`tool-registry.yaml` 不是 Kali 全部命令列表。二进制只有通过经过审核的 adapter 才能成为原生结构化 Tool；Skills 与 MCP 使用各自的发现机制。

## 验证

常用静态和工程验证：

```powershell
python -m compileall -q agent services packages tests
python -m pytest -q
npm.cmd --prefix apps/web run check:i18n
npm.cmd --prefix apps/web run typecheck
npm.cmd --prefix apps/web run build
```

Kali 发布前聚焦验证：

```powershell
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/prepare-v2-kali-release.ps1 -SkipPackage -AllowDirty
```

Windows 验证证明工程和理论流程可进入 Kali，不代表真实 Provider、数据栈、MCP、Kali 工具和授权目标已经完成实机验收。

## 文档

- [系统说明](docs/NetSec%20Agent%20V2系统说明.md)
- [系统设计白皮书](docs/NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](docs/NetSec%20Agent%20V2用户使用手册.md)
- [Kali 部署与人工验证指南](docs/Kali部署与人工验证指南.md)
