# HTTP API 与运行事件

控制面是 FastAPI 应用，默认监听 `127.0.0.1:8000`。实时路由与字段以 `/openapi.json`、`/docs` 和
`docs/runtime-v3-contracts/` 为准；本页提供稳定分组索引。

## 认证

- 默认启用单本地管理员认证；
- 浏览器使用 HttpOnly session cookie；
- 自动化可使用受控获取的短期 Bearer session；
- `/auth/status`、`/auth/setup`、`/auth/login`、`/auth/logout`、`/auth/me`、`/auth/password` 提供服务；
- `/health` 用于存活探测；`/app/` 是产品前端。

未认证访问受保护 API 返回 401。不要为脚本方便长期关闭认证。

## 状态与能力

| 路由 | 用途 |
| --- | --- |
| `GET /health` | 服务、构建版本、内存与能力摘要 |
| `GET /system/status` | 数据库、模型、Knowledge、工具和项目概况 |
| `GET /tool-inventory?environment_profile=<id>` | 工具分层、callable、依赖与安装来源 |
| `GET /runtime-v3/operator/environment-profiles/{id}/readiness?probe=true` | 执行环境 readiness 与能力问题 |
| `GET /runtime-v3/operator/environment-profiles/{id}/executables` | 指定环境中有界可执行文件发现 |

## 模型与设置

| 路由 | 用途 |
| --- | --- |
| `GET/PUT /model-provider` | 全局默认 Provider/模型/预算与 API Key 写入 |
| `GET /model-provider/capabilities`、`/models`、`/choices`、`/v3-roles` | 能力、目录、可选项与角色状态 |
| `GET /model-provider:probe`、`POST /model-provider:check` | 真实连接/配置检查 |
| `PUT /model-provider/roles/{role}` | 角色模型能力画像/默认路由 |
| `GET/PUT /runtime-policy`、`/runtime-config` | 全局运行策略与服务配置 |

## 项目与运行

Runtime V3 Router 统一挂载在 `/runtime-v3`：

| 区域 | 典型路由 |
| --- | --- |
| 项目 | `GET/POST /projects`、`GET/PATCH /projects/{id}` |
| 范围与策略 | `/scope-roots`、`/resource-policy`、`/resource-matrix`、`/config-snapshots` |
| 材料 | `/materials:upload`、`/materials:git`、`/materials/{material_id}`、`/preview` |
| 会话 | `/work-sessions`、`/work-sessions/{id}/runs` |
| Run | `/runs`、`/runs/{run_id}`、`:pause`、`:resume`、`:cancel` |
| 观察与结果 | `/timeline`、`/agent-tree`、`/evidence`、`/artifacts`、`/report` |
| 详情读取 | `/projects/{id}/overview`、`/read-model`、`/assets`、`/coverage`、`/findings`、`/analytics`、`/dossier` |
| 审批与操作 | `/approvals/{id}`、`/operations/{id}` 与 pause/resume/cancel |

## Knowledge、MCP、Skills

- Knowledge：`/knowledge/catalog`、`/sources`、`/documents`、`:search`、`:reindex`、`/graph`、`/evaluations`；
- MCP：`/mcp-connectors`、`/{server_id}:probe`；
- Skills：`/skills`、`/skills:search`、`/{skill_name}/detail`。

这些路由是否可用受控制面依赖、功能开关、凭据和项目策略共同约束。

## 运行状态与事件

Run 状态来自追加式事件流，不由模型文本推断：

- 创建与启动：`run.created`、`run.started`、`agent_instance.started`；
- 决策与动作：`model.decision`、`step.completed`、`action.accepted`、`action.rejected`；
- 工具：`tool.started`、`tool.completed`、`tool.failed`；
- 观察与证据：`observation.recorded`、`artifact.created`、`evidence.bound`；
- 判定与交付：`claim.submitted`、`verdict.recorded`、`evaluator.feedback`、`report.started`、`report.completed`；
- 控制与终态：`approval.requested`、`approval.decided`、`run.paused`、`run.cancelled`、`run.finished`、`run.resumed`。

事件顺序、哈希链、幂等键、checkpoint、lease 与恢复约束见
[03-events-checkpoint-recovery.md](../runtime-v3-contracts/03-events-checkpoint-recovery.md)。

