# 配置与存储路径

Runtime V3 将只读产品定义、操作员配置、密钥和运行状态分开保存。

## 配置层次

1. 根目录 `configs/runtime-v3/` 与 `configs/shared/`：版本控制的只读默认值；
2. `runtime/config/`：Web/CLI 保存的操作员覆盖；
3. `runtime/secrets/` 或 Secret Store：只写凭据；
4. 环境变量：模型默认值、服务绑定、部署期认证和可选覆盖；
5. 项目/会话/Run 冻结快照：只能收紧上级边界，并记录在 Run 中。

## 重要配置文件

| 文件 | 作用 |
| --- | --- |
| `configs/runtime-v3/defaults.yaml` | 默认环境、SQLite、workspace、artifact、上下文、admission、packs |
| `configs/runtime-v3/control-plane.yaml` | 产品服务默认值、Knowledge 后端、MCP 目录 |
| `configs/runtime-v3/environment-profiles.yaml` | 内置执行环境档位 |
| `configs/runtime-v3/presets.yaml` | Agent/专业模式起始 Preset |
| `configs/runtime-v3/domain-agents.yaml` | 领域 Role、能力归属与委派 |
| `configs/runtime-v3/adapters.yaml` | 声明式 Benchmark/Evaluator Adapter |
| `configs/shared/model-pricing.json` | 内置模型价格与推理能力覆盖 |
| `runtime/config/system.json` | 操作员系统设置 |
| `runtime/config/model-provider.json` | 操作员 Provider/模型/角色默认路线 |
| `runtime/config/mcp-connectors.yaml` | 外部 MCP 连接器元数据 |
| `runtime/config/onboarding.json` | 首次配置完成/跳过标记，不含密钥 |

## Durable home

仓库开发布局保留既有路径：

```text
runtime/state/                         SQLite 状态与审计
runtime/config/                        操作员配置
runtime/secrets/                       只写密钥
runtime/runtime-v3-workspaces/         Run workspace
runtime/runtime-v3-packages/           任务包
runtime/runtime-v3-project-materials/  项目材料
artifacts/runtime-v3/                  不可变产物
knowledge/inbox/                       可选 Knowledge 入口
```

使用 `netsec init --home <dir>` 创建独立 home 时，布局位于该目录下：

```text
<home>/netsec-home.json
<home>/config/
<home>/secrets/
<home>/state/
<home>/artifacts/
<home>/workspaces/
<home>/packages/
<home>/materials/
<home>/knowledge/inbox/
<home>/logs/
```

`runtime/{config,secrets,state}` 与自定义 home 中的 durable 内容是运行真值，迁移前必须备份，不得由临时
清理脚本删除。

## 环境变量

常用变量：

| 变量 | 用途 |
| --- | --- |
| `NETSEC_HOME` | CLI 默认 durable home |
| `NETSEC_HOST` / `NETSEC_PORT` | `netsec serve` 默认监听 |
| `NETSEC_AUTH_ENABLED` | 阶段启动脚本的认证开关；默认启用 |
| `NETSEC_ADMIN_PASSWORD` | 管理员初始化/一次性知识同步；不要持久化到仓库 |
| `NETSEC_AUTH_TOKEN` | 受控部署的一次性 Bearer session |
| `NETSEC_LLM_PROVIDER` / `NETSEC_LLM_MODEL` / `NETSEC_LLM_BASE_URL` / `NETSEC_LLM_API_PATH` / `NETSEC_LLM_AUTH_ENV` | 模型默认值 |
| `NETSEC_RUNTIME_V3_AUTO_RECOVER` | 控制自动恢复，`0` 时关闭 |
| `NETSEC_RUNTIME_V3_SANDBOX_IMAGE` | 隔离容器镜像覆盖 |

运行时真正采用的路径与值会出现在系统状态、`doctor`、Run freeze 或 readiness 中。环境变量或 UI 配置
以实际 readback 为准，不从文档猜测。

