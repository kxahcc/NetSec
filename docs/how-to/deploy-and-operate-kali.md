# 部署并运维 Kali 服务

本指南面向在单台 Kali 主机上部署和运行 NetSec Agent Runtime V3。开发、打包和静态检查可在任意平台
完成；真实 SSH、Kali 工具链、Knowledge 容器与授权目标验证通常在 Kali 上执行。

## 部署形态

| 组件 | 默认形态 | 说明 |
| --- | --- | --- |
| 控制面与 Web | `deploy/scripts/kali/start-control-plane.sh` | FastAPI、`/app/` 静态控制台与 Runtime V3 API |
| Runtime V3 状态 | SQLite | 默认位于 `runtime/state/netsec-runtime-v3.sqlite3` |
| 工作区 | `runtime/runtime-v3-workspaces/` | 每个 Run 的隔离工作目录 |
| 项目材料 | `runtime/runtime-v3-project-materials/` | 项目上传与 Git 材料的不可变拷贝 |
| 产物 | `artifacts/runtime-v3/` | Evidence、Artifact 与导出文件 |
| 配置与密钥 | `runtime/config/`、`runtime/secrets/` | durable、不可提交 |
| Knowledge 栈 | Docker Compose | PostgreSQL/pgvector、Neo4j、OpenSearch、TEI reranker；按能力启用 |

控制面只监听 `127.0.0.1`。远程访问使用 SSH 隧道，例如
`ssh -L 8000:127.0.0.1:8000 kali@<host>`，然后打开 `http://127.0.0.1:8000/app/`。

## 首次准备

Kali 上需要：

- Python 3.13+；
- Node.js 22+、npm；
- Docker Engine 与 Compose 插件（使用容器或 Knowledge 栈时）；
- git、curl、jq、build-essential。

执行一次 bootstrap：

```bash
cd /home/kali/netsec
bash deploy/scripts/kali/bootstrap-kali-product.sh
```

脚本创建或复用 `.venv/`、安装依赖、构建 Web、执行聚焦 smoke 检查，并准备 Knowledge/MCP 配置。
可选能力包缺少的工具应显示 `unavailable`，不应阻止核心启动。

## 安装发布包

Windows 主机可生成发布包：

```powershell
npm --prefix apps/web run build
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/prepare-runtime-v3-kali-release.ps1
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/package-runtime-v3-for-kali.ps1
```

在 Kali 上，解压前先校验：

```bash
unzip <package>.zip -d netsec-agent-runtime-v3
cd netsec-agent-runtime-v3
bash deploy/scripts/kali/verify-package.sh --strict-clean
```

`verify-package.sh` 只读，不安装包、不启动服务、不调用模型。

## 启动、重启与停止

```bash
export PATH="$HOME/.local/bin:$HOME/go/bin:$HOME/.cargo/bin:/usr/local/bin:$PATH"
source .venv/bin/activate
bash deploy/scripts/kali/start-control-plane.sh
```

脚本会：

1. 校验 Git checkout 干净且不落后于上游；
2. 在需要时重建 Web；
3. 停止旧控制面并等待端口释放；
4. 启动认证态控制面并写出 `/tmp/netsec-control.pid`；
5. 等待 `/health` 就绪，并尝试幂等同步仓库知识。

停止前先在 Web 中暂停/取消活跃 Run，再停止控制面；需要时再停止 Knowledge 栈。状态在 SQLite 与
workspace 中，重启不会重放已完成副作用。

需要无人值守进程守护时，运行轻量 watchdog：

```bash
nohup bash deploy/scripts/kali/watch-control-plane.sh > /tmp/netsec-watchdog.log 2>&1 &
```

它每 15 秒请求一次公开的 `/health`，仅在连续两次失败后调用受保护的重启脚本，避免单次网络抖动引发
重启风暴。它不会读取 `/`（认证启用后该路径会合法返回 401），也不会管理或写入任何外部工具的默认
凭据；可用 `NETSEC_WATCH_INTERVAL`、`NETSEC_WATCH_FAILURE_THRESHOLD` 与 `NETSEC_HEALTH_URL` 调整
巡检条件。

认证默认启用。知识同步需要一次性环境变量，不写盘：

```bash
NETSEC_ADMIN_PASSWORD='<admin password>' python deploy/scripts/kali/sync_repo_knowledge.py
```

也可以用短期 `NETSEC_AUTH_TOKEN`。未提供凭据时同步会明确跳过，不让启动被 401 阻断。

## 健康与能力回读

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/app/
```

受认证保护的接口要在 Web 会话或有权限的测试客户端中读取：

- `/tool-inventory?environment_profile=kali-full`；
- `/runtime-v3/operator/environment-profiles/kali-full/readiness?probe=true`。

不要用本机 PATH 结果冒充远端 VM 的工具状态。Kali 宿主/控制面与远端 SSH VM 是不同执行边界。

## 备份、升级与回滚

升级前：

1. 确认无活跃 Run；
2. 备份 `runtime/state/`、`runtime/config/`、`runtime/secrets/` 与必要的 `artifacts/`；
3. 记录当前 HEAD、服务 `/health` 与门禁结果。

升级 Git checkout：

```bash
cd /home/kali/netsec
git pull --ff-only origin main
bash deploy/scripts/kali/start-control-plane.sh
```

升级后按顺序回读：基础服务 → `/health` 与 `/app/` → `/tool-inventory`/readiness → Knowledge →
一个有界任务。回滚只替换代码与只读配置，保留 durable 目录；数据库 schema 不兼容时需要明确的恢复步骤，
不能靠覆盖活跃 SQLite 文件“回滚”。

## 临时产物与磁盘巡检

不要配置定时清理任务。每个较大阶段结束后执行 dry-run，再按需 apply：

```bash
python scripts/cleanup_dev_tmp.py --older-than-hours 24
python scripts/cleanup_dev_tmp.py --older-than-hours 24 --apply
```

清理器只匹配已知临时模式，不触碰 `runtime/{config,secrets,state}`、`skills/`、`knowledge/`、
活跃 Docker 卷或未知文件。终态 Run 的旧 workspace/artifact 使用
`scripts/runtime_v3_retention.py` 的 dry-run/apply 流程，事件真值与 Evidence 身份不由临时清理器删除。

最低磁盘预警：控制机 < 20 GB，Kali `/` < 10 GB，`/tmp` < 1 GB。大型安装前确认目标根盘至少
15 GB、临时目录至少 3 GB；不满足时先评审可回收数据，不要强装重型工具。

Knowledge / PostgreSQL / Neo4j 的活跃数据卷不能按缓存盲删。需要清理旧 V2 表或大对象时，先备份、
核验哈希、确认无引用，再执行数据库级操作。

## 常见问题

- **端口未启动**：查看 `/tmp/netsec-control.log` 与 PID；确认 `.venv`、依赖和端口占用。
- **Web 空白**：确认 `apps/web/dist/index.html` 存在且不是旧构建；重新运行
  `npm --prefix apps/web run build`。
- **工具不可用**：查看 `netsec env check <profile> --probe`、`/tool-inventory` 和进程 PATH；不要
  用错误 adapter 静默替换。
- **认证 401**：这是默认安全行为；通过 Web 登录或受控短期 token 访问，不要把认证长期关闭。
- **Knowledge 异常**：检查 `docker ps`、Compose 日志、端口和密码；默认 BM25 不依赖 embedding/reranker。
