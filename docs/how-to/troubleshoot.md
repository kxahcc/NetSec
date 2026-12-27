# 诊断与故障排查

先收集事实，再改变配置。不要用删除数据库、关闭认证或绕开 Scope 的方式“让它先跑起来”。

## 第一步：确认层和状态

```bash
netsec doctor
netsec doctor --probe
netsec serve --check
curl -fsS http://127.0.0.1:8000/health
```

`doctor` 检查 Python、核心依赖、home 布局、profile、浏览器、控制面、Web build、SSH 与 Docker。
`--probe` 会增加有界进程、Chromium 和所选环境的探测。

## 常见现象与定位

| 现象 | 优先检查 | 正确处理 |
| --- | --- | --- |
| 控制面不能启动 | Python 3.13、`.venv`、端口占用、`netsec serve --check` | 修复依赖/端口，查看启动 stderr |
| `/app/` 空白或 404 | `apps/web/dist/index.html`、构建日志 | 运行 `npm --prefix apps/web ci` 与 `build` |
| API 返回 401 | 认证默认开启 | 在 Web 登录或使用受控短期 token；不要长期 `--no-auth` |
| 模型未配置 | Provider、模型名、`auth_env`、secret 是否存在 | 用设置页“检查配置/测试模型连接”验证 |
| 模型连接失败 | Base URL、API Path、网络、证书、额度 | 记录真实错误；失败不能标成任务成功 |
| 工具显示 unavailable | `netsec env check <profile> --probe`、`/tool-inventory` | 在正确执行环境安装工具或声明外部 CLI |
| 远端能力显示 unavailable | SSH、known_hosts、worker、远端路径、浏览器路径 | 修复远端依赖；不允许静默回退本机 |
| Scope 被拒绝 | 目标规范化、项目 allowed roots、RoE | 只接受明确授权范围；不得绕过 scope check |
| Run 等待审批 | Approval 队列与动作 effect class | 由有权限的操作员批准/拒绝并保留审计 |
| 预算耗尽 | Run summary 中各上限与已用量 | 通过“补充预算并继续”扩展同一 Run |
| 重启后 Run 未继续 | SQLite、lease、checkpoint、服务进程 | 通过恢复路径处理；不要手工清 lease 表 |
| Knowledge 无结果 | 默认策略、索引状态、来源审核状态 | 先确认 BM25/索引/激活源，再考虑可选混合后端 |
| PostgreSQL/Neo4j 占空间 | 表/卷大小与备份 | 先审计和备份，再针对旧表或可重建缓存处理 |
| Windows 目录发布失败 | 瞬时文件占用或权限 | 使用项目内置有界重试；确认不是持久权限问题 |

## 运行层诊断

在 Run 详情查看状态、时间线、Agent Tree、Observation、Evidence、审批和报告。需要自动化采集时：

```bash
python tests/tools/runtime_v3_acceptance_report.py \
  --database <sqlite> --run-id <run_id> --output-dir <dir>
```

不要通过直接读取模型回复判断成功；以事件、Evidence、Verdict、Evaluator 和终态投影为准。

## 环境与依赖诊断

```bash
netsec env list
netsec env check kali-full --probe
python deploy/scripts/kali/check-tooling.sh --json
```

在控制面启动时，Web/API 边界还可读取 `/tool-inventory` 与环境 readiness。缺失的可选工具保持
`unavailable`；不要把其他工具的替代输出伪装成该能力成功。

## 磁盘与临时目录

```bash
python scripts/cleanup_dev_tmp.py --runtime-generated
df -h
```

只清理明确匹配的临时物。`runtime/{config,secrets,state}`、活跃 `workspaces/`、Evidence/Artifact、
`skills/`、`knowledge/` 与 Docker 活跃卷不能当作缓存删除。

## 提交问题时应附带

- `netsec doctor --json` 的脱敏结果；
- `/health` 的 `status`、`build_revision` 和 `auth_enabled`；
- 相关 Run ID、状态、terminal reason 与时间线摘要；
- 失败命令、错误类型和最小复现；
- 不要附带 API Key、密码、Cookie、私人私钥或未脱敏的目标数据。

