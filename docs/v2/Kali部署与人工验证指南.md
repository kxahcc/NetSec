# NetSec Agent V2 Kali 部署与人工验证指南

状态：alpha 验证入口  
目标：让操作者可以把当前 V2 项目移动到 Kali VM，启动控制面，在浏览器里完成人工创建 Engagement、导入候选资产、批准资产、选择目标、预览 Host Pentest handoff 和 V1 invocation。

## 1. Windows 主机打包

在 Windows 仓库根目录运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\host\package-v2-for-kali.ps1
```

脚本使用 `git archive HEAD` 生成 zip 包，只包含已提交源码，不包含 `ref/`、`artifacts/`、运行证据、模型缓存、数据库卷或 secrets。

生成路径示例：

```text
artifacts\packages\netsec-agent-v2-codex-v2-development-<commit>.zip
```

把该 zip 复制到 Kali VM。

## 2. Kali VM 解包

在 Kali VM 中：

```bash
mkdir -p ~/netsec-v2
unzip netsec-agent-v2-*.zip -d ~/netsec-v2
cd ~/netsec-v2
```

## 3. Kali 端安装与预检

运行：

```bash
bash scripts/kali/bootstrap-v2-control-plane.sh
```

该脚本会：

- 创建 `.venv`
- 安装 `requirements.txt`
- 安装当前仓库为 editable 包
- 运行 V2 聚焦测试
- 打印控制面启动命令

也可以先只做语法检查：

```bash
bash -n scripts/kali/bootstrap-v2-control-plane.sh
```

## 4. 启动 V2 控制面

默认只绑定本机回环地址。快速验证可以使用内存 alpha store：

```bash
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8765
```

如果要验证重启恢复，使用本地 SQLite 开发库：

```bash
mkdir -p artifacts/dev
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8765 \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3
```

浏览器打开：

```text
http://127.0.0.1:8765/console/operator-console.html
```

可选：检查 Kali 内被动发现工具可用性：

```bash
curl http://127.0.0.1:8765/web-intel/passive-discovery/tools
```

如果需要从 Kali VM 外部访问控制面，不要直接绑定 `0.0.0.0`。当前 alpha 只允许在显式 `--auth-enabled` 时解除非回环绑定保护；正式认证还在后续 P8 硬化阶段。

## 5. 人工验证流程

在 Operator Console 中按顺序验证：

| 步骤 | 操作 | 预期结果 |
| --- | --- | --- |
| 1 | 创建 Engagement，输入授权 root domain | 页面显示 `ScopePolicySnapshot`，事件流出现 `engagement.created` |
| 2 | 点击 `Run passive discovery` | Handoff 面板显示 dry-run planned commands；资产表出现 scope seed candidates；事件流出现 `passive_discovery.completed` 和 `assets.ingested` |
| 3 | 点击 `Recommend skills` | Skill 面板展示 approved Skill 推荐，例如 `web-safe-recon`，用户可勾选 |
| 4 | 可选：手工导入额外候选资产，例如 `www.example.test` | 资产表出现 `candidate`，事件流出现新的 `assets.ingested` |
| 5 | 对 CDN/shared IP/cross-domain 等风险资产检查提示 | Handoff 面板显示 boundary assessment |
| 6 | 批准选中资产 | 资产状态变为 `approved`，事件流出现 `assets.approved` |
| 7 | Preview handoff | 事件流出现 `targets.selected` 与 `handoffs.previewed`，Handoff 面板显示 `PentestHandoff`、选中的 `skill_refs` 和 V1 `python -m agent run` invocation |
| 8 | 点击 `Prepare Host run` | Host Runs 表出现 `prepared` run；事件流出现 `host_run.prepared` 和 `host_runs.prepared`；当前不会自动执行 V1 |

当前 preview 不直接启动 V1 Host Pentest run。这样操作者可以先确认 Scope、资产、目标和命令，再进入后续 scheduler/Host Agent 执行阶段。

## 6. 验证结果回填

在 Kali VM 完成验证后，把以下信息回填到 `docs/v2/实现状态.md`：

| 字段 | 示例 |
| --- | --- |
| 包 commit | `1c42baf` |
| Kali Python | `python --version` |
| bootstrap 结果 | V2 聚焦测试通过/失败 |
| 控制面 URL | `http://127.0.0.1:8765/console/operator-console.html` |
| 数据库模式 | in-memory 或 `sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3` |
| 人工流程结果 | Engagement、candidate、approval、handoff preview 是否全部成功 |
| 证据 | 终端输出、页面截图、事件列表、handoff invocation |

## 7. 当前边界

- V1 runtime 与 `present` legacy 未改动。
- Host run 当前可从 Web 准备和持久化记录；实际启动 V1 进程、回传 checkpoint/证据和高危审批队列属于后续 scheduler 工作包。
- Web Asset Agent 当前具备被动发现 dry-run 框架、受控本地 runner、归一化、去重、边界确认和资产包构建；真实 OSINT connector 执行策略、主动探测、Nuclei safe templates 仍在后续工作包。
- Skill 当前具备 approved registry、上下文推荐和 Web 选择入口；自动草稿生成、脱敏评测、审核发布 UI 和 Knowledge/pgvector 语义检索仍在后续工作包。
- 控制面已支持内存 store 和 SQLAlchemy SQL store；SQLite 用于 alpha 重启恢复验证，PostgreSQL/pgvector 生产部署和 Knowledge 向量库仍在 P6/P8 前置工作中。
- Operator Console 是 alpha 静态入口；React/Vite 成熟 UI 会在该流程验证后继续实现。
