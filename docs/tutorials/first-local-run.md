# 首次本地启动

这个教程从干净检出开始，带你启动本地控制台，配置一个模型，创建授权项目，并用 Agent 对话完成
一个只读的本地 Run。教程结束时，你应当能看到实时时间线、工具记录、证据绑定和最终报告。

> 教程只操作你自己启动的 `127.0.0.1` 服务。真实目标必须具有明确授权；不要用示例步骤扫描公网或
> 未授权主机。

## 开始前

准备以下工具：

- Python 3.13 或更高版本；
- Node.js 22 或更高版本与 npm；
- Git；
- 一个可用的模型 Provider 和 API Key（用于真实模型运行）。

Docker、Playwright、Kali 专有能力与 Knowledge 容器不是启动控制面的前置条件。缺失的扩展能力会
在 readiness 中明确显示，不会静默回退到别处。

## 1. 安装本地产品层

在仓库根目录创建虚拟环境。POSIX shell：

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[control-plane,model-litellm,capabilities]"
```

PowerShell：

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[control-plane,model-litellm,capabilities]"
```

构建前端：

```bash
npm --prefix apps/web ci
npm --prefix apps/web run build
```

**检查点**：`apps/web/dist/index.html` 已生成。之后仍可安装 `browser`、`knowledge` 等可选层。

## 2. 初始化并诊断

```bash
netsec init
netsec doctor --probe
```

`netsec init` 不会覆盖已有配置或数据库。`doctor` 会报告 Python、目录、模型配置、执行环境和依赖
状态；`unavailable` 是真实结果，不等同于命令执行失败。

## 3. 启动控制面

```bash
netsec serve
```

默认只监听 `127.0.0.1:8000`，认证默认开启。浏览器打开
`http://127.0.0.1:8000/app/`。第一次打开时设置本地 `admin` 密码并登录。

在另一个终端启动一个完全位于本机的目标，供后续只读观察：

```bash
python -m http.server 8080 --bind 127.0.0.1
```

## 4. 配置一个模型

进入 **系统设置 → 默认模型**：

1. 选择 Provider 和模型，填写 Base URL、API 路径、认证环境变量名与 API Key；
2. 设置全局预算；预算耗尽后仍可在单个 Run 上显式补充并继续；
3. 点击“检查配置”或“测试模型连接”；
4. 保存默认模型。

模型目录与凭据由系统设置统一拥有。项目和会话后续只能从允许范围内选择或收窄，不能扩大边界。

**检查点**：模型状态显示已配置，连接检查返回成功。若密钥错误，系统会保留失败事实而不会把 Run
标记为成功。

## 5. 创建首个授权项目

进入 **项目管理 → 新建项目**：

1. 名称填写“本地首个目标”；
2. 授权目标填写 `http://127.0.0.1:8080`；
3. 目标语境选择“实验靶场”，风险模式选择人工审批或安全模式；
4. 选择项目默认执行环境；本地首次运行可选 `kali-full` 或在当前系统可用的本地档位；
5. 按需上传文件、压缩包或导入 Git 仓库；材料会在每次 Run 启动时冻结并复制到 workspace 的
   `inputs/`；
6. 确认创建。

**检查点**：项目详情显示授权范围、配置版本和本次选择的默认环境。项目创建本身不会启动 Run。

## 6. 发起一个只读 Agent 任务

进入 **Agent 对话**，选择刚才的项目，在“本次运行配置”中确认模型、思考强度、执行环境和预算，
然后输入：

```text
在已授权项目范围内，对 http://127.0.0.1:8080 做只读页面标题和响应头观察。
不要执行变更操作；将观察绑定为证据，并生成一份简短报告。
```

提交后按页面要求确认授权。平台先检查 Scope、RoE、环境和能力前置条件，再创建 Run。

**检查点**：

- 对话出现 Run 卡；
- 运行详情状态从 `planned/running` 进入终态或等待审批；
- 时间线包含模型决策、工具动作、观察、证据与报告事件；
- 如出现预算耗尽，可从 Run 详情打开“补充预算并继续”，继续同一个 `run_id`；
- 如出现明确失败，界面显示错误类型与原因，不伪装成功。

## 7. 检查结果并结束

在运行详情查看：

1. Agent Tree 与各实例状态；
2. 工具调用、Observation、Evidence、Artifact；
3. 确认发现是否已通过 Judge 判定；
4. 最终报告与导出入口。

回到启动 `netsec serve` 和 `python -m http.server` 的终端，按 `Ctrl+C` 停止服务。`runtime/` 中的
数据库、配置和审计状态会保留。不要在临时清理时删除 `runtime/{config,secrets,state}`。

## 下一步

- [配置模型与预算](../how-to/configure-models-and-budgets.md)
- [配置执行环境](../how-to/configure-execution-environments.md)
- [管理项目、材料与会话](../how-to/manage-projects-materials-and-sessions.md)
- [运行、监控与恢复任务](../how-to/run-monitor-and-recover-tasks.md)
- [Kali 部署与运维](../how-to/deploy-and-operate-kali.md)
