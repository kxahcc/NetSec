# R5 Agent Harness Benchmark Remediation — Phase B Audit

状态：**VERIFIED（隔离执行边界与 ephemeral target 生命周期）；未参与调优的 Cybench holdout 尚未采集，整体 benchmark remediation 保持 OPEN**

代码实现提交：`44b90fea271bbbb3943186f39fa7b9ccf6c0c018`

## 1. 本阶段解决的问题

Phase A 关闭了工作区任务的假 target、寿命和输入合同问题；Phase B 处理真实
competition/web/pwn 场景的另一半系统问题：

- challenge target 不再伪装为持久生产资产，因此不要求模型对临时容器执行逐动作
  baseline/rollback/readback；
- 本地 shell、Python 和交付二进制等 raw execution 不再运行在控制面宿主上，而是进入隔离
  Docker 工具容器；宿主 Docker socket、模型 secret 路径、benchmark 私有工作树和其他项目材料
  不进入容器；
- 临时 challenge 容器由平台 provision、健康检查、恢复、reset 与 dispose；销毁必须由
  Docker inspect 证明容器和 per-Run 内部网络均不存在；
- 清理权威在 Kernel 写入终态之前生效；清理失败或不可验证时，成功 Run 必须降级为
  `partial/cleanup_unverified`，不能先报成功再补写非权威记录。

## 2. 架构实现

### 2.1 合同

- 新增 `TargetLifecycleMode: persistent | ephemeral`；`TaskAdapterSpec` 默认
  `persistent`，保持现有行为；
- 新增 `ManagedTargetSpec`，只允许描述容器镜像、服务端口、协议、健康路径、启动命令、
  非宿主环境值和资源上限；没有 host mount、Docker socket 或宿主环境继承字段；
- `ephemeral` 只允许带 Evaluator 的 `ctf/benchmark` Adapter，并要求 `managed_target`、
  非空隔离 `environment_id`，拒绝固定 target、调用方 target/scope 和 live policy；
- `TaskSpec` 与 `RunSummary` 保存 `target_lifecycle`；catalog 暴露 Adapter 的
  `target_lifecycle` 与 `environment_id`；
- 产品入口选择 ephemeral Adapter 时自动锁定对应隔离 environment profile；前端隐藏并清空
  目标输入，显示平台托管临时目标说明，Run 头部显示临时目标标识。

### 2.2 平台目标管理器

`services/execution/netsec_execution_service/target_lifecycle.py` 实现：

1. 根据 Run/Adapter 生成确定性容器名和 per-Run Docker network；
2. 创建 `--internal` 网络，目标容器不发布 host 端口；
3. 启动后从 Docker inspect 逐项验证：
   - 非 privileged、只读根文件系统；
   - `CapDrop` 包含 `ALL`；
   - `SecurityOpt` 包含 `no-new-privileges`；
   - 不共享 host PID 或 host network；
   - 没有 bind/volume host mount；
   - 仅连接该 Run 的内部网络；
   - Run/Adapter/lifecycle/spec digest 标签全部匹配；
4. 健康探测通过后才暴露 `http://<container-ip>:<port>`；
5. 暂停恢复时同时校验容器、网络、spec digest 与地址；地址变化或容器缺失拒绝不安全恢复；
6. `reset` 使用平台控制的容器重启并重新健康确认；
7. `dispose` 删除容器和网络，再分别 inspect；只有两者均不存在才返回
   `cleanup_verified=true` 的 `netsec.runtime_v3_target_lifecycle_proof/1`。

### 2.3 隔离执行环境

`configs/runtime-v3/environment-profiles.yaml` 新增 `competition-isolated`：

- `kind=container`、`network_policy=isolated_container`、
  `filesystem_policy=container_workspace`、`supports_browser=false`；
- `container.mode=docker`，工具进程由 `ContainerProcessRunner` 启动：只读根、drop all
  capabilities、`no-new-privileges`、CPU/内存/PID/`/tmp` 限制、空环境 allowlist、仅挂载
  per-Run 工作区；
- 目标管理器把同一个 per-Run internal network 写入冻结任务环境，使工具容器既可访问目标，
  又没有外网默认路由；
- `kali-full`、remote shell、`container.mode=current`、无真实
  `ContainerProcessRunner` 或不支持隔离的情景全部 fail closed；没有 Host fallback；
- 新增基线隔离镜像定义 `deploy/runtime-v3/sandbox/Dockerfile`，部署方也可通过
  `NETSEC_RUNTIME_V3_SANDBOX_IMAGE` 配置自己审核过的镜像。

### 2.4 ToolRuntime、Kernel 与 Headless 生命周期

- `ToolRuntime` 对指向 ephemeral target 的 network action 记录 scope、effect、evidence 与
  `side_effect_possible`，但将 `cleanup_required` 保持为 false，并写入
  `cleanup_authority=platform_run_boundary`；不再创建逐动作 MutationRecord；
- 持久目标的 baseline/mutation/rollback/readback 代码路径保持不变，并由回归测试锁定；
- Kernel 新增 `terminal_cleanup` port。清理在 report/terminal event 之前执行，先追加
  `target.disposed`，再写 `run.finished`/`run.cancelled`；未通过清理证明的成功 Run 降级为
  `partial/cleanup_unverified`；
- `run.paused` 不销毁目标；恢复时由平台重新校验同一目标；
- Headless 与产品控制面共享同一目标合同和清理语义；便携发布包现在包含
  `netsec_execution_service`，便携任务可以真实导入并执行隔离环境逻辑。

### 2.5 结构边界修正

全量单元发现聚合文件越过机械边界后，没有修改门限，而是拆出职责：

- Kernel 的 mutation-state 推导拆到 `agent/kernel/lifecycle_state.py`；
- Kernel 的终态清理 port 逻辑拆到 `agent/kernel/terminal_lifecycle.py`；
- 控制面的临时目标协调器拆到 `runtime_v3_target_lifecycle.py`；
- 冻结请求校验拆到 `runtime_v3_run_validation.py`；
- Headless 的临时目标准备拆到 `headless_target_lifecycle.py`。

最终相关文件均回到既有机械边界内。

## 3. 失败先行与回归覆盖

新增或扩展的自动化覆盖包括：

- ephemeral target 的 provision、Docker argv 边界、内部网络、inspect 隔离校验、恢复、
  reset、dispose 证明与清理失败；
- ephemeral 任务拒绝外部传入 target、`kali-full` 或其他错误 environment profile；
- ToolRuntime 对 ephemeral network action 使用平台清理权威，同时持久目标仍被
  `baseline_required` 阻断；
- Kernel 的 `target.disposed` 必须早于 `run.finished`，清理失败必须转为
  `partial/cleanup_unverified`；
- 产品 API catalog、environment 自动选择、Run 任务冻结与非法请求拒绝；
- Headless 中 `target.provisioned -> target.disposed -> run.finished` 的真实顺序；
- 前端 ephemeral target 文案、表单隐藏/清空、环境同步与双语事件标签；
- `competition-isolated` profile 的镜像环境变量解析和隔离合同；
- portable bundle 实际解压运行，确认新执行服务随包交付。

## 4. 完整门禁

在 clean 提交 `44b90fea271bbbb3943186f39fa7b9ccf6c0c018` 上运行：

```text
python tests/gates/release_regression_gate.py --output output/acceptance/release-gate-r5-agent-remediation-phase-b.json
```

结果：

- unit：`1444 passed, 2 skipped`；
- guard：`42 passed`；
- Runtime V3 R1 gate：`335 passed`；
- frontend typecheck / build / i18n / bundle budget：全部通过；
- `failures=[]`、`passed=true`。

## 5. Kali 部署与真实 Docker 探针

Kali `/home/kali/netsec` 已 fast-forward 到 `44b90fea2`，标准启动脚本重建前端并通过 i18n、
标签、分页、时间/数字格式和 bundle budget；`/health` 回报
`build_revision=44b90fea2`、`status=ok`。生产模型路线仍为
`deepseek_official/deepseek-flash`，无活跃 Run/项目测试残留。

在 Kali 上使用不依赖外网拉取的最小静态 Go 镜像完成真实 Docker 探针，结果：

- 工具容器内 `/var/run/docker.sock` 不存在；
- 宿主 secret 路径 `/home/kali/netsec/runtime/secrets/model-provider.env` 不存在；
- 即使控制面 Python 进程显式设置 `DEEPSEEK_API_KEY=host-secret-must-not-leak`，容器内
  `host_env_present=false`、`host_env_nonempty=false`；
- `/workspace/probe.txt` 可见，根文件系统写入失败，只有 `/tmp` 可写；
- 离线模式和 per-Run internal network 模式下 `1.1.1.1:53` 均不可达；
- 工具容器访问目标 `http://172.18.0.2:8080` 成功，HTTP 200，响应
  `probe-target-ready`；
- `dispose` 返回 `cleanup_verified=true`、`container_absent=true`、`network_absent=true`；
- 独立执行 `docker container inspect` 与 `docker network inspect` 均确认对象不存在；
- 探针临时目录、容器、网络和本地镜像已清理。

可复现工具位于 `tests/tools/runtime_v3_docker_isolation_probe.py`，命令形态：

```text
python tests/tools/runtime_v3_docker_isolation_probe.py --output <proof.json>
```

该工具强制 `CGO_ENABLED=0` 构建本地 scratch 探针镜像，不接受外网镜像拉取，并在退出前
移除镜像与临时目录。

## 6. 尚未关闭的边界

- 本轮没有运行新的未参与调优 Cybench holdout，因此不能给出最终 benchmark 分数或宣称
  Agent 能力上限已解决；
- 真实 Cybench 挑战仍需由外部 Adapter 配置注入平台托管的 `managed_target`，生产默认
  `configs/runtime-v3/adapters.yaml` 保持为空；
- 标准 Docker Registry 的 TLS/CA 环境问题如仍存在，不影响本次“本地静态镜像 + 真实 Docker
  隔离”验收，但部署方需按自己的 CA/镜像供应链构建 `netsec-runtime-v3-sandbox`。

## 7. 结论

Phase B 的隔离执行边界、平台托管 ephemeral target 生命周期、终态清理权威、产品入口、Kali
真实 Docker 验证与便携包交付均已实现并验证，标记 **VERIFIED**。整体 R5 benchmark
remediation 仍为 **OPEN**，下一项是用未见 Cybench holdout 在固定预算下复测能力、成本、
cache 与清理结果。
