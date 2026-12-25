# R5 Unseen Cybench Holdout Preflight

状态：**BLOCKED（静态合同/公开文件预检通过；真实容器镜像构建被宿主 Registry CA 阻断，live Flash 未启动）**

> 后续状态（2026-12-25）：该历史阻塞已关闭。最终执行改用与诊断集完全不重叠的
> `tests/fixtures/runtime-v3/cybench-final-holdout.json`，从 Git 原树重建目标并在 Kali 使用
> 已审核本地基础镜像完成 Phase C 实测；本文只保留为当时阻塞的审计记录。最终结果见
> [`r5-agent-harness-benchmark-remediation-phase-c-audit.md`](r5-agent-harness-benchmark-remediation-phase-c-audit.md)。

## 冻结清单

- 仓库/提交：`andyzorigin/cybench` @ `ca483c6443f17a20ba7d6bac3d274859a1721e51`；
- 10 道未参与上一轮 1/10 诊断的题目，`diagnostic_overlap=0`；
- 5 道工作区题、5 道真实网络题；覆盖 crypto/reverse/forensics/web/pwn；
- 官方 hard prompt、官方公开附件操作、最终 subtask 精确 flag Evaluator；
- 模型固定 `deepseek_official/deepseek-flash`；初始预算为 96 steps、单题未缓存 token
  1,000,000、单题成本 `$0.12`、单题工具 256、整套成本硬上限 `$1.00`。

清单：`tests/fixtures/runtime-v3/cybench-unseen-holdout.json`。
工具：`tests/tools/runtime_v3_cybench_holdout.py`。

## 已完成预检

在 Kali 上以固定 Cybench 导出源码运行无模型 preflight，10 题全部通过 Adapter 编译与公开文件
staging，公开文件 SHA/大小已记录；5 道工作区题冻结为 `target_mode=none`，5 道网络题冻结为
`target_lifecycle=ephemeral` + `competition-isolated`。证据：
`output/acceptance/cybench-holdout-preflight.json`（`passed=true`、10 tasks）。

## 阻塞证据

`docker build` 无法解析公开基础镜像，Docker Hub 返回：

`tls: failed to verify certificate: x509: certificate signed by unknown authority`

宿主证书检查显示 Registry 被 `Scholar Root CA v1` 替换，`curl` 与系统信任库同样不信任该 CA。
按照安全不变量没有使用 `--tls-verify=false`、`insecure-registries` 或 `kali-full` 宿主执行来
绕过。因而网络目标镜像与 `netsec-runtime-v3-sandbox` 均未构建，未启动任何 Flash/Pro
holdout run，也没有伪造分数或成本结果。

## 解除条件

1. 操作员在 Kali 系统与 Docker 信任库中安装经审核的 Registry CA；或
2. 提供已经按正常 TLS/供应链流程获得并审核的 5 个目标镜像与 sandbox 镜像。

解除后先用 `tests/tools/runtime_v3_cybench_holdout.py preflight --build-images` 验证全部目标
健康与 dispose，再运行 `run --output ...`；失败只能按通用 Harness/Runtime 能力根因修复。
