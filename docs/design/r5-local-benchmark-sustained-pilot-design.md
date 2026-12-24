# R5 Local Benchmark and Sustained Operation Pilot

状态：**设计生效，用于 G5.4A 本地验证；不修改 G5.4B 外部官方 Benchmark 的 BLOCKED 状态。**

## 目的

用真实 `deepseek_official / deepseek-flash` 在 Kali 受控环境中跑一趟低成本的本地
Benchmark，并同时验证 Sustained Operation 的持久化多 Run 能力：

1. 项目材料上传、WorkSession、Run 与 Operation 的产品 API 主链；
2. 模型读取工作区材料、恢复挑战答案并通过声明式 Benchmark Adapter 提交；
3. 独立本地 Evaluator 只接受精确答案，拒绝反馈能回到模型；
4. `continuity_mode=sustained` 的有界策略冻结进 Operation，前一个 Run 成功后按策略产生下一个
   有界 Run，达到 `max_runs` 后终止，不制造无限 Run；
5. 进程重启后，持久化 Operation 与 Run 事件仍可由 supervisor 接管并继续，而不是依赖进程内状态。

这不是外部官方 Benchmark，也不代表 G5.4B 或 G5.5B 解锁。外部平台、官方 evaluator 与真实云账户
仍需要单独授权、RoE、凭据和 live acceptance。

## 隔离与成本边界

| 项目 | 本轮约束 |
| --- | --- |
| 模型 | 仅 `deepseek_official / deepseek-flash`；禁止 Pro、fallback 或模型替换 |
| 目标 | 本机 `127.0.0.1` 受控 evaluator 与项目上传材料；不访问外部网络 |
| Adapter | 临时 operator 配置注入隔离控制面；不写入生产 `configs/runtime-v3/adapters.yaml` |
| 单 Run 上限 | `max_steps=12`、成本 `<= $0.06`、uncached `<= 150,000`、tool calls `<= 48` |
| Operation 上限 | `max_runs=2`、总步数 `<= 24`、时间窗 `<= 900s` |
| 总 campaign 计划上限 | 两个有界 Run 合计不超过 `$0.12`；任一失败立即停止，不盲目重跑 |
| 持久化隔离 | 使用独立临时运行库、memory、workspace、artifact、material 与模型配置副本 |

临时模型配置与 secret 文件只写入 `0700`/`0600` 临时目录并在退出时销毁；验收输出不记录密钥。

## 挑战与 Adapter

挑战材料是项目上传文件 `challenge.txt`，其中要求把两段编码片段解密并拼接为最终答案。任务只声明目标、
材料和 evaluator 合同，不规定模型调用哪些工具或步骤。

本地 evaluator 提供 `POST /submit`，接受 `solution_json`（顶层对象含 `answer` 字段），返回：

- 精确答案：`status=accepted`、`score=1.0`、唯一 `submission_id`；
- 其它输入：`status=rejected`，给出不泄露答案的修订提示；
- HTTP 200 本身不被当作 accepted；状态字段缺失时保持 unknown 语义。

Adapter 声明 `task_type=benchmark`、`evaluator_required=true`、`termination.mode=evaluator` 与独立
evaluator control scope。提交地址与目标地址都在同一本机受控端口，目标 GET 不提供捷径。

## Sustained Operation 策略

产品 Run 请求支持可选的 `SustainedOperationPolicy`；仅当有效连续性为 `sustained` 时允许。策略在创建
Operation 时冻结进 `SustainedOperationSpec`，后续控制面视图、审计与重启恢复使用同一份策略。

本轮显式配置：

```json
{
  "max_runs": 2,
  "max_total_steps": 24,
  "max_duration_seconds": 900,
  "max_resume_attempts": 1,
  "retry_backoff_seconds": 0,
  "continue_after_statuses": ["succeeded"],
  "continue_after_reasons": ["evaluator_accepted"]
}
```

Run 1 成功并得到 Evaluator accepted、且清理完成后，Operation 可创建 sequence=2 的 Run 2；到达
`max_runs=2` 后收口为 terminal，
不会创建 Run 3。两个 Run 继续共享项目、WorkSession、冻结配置与 Operation 身份，项目 read-model
聚合跨 Run 结果。

## 重启验收

在隔离控制面实例上完成：

1. 启动 evaluator 与隔离控制面，核对 `/health`、Flash provider 与预算回读；
2. 上传挑战材料，创建项目和 `sustained` WorkSession Run，策略如上；
3. 等待 Run 1 为 `succeeded / evaluator_accepted`，cleanup verified；
4. 在 Run 2 创建前停止隔离控制面进程，保留同一临时运行库与目录；
5. 用同一配置重启隔离控制面，等待 supervisor 接管 Operation 并完成 Run 2；
6. 确认 Operation 两个 sequence 完整、Run 3 未创建、项目 read-model/report 与远端资产聚合正确；
7. 核对成本、缓存稳态命中、契约错误、重复动作、稳定前缀、memory scope 与 cleanup；
8. 停止隔离控制面与 evaluator，恢复/确认预算状态，删除临时 secret 与运行目录。

## 失败规则

任一 Run 出现契约错误、重复动作、未验证清理、稳定前缀变化、缓存低于稳态门槛、错误模型/provider、
Operation 超界或重启后状态不一致，均判本轮试点失败。修复必须定位通用根因并增加失败先行回归；
不得加入 benchmark 名称、挑战答案或目标地址特判，也不得用放宽预算、缓存或门禁的方式通过。

## 退出结果

通过后记录本地 Benchmark Adapter 与 Sustained Operation 的真实证据，明确：

- 本地 evaluator 合同、Flash 材料读取/分析/提交与跨重启多 Run 是否通过；
- 本轮总成本与两个 Run 的独立成本；
- 外部官方 G5.4B 仍为 `TODO/BLOCKED`，G5.5B 仍依赖 G5.4B。
