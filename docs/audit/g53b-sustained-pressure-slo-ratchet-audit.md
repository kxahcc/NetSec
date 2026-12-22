# G5.3B 持续作业、多项目/多会话压力与 SLO Ratchet 审计（2026-12-22）

- 状态：**VERIFIED**。
- 设计卡：`docs/design/g53b-sustained-pressure-and-slo-ratchet-design.md`。
- 实现/测试 clean commit：`2a66c8f9cb23fa3e1b78118de47bcff6fc352d9a`。

## 1. 收口结论

G5.3B 已在同一 Runtime V3 Kernel/Harness/RunManager/Sustained Operation/Admission/
retention 边界上完成多项目、多会话、后台续跑、取消隔离、容量阻塞后续跑、长历史恢复、
operation 调度公平性和终态文件 retention 收口。没有新增 workflow、第二调度器、领域分支、
Judge 特判或前端业务分支。

Sustained Operation 只继续保存长期调度意图；Run events/checkpoint 仍是执行与终态真相；
每次新建有界 Run 都进入同一 `RuntimeV3AdmissionService`，并由 G5.3A/G5.3B measured
baseline 门禁防止 SLO 或缺失语义回退。

## 2. 关闭的真实根因

### 2.1 后台续跑绕过 admission

首次 API 启动会做容量检查，但 Sustained Operation 后续创建 Run 时
`RuntimeV3RunManager.start_sustained_run` 直接调用 `start`，没有重新读取 live runtime
policy。修复后控制面把同一个 `RuntimeV3AdmissionService` 挂到 RunManager；每次启动新
reserved Run 都在 `hold_start()` 内重新检查 global/project/session/resource 容量，被阻塞时
保留原 `run_id` 并进入可见 timer wait，容量恢复后继续，不复制 Run、不伪造成终态。

### 2.2 PLANNED 预留未计入容量并产生超卖窗口

admission 原先只统计 `running/paused`，Run 创建后到 Kernel 写入 running 之间处于
`planned`，并发启动可以超卖。现在 `planned/running/paused` 都占用容量；恢复同一 Run
时使用 `exclude_run_id` 避免把自身算作已有占用。单测确认 planned reservation 被计入，
且恢复自身不会自锁。

### 2.3 终态 operation 饿死活动 operation

旧 `list_operations(include_terminal=False)` 先按 `updated_at LIMIT` 再在 Python 过滤终态，
较新的终态记录可以把仍在等待/运行的活动 operation 挤出 coordinator tick；tick 还硬截断
2000 条。修复后 `runtime_v3_operations` 增加持久 `status` 列与
`(status, updated_at)` 索引；旧库打开时在事务内从 `state_json` 回填。非终态查询在 SQL
中先过滤，coordinator tick 和 run→operation 查找不再截断活动记录。

### 2.4 超过 500 条历史后恢复与 retention 静默丢失

旧 `recover_running` 与 `runtime_v3_retention.py` 都使用
`RuntimeV3SQLiteStore.list_runs(limit=500)`。G5.3B 新增 `(status, updated_at)` Run 索引与
`runs_by_statuses(statuses, updated_before=...)`，按状态直接查询全部匹配项，不经过最近
500 条窗口：

- `recover_running` 只恢复 `planned/running`，501/505 条历史后的旧孤儿 Run 仍能接管；
- admission active 查询不再扫描全部终态历史；
- retention 按终态状态与 cutoff 直接查询全部旧 Run，超过 500 条历史后仍 pruning，且
  Run event、checkpoint、lease、终态记录、cutoff 内文件与非终态文件保持不变。

### 2.5 取消尚未创建 runtime row 的 reserved Run 不进入终态

容量阻塞时 operation 已保留 `run_id`，但 runtime run row 尚未创建；旧 cancel 尝试投影
不存在的 Run 并吞掉异常，operation 永远停在 waiting/cancel_requested。现在 cancel 识别
无 runtime row 的 reserved link，把 link 诚实标记为 cancelled 并将 operation 终止为
`cancelled`，之后不会启动任何后续 Run。

### 2.6 SQLite 并发连接重复切换 WAL

压力实测发现每次 `_connect()` 都执行 `PRAGMA journal_mode=WAL`，并发 Run 下会争抢写锁。
WAL 是持久数据库属性，现只在 store 初始化时设置一次；普通连接只保留
`foreign_keys=ON`。这降低了 coordinator/worker 争用，同时未降低 synchronous/durability
设置。

## 3. 离线压力 workload 与 measured baseline

`tests/unit/g53b_pressure_support.py` 运行真实 SQLite stores、`RuntimeV3RunManager`、
Sustained Operation coordinator、同一 admission 与 retention 脚本，共进行 3 次
measurement iterations：

1. **Multi-project/session**：3 项目 × 2 WorkSession × 1 sustained operation × 2 个有界 Run；
   admission 上限 global `3`、project `2`、session `1`。结果固定为 6 operations、12 个
   唯一 Run 全部成功，peak active `3`，active/project/session overcommit 均为 `0`，发生真实
   capacity block，跨项目/会话串链与 continuation predecessor mismatch 均为 `0`。
2. **Background cancel isolation**：4 operations 在容量受限时形成 active/waiting 混合；取消
   一个等待中的 reserved operation 后，其他 3 个 operation 完成 6 个 Run，被取消 operation
   后续 Run 为 `0`，无跨 scope 取消。
3. **Restart takeover after history**：预置 505 条较新终态 Run、501 条较新终态 operation，
   一个较早的 orphan running Run 与 active Operation；新 coordinator/manager 接管同一
   `run_id` 一次并完成，resume attempt 为 `1`，无重复 Run，expired owner 写入被 LeaseConflict
   fencing。
4. **Retention beyond history**：505 条较新终态历史之外，cutoff 前旧终态文件的
   artifact/workspace 共 2 个文件全部回收；cutoff 内终态与 active 文件保留，event truth
   保留，missed/deleted-active 均为 `0`。

新增 `tests/fixtures/runtime-v3/g53b-pressure-baseline.json`：

- schema `netsec.runtime_v3_g53b_pressure_baseline/1`；
- kind `measured_offline_sustained_pressure_baseline`；
- hard contract 固定所有 overcommit/duplicate/cross-scope/missed-retention 计数为 `0`，
  至少观察到一次真实 admission block，scheduler tick p95、restart takeover 与 retention scan
  的离线 ceiling 均为保守 `5000ms`；
- 同时绑定 G5.3A 的 cache floor `0.90`、compaction retained ceiling `0.25` 与
  context/prefix/latency missing `0`，任何 prior ratchet 放宽都 fail-closed。

本机正式 timing reference（3 次）：scheduler tick p95 中位 `1074.881ms`、最差
`1339.007ms`；restart takeover 中位 `214.760ms`、最差 `352.552ms`；retention scan
中位 `13.537ms`、最差 `23.031ms`。这些是离线压力参考，不是外部服务 SLO。

## 4. 门禁、Kali 与清理证据

### 4.1 本机 G5.3B 专项门

```text
python tests/gates/runtime_v3_g53b_gate.py --output output/audit-g53b-gate.json
```

- clean commit：`2a66c8f9cb23fa3e1b78118de47bcff6fc352d9a`
- `passed=true`、`dirty=false`、`failures=[]`
- pytest：`33 passed, 0 failed, 0 skipped`
- 本次 3 轮 timing reference：scheduler tick p95 中位 `942.823ms`、最差 `1324.381ms`；
  restart takeover 中位 `218.306ms`、最差 `310.227ms`；retention scan 中位 `6.898ms`、
  最差 `8.174ms`

### 4.2 完整 release gate

```text
python tests/gates/release_regression_gate.py --output output/audit-g53b-release-gate.json
```

- 同一 clean commit `2a66c8f9cb23fa3e1b78118de47bcff6fc352d9a`
- unit：`1372 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`322 passed`
- 前端 typecheck、Vite build 与 bundle budget 全部通过
- `passed=true`、`dirty=false`、`failures=[]`

### 4.3 Kali 同提交回读

- Kali `/home/kali/netsec` fast-forward 到
  `2a66c8f9cb23fa3e1b78118de47bcff6fc352d9a`，worktree clean；
- 项目 `.venv/bin/python` 执行同一 G5.3B gate：`33 passed, 0 failed, 0 skipped`、
  `passed=true`、`dirty=false`、`failures=[]`；
- Kali timing reference：scheduler tick p95 中位 `309.109ms`、最差 `342.009ms`；restart
  takeover 中位 `49.274ms`、最差 `54.603ms`；retention scan 中位 `1.413ms`、最差
  `1.579ms`，均满足 ceilings；
- 远端报告回读至 `output/audit-g53b-kali-gate.json`；
- 控制面重启后 `/health` 为 `status=ok`、`build_revision=2a66c8f9c`。

### 4.4 临时产物清理

- 本机 `cleanup_dev_tmp.py --older-than-hours 0 --apply` 清理 25 项，释放 `52,169,640`
  bytes，剩余 C 盘约 `66,471,493,632` bytes；13 个既有 0-byte ACL 锁定空目录按策略保留，
  `errors=[]`；
- 另外手动清掉本阶段失败/实验运行遗留的 10 个已知 `g53b-*` / `runtime-v3-g53b-*` 临时目录，
  释放 `24,099,622` bytes，未触碰未知临时文件；
- Kali 清理 2 项（仓库 `.pytest-tmp` 与 sync bundle），释放 `6,879,201` bytes，剩余根盘约
  `29,058,215,936` bytes，`protected=[]`、`errors=[]`；
- 不设置定时任务或 daemon；未删除 runtime、`output/`、`skills/`、`knowledge/` 或生产日志。

## 5. 诚实边界与后续

- 本阶段是 offline 真实组件/真实 SQLite/真实线程压力基线，不调用外部模型、云账户或
  官方平台，不冒充 G5.4A/B live acceptance。
- 压力 workload 使用确定性 finish model 与资源 probe；它验证调度、admission、lease、
  recovery、retention 与 SLO ratchet，不声明真实模型质量或外部网络延迟。
- G5.3B 已 VERIFIED；G5.3 全部收口。下一阶段为 G5.4A 本地授权 lab 真实 DeepSeek Flash
  live acceptance，G5.4B/C、G5.5A/B 仍保持 TODO 直到各自设计与 clean gate 完成。
