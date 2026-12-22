# G5.3B 持续作业、多项目/多会话压力与 SLO Ratchet 设计卡

状态：设计卡已冻结，G5.3B 已实现并通过离线验收（审计见
`docs/audit/g53b-sustained-pressure-slo-ratchet-audit.md`）。
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/design/h-m3-sustained-operation-design.md`、
`docs/design/h-m6-harness-metrics-design.md`、
`docs/design/g53a-performance-cache-context-cost-baseline-design.md`、
`docs/runtime-v3-contracts/03-events-checkpoint-recovery.md`。

## 1. 目标与非目标

G5.3B 要在 G5.3A 的统一指标基线上，验证并加固同一本地单操作员场景下的真实多项目、
多会话、后台续跑、取消、重启接管、孤儿恢复、容量准入与终态 retention，形成可重复的
pressure baseline 和只收紧不放宽的 SLO ratchet。

仍坚持一个平台：Run events/checkpoint 是执行与终态真相；Sustained Operation 只保存
长期调度意图；Runtime V3 RunManager 仍是唯一执行入口；AdmissionService 仍是唯一资源/
项目/会话准入边界。不得新增第二套调度器、领域 workflow、Kernel task-type 分支、Judge
特判或前端业务分支，也不调用真实外部模型/平台来冒充离线压力验收。

## 2. DoR 审计发现

1. **后台续跑绕过 admission**：API 首次启动会调用
   `RuntimeV3AdmissionService.ensure_can_start`，但 Sustained Operation 后续创建 Run 时
   `RuntimeV3RunManager.start_sustained_run` 直接调用 `start`，没有重新读取当前全局/
   项目/会话限制与资源画像。
2. **PLANNED 预留未计入容量**：admission 的 active 状态只有 `running/paused`。
   Run 创建后到 Kernel 写为 running 之间处于 `planned`，并发启动可在该窗口超卖；
   G5.3B 压力下会破坏“同一 WorkSession 串行 + 全局资源上限”。
3. **活动 operation 会被终态 operation 饿死**：`RuntimeV3OperationStore.list_operations`
   先按 `updated_at LIMIT` 再在 Python 过滤 terminal；大量较新的终态记录可把仍在运行/
   等待的 operation 挤出 coordinator tick。`tick` 自身还固定最多 2000 条。
4. **恢复与 retention 被 500 条截断**：`RuntimeV3RunManager.recover_running` 和
   `scripts/runtime_v3_retention.py` 都使用 `RuntimeV3SQLiteStore.list_runs(limit=500)`。
   在超过 500 条历史 Run 后，较早的 PLANNED/RUNNING 孤儿 Run 不会被接管，较早的终态
   workspace/artifact 也永远不会被清理。
5. **缺少 pressure/SLO 回归门**：现有测试覆盖单点 sustained/lease/recovery，但没有跨
   多项目、多会话、后台续跑、容量阻塞后自动继续、重启接管、取消隔离、长历史 starvation
   和 retention 的 measured baseline 与 fail-closed ratchet。

最小复现已确认：一个 `planned` Run 在 admission 中 `active_global=0`；`limit=1` 时一个
较新的终态 operation 会使更早的活动 operation 无法出现在 `list_operations(include_terminal=False)`
结果中。

## 3. 统一实现边界

### 3.1 状态索引查询与容量预留

- `RuntimeV3SQLiteStore` 增加 `(status, updated_at)` 索引与按状态集合查询的只读接口；
  查询不依赖固定 500 条窗口。
- `RuntimeV3AdmissionService` 将 `planned / running / paused` 都视为容量占用；这样
  create 与 Kernel running 之间不会出现并发超卖窗口。
- admission 增加单次启动的 `exclude_run_id`，用于恢复/重启已有同一 Run 时避免把它同时
  当作“已有占用”和自己再算一次；不改变普通 API 调用语义。
- `RuntimeV3AdmissionService.active_runs` 只查询 active 状态，不再扫描全部历史 Run。

### 3.2 Sustained 后台续跑纳入同一 admission

- `RuntimeV3RunManager` 可挂接同一个 `RuntimeV3AdmissionService`；应用装配在创建
  ProductService 后把二者绑定到同一实例。
- `start_sustained_run` 在 `hold_start()` 内重新执行 `ensure_can_start`，使用当前 live
  runtime policy 和项目/会话边界，然后才调用 `start`；被容量阻塞时 coordinator 保留
  原 reserved `run_id` 并进入可见 timer wait / 后续重试，不生成第二个 Run、不伪造终态。
- 该检查只发生在需要新建/启动 reserved Run 的边界；`resume_sustained_run` 继续恢复同一
  有界 Run，不重复消耗新运行槽位。

### 3.3 Operation 状态索引与无饿死调度

- `runtime_v3_operations` 增加持久 `status` 列与 `(status, updated_at)` 索引；旧 SQLite
  数据在打开时从 `state_json` 回填，保持向后兼容。
- `list_operations(include_terminal=False)` 在 SQL 中先排除终态再应用可选 LIMIT；
  coordinator tick 与 run→operation 查找对非终态记录不设 2000 条截断。
- 不改变 Operation 状态机、lease fencing、Run 事件或终态语义。

### 3.4 孤儿恢复与终态 retention 无截断

- `recover_running` 只按 `planned/running` 状态查询所有可恢复 Run，不再读取最近 500 条；
  终态/暂停 Run 不会被误恢复。
- `scripts/runtime_v3_retention.py` 通过状态 + `updated_at < cutoff` 查询所有旧终态 Run，
  只删除其 generated workspace/artifact 文件；Run event、checkpoint、lease、终态记录和
  非终态目录均保持不变。

## 4. Offline pressure workloads

新增 `tests/unit/g53b_pressure_support.py`，只做确定性离线压力与故障注入：

1. **`multi_project_multi_session`**：真实 SQLite Runtime/Operation stores +
   `RuntimeV3RunManager` + 同一 `RuntimeV3AdmissionService`，3 个项目 × 2 个 WorkSession
   × 1 个 sustained operation × 2 个有界 Run。admission 固定为 global `3`、project `2`、
   session `1`；blocked model 让首波 Run 保持 running，释放后 coordinator 继续。验证：
   - 6 个 operation、12 个唯一 Run 全部成功；
   - 同时 active 永不超过 global/project/session 边界，至少发生一次真实 capacity wait；
   - 每个 Run 的项目/会话元数据只对应所属 operation，无跨项目/会话串链；
   - blocked 后复用同一 reserved `run_id`，无重复 Run。
2. **`background_cancel_isolation`**：2 个项目 × 2 个 WorkSession 的 4 个 operation 在
   容量受限时形成 active/waiting 混合；取消一个尚未获得容量的 operation，随后释放首波
   容量并继续 tick。验证被取消 operation 永不启动后续 Run，其他 3 个 operation 各自完成
   2 个有界 Run，取消不扩散到其他项目/会话。
3. **`planned_reservation_admission`**：在真实 store 中预置 `planned` Run，证明它占用
   admission 容量；使用 `exclude_run_id` 恢复同一 Run 不会自锁，其他新 Run 被拒绝。
4. **`restart_takeover_after_history`**：创建超过 500 条较新的终态 Run、超过 500 条较新的
   终态 Operation 与一个较早的 orphan running/planned Run/active Operation；重新打开新
   manager/coordinator，模拟双 owner 过期接管。
   验证只接管活动状态、原 `run_id` 复用一次、无重复 Run、旧 owner CAS 写入被 fencing。
5. **`operation_scheduler_no_starvation`**：创建超过列表上限的较新终态 operation 与较旧
   的活动 operation，旧 schema migration 与正常 schema 各验证一次。coordinator tick 必须
   发现活动 operation，终态不得抢占其调度。
6. **`retention_beyond_history`**：创建超过 500 条终态 Run（包含 cutoff 前后）和一个
   活动 Run，分别写入 generated artifact/workspace 文件。retention 必须清理全部旧终态
   文件、保留 cutoff 内和活动 Run 文件，事件与 checkpoint 真值不变。

## 5. Measured baseline、ratchet 与 gate

新增 `tests/fixtures/runtime-v3/g53b-pressure-baseline.json`：

- schema：`netsec.runtime_v3_g53b_pressure_baseline/1`；
- kind：`measured_offline_sustained_pressure_baseline`；
- 记录 workload deterministic expectations、3 次本地 timing reference 与保守 ceilings；
- hard contract 固定：active overcommit `0`、duplicate run `0`、cross-project/session link
  `0`、cancelled op restart `0`、starved active op `0`、missed orphan `0`、missed retention
  `0`、deleted active `0`，并要求压力 workload 产生至少一次真实 admission block；
- 同时引用并校验 G5.3A baseline 的 cache floor `0.90`、compaction retained ceiling `0.25`、
  context/prefix/latency missing `0` 不得被放宽；SLO 可以收紧，不能变松。

新增 `tests/gates/runtime_v3_g53b_gate.py`：

1. 实际运行 pressure suite，并可重复采集 scheduler tick / restart / retention timing；
2. 与 G5.3B baseline 对比 deterministic counts、hard contracts 和 timing ceilings；
3. 校验 prior G5.3A hard contract 仍保持或更严；
4. 运行 baseline 内 manifest 绑定的 unit/guard contract tests，拒绝 failed/skip/missing；
5. 绑定 clean commit，输出 `netsec.runtime_v3_g53b_gate/1`。

## 6. 退出条件（DoD）

- Sustained 后台续跑与普通启动共用同一 admission，包含 PLANNED 预留和 self-exclusion；
- 多项目/多会话并发、容量阻塞后续跑、取消隔离与后台完成由真实组件 workload 验证；
- operation 调度不再被终态历史饿死；旧 operation schema 可迁移且状态正确；
- 超过 500 条历史后，孤儿 Run 仍可接管，旧终态文件仍可 retention，活动数据不被删除；
- measured baseline 与 fail-closed gate 能拒绝超卖、重复 Run、跨项目/会话串链、恢复遗漏、
  调度饿死、retention 遗漏和任何 prior SLO 放宽；
- clean commit、完整 release gate、Kali 同提交 G5.3B gate、控制面重启回读与临时产物清理完成。
