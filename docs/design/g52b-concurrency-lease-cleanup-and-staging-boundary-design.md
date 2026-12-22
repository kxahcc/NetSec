# G5.2B 并发、写锁、lease、清理证明与跨 VM staging 边界设计卡

状态：设计卡冻结，进入实现与离线验收。  
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/design/h-m2-agent-instance-delegation-design.md`、
`docs/design/h-m3-sustained-operation-design.md`、
`docs/runtime-v3-contracts/03-events-checkpoint-recovery.md`、
`docs/runtime-v3-contracts/04-capability-and-environment.md`。

## 1. 目标与不变量

G5.2B 验证的是统一平台执行边界的并发与恢复正确性，而不是再建一套工作流：

- 允许纯本地、只读、无共享会话的分析并发；同一目标的 mutation 必须与同目标状态
  readback 互斥，不能出现“旧 readback 越过 rollback 后冒充恢复证明”；
- 进程内多个 Runtime V3 Run 通过同一目标仲裁门共享同目标状态转换；Run 与
  Sustained Operation 仍使用持久 `owner + revision` lease/fencing，不产生第二套执行真相；
- Provider 只报告目标执行结果，不得声明或覆盖平台拥有的 mutation、cleanup、approval、
  effect、live policy、证据身份或 artifact 产物字段；
- 重启/恢复时，持久化中的 `cleanup_verified=true` 只是声明，必须能用同一目标、严格顺序、
  完整 baseline → mutation → rollback → readback 链和一致恢复指纹重新证明；
- 项目材料 seed 与远端 workspace staging 的完成标记归平台所有，不能放在 Agent 可写
  workspace 内，也不能由伪造旧标记跳过；
- SSH staging 只接受普通文件/目录，远端临时归档在成功、验签/解压失败和本地上传失败时
  都进入清理路径；归档不得含 symlink、hardlink 或 special file；
- 零假成功：任何未证明 cleanup、失去 lease、取消竞争、重复动作或 staging 身份冲突都必须
  如实失败/阻塞，不靠 live run 调试。

## 2. DoR 审计发现的真实缺口

### 2.1 Provider 可注入平台生命周期字段

`CapabilityRegistry._normalize_observation` 曾接收 handler 返回的
`side_effect_possible`、`cleanup_required`、`evidence_refs` 以及 payload 中的
`mutation_id`、`cleanup_verified`、`mutation_state`、`effect_class`、`live_policy`、
`restoration_fingerprint` 等平台字段。恶意或有 bug 的 provider 因此可以伪造证据归属、
清理结论或变更分类。

修复边界：

- 在 capability result 归一化时剥离 provider 提供的平台字段与 provenance 字段；
- 在 `ToolRuntime` 进入平台生命周期逻辑前再次净化，只保留真实目标状态和 provider 可声明的
  执行结果；合法的 browser `artifact_refs` 保留并由 `ArtifactStore` 校验内容身份；
- provider 返回的 evidence ref 可保留明确 evidence ID（缺失时由平台生成），但
  `observation_id` 与 `target` 必须由平台重新规范化绑定，并由 EvidenceLedger 校验身份冲突；
  mutation、cleanup、approval、effect、live policy 和 restoration fingerprint 只由平台生成。

### 2.2 恢复时信任持久化 cleanup 标志

旧恢复逻辑看到 observation payload 中的 `mutation_id + cleanup_verified=true` 就直接恢复为
`cleanup_verified`，没有在恢复后重跑平台证明规则，也没有区分原始 mutation observation 与
平台清理证书。

修复边界：

- 新增统一 `_cleanup_proof_error`，在线 `mutation.verify_cleanup`、自动 readback 和恢复
  验证共用同一目标/顺序/read-only/side-effect/绑定/指纹规则；
- mutation 动作可能已经产生副作用后才返回 error/unknown；清理证明只要求 baseline、rollback、
  readback 成功且指纹闭合，不因 mutation observation 的错误状态而永久失去清理能力；
- 恢复完成后逐个重验 `cleanup_verified` 记录；不能证明时降级为 `cleanup_pending`，清空不可信
  rollback/readback，只保留仍满足基线定义的 baseline；
- `mutation_cleanup_verified` 证书不能再覆盖原始 mutation observation identity；
- 移除公开的无证明 `complete_mutation` 入口，只保留私营且有完整观测引用的完成路径。

### 2.3 同目标 readback 与 rollback 竞争

旧逻辑只给 mutation 加锁，而纯本地只读 capability 可绕过锁并发执行。一个在 rollback 期间
启动、但返回 baseline 状态的旧 readback 可能在 rollback 完成后被错误自动验证。

修复边界：

- `TargetExecutionGate` 改为同目标读写门：只读共享、mutation 独占且写者优先；
- 不同目标只读仍可并行，同目标独立只读也可并行，但任何 readback 都必须等待同目标 mutation
  完成后才开始；
- `RuntimeV3RunManager` 为该控制面进程内所有 Run 共享同一个 `TargetExecutionGate`，避免
  不同 Run 的 ToolRuntime 各自持锁；
- 该进程内目标门叠加以持久 Run/Operation lease 的单 worker 保证，不新增第二套分布式状态机；
  H-M3 已冻结“不扩张为多节点分布式跨 Run 目标锁”的部署边界。

### 2.4 cwd、材料 seed 与远端 staging 标记可伪造

- `exec.process.run` / `host.process.run` 的 `cwd` 曾直接传给 runner，可用 `../` 逃出任务
  workspace；
- 项目材料 seed 标记曾位于 Agent 可写的 `workspace/.netsec/project-materials.json`；
- 远端 staging 标记曾位于 `workspace/.netsec/remote-staged`，可被 Agent 预先伪造为已同步；
- 远端归档名固定且 trap 引号格式存在嵌套单引号风险；scp 失败还会遗留半截临时归档。

修复边界：

- process handler 统一通过 `workspace_path` 解析 `cwd`，未显式指定时也固定到任务 workspace，
  越界 fail-closed；
- 材料 marker 移到 `workspace.parent/.netsec-project-materials-<path-hash>.json`，绑定
  manifest SHA-256 与 workspace 路径，拒绝 symlink、损坏或身份不匹配；
- remote staging marker 移到 `workspace_directory/.remote-staging/<task>.json`，绑定 task、
  environment、workspace、runner class、host/user/port、remote workspace，拒绝伪造旧标记、
  symlink 与身份不匹配；
- 两种 marker 均通过同目录临时文件 + fsync + atomic replace 写入，崩溃不会留下半截 JSON；
- SSH staging 归档名加入随机 UUID；归档写成后再次检查成员只能是普通文件/目录；
  remote shell 使用正确的单层 `trap` 引号；scp 失败后另发精确 `rm -f -- <archive>` 清理。

## 3. 五组负例与边界矩阵

统一 manifest：`tests/fixtures/runtime-v3/g52b-concurrency-staging-boundaries.json`。

1. `concurrency_and_target_arbitration`：纯本地只读并发、同目标跨 AgentInstance 写串行、
   跨 Runtime 共享目标门、readback 等待 rollback、父子取消和并发委派；
2. `leases_fencing_and_idempotency`：并发重复 append 幂等、单写者 lease、同 owner 续租、
   revision takeover fencing、stale owner 拒绝、Operation takeover 不创建重复 Run；
3. `approval_cleanup_and_readback`：审批恢复/过期、重启不重放 mutation、合法 cleanup 恢复、
   伪造 cleanup 降级并可恢复、缺失 proof 拒绝、证书不覆盖 mutation identity、未清理 mutation
   阻止成功与后续 Run；
4. `provider_lifecycle_integrity`：mapping/Observation 两种 provider 注入被净化、无状态
   readback 与不完整 proof 拒绝、未验证 cleanup 不得假成功；
5. `remote_staging_and_material_boundaries`：process cwd 逃逸、材料/远端 marker 位置与身份、
   marker 损坏/symlink、SSH symlink/special archive、trap 引号、scp 失败清理与解压失败清理。

所有节点必须在 clean commit 上 `0 failed / 0 skipped`；任何缺组、缺 outcome、失败、skip、
dirty 或 commit 不稳定都由 gate fail-closed 拒绝。

## 4. 离线证据与诚实边界

- G5.2B 使用确定性 fixture/provider 与本地/远端 SSH runner 命令记录，不调用真实外部模型、
  云账户或官方平台；
- 跨 VM staging 的命令/清理路径以 deterministic test double 验证，不把模拟结果冒充真实
  Kali 网络传输验收；真实 SSH staging 由后续 live acceptance 与 deploy 检查覆盖；
- G5.2B 不改变 V2/V3 边界，不修改 `skills/`，不新增领域 workflow、Kernel task-type 分支、
  Judge/settlement 特判或前端业务分支。
