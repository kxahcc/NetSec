# G5.2B 并发、清理证明与跨 VM staging 边界审计（2026-12-22）

- 状态：**VERIFIED**。
- 设计卡：`docs/design/g52b-concurrency-lease-cleanup-and-staging-boundary-design.md`。
- 最终实现/测试提交：`9b55090c1f855e4e65d9304914d79c034f0f7590`。
- 最终文档/clean gate 提交：`7afef44882db4efa0598cf5ff21af5a52e2b92fa`。

## 1. 收口结论

G5.2B 已按 R5.0 依赖图完成。专项门把并发、目标仲裁、持久 lease/fencing、审批、
cleanup/readback、provider 生命周期字段和跨 VM staging 纳入同一离线边界矩阵，共 5 组、
54 个 pytest 节点：

1. `concurrency_and_target_arbitration`；
2. `leases_fencing_and_idempotency`；
3. `approval_cleanup_and_readback`；
4. `provider_lifecycle_integrity`；
5. `remote_staging_and_material_boundaries`。

没有新增领域 workflow、Kernel task-type 分支、命令解析特判、Judge/settlement 特判或前端
业务分支。生产修改只落在统一 Runtime/Provider/Control Plane 边界。

## 2. 发现并关闭的根因

### 2.1 Provider 可伪造平台生命周期字段

旧 `CapabilityRegistry._normalize_observation` 会保留 provider 返回的
`side_effect_possible`、`cleanup_required` 以及 payload 中的 `mutation_id`、
`mutation_state`、`cleanup_verified`、`effect_class`、`live_policy`、
`restoration_fingerprint`、approval 等平台字段。恶意或有 bug 的 provider 因此可以让结果
看起来已经被清理或绕过平台 effect 分类。

修复后：

- Provider 返回的 mutation、cleanup、approval、effect、live policy 与 restoration
  fingerprint 字段在归一化和 ToolRuntime 边界被剥离；
- `side_effect_possible`、`cleanup_required` 由平台根据 capability effect、live policy 与
  mutation 生命周期决定；
- provider 可返回 typed evidence ref；明确提供的 evidence ID 保持不变以维持确定性 trace
  合同，但 `observation_id` 和 `target` 强制重绑到平台 observation/policy target，
  缺失 evidence ID 时才由平台生成；EvidenceLedger 继续校验身份冲突；
- browser 等真实 `artifact_refs` 保留，artifact 内容身份继续由 ArtifactStore 校验。

### 2.2 恢复时直接信任 `cleanup_verified=true`

旧恢复逻辑只要看到 observation payload 声明 `mutation_id + cleanup_verified=true` 就直接
恢复为已清理，不验证 baseline → mutation → rollback → readback 是否真实、相交目标是否一致、
mutation/rollback 是否 side effect、恢复指纹是否匹配；平台清理证书还可能覆盖原始 mutation
observation identity。

修复后：

- 在线 `mutation.verify_cleanup`、自动 readback 与恢复重验共用统一
  `_cleanup_proof_error` 规则；
- 恢复后的 `cleanup_verified` 必须重新通过同一目标、严格顺序、完整四段观测、read-only
  baseline/readback、side-effect rollback、匹配 restoration fingerprint 的证明；
- 任何伪造、缺证、重复、失败或指纹不一致的记录降级为 `cleanup_pending`，清空不可信
  rollback/readback；合法 baseline 可保留用于恢复重试；
- mutation 动作可能已经产生副作用后才返回 error/unknown；清理证明允许 mutation observation
  为错误状态，但必须由成功的 rollback 和 post-rollback readback 证明恢复；
- `mutation_cleanup_verified` 证书不再覆盖原始 mutation observation identity；移除公开的
  无证明 `complete_mutation` 入口。

### 2.3 同目标 readback 与 rollback 竞争

旧逻辑只给 mutation 加锁；纯本地只读 capability 可绕过锁并发执行，一个在 rollback 期间
启动、但返回 baseline 状态的旧 readback 可能在 rollback 完成后被错误自动验证。

修复后：

- `TargetExecutionGate` 提供同目标读写仲裁：只读共享、mutation 独占、写者优先，保留不同目标
  及同目标只读分析的并发能力；
- readback 必须等待同目标 mutation/rollback 完成，不能跨越状态转换；
- `RuntimeV3RunManager` 为该控制面进程内所有 Run 共享同一个 `TargetExecutionGate`，避免不同
  Run 的 ToolRuntime 各自持锁；
- 该进程内目标门叠加以持久 Run/Operation `owner + revision` lease 与 fencing，保持单 worker
  真相，不引入第二套 workflow/协调状态机。

### 2.4 workspace、项目材料与 staging marker 可伪造/越界

修复后：

- `exec.process.run` / `host.process.run` 的 `cwd` 统一经 `workspace_path` 解析；未显式
  指定时默认固定在任务 workspace，`../` 越界 fail-closed；
- 项目材料 seed marker 移出 Agent 可写 workspace，绑定 manifest SHA-256 与 workspace 路径；
  拒绝伪造旧标记、损坏 JSON、symlink 和身份不匹配；
- remote staging marker 移到 `workspace_directory/.remote-staging/<task>.json`，绑定 task、
  environment、local/remote workspace 与 runner identity；只有 `stage_workspace()` 成功后才
  写入，拒绝伪造旧标记、symlink 与身份不匹配；
- 两种 marker 都使用同目录临时文件、fsync、atomic replace，崩溃不会留下半截 JSON；
- SSH staging 扫描本地 workspace 与最终 tar 成员，仅允许普通文件/目录；归档名加入随机
  UUID；remote shell 使用正确的单层 `trap` 引号；scp 失败后单独发送精确
  `rm -f -- <archive>` 清理路径。

## 3. 发布门回归与修正

第一次完整 release gate 在提交 `8923fb149` 上出现 1 个真实回归：

- `test_g51a_multi_agent_web_recon_osint_trace_replays_deterministically` 由 `SUCCEEDED`
  变为 `PAUSED / verification_pending`；
- 根因是初版 evidence 规范化重算了 provider 已明确提供的 evidence ID，破坏了 G5.1A 固定
  evidence 身份与 verifier 合同；
- 修正提交 `9b55090c1` 保留明确 evidence ID，仅强制重绑平台 observation ID/target，
  缺失 ID 时由平台生成；没有修改 oracle 或放宽 verifier；
- G5.1A 定向复现和随后完整 release gate 均恢复通过。

## 4. 门禁证据

### 4.1 G5.2B 专项门

```text
python tests/gates/runtime_v3_g52b_gate.py --output output/audit-g52b-gate.json
```

- 实现/测试 clean commit `9b55090c1f855e4e65d9304914d79c034f0f7590`
- `passed=true`、`dirty=false`、`failures=[]`
- pytest：`54 passed, 0 failed, 0 skipped`
- 五组 control group 全部 `passed=true`
- 缺 group、缺 outcome、失败、skip、missing node 与 dirty 均由 gate fail-closed 拒绝
- 文档审计提交 `7afef44882db4efa0598cf5ff21af5a52e2b92fa` 上再次以 clean worktree
  执行同一门禁，仍为 `54 passed, 0 failed, 0 skipped`、`failures=[]`；当前
  `output/audit-g52b-gate.json` 绑定该最终 clean commit。

### 4.2 完整离线发布门

```text
python tests/gates/release_regression_gate.py --output output/audit-g52b-release-gate.json
```

- 同一 clean commit `9b55090c1`
- unit：`1342 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`320 passed`
- frontend typecheck、Vite build、bundle-budget 全部通过
- `failures=[]`

### 4.3 Kali 远端回读

Kali `/home/kali/netsec` 先同步到实现提交 `9b55090c1f855e4e65d9304914d79c034f0f7590`，
随后同步最终文档提交 `7afef44882db4efa0598cf5ff21af5a52e2b92fa`，worktree clean；使用项目
`.venv/bin/python` 执行同一 G5.2B 门禁：

- `passed=true`、`dirty=false`、`failures=[]`
- `54 passed, 0 failed, 0 skipped`
- 五组边界全部通过
- 远端报告已回读至 `output/audit-g52b-kali-gate.json`，commit 为
  `7afef44882db4efa0598cf5ff21af5a52e2b92fa`
- 控制面已按 `deploy/scripts/kali/start-control-plane.sh` 重启，`/health` 回读
  `status=ok`、`build_revision=7afef4488`

### 4.4 临时产物清理

- 首次阶段清理：本机释放 `7,142,750` bytes（约 6.81 MiB，清理 `.pytest-tmp` 与临时
  sync bundle），清理后 C 盘可用约 63.69 GiB；Kali 释放 `1,359,246` bytes（约 1.30 MiB，
  清理 `.pytest-tmp`），清理后 `/` 可用约 27.06 GiB。
- 最终 clean gate、文档同步与服务重启后的复核清理：本机再次释放 `1,366,308` bytes
  （`.pytest-tmp` 与文档 sync bundle），清理后 C 盘可用约 63.68 GiB；Kali 再次释放
  `1,359,246` bytes，清理后 `/` 可用约 27.06 GiB。
- 本机 13 个既有 0-byte ACL 锁定 `.tmp/pytest-*` 目录被清理工具标记为 protected，按策略保留
  登记，无有效空间占用；本机与 Kali `errors=[]`。
- 不设置定时清理任务或 daemon；未删除 runtime、`output/`、`skills/`、`knowledge/` 或未知文件。

## 5. 架构与诚实边界

- 目标仲裁是控制面进程内、跨 Run 共享的 per-target 读写门；跨进程单写者由持久 Run/Operation
  lease + revision fencing 保证。按照 H-M3 冻结边界，本阶段不扩张为多节点分布式跨 Run 目标锁；
- SSH staging 的 command/cleanup 路径由 deterministic runner test double 验收，不冒充真实
  Kali 网络传输 live acceptance；
- 本阶段不调用真实外部模型、云账户或官方平台；真实 live acceptance 仍归 G5.4A/B；
- G5.2B 已 VERIFIED；G5.3A/B、G5.4A/B/C、G5.5A/B 继续按路线保持未完成状态。

## 6. 进入 G5.3 前复核补记（2026-12-22）

- 复核发现项目材料 seed 在复制中断后，目标目录已存在会使 `copytree(... dirs_exist_ok=False)`
  失败，且冲突文件会被直接覆盖；已改为逐文件校验/续跑，内容一致才跳过，缺失才复制，
  冲突或 symlink/special file fail-closed；
- 新增“部分复制后续跑成功”和“冲突不覆盖”测试；G5.2B manifest 增至 56 个节点；
- clean commit `cd62cba9664201a6403aa7efe7c75b30c5f47f74` 上本机与 Kali 同提交 G5.2B 均为
  `56 passed, 0 failed, 0 skipped`、`dirty=false`、`failures=[]`；完整 release gate 通过。
  详细记录见 `docs/audit/r5-g51-g52-recheck-2026-12-22.md`。
