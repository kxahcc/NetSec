# G5.4A 本地授权 Lab 真实 Flash Live Acceptance 审计

状态：**VERIFIED**。  
完成日期：2026-12-23  
最终运行时代码提交：`19d7afd92dfb5776105649838891c3b69a4bd1c4`  
最终 Kali 部署：`build_revision=19d7afd92dfb`，`dirty=false`，包
`netsec-agent-runtime-v3-feat-runtime-v3-capability-expansion-19d7afd92.zip`。

本轮使用真实 `deepseek_official / deepseek-flash` 模型完成 A1–A4。没有切换 Pro、
没有使用 fake provider 或离线 fixture 冒充 live；凭据只存在 Kali SecretStore /
受限环境文件，本审计与浏览器证据均不记录密钥。

## 1. 环境与边界

- 控制面位于 Kali，`/health` 为 `status=ok`；`/system/status` 回读数据库已连接，
  模型为 `deepseek_official / deepseek-flash`、`configured=true`、
  `fallback_active=false`、LiteLLM 可用。
- 主验收项目 `g54a-dvwa-live` 的唯一授权 scope 为
  `http://192.168.78.1:9100`，默认 `lab / single_run`，`manual_review`；DVWA 位于
  本地 Docker `netsec-lab-dvwa:9100`，Kali 可读回 `/login.php`。
- 清理实验项目 `g54a-cleanup-lab` 仅授权 Kali loopback
  `http://127.0.0.1:19101` 的临时状态服务；服务完成后已停止并删除临时文件，
  最终状态回读为 `{"state":"baseline"}`。
- 默认 Knowledge 保持本地 BM25 + SQL graph，未启用重型 embedding/reranker；
  `skills/` 未改动。

## 2. A1：真实 Flash 主路径

- Run：`v3-318abe58c3794b7f8afccc3dbbc720a4`。
- 从 Agent 对话授权确认卡启动，经真实模型完成 HTTP 根路径 302 与 `/login.php`
  200 的只读观察；最终 `succeeded / objective_verified`。
- `turn_count=6`、`observation_count=5`、`evidence_count=3`、
  `duplicate_action_count=0`、`contract_failure_count=0`、`report_status=final`。
- 8 次模型调用累计 prompt `124,022`、cached `94,976`、completion `2,169`；
  冷启动计入后的累计命中率 `76.58%`，稳态 5 个样本命中率 **`93.55%`**，通过
  `>=90%` 门。
- 上下文最大 prompt `21,202`（watermark `316,800`、窗口 `900,000`），
  stable-prefix 变化 `0`、compaction `0`、memory scope violation `0`。
- 真实暂停窗口后的 resume 链路通过，无 409、无重复副作用；最终报告与证据投影
  可回读。
- 证据：`output/acceptance/g54a-live-a1-run.json`、
  `output/acceptance/g54a-live-a1-report.json`、
  `output/playwright/g54a-final-a1-agent-zh-1440.png`。

## 3. A2：真实暂停、恢复与事件游标一致性

- Run：`v3-e908c703dbeb42f48e5c01eb6831e5d2`。
- 从浏览器运行控制真实点击“暂停”，Run 在 sequence `82` 进入
  `paused / awaiting_user`；checkpoint 固定为 `82`，run-lease 已释放。
- 从浏览器点击“继续”后恢复事件为 sequence `83`，幂等键为
  `operator-resume:<run>:82`，`event_cursor=82`、`previous_terminal_reason=awaiting_user`。
- Run 继续到 `succeeded / objective_verified`：23 turns、9 evidence、
  `duplicate_action_count=0`、`contract_failure_count=0`、最终 checkpoint `145`、
  无残留 lease；稳态缓存命中率 `91.96%`，stable-prefix 变化 `0`。
- 证据：`output/acceptance/g54a-live-a2-paused-run.json`、
  `output/acceptance/g54a-live-a2-final-run.json`、
  `output/acceptance/g54a-live-a2-report.json`、
  `output/playwright/g54a-live-a2-paused-1440.png`、
  `output/playwright/g54a-live-a2-final-1440.png`。

## 4. A3：可逆变更、清理与同路径读回

- Run：`v3-d583d57c53e5479092864e75840e6281`，`succeeded /
  objective_verified`；16 turns、15 observations、12 evidence、0 contract failure，
  稳态缓存命中率 `94.42%`。
- 真实 loopback 状态服务上完成两轮完整生命周期：
  1. `mutation-71e42b4cb3ca653424651c53`：baseline step 0 → change step 1 →
     compensating rollback step 2 → fresh readback step 3；sequence 39 记录
     `mutation.readback`，cleanup 验证通过。
  2. `mutation-17daf3d8f726f1cf4edacfa1`：baseline step 3 → change step 11 →
     rollback step 12 → readback step 13；sequence 111 记录 `mutation.readback`，
     cleanup 验证通过。
- 终态前后主动回读服务均为 `{"state":"baseline"}`；lease=0，临时服务与临时脚本
  已停止/删除。`cleanup_unverified_terminal_events=0`。
- 证据：`output/acceptance/g54a-live-a3-run.json`、
  `output/acceptance/g54a-live-a3-report.json`。

## 5. A4：Sustained Operation 可见性与控制

- 工作会话：`ws_06a5dc211b674d81bb487d8cf16cab00`。
- `operation-76d9a0dd61dc41b688ddff383490b8e2`：真实创建后暂停并核对
  Operation 面板的 objective、当前 Run、预算/步骤/时长、cleanup、Run 历史；
  从面板恢复后 Run/Operation `succeeded`，无活跃 lease。
  截图：`output/playwright/g54a-live-a4-operation-paused-1440.png`。
- `operation-adb8f0f6776f47adabac37aae4b69174`：暂停当前 Run 后 Operation 进入
  `waiting`，`wait.kind=signal`、`wait.reason=awaiting_user`、
  `wait.signal=user_input`、`can_signal=true`；下次唤醒为空且面板不伪造定时唤醒。
  通过 Operation 面板发送 `user_input` 信号后 Run 从 sequence `12` 以
  `resume_reason=user_input` 恢复并最终 `succeeded / objective_verified`。
  Operation 预算回读为 `max_runs=8`、`max_total_steps=1024`、
  `max_duration_seconds=86400`，Run 历史与 cleanup clear 正确。
  证据：`output/acceptance/g54a-live-a4-waiting-operation.json`、
  `output/acceptance/g54a-live-a4-signal-completed-operation.json`、
  `output/playwright/g54a-live-a4-operation-signal-wait-1440.png`。
- `operation-930eb232cef24ddb9771bfa2c46fb646`：再次进入 waiting signal 后，
  从浏览器确认对话框取消；Operation 与 Run 均为 `cancelled`，cleanup clear，
  无活跃 lease。证据：`output/acceptance/g54a-live-a4-cancelled-operation.json`、
  `output/playwright/g54a-final-project-tasks-zh-1440.png`。

## 6. 本轮发现、根因修复与回归

1. `de06d1815`：恢复冻结任务时同时保留 `environment` 与 `environment_profile`，
   preflight 未传冻结 task，导致真实 resume 409。按 fail-first 修复为使用冻结环境，
   并保留 profile 审计字段。
2. `f7dd7cbeb`：真实 Flash 首轮将 `wget` 当作普通抓取进入 mutation 生命周期；同时
   policy block 丢失目标、`cleanup_unverified` 原因只在模型不可见 payload。修复为：
   向模型暴露命令 `invoke_via/effect_class`、强化 HTTP 专用能力说明、policy block
   返回明确目标和 mutation 状态、失败 readback 将原因写入模型可见 summary。
3. `e8580a73b`：英文 Context Inspector 的 Ant Descriptions 表在 1440px 下溢出 4px；
   用更高特异性的固定布局约束修复。
4. `8fe98be67` / `19d7afd92`：390px 窄屏 Reports 的 finding/proof card 与长运行 ID
   tag 溢出；改为 `minmax(0, 1fr)` 单列网格并允许长 ID 在卡片内换行。

所有修复均有 fail-first 单元/合同回归；未放宽旧门禁、未删除 oracle、未改变安全边界。

## 7. 最终自动门与浏览器矩阵

- 最终代码提交 `19d7afd92dfb5776105649838891c3b69a4bd1c4` 上执行
  `tests/gates/release_regression_gate.py --output output/g54a-final-release-gate.json`：
  `dirty=false`、`passed=true`、`failures=[]`；unit `1387 passed, 2 skipped`、
  guard `42 passed`、R1 gate `322 passed`、frontend typecheck 与完整 build/i18n/
  runtime-labels/user-copy/table-paging/observed-values/page-glossary/time-format/
  number-format/runtime-analytics/bundle-budget 全通过。
- 最终 Kali 部署 `19d7afd92dfb`；真实浏览器会话 `g54a-final`（Edge）对 11 个路由 ×
  1440×1000 / 390×844 × zh-CN / en-US 共 44 状态检查：横向溢出 0、裸 i18n key 0、
  page error 0、失败请求 0、console error 0。
- 矩阵原始结果：`output/acceptance/g54a-ui-matrix-{zh,en}-{1440,390}.json`；关键截图：
  `output/playwright/g54a-final-*`。

## 8. 清理

本地与 Kali 临时验证数据、临时状态服务文件、临时 SQLite 检查副本与门禁临时目录在
收口时清理；`output/` 审计证据与运行状态不清理：

- 本机 `cleanup_dev_tmp.py --older-than-hours 0 --apply`：清理 30 项，释放
  `17,593,776` bytes，`errors=[]`；13 个既有 0-byte ACL 目录按策略保留。
- Kali 同脚本：清理 0 项、释放 0 bytes、`errors=[]`；另外删除 12 个已退场的部署包/
  SHA 旁文件，释放 `87,715,565` bytes，仅保留当前 `19d7afd92` 发布包与校验文件。
- 临时状态服务、临时服务脚本和检查用数据库副本均已删除；清理结果同步记录于
  `docs/audit/runtime-v3-closure-ledger.md`。
