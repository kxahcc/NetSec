# G5.1B 领域 Holdout 与 Agent Path 回归基线审计（2026-12-22）

状态：**VERIFIED**。  
设计卡：`docs/design/g51b-domain-holdout-and-agent-path-design.md`。  
实现/测试提交：`22b6b41953f3599726a59c192f1103862be55270`。

## 1. 收口结论

G5.1B 已按 R5.0 依赖图收口。14 个专业方向、19 个 Role surface、47 个 capability
pack 与 110 个 pack-declared capability 输出，均由统一 manifest、真实 handler、
normalizer、Agent path 和负例证据绑定；没有新增领域 workflow、Kernel 分支、命令解析、
Judge 特判或前端业务分支。

本阶段修正了两类真实基础缺陷，并把能力计数口径纠正到实际对象：

1. 19 个已声明 output kind 原先在项目结果链中为 `unclassified`；
2. workspace-scoped capability 在相对路径或纯 `data`/`base64` 输入下会被错误拒绝，
   而不是诚实区分 workspace 内合法目标与 `../` 越界。

## 2. 能力注册表真值

以干净提交上的实际注册表为准：

- **47** installed capability packs；
- **110** pack-declared unique capabilities；
- **114** registered unique capability IDs；
- **16** 个 `RESIDENT_BASE_CAPABILITY_IDS`；
- **17** 个 builtin capability descriptors（16 resident base +
  `mutation.verify_cleanup`）；
- 114 - 110 = **4** 个非 pack builtin ID：
  `artifact.read`、`capability.search`、`skill.search`、`mutation.verify_cleanup`；
- 16 个 resident base 中有 13 个与 pack descriptor 重叠，3 个只由核心注册。

因此“114 个 ID 内含 4 个 resident base”不是准确说法；正确口径是“110 个 pack ID +
4 个非 pack builtin ID”。相关当前矩阵与相邻历史文档中的错误标签已同步纠正。

## 3. 十四域与十九 Role 覆盖

统一 manifest `tests/fixtures/runtime-v3/g51b-domain-holdouts.json` 绑定以下 14 域：
Recon、Web/API、Whitebox/Vuln/Repair、Crypto、RE/Pwn、Forensics、Host/AD、Cloud、
Supply Chain、OSINT、Adversarial、Misc、Integrated Pentest/E2E、Competition/Benchmark。

19 个 Role surface 全部通过真实 AgentKernel 路径，而不是使用伪造 `DomainTools`：

- Role profile 与 Skill 由 `domain-agents.yaml` 解析并绑定到 TaskSpec；
- 模型选择真实 capability，经 ToolRuntime 执行真实 handler；
- observation 进入 EvidenceLedger，Judge/verifier 消费同一证据；
- CTF/Benchmark Role 使用 evaluator port，只有 evaluator accepted 才产生成功终态；
- normalizer 消费真实 observation，要求 `unclassified=false` 且产生结构化 coverage
  与 asset/signal/relation/delivery 投影；
- 每域至少绑定一个 handler、normalizer、Agent path 与负例/边界节点。

Supply Chain 由 `vulnerability_research_analyst` 的 supporting `supply-chain` pack
覆盖，不虚构独立供应链 workflow。

## 4. 修复的根因

### 4.1 结果正常化断链

G5.1B 审计发现 19 个 capability/output-kind 声明（覆盖 16 个唯一 output kind）会落入
`unclassified`：

- process/shell/Python/QuickJS：5 个唯一 kind；
- source/workspace file/patch：3 个唯一 kind；
- `workspace.git.*`：6 个唯一 kind；
- Dockerfile/Compose：2 个唯一 kind。

新增 `runtime_v3_capability_results_workspace.py`，在同一 capability-result
边界内把这些结果投影为 process/source/repair/container coverage 和 bounded signal：

- stdout/stderr 只保留字符长度，不复制正文；
- source file 只保留路径、存在性、字节数、SHA-256；
- workspace patch/file 只保留路径、hunk/occurrence、digest 和截断；
- Git 输出只保留操作、退出码与输出长度；
- container 结果只保留配置工件的 stage/service/signal 计数和信号名。

当前 110 个 pack-declared capability/output-kind 声明的 normalizer 覆盖：**110/110**
（其中 100 个唯一 output kind），
`unclassified_pack_output_kind_count=0`。

### 4.2 Workspace scope 目标解析

`scope_type=workspace` 的 capability 原先按原始 path 或空字符串授权：

- 相对路径被按进程当前目录解析，合法工作区文件会误报越界；
- 使用 `data`/`base64` 且没有 path 时，空目标同样被误报越界；
- `/workspace/...` 逻辑工作区别名与 handler 的路径归一化不一致。

修复后：

- 相对 declared path 相对任务 workspace 解析；
- `/workspace/` 别名映射到任务 workspace；
- inline input 无 path 时以任务 workspace 为授权边界；
- `../` 与绝对越界路径仍在 Provider 执行前 fail-closed；
- domain primitive handler 统一接收规范化后的 workspace 内绝对路径。

对应测试在 `tests/unit/test_runtime_v3_workspace_scope_targets.py`，覆盖相对路径、
逻辑别名、inline input 与 parent escape 负例。

### 4.3 可选浏览器依赖的诚实语义

没有 browser driver 的环境中，4 个 browser/session capability 不注册 handler。
G5.1B 矩阵不再把它们误判为“缺失实现”，而是要求 preflight 明确返回
`unavailable` 与环境原因；有驱动时再由对应 handler 路径执行。

## 5. 门禁证据

### 5.1 G5.1B 专项门

```text
python tests/gates/runtime_v3_g51b_gate.py --output output/audit-g51b-gate.json
```

- clean commit `22b6b41953f3599726a59c192f1103862be55270`
- `passed=true`、`dirty=false`、`failures=[]`
- pytest：`65 passed, 0 failed, 0 skipped`
- manifest 节点：65 个唯一节点，全部实际执行并 passed
- 覆盖：14 domains / 19 Role surfaces / 47 packs / 110 capability output declarations
- 注册表真值、缺域/缺 Role、skip 与 dirty 均由门禁 fail-closed 拒绝

### 5.2 完整离线发布门

```text
python tests/gates/release_regression_gate.py --output output/audit-g51b-release-gate.json
```

- 同一 clean commit `22b6b4195`
- unit：`1302 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`320 passed`
- golden/fault：`19/19 passed`
- frontend typecheck、Vite build、bundle-budget 全部通过
- `failures=[]`

### 5.3 Kali 远端回读

Kali `/home/kali/netsec` 已快进到 `22b6b4195`，worktree clean。使用项目
`.venv/bin/python` 执行同一 G5.1B 门禁：

- `passed=true`、`dirty=false`、`failures=[]`
- `65 passed, 0 failed, 0 skipped`
- 14 domains / 19 Role surfaces 完整
- 远端报告已回读至 `output/audit-g51b-kali-gate.json`

直接调用系统 `python3` 不属于项目部署环境，缺少 `.venv` 中的 `langchain_core`，
会在收集阶段失败；部署与验收必须使用项目 `.venv`，不得把这种环境错误冒充代码通过
或代码失败。

### 5.4 临时产物清理

- 首次阶段清理：本机释放 `17,017,268` bytes（约 16.2 MiB）；Kali 释放
  `75,955,782` bytes（约 72.4 MiB）。
- 最终 clean gate、文档门与远端同步后的复核清理：本机再次释放 `3,163,364` bytes，
  Kali 再次释放 `75,962,631` bytes（其中 `/tmp/netsec-sync.git` 73,200,179 bytes、
  `.pytest-tmp` 2,762,452 bytes）；本机与 Kali 均 `errors=[]`，清理后 Kali 根盘约
  29.1 GB 可用。
- 本机仍存在既有 `.tmp/pytest-*` 0-byte ACL 锁定空目录，按清理策略保留并登记，无有效
  占用；未删除未知文件、runtime 状态、`output/`、`skills/` 或 `knowledge/`。
- 未设置任何常驻定时任务或 cleanup daemon。

## 6. 架构与诚实边界

- 本阶段没有改 Kernel 分支、命令/参数解析、Judge 权威、结算或前端业务分支；
- 生产修改仅限 ToolRuntime 的 workspace 目标解析、domain primitive 路径包装与
  capability-result normalizer；
- 所有跨域 Agent path 都是离线 deterministic fixture/provider，不调用真实外部模型、
  真实云账户或官方平台；
- CTF/Benchmark 的 evaluator port 在离线门中验证权威与终态顺序；真实官方平台
  submission / accepted 反馈仍属于 G5.4B；
- G5.1A/G5.1B 已 VERIFIED；G5.2A/B、G5.3A/B、G5.4A/B/C、G5.5A/B 继续按路线保持
  未完成状态，不因本阶段通过而提前宣称 R5 完成。

## 7. 进入 G5.3 前复核补记（2026-12-22）

- 复核发现 14 域设计要求每个领域明确记录 `known_boundary`，但原 gate 未强制该字段；已在
  `runtime_v3_g51b_gate.py` 中纳入每域必需字段，manifest/gate 单测均增加缺失负例。
- 复核确认 14 域 / 19 Role / 47 packs / 110 pack-declared / 114 unique capabilities /
  17 builtin descriptors 真值仍一致，所有 manifest 节点真实存在且无 skip。
- clean commit `cd62cba9664201a6403aa7efe7c75b30c5f47f74` 上本机与 Kali 同提交 G5.1B 均为
  `65 passed, 0 failed, 0 skipped`、`dirty=false`、`failures=[]`。详细复核记录见
  `docs/audit/r5-g51-g52-recheck-2026-12-22.md`。
