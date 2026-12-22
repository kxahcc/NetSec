# G5.1B 领域 Holdout 与 Agent Path 回归基线设计卡

状态：设计卡冻结，进入实现与验证。  
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/runtime-v3-contracts/28-unified-capability-matrix.md`、
`docs/design/capability-result-test-matrix.md`。

## 1. 目标与边界

G5.1B 验证“统一自主安全 Agent 平台”的能力架构是否真正闭合，而不是再增加领域
workflow。14 个专业方向和 19 个 Role surface 必须落到同一条链：

```text
Role + Skill
  -> declared capability pack
  -> real handler/provider
  -> ToolRuntime scope/effect
  -> Observation + EvidenceLedger
  -> structured normalizer
  -> shared Judge/evaluator/terminal
```

本阶段不修改 Kernel 分支、命令解析、Judge 权威、结算逻辑，也不新增前端业务分支。
领域专属逻辑只允许存在于 handler/provider、结果 normalizer、Role/Skill 数据、fixture、
holdout 和验收门禁中。

## 2. 能力注册表基线

G5.1B 同时纠正此前文档中的 resident base 计数口径。生产注册表必须以实际对象为准：

- 47 个 installed capability packs；
- 110 个 pack-declared unique capabilities；
- 114 个已注册 unique capability IDs；
- 16 个 `RESIDENT_BASE_CAPABILITY_IDS`；
- 17 个 builtin capability descriptors（16 个 resident base + 隐藏的
  `mutation.verify_cleanup`）；
- 110 与 114 相差的 4 个 ID 是非 pack builtin：
  `artifact.read`、`capability.search`、`skill.search`、`mutation.verify_cleanup`；
- 16 个 resident base 中有 13 个同时由 installed packs 声明，3 个只由核心注册。

“四个 resident base”是错误口径；正确说法是“四个非 pack builtin capability ID”。

## 3. 十四域与十九 Role 覆盖

覆盖矩阵使用 14 个领域组：

1. Reconnaissance；
2. Web/API；
3. Whitebox / Vulnerability / Repair；
4. Cryptography；
5. Reverse / Binary / Pwn；
6. Forensics；
7. Host / Active Directory；
8. Cloud；
9. Supply Chain；
10. OSINT；
11. Adversarial；
12. Misc；
13. Integrated Pentest / E2E；
14. Competition / Benchmark。

19 个领域 Role surface 全部保留，并通过 `configs/runtime-v3/domain-agents.yaml` 关联
primary/supporting pack、Skill、delegation policy 和方法指导。Supply Chain 没有独立
Role，由 `vulnerability_research_analyst` 的 `supply-chain` supporting packing 覆盖；
这属于真实共享能力面，不伪造第二套供应链 workflow。

## 4. 每域验收标准

每个领域组必须同时具备：

- 至少一个 real handler/provider fixture；
- 真实结构化输出与 normalizer 投影；
- 一个或多个 Role surface 的真实 Agent path：
  `AgentKernel -> ToolRuntime -> Observation -> EvidenceLedger -> Judge`；
- deterministic adapter/evaluator 场景的 ctf/benchmark 使用 evaluator authority，
  不绕过官方接受语义；
- 至少一个负例或边界测试，证明错误输入/越权/不完整结果不会伪装成功；
- 明确写明仍在 G5.4 live 阶段的边界，不把 offline holdout 冒充真实模型或外部平台
  live acceptance。

## 5. 全能力输出正常化要求

所有 installed pack capability 的 `output_kinds` 必须满足：

- 在 normalizer dispatch 中可识别，`NormalizedCapabilityResult.unclassified == false`；
- 至少产生 coverage，并在真实 payload 下产生 asset/signal/relation/delivery 中的
  适当结构化投影；
- 不把 stdout/stderr、源码正文、Git 输出、环境变量值或秘密值直接复制进项目读模型。

G5.1B 实现前审计发现 19 个 capability/output-kind 声明（覆盖 16 个唯一 output kind）
仍会落入 `unclassified`：`process`、`process_result`、`shell_result`、`python_result`、
`quickjs_result`、`source_file`、`workspace_file`、`workspace_patch`、6 个
`workspace.git.*` 和 `container_dockerfile`/`container_compose`。它们以最小生产修复接入
统一 normalizer：

- process/execution 结果只投影状态、退出码、输出长度和截断信息；
- source/workspace 结果只投影路径、digest、字节数、hunk/occurrence 与覆盖；
- Git 结果只投影 repository、操作、退出码与输出长度；
- container 结果只投影配置工件、stage/service 数、security signal 名称与截断状态。

## 6. 工作区作用域根因修复

真实 Agent 路径测试暴露了一个跨能力的基础缺陷：`scope_type=workspace` 的 capability
若使用相对 `path`，或在 `data`/`base64` 模式下没有 `path`，`ToolRuntime` 会把原始
相对路径或空字符串交给 workspace 授权器，导致合法输入被误判为越界。

修复遵守统一边界：

- workspace-scoped declared path 相对任务 workspace 解析后再授权；
- inline data/base64 且没有 path 时，以任务 workspace 作为授权边界；
- `../` 或绝对路径仍不得逃出任务 workspace；
- domain primitive handler 收到的路径统一规范为 workspace 内绝对路径，不改变模型
  可见 schema，也不新增领域分支。

## 7. 交付物

1. `tests/fixtures/runtime-v3/g51b-domain-holdouts.json`：14 域、19 Role、测试节点与
   注册表基线清单。
2. `tests/unit/test_runtime_v3_r5_g51b_domain_holdouts.py`：注册表真值、全能力
   handler/normalizer 覆盖与 19 个 Role 的真实 Agent path holdout。
3. `tests/unit/test_runtime_v3_capability_results_workspace.py` 与
   `tests/unit/test_runtime_v3_workspace_scope_targets.py`：normalizer 与 workspace
   scope 根因回归。
4. `tests/gates/runtime_v3_g51b_gate.py` 与
   `tests/unit/test_runtime_v3_g51b_gate.py`：clean-commit、全节点、无 skip、
   14 域/19 Role 覆盖门禁。

## 8. 退出条件（DoD）

- manifest 中所有节点在 clean commit 上 passed，无 skip/missing/failed；
- 47 packs / 110 pack-declared / 114 registered / 16 resident / 17 builtin 与实际
  注册表一致；
- 110 个 pack capability 的每个 `output_kinds` 均可结构化正常化；
- 19 个 Role 全部通过同一 AgentKernel/ToolRuntime/EvidenceLedger/Judge 路径，
  ctf/benchmark 路径服从 evaluator 终态权威；
- workspace scope 的相对路径、inline 输入和越界负例全部成立；
- 完整 release gate、本机/Kali 阶段门与临时产物清理完成后更新阶段台账。
