# H3.1 常驻基础工具、Preflight 与 Open/Full 授权语义

状态：H3.1 实现基线
Authority: [`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`r0-design-decisions.md`](r0-design-decisions.md) D-07

## 1. 目标

H3.1 为 Runtime V3 建立稳定的 Level 0 能力面。常驻基础工具是统一 Capability
Registry 的一层，不是第二套工具系统、固定阶段或命令 DSL：

- 不激活任何 Capability Pack 时，resident base tools 已在能力目录中；
- 环境/Provider 是否可执行由统一 preflight 判断，不把“已注册”误写成“可用”；
- 模型可见层同时呈现能力 health 与不可用原因，但不可用能力不进入可调用 tool schema；
- Preset/Role 的 allowlist 不能隐藏基础工具；显式 deny 仍阻断实际执行并返回原因；
- `authorization_mode=open` 只放宽通用 allowlist 与 resident base approval，不越过 scope、
  RoE、环境硬边界、baseline/cleanup/readback、秘密隔离和 Evaluator 权威。

## 2. Resident Base Capability Set

契约常量位于 `netsec_runtime_v3_contracts.base_tools`。首个稳定集合为：

- discovery/read：`capability.search`、`artifact.read`；
- execution：`shell.exec`、`exec.process.run`、`python.execute`、`quickjs.execute`；
- workspace：`whitebox.file.read`、`repair.file.write`、`repair.file.replace`；
- HTTP/browser：`web.http.request`、`api.http.request`、`web.session.login`、
  `web.browser.inspect`、`web.browser.evaluate`、`web.browser.interact`。

控制动作（`finish/ask/reflect/delegate/record_observation`）继续由 Kernel 的原生 action
合同提供，不伪装成 Capability。Skill registry 渐进检索已由 H3.2
[`h-m3-progressive-disclosure-design.md`](h-m3-progressive-disclosure-design.md) 收口。

## 3. 环境与 Provider Preflight

- 每个常驻工具声明所需 `ExecutionEnvironmentSpec` feature：
  - shell/process/python → `supports_shell`；
  - workspace read/write → `supports_persistent_workspace`；
  - browser/session → `supports_browser`；
  - QuickJS → 对应 Provider 是否在环境 provider 集合中。
- `CapabilityRegistry.preflight` 先判断环境 feature，再选择已注册 handler 的 Provider，
  最后检查 native/container 依赖（如 `binary`）。
- 不满足时给出稳定原因：`environment unsupported: <feature>` 或无可用 Provider/handler；
  `ToolRuntime.execute` 使用相同检查 fail-closed，模型不能绕过。
- Browser descriptors 与 Python descriptor 始终注册；驱动或二进制缺失表现为 preflight
  unavailable，而不是 schema 随机器安装状态漂移。

## 4. 模型视图与缓存稳定

- `ToolRuntimeAdapter` 返回完整已注册目录，使 ContextBuilder 能投影 unavailable health；
  Kernel/Context 在发送 tool schema 前统一过滤 unavailable，仍保持“不可用工具不可调用”。
- `native_action_tools` 的排序为：resident base tools 按 ID 稳定排列在前，其后才是动态激活的
  specialist tools 按 ID 排列。Pack 激活只在尾部追加工具，不移动既有 resident tool 位置。
- Base descriptor 的 ID、description、input schema、effect/risk 元数据在同一版本内稳定；
  preflight 只改变 health 状态，不改写 descriptor 或模型 schema。

## 5. Policy 与授权

`CapabilityAccessPolicy` 新增不可混淆的 `authorization_mode: standard | open`：

- `standard`：非基础能力执行需满足 `allow_all` 或 allowed capability/domain；resident base
  与 core 能力不受该 allowlist 隐藏；`denied_capability_ids` 永远优先阻断执行。
- `open`：等价于产品里的完全放开/开放授权模式。对已注册且在授权 scope 内的能力忽略通用
  allowlist；resident base tool 的审批由平台策略批准，记录
  `approval_source=platform_policy` 与 durable `approval.requested/decided` 事件。
- `open` 不跳过 scope/RoE；不跳过 raw-execution trust boundary；不跳过 mutation baseline、
  补偿、同目标 readback 和 cleanup proof；不撤销显式 deny。
- Preset/Role 组合取交集时，只有所有组成策略均为 `open` 才得到 `open`，否则回到
  `standard`；deny 始终取并集。

## 6. 验收矩阵

| 场景 | 必须证明 |
| --- | --- |
| 无 Pack 激活 | 全部 resident base capability 已注册且可见 |
| Pack 激活/切换 | base descriptor 与 native tool 顺序保持稳定，仅尾部增加 specialized tools |
| 环境不支持 | health/guidance 给出具体原因，不进入 active/callable schema，直接执行被阻断 |
| Preset/Role allowlist | 不隐藏基础工具；非基础 specialist 仍遵守 allowlist |
| 显式 deny | 基础工具仍可见但执行返回 `POLICY_BLOCKED` 与能力 ID |
| `authorization_mode=open` | 基础写操作在允许 scope 内自动审批并留下平台审批证据 |
| standard 模式 | 同样的基础写操作仍返回 pending approval，不暗中自动批准 |
| 硬边界 | open 模式下 scope deny、baseline/cleanup 要求和显式 deny 仍生效 |
| Python base tool | 通过配置的执行环境运行并返回有界 exit/stdout/stderr |

所有验收使用离线 fixture；不依赖 DVWA/CVE/benchmark 特判，也不使用 live run 作为集成调试器。
