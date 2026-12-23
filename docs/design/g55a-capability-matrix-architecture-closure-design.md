# G5.5A 能力矩阵、架构边界、扩展规范与无遗留审计设计卡

状态：**VERIFIED（2026-12-23，实现、门禁与审计已完成）**。最终证据见
`docs/audit/g55a-capability-architecture-closure-audit.md`。

上游：`docs/design/r5.0-final-maturation-and-release-design.md` §3.8、`docs/design/r0-implementation-roadmap.md`、`docs/runtime-v3-contracts/28-unified-capability-matrix.md`、`docs/design/repository-architecture.md`。

## 1. 目标

G5.5A 不新增领域 workflow，也不以“多写几页文档”冒充能力闭合。它必须回答四个可验证问题：

1. 14 个能力域、47 个 pack、110 个 pack 声明能力、114 个唯一能力与输出 kind 是否同源、可复核；
2. 每个已实现或仍按边界保留的能力域，是否有明确 owner、边界说明与验收证据，不存在无归属 `TODO/PARTIAL`；
3. 新领域是否只需增加 `pack/provider/role/skill/preset/adapter/fixture`，不改 Kernel、Judge、结算、命令解析或前端业务分支；
4. 门禁与阶段文档是否能在这台 Windows 开发机和 Kali 部署环境上稳定回读，不依赖终端编码偶然性。

## 2. 权威与状态口径

- 运行时真值：`build_domain_pack_registry()`、`CapabilityPackRegistry`、`default_runtime_v3_harness_registry()`。
- 测试/矩阵真值：`tests/fixtures/runtime-v3/g51b-domain-holdouts.json` 与 `tests/fixtures/runtime-v3/g55a-capability-closure.json`。
- 文档真值：`docs/runtime-v3-contracts/28-unified-capability-matrix.md` 与 `docs/design/capability-result-test-matrix.md`。
- `implemented_*` 表示当前 bounded surface 有真实 handler/provider、结果合同和产品路径。
- `partial` 只表示 dedicated depth 尚未完成，不表示可以用 `missing` 伪装为支持；每个 `partial` 必须有 `disposition=owned_partial_surface`、非空 `boundary_owners`、`r5_scope_claim` 与 `known_boundary`。
- 没有 `TODO/PARTIAL` 可以为空归属：缺 owner、缺边界或归属到错误域的能力矩阵项会让 G5.5A gate fail-closed。
- G5.4B 负责真实外部平台/云/OSINT 授权与凭据 live 验收；post-R5 extension 只承接未被 R5 产品承诺为专属深度工具的扩展，不阻塞 G5.5A。

## 3. 14 域归属

每个域必须在 `g55a-capability-closure.json` 中绑定：

- `domain_id`：与 G5.1B manifest 完全一致；
- `matrix_rows`：28 号矩阵中的可见行名；
- `status` / `disposition` / `surface_owner`；
- `boundary_owners`（若存在剩余边界）；
- `r5_scope_claim` 与 `known_boundary`；
- 可复核的 evidence 引用。

G5.1B 的 `known_boundary` 与 G5.5A 闭合矩阵不得漂移；两者出现差异时 gate 失败，而不是由 UI 或汇总文案兜底。

## 4. 扩展规范与现场演练

允许的扩展修改面：

```text
pack definition + capability descriptor + bounded provider/handler
role/profile + Skill manifest + ExecutionPreset + environment/adapter binding
fixture/holdout + normalizer registration
```

禁止依赖：

- Kernel/action loop 的领域特判；
- Judge/finding/verdict 身份修改；
- terminal/settlement 逻辑修改；
- argv/HTTP/命令解析器增加领域分支；
- 前端按领域写业务 workflow 分支。

G5.5A 必须在测试中完成一次真实扩展演练：

1. 用 `extra_packs` 注入新的只读 pack 与 provider handler；
2. 通过原有 `ToolRuntime + PolicyEngine + ArtifactStore + ApprovalGate` 执行并产生 Observation/Evidence/Artifact；
3. 用新的 provider 结果走原 `normalize_observation`，未知领域保持诚实 `unclassified`，不伪造成功；
4. 新建 Skill、AgentProfile、Role surface 与 ExecutionPreset，通过原 `RuntimeV3HarnessRegistry.apply_task` 解析 effective profile；
5. 证明生产 Kernel/Judge/UI 无需修改也能接纳该扩展，并确认默认注册表保持 47/110/114 原基线不变。

## 5. 机器可读闭合矩阵

新增 `tests/fixtures/runtime-v3/g55a-capability-closure.json`，至少包含：

```text
schema_version
registry_baseline
domains[]:
  domain_id
  matrix_rows[]
  status
  disposition
  surface_owner
  boundary_owners[]
  r5_scope_claim
  known_boundary
  evidence_refs[]
```

Schema 允许的 `status`：`implemented`、`implemented_bounded`、`implemented_read_only`、`implemented_operator_registry`、`implemented_generic`、`partial`。任何 `partial` 必须满足：

- `disposition == "owned_partial_surface"`；
- `boundary_owners` 非空且只引用已定义 owner；
- `r5_scope_claim` 明确不是完整 dedicated depth；
- `known_boundary` 非空。

## 6. 门禁与验收

新增 `tests/gates/runtime_v3_g55a_gate.py`，fail-closed 检查：

- clean commit + clean worktree；
- closure manifest 与 G5.1B manifest 的 14 域集合完全一致；
- 每条 `partial` 有归属，禁止空 owner / 未知 owner / 未归属 `TODO`；
- 每条 `known_boundary` 与 G5.1B 一致；
- 默认注册表 47 packs / 110 pack 声明 / 114 唯一能力 / 16 resident / 17 builtin；
- architecture、legacy removal、domain agents、capability packs、G5.1B holdout 与 G5.5A closure 测试全部通过，skipped=0；
- 门禁输出强制使用 UTF-8 子进程环境，且 stdout/stderr 可安全打印，不因 Windows GBK 崩在最终输出阶段。

执行：

```text
python tests/gates/runtime_v3_g55a_gate.py --output output/g55a-final-gate.json
python tests/gates/release_regression_gate.py --output output/g55a-final-release-gate.json
```

## 7. 退出条件

G5.5A 只有同时满足以下条件才允许标为 `VERIFIED`：

1. 14 域、10 展示组与 47/110/114/16/17 真值全部通过；
2. 扩展演练在真实 runtime 组件上执行，未改核心/前端业务分支；
3. 28 号矩阵与 closure manifest 的所有 partial/todo 均有 owner 或有明确非阻塞范围；
4. G5.5A gate 与完整 clean release gate 通过；
5. 阶段审计记录边界、修复与清理结果；G5.4B 和 G5.5B 的未满足前置不被提前标记。

本阶段不修改 `skills/`、`knowledge/`；不调用 Pro 或伪造 live。
