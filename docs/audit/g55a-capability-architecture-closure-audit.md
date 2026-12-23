# G5.5A 能力矩阵、架构边界与无遗留审计

状态：**VERIFIED**。  
完成日期：2026-12-23（UTC）  
最终实现提交：`d9ec4214971cc9d48810049ffd2405c7eb8f4b8d`

## 1. 本阶段结论

G5.5A 已完成能力矩阵真值核对、14 域边界归属、架构回归、无归属缺口清理和声明式扩展演练。
本阶段没有修改任何生产运行时代码；`c2ff3f635..d9ec42149` 对 `agent/`、`services/`、
`apps/`、`configs/`、`deploy/`、`scripts/` 的差异为空。所有修改均位于测试、机器可读矩阵、
门禁工具和设计/审计文档。

交付物：

- 设计卡：`docs/design/g55a-capability-matrix-architecture-closure-design.md`
- 闭合矩阵：`tests/fixtures/runtime-v3/g55a-capability-closure.json`
- 专项门禁：`tests/gates/runtime_v3_g55a_gate.py`
- 专项测试：`tests/unit/test_runtime_v3_g55a_capability_closure.py`
- 统一能力矩阵：`docs/runtime-v3-contracts/28-unified-capability-matrix.md`

## 2. 注册表与 14 域真值

在干净提交上对真实注册表回读：

| 指标 | 值 | 结论 |
| --- | ---: | --- |
| installed packs | 47 | 与 G5.1B baseline 一致 |
| pack-declared capabilities | 110 | 与 G5.1B baseline 一致 |
| registered unique capabilities | 114 | 含 4 个非 pack builtin |
| resident base capability IDs | 16 | 与 baseline 一致 |
| builtin descriptors | 17 | 与 baseline 一致 |
| output-kind mappings | 111 | 110 pack 声明 + 1 内部规划能力 |

全部 110 个 pack 声明能力都有非空 `output_kinds`，并与 `CAPABILITY_OUTPUT_KINDS` 一致；
唯一不在 pack 列表中的映射是内部 `assessment.plan.propose → assessment_plan_proposal`。
pack/descriptor metadata 中未出现 `workflow/tool_sequence/tool_order/next_tools/required_tools/fixed_tools`
等领域固定流程键。

14 个 G5.1B 域全部进入 closure manifest；`known_boundary` 与 G5.1B 逐字一致，历史与当前
归属不会漂移。28 号矩阵补齐了 `Supply Chain / SBOM / Build` 行，并为每条剩余扩展写明
owner 与 R5 disposition。

## 3. 部分完成域的归属

四个 `partial` 域不再是无归属 TODO/PARTIAL：

| domain_id | 当前可交付面 | 剩余边界 owner |
| --- | --- | --- |
| `whitebox_vuln_repair` | bounded source index/graph、SARIF/OSV、patch、repair graph | `post_R5_extension` |
| `reverse_pwn` | bounded ELF/PE/Mach-O/APK、符号/反汇编、ROP、core、persistent byte-process | `post_R5_extension` |
| `adversarial` | bounded telemetry JSONL/timeline/信号/覆盖 | `post_R5_extension` |
| `integrated_pentest_e2e` | same-run 多能力组合、证据与终态 | `G5.4B`（授权 live 链）+ `post_R5_extension` |

其余已实现域的外部 live 边界均明确归 `G5.4B`；密码学可选求解器的不可用由环境 preflight
诚实报告；Misc 只承诺 generic shell/Python/Archive/Artifact 能力。closure gate 对空 owner、
未知 owner、缺失 `known_boundary`、矩阵行缺失和 evidence 引用缺失全部 fail-closed。

G5.5A 关闭的是“归属与架构边界”；G5.5B 仍需在最终报告披露上述接受边界，并且不得在
G5.4B 条件未满足时伪造官方发布验收。

## 4. 声明式扩展演练

专项测试只通过测试内声明式对象新增：

```text
CapabilityPack(extra_packs)
  + fixture.g55a.observe descriptor/provider handler
  + CapabilityPackRegistry + ToolRuntime + PolicyEngine + ArtifactStore + ApprovalGate
  + SkillManifest + AgentProfileSpec + DomainAgentSurface + ExecutionPresetSpec
```

演练结果：

- 生产默认注册表保持 47 packs / 114 唯一能力，未发生全局污染；
- 注入单个 extension pack 后注册表变为 48 packs / 115 唯一能力；
- extension capability 经原 ToolRuntime 执行成功，产生 Observation、evidence ref 与 artifact ref；
- 未经专用 normalizer 的新结果保持 `unclassified=true`，不伪造资产、finding 或 verdict；
- 新 Skill/Role/Preset 经原 `RuntimeV3HarnessRegistry.apply_task` 解析生效，并可由
  `role_capability_coverage` 绑定到新 pack；
- 扫描 `agent/`、`services/`、`apps/web/src` 确认演练 token 未进入生产源码。

这证明扩展只需声明式 pack/provider/role/skill/preset/adapter/fixture，不需要 Kernel、Judge、
结算、命令解析或前端业务分支修改。

## 5. 门禁结果

- G5.5A 专项门 `python tests/gates/runtime_v3_g55a_gate.py --output output/g55a-final-gate.json`：
  - commit `d9ec4214971cc9d48810049ffd2405c7eb8f4b8d`
  - `dirty=false`、`passed=true`、`failures=[]`
  - closure validation：14 domains passed，4 个 partial 均有 owner
  - pytest：`125 passed, 0 failed, 0 skipped`
- G5.1B 独立重跑：`65 passed, 0 failed, 0 skipped`，结果在 `output/g55a-g51b-gate.json`。
- 完整发布门 `release_regression_gate.py --output output/g55a-final-release-gate.json`：
  - 同一 clean commit 上 `dirty=false`、`passed=true`、`failures=[]`
  - unit：`1394 passed, 2 skipped`
  - guard：`42 passed`
  - Runtime V3 R1 gate：`322 passed`
  - frontend typecheck、完整 build、i18n/runtime-labels/user-copy/table-paging/
    observed-values/page-glossary/time-format/number-format/runtime-analytics/bundle-budget 全通过。

## 6. 阶段发现与修复

1. **能力矩阵缺少 Supply Chain 行与 owner 列**：按实际 47 packs 与 G5.1B 14 域补入
   `Supply Chain / SBOM / Build`，所有 partial/扩展边界均增加 owner/disposition。
2. **缺少机器可读无归属审计**：新增 `g55a-capability-closure.json` 与 fail-closed validator，
   空 owner、未知 owner、边界漂移、无证据引用和缺矩阵行均会阻断门禁。
3. **Windows G5.1B gate 输出编码**：子 pytest 在 GBK 控制台失败时可能输出非 UTF-8 文本，
   导致门禁在已生成报告后打印阶段抛 `UnicodeEncodeError`；修复为子进程强制
   `PYTHONUTF8=1 / PYTHONIOENCODING=utf-8` 并在 main 中 reconfigure stdout/stderr。
   未修改任何断言或通过阈值。
4. **扩展演练覆盖不足**：新增 pack→ToolRuntime→Observation/Evidence/Artifact→normalizer
   与 Skill/Role/Preset→EffectiveAgentProfile 两条真实路径测试；未把扩展测试写成静态字符串断言。

## 7. 边界、部署与清理

- 本阶段没有修改生产运行时，因此 Kali 已部署运行时仍为 `build_revision=c2ff3f635ff3`、
  `status=ok`；其生产源码与 `d9ec42149` 完全一致，差异只有测试/文档/门禁工具。
- `skills/` 与 `knowledge/` 未改动；默认 Knowledge 仍为本地 BM25 + SQL graph，默认模型仍为
  `deepseek_official / deepseek-flash`；未调用 Pro，不伪造 G5.4B live。
- 本机 `cleanup_dev_tmp.py --older-than-hours 0 --apply`：清理 14 项、释放 `7,654,703` bytes，
  剩余可用 `71,046,660,096` bytes，`errors=[]`；13 个既有 0-byte ACL 目录按策略保留。
- Kali `cleanup_dev_tmp.py --older-than-hours 0 --apply`：清理 0 项、释放 0 bytes，
  `errors=[]`，剩余约 `17.60 GB`；`/health` 正常。无新增 SSH 隧道或浏览器会话遗留。

G5.5A 已完成；G5.4B 仍等待真实外部授权/凭据，G5.5B 保持 TODO 并由 G5.4B + G5.5A 双前置约束。
