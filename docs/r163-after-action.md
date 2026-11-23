# R163 clean acceptance run 事后审计（2026-11-23）

## 结论

R163 是用户明确授权的唯一一次 clean acceptance run，没有补跑。Host 在第 122 回合以
`failed` 终止：

`host_target_loop_failed:HostPreflightError:host_finish_preflight_failed:
accepted_finding_without_finding, accepted_finding_without_finding`

这不是预算耗尽、provider 故障或网络故障。Run 到达 finish preflight 后，系统发现 2 个
canonical accepted finding verdict 没有对应 report finding，因此按不变量 fail closed。
该阻断是正确的；错误发生在更早的 canonical finding 投影。

## 原始结果

- Build：`8c8b4840802de681a75c4e793ee539908432b079`，dirty=`false`。
- 模型：固定 `deepseek_official / deepseek-flash`。
- Host：`host_asset_url_798054e338c75cb22395_handoff_faa2a8a4170d3215`。
- 终态：`failed`；Report Writer 已完成，最终无 running task 或 active lease。
- 122 turns、141 Host model calls、186 tool calls；cache `87.32%`；prompt median `74,154`。
- 16 confirmed findings、0 duplicate、9 classes、evidence binding `100%`。
- Endpoint coverage `69.57%`（32/46）；coverage debt `38`。
- External DVWA oracle：core `5/6`，extended `6/8`。
- Acceptance scorecard：`0.63 / FAIL`。
- Contract replay：invariants FAIL，behavior-strict FAIL；24 contract failures、9 loop breakers。

命中的能力：command injection、SQL injection、reflected XSS、file inclusion、file upload、
CSRF、brute force、weak session、uploads directory、user directory、phpinfo；此外 canonical
结果还包含 blind SQLi、DOM XSS、`/hackable` 和 `/hackable/flags` 等未进入固定 oracle 的
confirmed findings。

缺失的固定能力：setup exposure、stored XSS、CSP bypass。capability high-watermark gate 对
R124/R145 均失败：R124 为 20 findings，R163 为 16；core recall 从 `1.0` 降到 `0.8333`。

## 根因

违反的不变量：一个 accepted finding verdict 必须投影为唯一 canonical finding，且不能被
后续 dedupe 静默吞掉。

共同根机制位于 `services/agent-framework/netsec_agent_framework/domain_ledger.py` 的 finding
投影：

1. `_resource_finding_subject` 会从 report prose 中把“发起写入的模块 URL”重定向到真正被证明的
   directory/resource URL。
2. 随后 `finding_candidates` 只按 `(claim_class, target_key)` 分组，并从同组中选择一个
   implicit/parameterised candidate。
3. 当多个已 accepted verdict 被归一为同一个 finding surface 时，除被选中的 verdict 外，
   其它 accepted verdict 没有 alias/merge provenance，也没有生成 finding；finish preflight
   因而检出 `accepted_finding_without_finding`。

R163 中两条 orphan verdict 分别从 `/vulnerabilities/upload` 和
`/hackable/uploads/mk9921.txt` 的 prose 归一到了同一 `/hackable/uploads` 资源面，随后被
已有同 surface finding 的 dedupe 吞掉。

## 后续修复（已在 R163 后实施）

- Finding 投影必须保留所有被合并 accepted verdict 的身份，例如 `merged_verdict_ids`，或建立
  显式的 canonical verdict alias 关系。
- finish preflight 应接受“主 verdict + 完整 merged alias”覆盖，但必须拒绝无 provenance 的
  accepted verdict 消失。
- report、replay、oracle 和 scorecard 必须从同一 alias 集合读取，不能各自重新推断。
- fail-first 合同测试必须覆盖：两个 accepted verdict 经 prose retarget 到同一 resource surface
  后，结果是一个 unique finding、零 orphan accepted verdict、零 duplicate finding。

R163 后已实现 merged verdict provenance、preflight/replay alias 校验和对应合同回归。固定
R163 state 的重建结果见 `docs/r163-postfix-counterfactual.json`。R163 本身的原始 FAIL 不改写。

## 其它回归与缺口

- 5 个 duplicate successful tool actions，以及 `settlement_reopened`（turn 102、114）。
- `http_state_change_workflow` 13 次调用只有 2 次成功，11 次失败。
- report 仍为 partial；报告与 judgement ledger 一致性检查 FAIL。
- endpoint/input/mechanism debt 仍大，模型在 close/verify 间多次重试并继续新增 surface。
- cache `87.32%` 低于 `90%`，prompt median `74,154` 高于 `48K` 目标，turns/calls 远高于
  `40/45` 目标。

## 冻结产物

- `docs/r163-acceptance-scorecard.json`
- `docs/r163-acceptance-scorecard.md`
- `docs/r163-dvwa-oracle.json`
- `docs/r163-capability-gate.json`
- `docs/r163-maturity-gate.json`
- `docs/r163-contract-replay.json`
- `docs/r163-host-contract-trace.json.gz`
- `docs/r163-behavior-trace.json.gz`

当前状态：**NO-GO**。不得在没有修复上述 canonical verdict/finding 投影并完成 fail-first
回放与能力回归前启动下一次 live run。
