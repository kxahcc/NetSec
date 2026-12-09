# NetSec Agent V2 全面收口审计

日期：2026-11-22
代码提交：`ded8cb01236b2af5eb321fc6cc02de246ca516b9`
范围：Host Agent、domain ledger、coverage/proof、context/cache、tool repair/reflexion、
report lifecycle、Kali package/deployment。本文最初记录 R146 后起 run 前审计；R147 已随后执行，
因此其 GO 结论只对当时的 `ded8cb012` 输入有效，当前以 `docs/history/runs/r147-after-action.md` 的 NO-GO 为准。

## 结论

当前实现门满足重新进行一次单次 acceptance run 的条件。R146 暴露的确定性回归均已形成
fail-first 测试或在现有 golden trace 中固化。不能把“测试全绿”扩大解释为“未来不可能出现新问题”；
真正的最终能力仍需下一次唯一 run 验证，尤其是 finding recall、覆盖收敛和运行成本。

## 设计与实现审计矩阵

| 域 | 当前状态 | 审计依据 | 仍需观察 |
| --- | --- | --- | --- |
| 状态单一真相 | PASS | canonical domain ledger 是 finding/verdict/evidence/debt 的权威投影；R146 directory finding/verdict 分裂已修复 | 新 run 中 finding 与 report 仍需 1:1 |
| Agent/平台职责 | PASS | 模型拥有探索、机制、工具和 claim scope；平台负责 scope、证据身份、proof contract、coverage、Judge 和 report provenance | 模型自创未知机制必须继续以 custom effect 表示 |
| Recon/Host 边界 | PASS | Stage 1 只在 handoff 前运行；Host 不返回 Recon；测试禁止旧 stage 执行路径 | 新 target handoff 的字段完整性 |
| 执行 runtime | PASS（活动路径） | 单一 LangGraph Host path、单 Host worker、单 lease；旧兼容投影只读，不参与执行 | `host_target_loop.py` 仍是大型领域协调器；后续不能继续把通用调度逻辑塞回其中 |
| Coverage debt | PASS | endpoint/input/mechanism/proof/mutation 分层；blocked 不静默结算；终端状态要求 canonical debt 一致 | 新 run 的 debt 收敛速度和回退率 |
| Tool failure/reflexion | PASS | 结构化 failure_stage、bounded repair ledger、tail-only reminder、失败 shape 断路、成功清除、tool-result 配对顺序 | 新 run 的 contract-failure 数量必须低于 R146 |
| Context/cache | PASS（结构） | 固定 system/scope prefix 不变；workboard/evidence pointer；reflexion 只改 volatile tail；无需降低 watermark | prompt median 仍高，目标 <=48K；cache 仍低于 90% |
| Judge/证据 | PASS | accepted 必须证据绑定；缺证据 accepted 降级；directory resource subject 保持证明 URL；违规行由 guard 阻断 | 新 run 的 accepted finding 不得被 report 丢弃 |
| Report/终态 | PASS（实现） | report watermark 忽略 `agent_framework.*`、worker-pool、production-service plumbing；真实 stage/evidence/judgement 内容仍推进 | 新 run 只能有内容变化触发的 writer |
| 发布/部署 | PASS | exact package strict-clean；同包远端 affected suite；服务 build/dirty/workload 一致 | 真实 run 使用同一 clean package |

## 本轮审计额外发现并关闭的问题

1. browser action timeout 曾以文本中的 `timeout` 触发 `target_unreachable`。现在控制流优先读取
   `browser_navigation` / `browser_action` 结构化字段；文本 marker 只作为旧 artifact 的兼容 fallback。
2. `actions` 与 sibling `expect` 并存时，旧 helper 忽略 expect。现在会把它合并进动作序列。
3. `txtName` 和 `txtname` 被当成两个输入，导致模型使用不存在的 selector。现在 inventory、applicability
   和 proof selector 使用大小写语义归一，但保留 evidence-bound 拼写。
4. Browser repair facts 若只放在 tool output 中，模型可能再次犯同样错误。现在 repair ledger、
   reflection reminder 和失败 shape 断路器共同构成反馈闭环。
5. Reflexion 最初插入在 tool result 之前，破坏 provider tool-call/result pair。现在严格先追加 tool
   result，再追加 `action_reflexion_required`。
6. 成功修复必须清除旧失败 shape，否则未来相同参数会被历史失败永久锁定。成功结果现在清除 active
   signature，并仅在与失败工具/目标一致时记录 resolved。
7. 通用 trait 失败只处理浏览器会留下其它工具债务。现在 `invalid_arguments` / `tool_policy` 也生成
   bounded generic repair facts，但普通 transport failure 保留有界重试，不被误锁。
8. Report watermark 曾把 worker-pool plumbing 当作内容变化。现在所有执行 plumbing 被排除，真实
   `stage1.summary`、host/evidence/judgement 仍会更新报告。

## 验证门

- 全量 unit：`4510 passed, 4 skipped`。
- Guard：`170 passed`。
- Report/Host/browser/context/replay 聚合：`634 passed`。
- Ruff、compileall、`git diff --check`：通过。
- Web typecheck：通过。
- Exact package `ded8cb012`：archive SHA256
  `43b5bdcc3cce1153cd3929f2d3b1585d17f0304b3dd2d3dacd4bf1f820532280`。
- Kali strict-clean package verification：通过；同包 affected suite：`634 passed`。
- `/health`：commit `ded8cb01236b`、dirty=false、worker running、active run/lane/claimed/ready 全 0。
- Tool preflight：`PASS=19 FAIL=0`。

## 最终判定

- 实现/设计门：**GO**。
- 生产成熟度：**尚未认证**。R146 是失败基线；reflexion、coverage、cache 和 capability 改善必须由下一次
  唯一 clean run 验收。
- 当前不应并行、补跑或以旧 build 重跑。下一次 run 必须使用 `ded8cb012` exact package，并在结束后按
  R146 同样的 scorecard/oracle/replay/terminal audit 流程收口。
