# NetSec Agent V2 质量回归与反过拟合门

更新时间：2026-11-25

这份门回答一个问题：候选实现是否在保持能力的同时，没有通过状态降级、低价值
finding、benchmark 特判或运行成本膨胀来“让测试看起来通过”。

## Gate A：状态与合同

必需检查：

- `scripts/release_regression_gate.py` 执行全量 unit、guard、deterministic replay、
  frontend typecheck 与 production build，并生成绑定 commit 的报告；
- canonical reducer、terminal、lease、report、coverage 不变量；
- 同一 terminal fact 最多一个 Report Writer completion；
- 工具失败、重复动作、context compaction 和恢复路径；
- exact package 与 Kali same-package regression。

任何终态复活、accepted verdict 丢失、任务/租约残留、证据状态分叉都直接阻断。

## Gate B：历史 replay 与 golden trace

必须保留 Rubric baseline：

- R124：20 canonical findings、core 6/6、历史能力高水位；
- R145：extended capability coverage；
- R169/R170：runtime、settlement、report 和 cache 失败样本；
- 当前 deterministic replay：`scripts/deterministic_contract_replay.py`；
- Host behavior replay：`scripts/host_contract_replay.py`。

改动 Host loop、coverage、evidence、context 或 report 后，必须先用 frozen trace 做
离线 replay。replay 不调用模型，也不访问目标。

live admission 和 post-run acceptance 都强制要求
`artifacts/release-regression-gate.json`。报告必须来自干净、相同的 commit；unit、guard
通过数不得低于冻结 floor，replay scenario 数不得低于冻结 floor，frontend typecheck 或
build 任一失败都会阻断。

## Gate C：能力不退化

`scripts/capability_release_gate.py` 负责历史逐项能力比较。

`docs/gates/release-capability-baseline.json` 还要求三个本轮明确识别的高价值能力：

- CSRF password change；
- CSP bypass；
- uploads directory listing。

数量 floor 是 20，不是唯一目标。低价值目录或重复配置文件不能代替上述能力。

## Gate D：运行效率 ratchet

`scripts/runtime_ratchet_gate.py` 读取 scorecard + behavior replay，并与
`docs/gates/release-runtime-baseline.json` 比较。

门本身必须 fail closed：缺失指标、缺失 policy/targets、错误 baseline schema、空
source run 或 scorecard/replay 对同一指标给出不同口径，都会失败。合法的数值 `0`
不会被当作“缺失”或被另一投影替换。

不可回退项：

- findings 数量；
- cache hit；
- prompt token median；
- Host turns；
- model calls；
- contract failures；
- decision loop breaker；
- duplicate successful tool actions；
- RSS growth；
- 每确认一个 finding 的未缓存 token 成本。

目标项还要求：

- 自然 `finished/succeeded`；
- cache ≥ 90%；
- turns ≤ 80；
- calls ≤ 90；
- contract failures = 0；
- duplicate successful actions = 0。

## 反过拟合门

`scripts/holdout_gate.py` 将以下证据打包成一份带 commit identity 的报告：

- non-DVWA unknown-class holdout；
- generic ProofPlan；
- state-change readback；
- state-change negative contract；
- upload parent observation；
- critical-window unknown hypothesis；
- body-text 不得直接成为平台结论；
- benchmark/expected-findings 不得进入产品代码。

release admission 不只看 `passed=true`，还要求报告中的测试清单与 canonical suite
完全一致、返回码为 `0`、工作树干净且 commit 与当前源码一致。报告不能通过删除测试、
减少测试清单或复用旧 commit 来获得通过。

报告默认写入 `artifacts/release-holdout-gate.json`，不会污染 Git 工作树。

`scripts/release_gate.py` 在 `--admit-live-run` 和 post-run 模式下同时要求：

- holdout 报告通过；
- 报告 commit 与当前 exact source commit 一致；
- 生成报告时工作树干净。

## 反 benchmark 特判

产品 Python 树中，可执行字符串不得包含：

- `dvwa`；
- `/vulnerabilities/`；
- `/hackable/`；
- `admin/password`。

注释和 docstring 可以记录历史测量，但不能形成运行时行为。benchmark/oracle 数据只能存在
测试、脚本或 docs 中，不能进入 Agent prompt。

同一检查还覆盖 `configs/` 中被 YAML/JSON 解析后的活跃字符串，以及
`apps/web/src` 的前端源码。YAML 注释不会误报，但活跃 route、凭据或 benchmark 名会失败。

## 标准执行顺序

```text
unit + guard
→ deterministic/golden replay
→ frontend typecheck/build
→ release-regression-gate report（同 commit、clean）
→ capability release floor
→ runtime ratchet
→ holdout/anti-overfit gate
→ exact package provenance
→ same-package Kali tests
→ release admission gate
→ 唯一一次 live acceptance run
```

live run 失败后不得立即补跑。必须先冻结 trace、形成 fail-first、完成 replay 和所有门，再由
操作员重新授权。

## 当前离线证据

- R170 frozen scorecard + replay 在 runner ratchet 下保持 FAIL：termination、cache、
  turn、model-call、contract、duplicate action 和 finding-cost target 均被保留；
- runtime-ratchet 单元证据覆盖零 findings、空基线、投影 disagreement 和成本退化；
- holdout dry run 在 dirty worktree 上测试为 `76 passed`，但报告仍正确判为 FAIL；
- 完整 unit 为 `4611 passed, 4 skipped`，guard 为 `170 passed`；
- deterministic contract replay 为 `23/23 passed`；
- frontend typecheck、contract checks 和 production build 通过。

这些结果不只是人工记录：它们必须收进同一份
`netsec.release_regression_gate/1` 报告，并由 `release_gate.py` 校验后才会授权 live run。
