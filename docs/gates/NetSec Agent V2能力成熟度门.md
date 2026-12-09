# NetSec Agent V2 能力成熟度门

更新时间：2026-11-23
分支：`phase-r/v2`

## 目的

这份门只回答一个问题：当前实现是否已经具备“能力不会因一次模型选择差异而丢失”
的离线条件。它不把 unit 全绿当成 live capability 认证，也不允许 R160 的失败结果
被新的补跑掩盖。

## 已落实的能力保持门

### 1. Evidence → model-owned candidate

- 已满足 proof plan 的 evidence opportunity 在工作板生成可编辑的保守草稿，并保留
  exact obligation/opportunity id 与 evidence refs。
- 模型必须显式选择并提交 claim；平台不得自动提交。模型仍负责探索、工具选择、claim
  文字和影响范围，Judge 仍负责 accepted/refuted。
- 自动提升只处理已有 target-bound evidence，不会从页面存在或 URL 名称臆造漏洞。
- 同一 obligation 已 terminal 或已在 claim queue 中时不会重复提交。

### 2. Proof preflight

- credential workflow 的 baseline 必须是非写入 pre-state oracle。
- 模型把 password write 字段复制进 baseline 时，平台会剥离写字段和 query/body，
  归一成 GET baseline；readback 使用同一只读 transport。
- multipart upload 的独立 post-change readback 可以补强 change assertion；但如果
  readback 本身没有目标内容证据，仍不会产生 accepted write。
- `http_state_change_workflow` 仍要求 rollback 和 restoration readback，不能只凭
  HTTP 200 标记完成。

### 3. SQLi 保守候选

- SQL error、sqlmap signal 和 control/payload differential 可以形成保守 SQLi draft。
- draft 不会自动扩大为“读取 users 表”“任意数据库修改”等未证明影响。
- Judge 决定实际成立范围；未满足的 UNION 读回会保持 debt，而不是被模型文案洗白。

### 4. Brute-force endpoint 绑定

- credential accepted、bounded repetition、rate-limit absence/validity oracle 可以形成
  brute-force candidate。
- candidate 的 target 来自实际 typed evidence 的 endpoint，不能把 `/login.php` 的
  rate-limit finding 冒充 `/vulnerabilities/brute/`。
- `known_valid_payload` 必须是 payloads 成员；只有正控制实际匹配才生成
  `credential_accepted`。

### 5. Duplicate action 与读取

- browser action 的 action identity 对 JSON string/object 序列化做稳定归一。
- curl/browser 成功动作的重复判断会区分同一路径的 mutation 与无关 mutation；无关
  state change 不能授权重放旧读取。
- resource_read 仍有 per-URI 两次上限，第三次必须由相关 target mutation 和显式 refresh
  支撑。

### 6. 成熟度 release gate

`scripts/capability_maturity_gate.py` 同时要求：

- candidate oracle 不低于 R124/R145；
- contract replay invariant 通过；
- behavior-strict 无 duplicate/all-payload 失败；
- scorecard overall PASS。

`scripts/run_acceptance.ps1` 支持同时传入
`-CandidateOracle -CandidateReplay -CandidateScorecard`，任一项缺失或门失败都直接非零退出。

## 当前离线验证

- 能力转换矩阵：9 个 effect shape 覆盖 command、SQLi、XSS、path traversal、upload、
  CSRF、weak session、info disclosure、brute-force。
- 相关 Host/context/tool suite：`618 passed`。
- maturity gate 单元测试：通过。
- 全量 unit：`4558 passed, 4 skipped`；guard：`170 passed`；发布门脚本：`264 passed`。
- R160 maturity gate 当前明确为 FAIL：能力高水位、behavior-strict 和 scorecard 均未通过。
- 实现提交 `5ac41c440b8609eb634a5efac94fbdae1060df1b` 已打包并部署 Kali r161：
  exact package SHA256 `a4d533ab270c0f64e72ed5607e4e7c8a3910cfe3e892fcc344df42e1fb5e0cde`，
  strict verify 通过，同包相关 suite `629 passed`；服务 idle、固定 deepseek-flash
  1M/900K，live probe=`ok`。

## 仍然不能宣称的事项

- R160 的真实能力结果仍然是 FAIL；离线门不能替代新的 live acceptance。
- 跨目标验证还没有在未知 API、未知认证流程和真实清理场景上完成。
- 模型仍可能选择不同的探索路径；自动 candidate 提升只能保证已有证据不丢失，
  不能保证模型一定发现所有 surface。
- 在这些门和全量回归全部通过前，不得启动新的 clean run。

## Release closure ledger 与统一准入（2026-11-24）

新增两个跨 session 的机器可读基线：

- `docs/gates/release-closure-ledger.json`：15 条设计、实现、合同和能力缺口。只有
  `closed_by_replay` 表示关闭；`open_design`、`open_implementation`、
  `fixed_awaiting_replay` 和 `deferred_with_operator_reason` 都会阻断 live run。
  `empirical_pending` 只保留目标交互才能证明的能力缺口，不能豁免确定性缺陷。
- `docs/gates/release-capability-baseline.json`：R124 的 20 unique findings、6/6 core recall、
  R145 的扩展能力，以及 evidence binding、duplicate 和 surface misclassification 门槛。

`scripts/release_gate.py` 同时检查：

- closure ledger schema、字段、状态和证据文件；
- 所有记录在册的历史高水位能力；
- candidate 的 finding 数、core/extended recall、evidence、duplicate 和 surface 读数；
- replay invariants、behavior-strict 和 acceptance scorecard；
- `--admit-live-run` 模式下的 clean exact package provenance。

`scripts/run_acceptance.ps1` 已接入该门；缺少 ledger、baseline、candidate 证据或 clean
package 身份时直接非零退出。

`scripts/release_gate.py --mode pre-run` 与 `--mode post-run` 现在严格分离：

- pre-run 要求 deterministic closure 清零、runtime ownership 通过、exact clean package
  provenance 存在；不要求本次 run 尚未产生的 capability/scorecard。
- post-run 才执行 R124/R145 capability floor、contract replay、behavior-strict 和 scorecard。

R164 的 post-run 结果仍冻结为 FAIL。当前 closure ledger 为 12 条
`closed_by_replay`、4 条 `empirical_pending`，确定性阻断项为 0。Provider 空工具意图、
残缺 hypothesis、错误标量字段和 live contract-failure 率属于下一次 run 的 post-run
验收项，不再形成“必须先有本次 run 结果才能启动本次 run”的循环。

## 状态、所有权与覆盖终态（2026-11-24）

- Host target state 的 memory/SQL 持久化边界现在共同执行 revision 单调、identity 稳定、
  evidence refs 不丢失、terminal obligation 不复活的合同。terminal state 不可被后续
  checkpoint 重写。
- `docs/gates/runtime-ownership.json` 与 `scripts/runtime_ownership_audit.py` 固定 10 个 active
  owner；重复 canonical reducer、额外 report snapshot、额外 Host runner、未接入 transition
  validator 或未隔离 legacy Host task 均直接失败。
- closure priority 只记录 advisory，不再替代或阻止模型选择的 target action。mandatory debt
  仍由 finish invariant 阻止完成。
- `CanonicalDomainLedger.coverage_dispositions` 单独保存 mechanism、surface/input review、
mutation、evidence triage 和 endpoint visit 的终态与证据；开放 `coverage_debt` 与历史终态
不能相互抵消。
- R164 historical state 使用新 context projection 后，prompt chars `656,310 → 310,482`，
transcript messages `376 → 59`，352 条旧消息投影为 11 个稳定 chunk；provider window 和
316,800 transcript watermark 均未降低。
