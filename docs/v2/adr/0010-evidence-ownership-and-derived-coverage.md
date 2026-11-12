# ADR-0010：证据所有权与派生覆盖

日期：2026-11-12  
状态：ACCEPTED

## 背景

R93 已证明长上下文窗口可以显著降低 compaction、提高缓存命中，但端到端结果仍暴露出一个核心设计问题：平台同时承担了目标推理和覆盖记账。具体表现是：

- 输入是否“已审查”依赖模型再次填写 `applicability_records`，即使工具已经真实请求过该字段；
- 表面语义推断虽然声明为 hint，实际仍会变成固定 class 的完成债务；
- 强工具证据会被平台自动映射成漏洞类并生成 hypothesis，平台实际替模型做了部分漏洞推理；
- 未知机制没有稳定的通用证据合同，容易被迫落回已登记类别。

这不是单个 bug，而是对象所有权不清晰。

## 决策

### 1. 观测、假设、判定继续分离

工具与平台只能写观测事实：

```text
URL / endpoint observed
input field observed
successful request exercised field
target-bound evidence fact
```

模型拥有假设：

```text
MechanismHypothesis
claim
expected effect
evidence contract
```

独立 Judge 拥有终态：

```text
EvidenceVerdict
accepted / refuted / inconclusive / not_attempted
```

平台不得把工具输出直接翻译成漏洞类、hypothesis、obligation 或 accepted finding。

### 2. 表面语义是探索提示，不是完成矩阵

`infer_mechanism_requirements()` 只能影响：

- 表面优先级；
- capability/skill 提示；
- 周期性 exploration checkpoint；
- 人工可读解释。

它不得单独生成 finish-gate 的 mechanism debt。完成债务只来自：

- 尚未审查的 input surface；
- 模型创建的未终态 hypothesis/obligation；
- 未归因的强证据机会；
- endpoint visit、mutation restoration、finding contract 等真实残留。

### 3. 输入审查由真实请求形成回执

成功的目标请求如果携带了已观测字段，平台自动写入 `tool_effect` 审查回执。回执只证明：

```text
this exact field was exercised by this target-bound request
```

它不证明漏洞、严重性、class 或授权结论。这样模型无需为了覆盖账再手写一遍已验证的 transport fact。

### 4. 强证据进入 opportunity，不直接进入 hypothesis

强目标效果（browser execution、command output、database signal、file readback、verified state change 等）先进入 `evidence_opportunities`。opportunity 只包含：

- target、method、parameter；
- evidence refs 与 fact kinds；
- observation summary；
- 可选的 class hint；
- `triage only` 政策。

只要 opportunity 尚未被模型 hypothesis、obligation、applicability 或 surface disposition 引用，它就是 `evidence_triage` coverage debt。强证据因此不会因 compaction 或模型遗忘而消失，但也不会由平台替模型认定为漏洞。

### 5. 证明合同描述效果，不描述目标特供 recipe

已知类别可以保留保守的默认 evidence contract，用于向后兼容。模型可在 hypothesis/claim 上声明：

```text
required_evidence_kinds
one_of_evidence_kinds
evidence_shape
```

这些字段描述可观察效果，名称来自 evidence facts 或工具 capability contract。未知机制因此可以复用 differential、browser execution、transactional readback、callback、command output、session transition 等通用效果，不要求平台先认识一个新的漏洞名。

### 6. 覆盖、报告和 UI 只能读取派生结果

CanonicalDomainLedger 是唯一安全语义投影。`evidence_triage`、mechanism、surface review、proof、mutation 等债务都从真实状态派生；prompt、API projection、报告和 UI 不得各自维护完成规则。

## 不变量

1. endpoint GET 不等于漏洞覆盖。
2. surface hint 不等于完成义务。
3. 工具证据不等于漏洞结论。
4. 平台不能替模型选择未知机制。
5. Judge 之外的组件不能写 accepted finding。
6. 没有被模型消费的强证据必须保持可审计债务。
7. 未知机制必须能使用通用 evidence contract 进入同一 proof/Judge 流程。
8. 历史事件可只读兼容，但不得重新产生执行需求。

## 后果

- R93 的 `8/41 tested + 19 unreviewed` 不再依赖模型手工补 33 条 applicability 记录；已执行字段会自动形成回执，未执行字段仍真实保留债务。
- 平台不再因 `id` 字段自动创建 SQLi obligation，未知机制不会被预置词表封顶。
- 强证据丢失会表现为显式 `evidence_triage`，而不是静默漏报。
- 模型仍需负责机制发现、证据合同选择、claim 和影响叙述；系统不会退化成扫描器包装器。
- 下一次完整 run 必须验证模型能消费 evidence opportunities，并保持 compaction、cache、重复工具率和 finding 质量不退化。

## 验证基线

本轮定向合同测试覆盖：

- surface hint 不形成 completion debt；
- 成功请求自动形成无 class 的 input review receipt；
- 工具证据只生成 evidence opportunity，不生成 hypothesis；
- unknown mechanism 可声明并执行通用 evidence contract；
- untriaged evidence 形成 `evidence_triage` debt，模型引用后关闭；
- evidence triage 进入 canonical summary、settlement reading 和 Host projection；
- Host 覆盖面板显示“待归因证据”，中英文词典与 production build 通过；
- 历史 stage progress 可被只读 judgement ledger 解析，但不会恢复执行路径。

