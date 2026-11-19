# R125 单次验收运行复盘

## 结论

R125 只运行一次，Host 自然结束为 `succeeded / finished`，不再依赖 `budget_exhausted`。
这说明 R124 修复的结算、债务收敛和终态语义已经进入真实运行并生效，但系统的业务能力没有同步提升：

- 14 个 confirmed finding，7 个类别，0 重复。
- 核心 DVWA recall 6/6，扩展 recall 仅 2/6。
- 93 turns，105 Host model calls，147 tool calls。
- cache 88.85%，无 transcript compaction。
- score `0.7800`，仍为 FAIL。
- Report Writer 完成，报告为 truthful partial；运行后无活动任务或租约。

| 运行 | Findings | Classes | Core recall | Extended recall | Turns | Calls | Cache | Score | Host 终态 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| R123 | 17 | 8 | 6/6 | 4/6 | 106 | 126 | 91.3% | 0.7872 | finished |
| R124 | 20 | 9 | 6/6 | 5/6 | 117 | 148 | 89.8% | 0.7188 | budget_exhausted |
| R125 | 14 | 7 | 6/6 | 2/6 | 93 | 105 | 88.9% | 0.7800 | finished |

R125 证明本轮修复改善了工程生命周期和成本，但发生了明显的能力回退，不能作为最终成功基线。

## 修复项验证

### 已确认生效

1. Host 在 turn 93 正常 `finished`，没有再次出现 settlement budget exhaustion。
2. 结算阶段结构化 disposition 实际降低了 canonical debt（17 -> 14 -> 12），不是只改变提示或 reason。
3. 一个 turn 59 的未完成 mutation 在 turn 60 被同一具体上传资源的后续 verified cleanup 正确收敛；
   canonical mutation debt 为 0，DVWA upload 目录实测为空。
4. Report Writer、证据同步、Host review 均完成，运行结束后活动任务和 lease 都为 0。
5. 核心 6 类漏洞全部得到证据绑定 finding，证据绑定率 100%，Judge dialect 非法行为 0。
6. 工具重复调用率从 R124 的 7.6% 降到 4.8%。

### 仍未解决

1. 运行最终仍有 12 条 canonical debt：
   - evidence triage 7
   - proof 3
   - mechanism 1
   - surface review 1
2. 扩展覆盖回退：
   - CSRF password change 未证明。
   - brute force 未形成 finding。
   - source-viewer path traversal 未形成 finding。
   - upload directory listing 有 accepted finding，但 canonical target 绑定在
     `/vulnerabilities/upload`，外部 oracle 期望 `/hackable/uploads/`，因此被记作未覆盖。
3. 上下文从首次约 16.7K token 增长到末次约 184K token，末次/首次为 11.01。
4. Judge cache 仅 52.39%，Host cache 89.82%；综合 cache 88.85%，低于 90% 目标。
5. 11 次 model contract failure，7 次 decision loop breaker；其中 `native_tool_call_missing` 7 次、
   terminal claim resubmit 6 次。
6. 5 次工具失败仅修复 2 次，工具失败修复率 0.5；2 次无效工具参数。
7. 一个 hypothesis 提出后从未测试。

## 结果偏低的直接原因

### 1. CSRF 证明被业务事务失败截断

CSRF 表单和无 token 形态已被观察到，但 `http_state_change_workflow` 在 change/readback 阶段失败，
没有形成可提交的 change/readback/rollback 证据。结算只能保留 proof debt，不能把“看起来像 CSRF”提升为 finding。

### 2. Source-viewer traversal 没有被有效证明

Host 最终没有形成 `/vulnerabilities/view_source.php` 的 path traversal finding。
该表面属于 Stage-1 提示范围，但 proof lane 没有把“源码查看器 id 参数”推进到文件选择/内容回读证据。

### 3. Upload autoindex 的 finding 目标绑定错误

Agent 确实接受了“上传目录 autoindex” finding，但 target 落在上传表单 `/vulnerabilities/upload`。
外部 oracle 按 `/hackable/uploads/` 评分，因此证据存在却没有进入期望覆盖单元。
这是 finding subject attribution，不是漏洞未发现。

### 4. Triage 机制已存在，但模型没有用完

7 条 evidence triage debt 在 Host 结束时仍未处置。`surface_review_records` 的精确 target/method + evidence
路径已经可用，但模型只在部分机会上使用，之后以 truthful partial 收尾。

### 5. 上下文和合同恢复仍拖慢探索

尽管 turns 和 calls 已下降，末段 transcript 增长到约 59 万字符，且 7 次 native tool-call 缺失和
6 次 terminal claim resubmit 消耗了额外回合。这些是后续效率优化的主目标。

## 覆盖读数

- Endpoint coverage：89.36%。
- Input payload execution coverage：21.28%。
- 模型声明风险相关处置率：97.1%。
- Unreviewed input units：0。
- Evidence artifact 可解析率：100%。
- Accepted verdict without finding：0。
- Finding without accepted verdict：0。
- Duplicate confirmed findings：0。

## 稳定性读数

- Host lifecycle、Report Writer、任务和 lease：通过。
- 证据/Judge/报告一致性：通过。
- 状态不变量 replay：无 violations。
- Mutation 收敛：通过，但原始历史仍保留未完成行，最终 canonical debt 为 0。
- 靶场清理：上传目录为空。

## 下一步优先级

1. 修复 finding subject attribution：autoindex 等资源级 finding 必须绑定实际证据 URL，而不是触发它的表单 endpoint。
2. 对 `view_source.php` 类资源选择器建立通用 proof planning：控制文件、扰动路径、内容回读、恢复验证。
3. 调查 `http_state_change_workflow` 的 5/11 失败，恢复 CSRF 的 change/readback/rollback 证据闭环。
4. 让模型在结尾稳定使用 `surface_review_records` 处置 evidence opportunities，减少 7 条 triage debt。
5. 降低 context growth 和 native control-call contract failures，但不得再以缩小固定前缀或频繁 compaction 损伤缓存。
6. 下一次验收不能接受低于 R123 的能力下限：至少 17 findings、8 classes、extended recall 不低于 4/6，同时保持 R125 的 finished 与效率改善。

## 产物

- `r125-acceptance-scorecard.json/.md`
- `r125-dvwa-oracle.json`
- `r125-host-contract-trace.json.gz`
- `r125-contract-replay.json`
- `r125-run-acceptance.txt`

Run ID：`host_asset_url_bafd3a744caf88caff06_handoff_6c717082ccb702d9`

Report ID：`reportdoc_b5991bd6b2e46d133246:r1`
