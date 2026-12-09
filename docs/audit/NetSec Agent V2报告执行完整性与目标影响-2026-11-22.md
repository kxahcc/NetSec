# NetSec Agent V2 报告执行完整性与目标影响

日期：2026-11-22

## 问题

R147 的 Host 因内部 `parsed.port` 解析异常失败，但生成报告只写了“运行阶段 failed，
未提供失败原因”，没有在报告正文中给出精确原因。另一个更严重的旧问题是 canonical
finding projection 把所有 accepted finding 都硬编码为 `l5_impact`，会让普通信息泄露看起来
像 L5 目标影响，也会使真实目标破坏无法与普通 finding 区分。

这两个问题不能靠报告 Writer 自由措辞补救。平台必须先形成唯一、可审计的事实分流。

## 语义边界

- Agent、runtime、tool、provider、parser 失败属于执行完整性事实，不自动成为安全 finding。
- `target_unreachable` 本身只表示观察到的可达性变化；没有证据绑定的目标影响 finding 时，
  不能据此声称目标被破坏或存在可用性漏洞。
- 真实目标不可用、完整性破坏、数据销毁、服务中断等 effect，必须有 accepted evidence-bound
  finding。此类 finding 即使 Host 随后失败，也必须保留在核心漏洞结果中。
- 失败原因中可能包含 secret；进入报告前必须统一脱敏。

## 已实现

1. 所有含 Host run 的报告新增 `execution_integrity` section，按 run 输出：
   Host 终态、精确失败原因、失败归属、目标可用性结论、安全分类、target-impact finding IDs、
   报告边界说明。
2. `_canonical_domain_finding_rows()` 不再把每个 finding 伪造成 `l5_impact`。普通 accepted
   finding 使用中性 `accepted_claim`；只有 availability、integrity、data destruction、
   service disruption 等 effect 才使用 `l5_impact`。
3. 测试结论摘要新增 `target_impact_finding_count` 与明确 ID；内部 runtime 失败不会增加该计数。
4. 执行摘要直接包含最近 Host 失败原因，避免只出现无语义的 `failed`。
5. Report Writer 的 factual dossier、中文/英文 system prompt、required sections 均加入执行
   完整性与目标影响合同。该 section 存在时，Writer 必须写明失败归属和精确原因。
6. target-impact findings 按目标 origin 关联到对应 Host run，避免多目标 engagement 中串数据。
7. 失败原因和摘要事实统一经过 secret redaction。
8. `denial_of_service` / `service_disruption` 归一到 `dos`，`data_destruction` /
   `data_integrity_impact` 归一到 `integrity_impact`；对应 effect 分别保持
   `availability_impact` / `integrity_impact`，不会退化为 `custom`。
9. 前端 run-vocabulary 与中英文 locale 已补齐 `dos` / `integrity_impact` 标签，避免 UI
   向操作员显示 raw token。

## 回归合同

- 内部 `9100$u` parser 失败被归类为 `agent_runtime`，不得成为安全 finding。
- 同一运行若存在 `l5_impact` target-impact finding，必须进入 target-impact 核心统计。
- 普通 `info_disclosure` finding 不再获得 `l5_impact` channel 或 proof ref。
- Report Writer 必须收到精确失败原因和“内部失败不得改写为目标漏洞”的规则。
- 中文 Markdown 必须输出专用执行完整性 section，而不是普通宽表。
- 最终验证：全量 unit `4519 passed, 4 skipped`；guard `170 passed`；报告族与 Writer
  affected suite `144 passed`；Ruff/compileall/diff check 通过。
- Web：typecheck、全部 vocabulary/i18n contracts、Vite build、bundle budget 通过；
  `dos` / `integrity_impact` 的中英文标签已覆盖。
- Exact package：`netsec-agent-v2-phase-r-v2-c35c601d6.zip`，archive SHA256
  `9cd417d53c34b4b0b320d63a5e1dc933a859b60954d7c6daf59d8e35d7b9446c`；
  strict-clean 通过（43 required paths），Kali 同包 affected suite `146 passed`。
- Kali release `/home/kali/netsec-releases/r154/package`；`/health` commit
  `c35c601d6b0b55d12dc2959321d21d748fdb5bdf`、dirty=false、worker online、
  active run/lane/claimed/ready 全 0；DVWA preflight 通过。

## 结果边界

R147 的历史报告不被改写；其精确根因保留在 `docs/history/runs/r147-after-action.md`。本次修复适用于后续
新生成的报告 revision。没有启动新的 live run。
