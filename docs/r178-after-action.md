# R178 final clean acceptance run（2026-11-26）

## 结论

R178 是本次唯一授权的 final clean run，没有补跑。Host target loop 在 turn 112 以
`failed / host_target_loop_failed:RuntimeError:generator raised StopIteration` 终止。
这是一次失败的最终验收，不能追认为成功。

- Engagement：`eng_r178_dvwa_20261126`
- Host run：`host_asset_url_239d534b01040c06e9de_handoff_bebe4805ad5b21ca`
- Build：`0a4e5e3c6d33e34eb63f41bdce58a40cc4c9a578`
- Package SHA256：`ae2d7053059b6153b30c0a8ac149f7b3af0c8a54d83d771eb54faf8bb4640c0b`
- Model：`deepseek_official / deepseek-flash`

## 结果

| 指标 | R178 |
|---|---:|
| findings | 18 |
| verdicts | 18 |
| coverage debt | 29 |
| turns | 112 |
| Host model calls | 125 |
| cache | 83.89% |
| prompt median | 84,687 overall / 74,992 Host |
| contract failures | 25 |
| duplicate successful actions | 9 |
| decision loop breaker | 3 |
| scorecard | 0.68 / FAIL |
| core recall | 5/6 |
| extended recall | 6/8 |
| evidence binding | 100% |
| endpoint coverage | 86.79% |

核心缺失：file upload。扩展缺失：CSRF password change、CSP bypass。另有 7 条已确认 finding
不在固定 DVWA oracle 中。

## 终态故障

turn 112 的 Host Agent 模型调用本身已经完成：

- prompt tokens 91,789；cached 81,280；cache hit；
- provider finish reason 为 `tool_calls`；
- native tool call count 为 1；
- model call completed 事件已持久化。

随后在 provider result 的 Host decision 解码链中抛出
`RuntimeError: generator raised StopIteration`，Host loop 将其记录为 `failed`，而不是 contract
repair。这说明崩溃位于模型响应归一化边界，不是 provider 超时、Judge 失败或目标不可达。

现有证据不足以下结论为单一安全漏洞。最可疑路径是 `_decision_from_provider_result` 第二次读取
provider 的 `tool_calls`：该值由 `getattr(result, "tool_calls", ())` 转成 tuple，而同一 response
的 `message["tool_calls"]` 已经由诊断函数读取。若 provider adapter 暴露的是生成器/一次性迭代器，
第二次消费时可能触发 PEP 479 的 `generator raised StopIteration`。该判断需要在下一构建中增加
原生 message tool_calls 优先路径、显式 StopIteration traceback 和 fail-first 回归后才能确认。

## 其他失败

- settlement 在 proof budget 后仍有大量债务；最终 report 为 partial。
- behavior-strict 仍检测到 9 次成功重复动作，其中包含跨 turn `curl_http_probe` 和一次
  `web_login_form` 重放。
- 25 次 contract failure 高于成熟目标；`http_state_change_workflow` 8 次调用只有 3 次成功。
- scorecard A01/A02、C02/C03/C06、E03、H03/H05/H07、J01/J02/J03/J05/J06 失败。
- 最终任务和租约均归零，Report Writer 完成。

## 冻结产物

- `docs/r178-acceptance-scorecard.json/.md`
- `docs/r178-dvwa-oracle.json`
- `docs/r178-host-contract-trace.json.gz`
- `docs/r178-behavior-trace.json.gz`
- `docs/r178-final-state.json.gz`

## 纪律

R178 不补跑。`generator raised StopIteration` 必须在离线 replay/fault injection 中先复现并关闭，
同时修复 contract failure、重复动作和 partial settlement，重新通过 full regression、holdout、
release gate、exact package 和 Kali 同包门禁后，才能讨论新的 live run。
