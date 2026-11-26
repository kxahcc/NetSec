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

## 后置排查：tool-call 双重消费（2026-11-26）

事件时间线确认故障不在 provider 网络调用：turn 114 的 Host model request 已完成并记录了
1 个 native tool call，15.6 秒完成，cache hit，随后才在 Host decision/route 边界失败。运行器当时
只保留了异常字符串，没有保存 traceback，因此无法从 R178 直接得到具体 Python frame。

代码审计发现一个确定的实现缺陷：provider response diagnostics 与
`_decision_from_provider_result` 都通过 `getattr(result, "tool_calls")` 读取工具调用。
虽然当前 `LLMResult` 正常构造为 tuple，但 worker 接受鸭子类型的 provider result；一次性迭代器
或兼容生成器在第二次读取时可能触发 PEP 479 的 `RuntimeError: generator raised StopIteration`。
这与 R178 的“模型调用 completed、随后 decision 阶段 RuntimeError”一致。

修正：

- 新增 `_provider_message_tool_calls`，优先从已经规范化的 `message["tool_calls"]` 读取；
- diagnostics 和 decision normalization 不再分别消费 `result.tool_calls`；
- 仅当 message 没有工具调用时才读取 list/tuple 形式的兼容字段，生成器不会被二次消费；
- Host loop 的任意异常现在持久化 `failure_type` 和最多 12K 字符的完整 `failure_traceback`。
- provider 返回值在进入 diagnostics/decision 前一次性转换为 immutable
  `_CanonicalProviderResult`；缓存前缀、decision parser 和事件诊断后续只读这个稳定对象。
- 兼容字段支持 list/tuple 和一次性 generator；generator 只消费一次，PEP 479 异常会转换为明确的
  `provider_tool_calls_iterator_exhausted` contract error，而不是未归因 RuntimeError。
- persisted response diagnostics 现在包含脱敏后的 tool 名称和参数，后续 raw response 缺失时仍可
  重放 decision 边界。

fail-first 回归：

- `test_provider_message_tool_calls_survive_a_one_shot_compatibility_iterator`；
- `test_host_loop_failure_persists_the_original_traceback`；
- Host loop/worker 聚合 `564 passed`；
- deterministic replay 的 29 个场景均通过；新增 `provider_response_boundary_is_one_shot`，
  使用 R178 final state 和 native finish tool call 重放完整 decision 边界。

由于 R178 原始 raw provider response 未持久化，这个缺陷目前标记为 deterministic fix awaiting
replay，而不是宣称 R178 的原始异常已经被百分百复现。没有启动新的 live run。
