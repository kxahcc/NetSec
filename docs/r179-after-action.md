# R179 clean acceptance run（2026-11-26）

## 结论

R179 是本次唯一授权的 clean acceptance run，没有补跑。Host target loop 在 turn 81 以
`budget_exhausted / target_unreachable` 结束，不能被解释为成功完成。

- Engagement：`eng_r179_dvwa_20261126`
- Host run：`host_asset_url_239d534b01040c06e9de_handoff_e754a8626fc230c1`
- Build：`5af0f9493c6e9b6588f8e840ddd4ff7960ccaefd`
- Package SHA256：`d820cffa68037b3d410c56ed4503e8afb3d6b51640953f80ca27f3dd58c2dd2e`
- Model：`deepseek_official / deepseek-flash`
- Report：`reportdoc_354cff04339c0eb10781:r1`（draft/partial）

## 核心结果

| 指标 | 历史 R179 |
|---|---:|
| confirmed findings | 8 |
| verdicts | 11 |
| coverage debt | 26 |
| turns | 81 |
| Host model calls | 90 |
| cache | 85.22% |
| prompt median | 58,334 overall / 108,751 Host |
| contract failures | 10 |
| duplicate successful actions | 1 |
| invalid arguments | 0 |
| decision loop breakers | 7 |
| scorecard | 0.6531 / FAIL |
| core recall | 5/6（83.33%） |
| extended recall | 1/8（12.5%） |
| evidence binding | 100% |
| endpoint coverage | 96.67% |
| input coverage | 14.89% |
| RSS growth | 0 |

确认结果：command injection、SQLi、reflected XSS、path traversal/file inclusion、setup exposure、
DOM XSS、blind SQLi、weak session；另有两项不在固定 oracle 中的 confirmed finding。

固定 oracle 缺失：file upload；stored XSS、CSRF password change、brute force、CSP bypass、
upload-directory listing、user-directory listing、authenticated phpinfo。

## 运行终态与直接原因

Host 在 turn 77 同时发出：

- POST `/vulnerabilities/exec` 的 command-injection proof；
- GET `/vulnerabilities/xss_s/?probe=76` 的 stored-XSS observation。

两个请求均在 30 秒后超时。Host 将连续失败批次计为 2，触发
`target_unreachable_streak=2`，关闭后续 target tools：

```text
detected_turn=77
consecutive_failed_batches=2
blocked_obligations=target_review, claim_69689aea605ddf1c68cb
terminal_reason=target_unreachable
```

运行结束后 Kali `127.0.0.1:9110` 仍有监听 socket，但 HTTP 请求持续超时；同时 Windows 上实际
DVWA `127.0.0.1:9100/login.php` 返回 200。这说明 R179 的直接失败位于 9110 reverse-tunnel/
转发生命周期，而不是 LLM 崩溃或 Judge 状态机崩溃。

## 次要确定性问题

1. mutating POST 仍有一次跨 turn 重复：turn 74 和 turn 75 执行了相同 command-injection body。
   GET/HEAD receipt 复用已生效，但成功 mutating action 仍需要显式 refresh 才能允许重放。
2. Report Writer 在 15:57:19 完成，draft/partial 是 Host 非成功终态和未覆盖 debt 的后果；
   运行后 active task、lease、Report Writer pending 均回零。
3. 10 次 contract failure 和 7 次 decision loop breaker 仍高于目标；其中 resource_read 的
   `netsec://evidence/...` 与 artifact path 形式错误发生在 target 已断链后的结算期。
4. F01 artifact parse rate `0.93 < 0.95`，需要单独审计 failed/unsupported `resource_read` 是否
   污染了 evidence provenance。

## 与 R178 的对比

正向变化：

- turns `112 → 81`
- Host model calls `125 → 90`
- overall prompt median `84,687 → 58,334`
- cache `83.89% → 85.22%`
- invalid arguments `7 → 0`
- duplicate successful actions `9 → 1`
- post-run active tasks/leases `0/0`

负向变化：

- confirmed findings `18 → 8`
- extended recall `6/8 → 1/8`

但 R179 在 turn 77 后仍在 8 个 mandatory proof surfaces 上，不能让隧道故障掩盖真正的能力
结论。历史能力回退仍必须由下一次完整、健康的目标会话验证。

## 冻结产物

- `docs/r179-acceptance-scorecard.json/.md`
- `docs/r179-dvwa-oracle.json`
- `docs/r179-host-contract-trace.json.gz`
- `docs/r179-behavior-trace.json.gz`
- `docs/r179-final-state.json.gz`
- `docs/r179-run-report.md`

## 纪律

R179 不补跑。下一轮 live run 前必须：

1. 让 9110 target tunnel/端口所有权和端到端 HTTP health 绑定为同一 preflight；
2. 对成功的 mutating exact action 增加显式 refresh/duplicate breaker；
3. 审计 artifact read URI 合同和 F01；
4. 重新通过 full regression、replay、holdout、exact package 和 release gate。

后置修复 `079784993` 已关闭前三项中的确定性缺陷：

- `check_dvwa_preflight.ps1` 现在默认且强制规范目标 `127.0.0.1:9100`，并要求
  Kali 端返回 DVWA marker，而不是只看端口或裸 200；修正后的端到端 preflight 已通过。
- 成功的 exact mutating action 现在跨 turn 和同批次均被抑制；只有
  `fresh_observation`、`reuse_policy=refresh` 或 `force_new_login` 可以显式重放。
- worker 的 `resource_read` 接受 `pattern`/`regex` 作为 typed grep query 别名。
- target_unreachable 后 settlement 只允许一次模型调用，不再用 4 次模型轮次拖延无法恢复的目标故障。

R179 历史结果继续保持 FAIL；但 `target_unreachable` 属于外部目标链路故障，不能作为
Agent capability regression 的有效证据。完整能力恢复仍需下一次健康目标的 clean run。
