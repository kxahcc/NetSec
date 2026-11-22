# NetSec Agent V2 当前起 run 前审计

日期：2026-11-22
Runtime build：`c35c601d6b0b55d12dc2959321d21d748fdb5bdf`
GitHub HEAD：`1fdd48329`（其后仅有部署记录文档）
Kali release：`/home/kali/netsec-releases/r154/package`

## 结论

**NO-GO for a new live run。** 代码、测试、exact package、工具链和 DVWA 基础 preflight 已通过；
但当前运行环境没有可用的模型 provider，worker 实际处于 `waiting_for_model`。在该状态启动完整 run
只会产生 provider failure，不能验证 Agent 能力。

## 已通过

- 全量 unit：`4519 passed, 4 skipped`。
- Guard：`170 passed`。
- 报告/Writer/contract affected suite：`146 passed`。
- Web typecheck、i18n、run-vocabulary、Vite build、bundle budget：通过。
- Exact package strict-clean：通过，43 个 required paths。
- Kali tooling：required missing `0`、recommended missing `0`、tools checked `30`。
- DVWA preflight：Kali 到 target HTTP 200、真实登录建立、scratch engagement 清理。
- `/health`：build clean、worker online、active run/lane/claimed/ready 全 0。

## 阻断项

### P0：模型 provider 未配置

`GET /model-provider` 与 `GET /model-provider:probe?role=host_pentest` 均返回：

- `provider=deepseek_official`
- `model=deepseek-v4-pro`
- `configured=false`
- `secret_configured_by=null`
- `capabilities.probed=false`

当前 `/health` 的 embedded worker 为 `waiting_for_model`，`last_poll_at` 为空。此前固定的验收模型是
`deepseek-flash`；不能由系统自行切换模型或恢复密钥。必须先恢复 operator 批准的 provider 配置与
secret，再进行一次非模型型 readiness/probe 检查。

同一 probe 还显示 `host_pentest` 的 `context_window_tokens=131072`、
`max_context_tokens=117964`，不是此前验证过的 1M provider window / 900K target profile。
这不只是密钥缺失，而是模型和上下文 profile 的配置回退；必须先恢复完整批准 profile，不能只补 key
后直接运行。

### P1：跨 release 状态连续性未定义

新 release 默认使用自身目录下的 `runtime/state/netsec-control-plane.sqlite3`：

- R151 状态库：`5,287,936` bytes。
- R154 新状态库：`118,784` bytes。
- 当前 `/engagements` 为空。
- 当前 API 对 R147 返回 `unknown engagement`，所以 R147 strict replay 无法直接读取 live store。

R147 的 sanitized/frozen artifacts 仍在 docs 中，不丢失历史失败证据。但如果产品要求跨 release
保留 engagement、evidence、report 和恢复能力，当前“每个 package 一个 runtime 目录”的默认部署
方式不合格，需要共享 data root 或显式迁移。若本轮明确要求全新空状态，可以接受 clean DB，
但仍应把“全新状态”作为 operator 决策记录，而不能静默发生。

## 非阻断但只能由新 run 验证

- `execution_integrity` 与 target-impact finding 合同目前只有 unit/contract/replay 级证据。
- coverage debt 收敛、prompt median、cache、contract failure 和 finding recall 仍需一次 clean run。
- R147 的召回低是早期 runtime crash 导致，不能由此宣称相应漏洞“不存在”。

## 再次起 run 前必须完成

1. 恢复固定的 `deepseek_official / deepseek-flash` provider、secret、1M context / 900K target
   profile，并确认 `configured=true`。
2. 让 host_pentest/web/Judge/Report Writer role 均指向该批准配置，不能回落到 `deepseek-v4-pro` 默认值。
3. 明确选择 clean-state 或迁移/共享 data root；记录选择与目标数据库身份。
4. 重跑 DVWA/tool/model-provider/active-workload preflight。
5. 以上全部通过后，仍需 operator 单独授权唯一一次 clean run。

本次审计没有启动 live run。
