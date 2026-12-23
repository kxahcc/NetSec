# G5.4A Live Acceptance 启动与 Provider 鉴权阻塞（历史记录）

状态：**RESOLVED（历史记录）**。该 401 阻塞发生在 2026-12-23 较早时点；随后操作员在 Kali
SecretStore 更新有效 DeepSeek Flash 凭据，真实 live probe 恢复为 `ok`，A1–A4 已按设计完成并
通过最终门禁。当前 G5.4A 为 **VERIFIED**，以
`docs/audit/g54a-local-lab-live-acceptance-audit.md` 为准；本文仅保留当时的阻塞证据，不代表当前状态。

## 1. 本轮实际前置检查

- 代码与部署：本地分支 `feat/runtime-v3-capability-expansion` 在干净 HEAD
  `f2cc1208d`（运行时构建绑定 `704fe384f`）；Kali `/home/kali/netsec` 的
  `/health` 返回 `status=ok`、`build_revision=704fe384f5ed`；没有创建生产项目或 Run。
- 模型配置：控制面 `/system/status` 真实回读为 `configured=true`、
  `provider=deepseek_official`、`model=deepseek-flash`、`fallback_active=false`、
  `litellm_available=true`；运行时数据库为 `postgresql_pgvector`，Agent 执行主干为
  `runtime_v3_agent_kernel` / `runtime_v3_run_manager`。
- 资源准入：`/runtime-v3/runtime-policy` 回读 `active_runs=[]`、`active_global=0`、
  `active_project=0`、`can_start=true`、资源余量可启动；当前没有活跃运行、lease 或待清理操作。
- 本地靶场：本机 Docker 的 `netsec-lab-dvwa` 正常监听 `0.0.0.0:9100->80/tcp`；Kali 对
  `http://192.168.78.1:9100/login.php` 的 HTTP 回读为 `200`，Kali 确实能取到 DVWA 页面。
- 项目自带 `scripts/check_dvwa_preflight.ps1`（控制面经临时 SSH 隧道只读检查）通过：
  `health=ok`、`active_runtime_v3_runs=0`、DVWA `security=low`、uploads 目录为空、
  测试身份登录建立 `PHPSESSID`、最终输出 `DVWA PRECHECK OK`。

## 2. Provider live probe

实际调用控制面 `POST /model-provider:check`，请求为 `live_probe=true`、
`include_tools=false`，未打印或写入任何密钥：

- 返回 `configured=true`、`provider=deepseek_official`、`model=deepseek-flash`、
  `backend=openai_compatible`；
- `probe_status=failed`，错误为 `LLM API HTTP 401` / `authentication_error`，明确表示当前
  DeepSeek 凭据无效；密钥值未进入日志、仓库、浏览器或审计产物。

## 3. 处置与阻塞结论

按 G5.4A 设计卡的失败处理规则，provider 鉴权失败属于外部阻塞：

- 不反复重试同一无效凭据；不切换 Pro 模型、不换其它 provider 以制造成功；
- 不创建或启动 A1/A2/A3/A4 live Run，不把 DVWA preflight、离线 fixture 或历史浏览器检查冒充
  live acceptance；
- 当时处置结论：G5.4A 保持 **BLOCKED**，A1–A4、真实证据/报告、真实
  cache/watermark/cleanup 验收均未执行；G5.4B/G5.4C/G5.5A/G5.5B 保持 TODO。

## 4. 恢复条件

操作员在 Kali SecretStore 或 Web 设置中注入有效 DeepSeek Official Flash 凭据后，先重跑
`POST /model-provider:check`（`live_probe=true`、`include_tools=false`），必须再次得到
`configured=true`、`provider=deepseek_official`、`model=deepseek-flash`、`probe_status=ok` 且
`fallback_active=false`，才允许创建 G5.4A 的精确授权 lab 项目并重新执行 A1–A4。当时目标地址为
`http://192.168.78.1:9100`（Kali 可达的本地 DVWA），恢复后仍需冻结 scope/RoE/risk/quota 并在
真实 Run 中逐项验收，不得复用本次阻塞作为通过证据。

2026-12-23 后续已满足本恢复条件：`live_probe=ok`，A1–A4 和最终 clean gate 全部完成，
最新结论以 `docs/audit/g54a-local-lab-live-acceptance-audit.md` 为准。

## 5. 本轮清理

本机 `scripts/cleanup_dev_tmp.py --older-than-hours 0 --no-system-temp --apply` 释放
`0` bytes，剩余可用约 `65,611,005,952` bytes（约 61.1 GiB；13 个既有 0-byte ACL 目录按
策略保留）；Kali `scripts/cleanup_dev_tmp.py --older-than-hours 0 --apply` 释放 `0` bytes，
剩余约 `17,591,709,696` bytes（约 16.4 GiB）；两端 `errors=[]`。临时 SSH 隧道已关闭，
没有新增临时 bundle 或后台服务。
