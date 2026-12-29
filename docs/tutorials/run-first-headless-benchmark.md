# 运行第一个 Headless Benchmark

本教程从便携包启动一个最小的评测任务，完整走通：

1. 读取 competition task 与附件；
2. 在隔离 workspace 中执行；
3. 由本地精确 flag Evaluator 判定；
4. 生成 `competition_bundle.json`、结果、报告与隔离 SQLite 状态。

示例文件在 [examples/headless/minimal-benchmark](../../examples/headless/minimal-benchmark/README.md)。

## 前置条件

- Linux、Kali、WSL 或可构建容器的环境；
- Python 3.13；便携包运行只需要 `pydantic` 与 `PyYAML`；
- 执行真实模型时，需要所选 OpenAI-compatible Provider 的 API Key。

Windows 原生 PowerShell 可以直接运行下面的 Python 部分，但 shell 示例应以 Linux/Kali
或 Docker 为准。

## 1. 构建便携包

在仓库根目录执行：

```bash
python deploy/runtime-v3/build_portable_bundle.py \
  --output .tmp/netsec-runtime-v3-portable.tar.gz
mkdir -p .tmp/portable
tar -xzf .tmp/netsec-runtime-v3-portable.tar.gz -C .tmp/portable
```

便携包包含 headless CLI、Agent Kernel、能力 runtime 与最小 Python 依赖，不包含 Web、
控制面、PostgreSQL 或完整 Kali 工具链。

## 2. 启动本地 Evaluator

在第一个终端运行：

```bash
python examples/headless/minimal-benchmark/evaluator.py --port 8765
```

Evaluator 只保存正确答案的 SHA-256 摘要，接受 `POST /submit` 后返回
`accepted` 或 `rejected`。`GET /health` 可用于确认它已启动。

## 3. 运行确定性 Scripted Smoke

在第二个终端运行：

```bash
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --task examples/headless/minimal-benchmark/task.scripted.yaml \
  --sessions-dir .tmp/headless-scripted-sessions
```

预期退出码为 `0`，输出中的关键字段为：

```json
{
  "schema_version": "netsec.runtime_v3_competition_result/1",
  "status": "succeeded",
  "terminal_reason": "evaluator_accepted",
  "accepted": true,
  "official_status": "accepted",
  "evaluator_attempts": 1,
  "exit_code": 0,
  "bundle_path": ".tmp/headless-scripted-sessions/<session>/competition_bundle.json"
}
```

`task.scripted.yaml` 是一个纯链路 smoke test，不调用模型；双语报告附件已明确标注为
scripted smoke，不会伪装成模型解题结果。

## 4. 用真实模型运行同一个 Benchmark

`challenge.live.yaml` 使用 OpenAI-compatible Provider。它默认配置为
`deepseek-flash`，预算为 `$0.08`、16 步、300 秒。换模型或 Endpoint 时修改该文件中的
`provider` 块，不要修改平台 Kernel。

将 API Key 放入当前 shell 环境，或放在 `challenge.live.yaml` 旁边被 `.gitignore` 忽略的
`.env.provider` 文件中：

```bash
export DEEPSEEK_API_KEY='<your-key>'
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --task examples/headless/minimal-benchmark/task.live.yaml \
  --sessions-dir .tmp/headless-live-sessions
```

本次任务要求模型读取 `challenge.txt` 和 `encoded.txt`，恢复精确 flag，写入中英文报告，
再通过 Evaluator 提交。任务达到 `evaluator_accepted` 后才算成功；模型自己声称成功或被
预算截停都不会被判为 accepted。

## 5. 运行两会话 Campaign Smoke

```bash
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --campaign examples/headless/minimal-benchmark/campaign.scripted.yaml \
  --sessions-dir .tmp/headless-campaign
```

该示例启动两个隔离 Session，并使用 `budget_policy.mode: adaptive_shared`。真实多题评测
可把每个题目或独立会话放入 campaign；模型 director 的配置见
[配置模型与预算](../how-to/configure-models-and-budgets.md)。

## 6. 查看产物

每次 competition 运行都会在 `--sessions-dir` 下创建独立目录，保留：

- `session.json`：生命周期、workspace 与恢复信息；
- `state/runtime-v3.sqlite3`：持久事件和预算账本；
- `artifacts/result.json` 与 `artifacts/report.md`：结果与报告；
- `artifacts/user-reports/`：模型生成的用户报告副本，在 workspace 终态清理后仍保留；
- `competition_bundle.json`：不含密钥与原始完整 transcript 的评测摘要；
- `workspace/`：任务工作区（终态默认清理，按 session retention 策略可保留）。

不要在提交、截图或报告里放入真实模型 Key、评估平台 token 或其他秘密。

## 7. 常见问题

- **`Connection refused`**：确认第 2 步 Evaluator 正在 `127.0.0.1:8765` 监听。
- **缺少双语报告**：`competition` 在提交或结束前要求
  `reports/*.zh-CN.md` 与 `reports/*.en-US.md`；这是产品合同，不是示例故障。
- **模型没有可用工具**：确认 `challenge.live.yaml` 的 `provider.environment` 已声明
  `supports_shell: true`，且 `capability_packs` 包含 `exec-whitebox`。
- **预算不足**：输出会如实给出 `partial / budget_exhausted` 与
  `budget_exhausted_fields`；不要把它改写成成功，按预算设计调整后重跑新的实验。

下一步接入真实托管评分平台时，阅读
[运行 TSecBench 托管评测](../how-to/run-tsecbench-evaluation.md)。
