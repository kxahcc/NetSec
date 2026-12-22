# G5.3A 性能、缓存、上下文与成本测量基线审计（2026-12-22）

- 状态：**VERIFIED**。
- 设计卡：`docs/design/g53a-performance-cache-context-cost-baseline-design.md`。
- 实现/测试 clean commit：`6e35493a6c0884a2443ffbd42369f1e86600dacd`。

## 1. 收口结论

G5.3A 已把性能、缓存、上下文水位、压缩目标和工具延迟接到同一份 canonical
`HarnessMetricsReport` 与 Run events 投影上，没有新增 workflow、第二种指标口径、Kernel
领域分支、前端业务分支或 Judge/Evaluator 特判。

本阶段交付：

1. `HarnessMetricsReport.tool_latency` 与 `HarnessToolLatencyMetrics`；
2. `HarnessContextMetrics` 的 window/watermark、超水位样本、prompt 水位比、compaction
   retained ratio 与 target overrun 计数；
3. `RunContextCompaction` 持久化 watermark、target、retained tokens、`target_met` 与
   `overrun_reason`，旧 `/1` 事件保持可恢复；
4. 独立的 measured offline baseline、真实 workload suite 与 fail-closed G5.3A gate；
5. 前端 TypeScript 合同同步到新增字段，最终展示面仍按 R5.0 留给 G5.4C。

压缩目标 `0.25` 的语义已固定为“压缩后保留的估算内容不超过水位的 25%”，不是“压掉
25%”。900K profile 的 watermark 为 316,800、target 为 79,200；1M profile 的 watermark
为 320,000。未改变冻结的上下文与缓存前缀不变量。

## 2. 统一测量实现

### 2.1 Context 与 compaction

- `context_window_tokens(task)` 从冻结 TaskSpec model binding 推导窗口；
  `compaction_watermark_tokens(window)` 继续保留 900K→316,800、1M→320,000 的已实测水位。
- `HarnessContextMetrics` 记录 `window_tokens`、`watermark_tokens`、
  `over_watermark_samples`、`max_prompt_to_watermark_ratio`、
  `max_compaction_retained_ratio` 与 `compaction_target_overrun_count`。
- `RunContextCompaction` 持久化 `watermark_tokens`、`target_tokens`、
  `retained_estimated_tokens`、`target_met` 与 `overrun_reason`。旧 `/1` compaction
  缺省这些新增字段时保持 `None`/空值，不补造测量结果。
- 压缩尾部无法满足 target 时完整保留最新 action/observation pair，记录
  `target_met=false` 与 `overrun_reason=unsplittable_minimum_tail`，不拆断工具调用与观测。
- 为保持 900 行机械边界，目标测量与 checkpoint 构造下沉到
  `agent/harness/context_compaction_metrics.py`，`context_compaction.py` 未继续膨胀。

### 2.2 Tool latency

`agent/harness/harness_latency_metrics.py` 只从 canonical `tool.started`、
`tool.completed`、`tool.failed` 事件及 `ToolInvocation.started_at/completed_at` 投影：

- 配对成功样本给出 min/mean/p50/p95/max/total 与最慢 capability；
- 区分 `failed_samples`、`in_flight_samples` 与 `missing_samples`；
- 缺 identity、重复 start、缺 start/finish、非法时间戳、结束早于开始或无匹配 start 均不产生
  负延迟或伪造 0ms；没有任何可测样本时统计值为 `None`、`total_ms=0.0`。

### 2.3 Measured baseline 与 G5.3A gate

- `tests/fixtures/runtime-v3/g53a-metrics-baseline.json` 的 schema 为
  `netsec.runtime_v3_g53a_metrics_baseline/1`，类型为
  `measured_offline_harness_baseline`，与既有 bootstrap
  `metrics-baseline.json` 完全分离。
- hard contract 固定：steady-state cache floor `0.90`、compaction retained ratio ceiling
  `0.25`、context missing `0`、stable-prefix changes `0`、tool-latency missing `0`、
  保守离线 p95 ceiling `500ms`，并要求契约失败与重复动作为 0。
- baseline 记录 3 次本地实测延迟参考：p50 中位 `29.992ms`、p95 中位 `39.249ms`、
  最差 p95/max `70.244ms`；gate 仍按 500ms 上限比较，避免把单机抖动冒充外部 SLO。
- `tests/gates/runtime_v3_g53a_gate.py` 实际运行 measurement suite，并绑定 19 个 unit/
  contract 节点；failed、skipped、missing node、dirty worktree、baseline schema/kind 错误、
  缺 workload、数值漂移或任一 hard contract 放宽都 fail-closed。
- base cache 缺测必须保持 `None`/`not_measured`，不得折成 0；本阶段同样拒绝把缺测工具延迟
  填成 0ms。

## 3. Workload 与测量中关闭的根因

`tests/unit/g53a_metrics_support.py` 使用真实
`AgentKernel -> ToolRuntimeAdapter -> ToolRuntime -> CapabilityRegistry` 完成 steady
workload；compaction workload 使用真实 `plan_context_compaction`；确定性延迟样本直接使用
canonical `RunEvent`。实际测量结果为：

- 7 次模型调用、6 次真实工具调用、1 次 compaction；
- prompt `1,520,000`、cached `1,140,000`、uncached `380,000`、completion `700`、
  cost `0.0035 USD`；
- steady-state cache `0.95`，context missing `0`，target overrun `0`；
- 900K compaction target `79,200`，measured retained `3,831`（`target_met=true`）；
- unsplittable 最小 pair 在 4K profile 下保留 `2,336` tokens 并诚实标记 target overrun；
- 延迟分位数 fixture：samples `5`、failed `1`、in-flight `1`、missing `3`，
  p50 `30ms`、p95 `1000ms`、mean `220ms`。

实现期间修正了三个真实问题：

1. 连续重复完全相同工具动作时 Kernel 会复用缓存结果，最初 6 个脚本动作只产生 3 次真实
   `ToolInvocation`；workload 改为带显式可选 `sample_index` 的不同样本并声明到能力 schema，
   最终得到 6 次真实执行、contract failure 0、duplicate action 0。
2. 新增 compaction 测量逻辑最初使 `context_compaction.py` 超过 900 行机械边界；已拆到
   `context_compaction_metrics.py`，同时保持单一 token 估算与构造口径。
3. `runtime_v3_fast_gate.py` 在干净工作区硬编码不存在的 `.pytest-tmp/...` 父目录，导致
   `tmp_path` 测试整体 setup 失败；已改为隔离的系统临时目录并为该命令构造增加回归测试。

## 4. 门禁、Kali 与清理证据

### 4.1 本机 G5.3A 专项门

```text
python tests/gates/runtime_v3_g53a_gate.py --output output/audit-g53a-gate.json
```

- clean commit：`6e35493a6c0884a2443ffbd42369f1e86600dacd`
- `passed=true`、`dirty=false`、`failures=[]`
- pytest：`19 passed, 0 failed, 0 skipped`
- 本次实测 latency reference：p50 中位 `33.171ms`、p95 中位 `57.722ms`、最差
  p95/max `71.926ms`，低于 500ms 保守 ceiling

### 4.2 完整 release gate

```text
python tests/gates/release_regression_gate.py --output output/audit-g53a-release-gate.json
```

- 同一 clean commit `6e35493a6c0884a2443ffbd42369f1e86600dacd`
- unit：`1359 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`322 passed`
- 前端 typecheck、i18n/runtime-label/用户文案/分页/观察值/词典/时间数值格式/Runtime
  Analytics 合同、Vite build 与 bundle budget 全部通过
- `passed=true`、`dirty=false`、`failures=[]`

### 4.3 Kali 同提交回读

- Kali `/home/kali/netsec` 通过 git bundle fast-forward 到
  `6e35493a6c0884a2443ffbd42369f1e86600dacd`，worktree clean；
- 使用项目 `.venv/bin/python` 执行同一 G5.3A gate：`19 passed, 0 failed, 0 skipped`、
  `passed=true`、`dirty=false`、`failures=[]`；
- Kali latency reference：p50 中位 `6.080ms`、p95 中位 `7.205ms`、最差 p95/max
  `9.401ms`，同样满足 baseline contract；
- 远端报告已回读至 `output/audit-g53a-kali-gate.json`；
- 控制面按 `deploy/scripts/kali/start-control-plane.sh` 重启并完成前端构建，`/health`
  回读 `status=ok`、`build_revision=6e35493a6`。

### 4.4 临时产物清理

- 本机：`scripts/cleanup_dev_tmp.py --older-than-hours 0 --apply` 清理 22 项，释放
  `14,689,319` bytes，剩余 C 盘约 `68,343,459,840` bytes；13 个既有 0-byte ACL 锁定空目录
  按策略保留登记，`errors=[]`。
- Kali：清理 2 项（仓库 `.pytest-tmp` 与 sync bundle），释放 `516,764` bytes，剩余根盘
  约 `29,058,584,576` bytes，`protected=[]`、`errors=[]`。
- 不设置常驻定时任务或清理 daemon；未删除 runtime、`output/`、`skills/`、`knowledge/`
  或未知文件。

## 5. 诚实边界与后续

- 本阶段是 offline deterministic harness 测量基线与回归门，不调用外部模型、网络、云账户
  或官方平台，不冒充 G5.4A/B live acceptance。
- latency reference 是本地与 Kali 的离线 fixture 参考，不是外部服务 SLO；hard contract
  的 500ms 是防挂起/明显退化的保守离线上限。
- 继续遵循同一 Kernel/Harness/ToolRuntime/Evidence/Judge/Evaluator 架构；未修改
  `skills/`，未恢复 V2，未新增领域 workflow。
- G5.3A 已 VERIFIED；下一阶段为 G5.3B 持续作业、多项目/多会话压力、重启接管与 SLO
  ratchet。G5.3B–G5.5B 仍保持 TODO，直到各自设计与 clean gate 完成。
