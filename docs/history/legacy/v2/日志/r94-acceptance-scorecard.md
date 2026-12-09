# Agent 验收评分卡 eng_r94_dvwa_20261112

- Profile: `dvwa`
- Report: `rpt_82409ae4b1b98ac5`
- Overall: **FAIL**
- Score: `0.6848`
- Generated: `2026-11-12T12:11:04.859026Z`

## 维度

| 维度 | 状态 | 名称 |
|---|---|---|
| A | FAIL | 授权、Scope 与输入契约 |
| B | PASS | Recon、资产与阶段交接 |
| C | FAIL | Host 执行与会话完整性 |
| D | PASS | 假设与模型决策 |
| E | WARN | 工具、技能、知识与 MCP |
| F | PASS | 证据完整性与归因 |
| G | PASS | Judge、账本与结算 |
| H | FAIL | 覆盖与业务结果 |
| I | WARN | 报告质量与生命周期 |
| J | FAIL | 上下文、缓存、成本与效率 |
| K | WARN | 前端、恢复与运行时可运维性 |

## 检查项

| ID | 维度 | 检查 | 实际 | 目标 | 状态 | 归因 |
|---|---|---|---|---|---|---|
| A01 | A | 报告不是部分快照 | 1 | 0 | FAIL | 报告仍标记为 partial |
| A02 | A | 报告源仍是当前账本 | True | True | PASS |  |
| A03 | A | Host scope snapshot 存在 | True | non-empty | PASS |  |
| B01 | B | 已批准资产全部完成 Recon | 0 | 0 | PASS |  |
| B02 | B | Recon 完成并进入 Host | {'stage1': True, 'stage2': True} | {'stage1': True, 'stage2': True} | PASS |  |
| C01 | C | 存在 Host run | 1 | >=1 | PASS |  |
| C02 | C | 最新 Host run succeeded | budget_exhausted | succeeded | FAIL | Host run 非成功终态 |
| C03 | C | Host target loop finished | budget_exhausted | finished | FAIL | target loop 未正常收尾 |
| C04 | C | 运行结束后无活动任务 | 1 | 0 | FAIL | 终态 run 后仍有活动任务 |
| C05 | C | 运行结束后无活动租约 | 0 | 0 | PASS |  |
| C06 | C | Host 成功终态与覆盖完成读数一致 | {'host_status': 'budget_exhausted', 'workspace_completion_ready': False, 'workspace_completion_blocker_count': 0} | {'host_status': 'succeeded', 'workspace_completion_ready': True} | PASS |  |
| D01 | D | decide 阶段由模型提案 | {'model': 206, 'platform': 0} | {'model': '>0', 'platform': 0} | PASS |  |
| D02 | D | 假设闭合率 | 0.909 | 0.8 | PASS |  |
| D03 | D | 从未测试的假设 | 0 | 0 | PASS |  |
| E01 | E | 能力搜索转化诊断 | 0.333 | 0.25 | PASS |  |
| E06 | E | discovered capability 精度 | 0.2 | 0.1 | PASS |  |
| E04 | E | 工具失败后修复比例 | 0.75 | 0.8 | WARN | 工具失败后的修复率偏低 |
| E05 | E | 无效参数调用 | 0 | 0 | PASS |  |
| F01 | F | 证据 artifact 可解析率 | 0.985 | 0.95 | PASS |  |
| F02 | F | Judge 方言非法行 | 0 | 0 | PASS |  |
| F03 | F | 已接受 finding 未被报告丢弃 | 0 | 0 | PASS |  |
| G01 | G | 报告与 judgement ledger 一致 | True | True | PASS |  |
| G02 | G | 导出与页面同源 | True | True | PASS |  |
| G03 | G | 未分类 finding judgement | 0 | 0 | PASS |  |
| H01 | H | 原始输入 payload 执行覆盖率 | 0.122 | 0.85 | WARN | 发现过但未直接喂值的输入仍存在（非阻断；风险相关性由 H07 判定） |
| H02 | H | 端点覆盖率 | 0.976 | 0.85 | PASS |  |
| H03 | H | 未判读输入单元 | 0 | 0 | PASS |  |
| H07 | H | 模型声明风险相关输入处置率 | 0.0 | 0.95 | FAIL | 模型保留为风险相关的输入/类别尚未全部获得终态或带依据的收窄； unresolved=7 |
| H04 | H | 未访问攻击面端点 | 1 | 0 | FAIL | 存在已发现但未访问的同源端点 |
| H05 | H | confirmed finding 数 | 10.0 | 21 | FAIL | 业务结果数量未达到 profile 目标 |
| H06 | H | confirmed 漏洞类别数 | 6.0 | 8 | FAIL | 覆盖面集中在少数类别 |
| I01 | I | confirmed finding 最小字段完整率 | 1.0 | 0.95 | PASS |  |
| I02 | I | confirmed finding CVSS 覆盖率 | 0.7 | 0.8 | WARN | 结构化 CVSS 未覆盖多数 confirmed finding |
| I03 | I | 报告进入 final | live_summary | final | WARN | 报告可读但仍处于草稿/审核阶段 |
| J01 | J | provider cache hit | 0.931 | 0.9 | PASS |  |
| J08 | J | 每个 confirmed finding 的未缓存 token | 114340.0 | <=250000.0 | PASS |  |
| J02 | J | prompt token 中位数 | 104870.0 | <=48000.0 | FAIL | 常规上下文仍然过大 |
| J03 | J | 上下文末次/首次增长倍数 | 11.31 | <=2.5 | FAIL | 上下文随轮次增长过快 |
| J04 | J | transcript compaction 次数 | 0.0 | <=8.0 | PASS |  |
| J05 | J | Host turns | 95.0 | <=40.0 | FAIL | 任务轮次过多，存在无效探索或证明结算过晚 |
| J06 | J | Host model calls | 94.0 | <=45.0 | FAIL | 模型调用成本偏高 |
| J07 | J | 重复工具调用比例 | 0.033 | <=0.1 | PASS |  |
| J09 | J | Host 周期维护后的 RSS 增量 | 49680384.0 | <=268435456 | PASS |  |
| K01 | K | report API latency | 7449.0 | <=3000.0 | WARN | API 读取超过交互式验收目标 |
| K02 | K | events API latency | 2438.0 | <=5000.0 | PASS |  |
| K03 | K | runtime API latency | 767.0 | <=3000.0 | PASS |  |

## 核心读数

```json
{
  "latest_host_run_id": "host_asset_url_bafd3a744caf88caff06_handoff_ec70bb4a37bce4ca",
  "latest_host_status": "budget_exhausted",
  "host_terminal_status": "budget_exhausted",
  "confirmed_findings": 10,
  "candidate_findings": 4,
  "confirmed_classes": 6,
  "input_coverage": 0.122,
  "endpoint_coverage": 0.9756,
  "cache_hit": 0.9311,
  "uncached_tokens": 1143403,
  "uncached_tokens_per_confirmed_finding": 114340.3,
  "prompt_tokens_median": 104870,
  "compactions": 0,
  "host_turns": 95,
  "host_model_calls": 94,
  "tool_stats": {
    "calls": 172,
    "invalid_arguments": 0,
    "failures": 4,
    "duplicate_calls": 3,
    "identified_calls": 90,
    "unknown_identity_calls": 14,
    "reused_result_calls": 0,
    "intentional_refresh_calls": 0,
    "duplicate_ratio": 0.03333333333333333
  },
  "host_memory": {
    "sample_available": true,
    "periodic_sample_count": 8,
    "first_rss_bytes": 670621696,
    "final_rss_bytes": 720302080,
    "final_peak_rss_bytes": 871157760,
    "rss_growth_bytes": 49680384,
    "malloc_trimmed": true
  },
  "field_completeness": {
    "title": 1.0,
    "category": 1.0,
    "risk_level": 1.0,
    "description": 1.0,
    "impact": 1.0,
    "poc": 1.0,
    "remediation": 1.0
  },
  "cvss_completeness": 0.7
}
```
