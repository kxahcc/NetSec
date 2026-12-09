# Agent 验收评分卡 eng_r187_dvwa_20261204

- Profile: `dvwa`
- Report: `reportdoc_3d1a33bb237e21bab677:r1`
- Build: `7cfc3b75944f` dirty=`False`
- Model: `deepseek_official/deepseek-flash`
- Overall: **FAIL**
- Score: `0.7449`
- Generated: `2026-12-04T12:54:23.584991Z`

## 维度

| 维度 | 状态 | 名称 |
|---|---|---|
| A | FAIL | 授权、Scope 与输入契约 |
| B | PASS | Recon、资产与阶段交接 |
| C | PASS | Host 执行与会话完整性 |
| D | WARN | 假设与模型决策 |
| E | WARN | 工具、技能、知识与 MCP |
| F | PASS | 证据完整性与归因 |
| G | PASS | Judge、账本与结算 |
| H | FAIL | 覆盖与业务结果 |
| I | WARN | 报告质量与生命周期 |
| J | FAIL | 上下文、缓存、成本与效率 |
| K | PASS | 前端、恢复与运行时可运维性 |

## 检查项

| ID | 维度 | 检查 | 实际 | 目标 | 状态 | 归因 |
|---|---|---|---|---|---|---|
| A01 | A | 报告不是部分快照 | 1 | 0 | FAIL | 报告仍标记为 partial |
| A02 | A | 报告源仍是当前账本 | True | True | PASS |  |
| A03 | A | Host scope snapshot 存在 | True | non-empty | PASS |  |
| A04 | A | 代码与模型身份可复现 | {'commit': '7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd', 'dirty': False, 'provider': 'deepseek_official', 'model': 'deepseek-flash', 'run_bound': True, 'matches_service': True} | {'commit': 'non-empty', 'dirty': False, 'provider': 'non-empty', 'model': 'non-empty', 'run_bound': True, 'matches_service': True} | PASS |  |
| B01 | B | 已批准资产全部完成 Recon | 0 | 0 | PASS |  |
| B02 | B | Recon 完成并进入 Host | {'stage1': True, 'stage2': True} | {'stage1': True, 'stage2': True} | PASS |  |
| C01 | C | 存在 Host run | 1 | >=1 | PASS |  |
| C02 | C | 最新 Host run succeeded | succeeded | succeeded | PASS |  |
| C03 | C | Host target loop finished | finished | finished | PASS |  |
| C04 | C | 运行结束后无活动任务 | 0 | 0 | PASS |  |
| C05 | C | 运行结束后无活动租约 | 0 | 0 | PASS |  |
| C07 | C | Report Writer 已完成 | 0 | 0 | PASS |  |
| C08 | C | Report Writer 无阻塞任务 | 0 | 0 | PASS |  |
| C06 | C | Host 成功终态与覆盖完成/真实 partial 读数一致 | {'host_status': 'succeeded', 'workspace_completion_ready': False, 'workspace_completion_blocker_count': 0, 'truthful_partial': True, 'report_partial': True} | {'host_status': 'succeeded', 'completion_consistent': True} | PASS |  |
| D01 | D | decide 阶段由模型提案 | {'model': 214, 'platform': 0} | {'model': '>0', 'platform': 0} | PASS |  |
| D02 | D | 假设闭合率 | 0.933 | 0.8 | PASS |  |
| D03 | D | 从未测试的假设 | 1 | 0 | WARN | 存在提出后从未测试的假设 |
| E01 | E | 能力搜索转化诊断 | 0.0 | 0.25 | WARN | 搜索是可选决策点；resident/direct 能力已完成工作时，检索后合理放弃候选不应作为阻断失败。该读数只用于诊断检索排序与查询意图。 |
| E06 | E | discovered capability 精度 | 0.0 | 0.1 | WARN | 搜索结果中实际采用的不同能力占比偏低；需在下一轮检查检索排序与查询意图 |
| E04 | E | 工具失败后修复比例 | 0.526 | 0.8 | WARN | 工具失败后的修复率偏低 |
| E05 | E | 无效参数调用 | 8 | 0 | WARN | 存在可以被 schema/提示阻断的无效参数 |
| F01 | F | 证据 artifact 可解析率 | 1.0 | 0.95 | PASS |  |
| F02 | F | Judge 方言非法行 | 0 | 0 | PASS |  |
| F03 | F | 已接受 finding 未被报告丢弃 | 0 | 0 | PASS |  |
| G01 | G | 报告与 judgement ledger 一致 | True | True | PASS |  |
| G02 | G | 导出与页面同源 | True | True | PASS |  |
| G03 | G | 未分类 finding judgement | 0 | 0 | PASS |  |
| H01 | H | 原始输入 payload 执行覆盖率 | 0.147 | 0.85 | WARN | 发现过但未直接喂值的输入仍存在（非阻断；风险相关性由 H07 判定） |
| H02 | H | 端点覆盖率 | 0.981 | 0.85 | PASS |  |
| H03 | H | 未判读输入单元 | 4 | 0 | FAIL | 存在没有适用性判读的输入单元 |
| H07 | H | 模型声明风险相关输入处置率 | 0.447 | 0.95 | FAIL | 模型保留为风险相关的输入/类别尚未全部获得终态或带依据的收窄； unresolved=21 |
| H04 | H | 未访问攻击面端点 | 0 | 0 | PASS |  |
| H05 | H | confirmed finding 数 | 14.0 | 20 | FAIL | 业务结果数量未达到 profile 目标 |
| H06 | H | confirmed 漏洞类别数 | 8.0 | 8 | PASS |  |
| I01 | I | confirmed finding 最小字段完整率 | 1.0 | 0.95 | PASS |  |
| I02 | I | confirmed finding CVSS 覆盖率 | 0.929 | 0.8 | PASS |  |
| I03 | I | 报告进入 final | draft | final | WARN | 报告可读但仍处于草稿/审核阶段 |
| J01 | J | provider cache hit | 0.875 | 0.9 | FAIL | 上下文前缀仍不经济或 provider 未有效缓存 |
| J08 | J | 每个 confirmed finding 的未缓存 token | 134308.0 | <=250000.0 | PASS |  |
| J02 | J | prompt token 中位数 | 95882.0 | <=48000.0 | FAIL | 常规上下文仍然过大 |
| J03 | J | 上下文末次/首次增长倍数 | 10.54 | <=2.5 | FAIL | 上下文随轮次增长过快 |
| J04 | J | transcript compaction 次数 | 0.0 | <=8.0 | PASS |  |
| J05 | J | Host turns | 109.0 | <=40.0 | FAIL | 任务轮次过多，存在无效探索或证明结算过晚 |
| J06 | J | Host model calls | 120.0 | <=45.0 | FAIL | 模型调用成本偏高 |
| J07 | J | 重复工具调用比例 | 0.007 | <=0.1 | PASS |  |
| J09 | J | Host 周期维护后的 RSS 增量 | 0.0 | <=268435456 | PASS |  |
| K01 | K | report API latency | 37.0 | <=3000.0 | PASS |  |
| K02 | K | events API latency | 1379.0 | <=5000.0 | PASS |  |
| K03 | K | runtime API latency | 205.0 | <=3000.0 | PASS |  |

## 核心读数

```json
{
  "provenance": {
    "schema_version": "netsec.agent_acceptance_provenance/1",
    "health_schema_version": "netsec.control_plane_health/2",
    "build": {
      "schema_version": "netsec.control_plane_build/1",
      "commit": "7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd",
      "checkout_head": "7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd",
      "build_revision": "7cfc3b75944f",
      "started_at": "2026-12-04T06:42:22-05:00",
      "dirty": false,
      "dirty_file_count": 0,
      "worktree_status_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "package_sha256": "b29962b22dbff1e52ae081edd52539cb32cdbd9a1f21fe0f9d10a2dcc6a834f6",
      "source": "package_manifest"
    },
    "control_plane_build": {
      "commit": "7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd",
      "checkout_head": "7cfc3b75944f6fa2469a7aeda771e397eb5c3dfd",
      "dirty": false,
      "dirty_file_count": 0,
      "source": "package_manifest"
    },
    "run_bound_to_host_state": true,
    "run_build_matches_control_plane": true,
    "model": {
      "provider": "deepseek_official",
      "backend": "litellm",
      "model": "deepseek-flash",
      "judge": {
        "provider": "deepseek_official",
        "backend": "litellm",
        "resolved_backend": "litellm",
        "model": "deepseek-flash",
        "base_url": "https://api.deepseek.com",
        "fallback_count": 0
      },
      "host_role": {
        "role": "host_pentest",
        "provider": "deepseek_official",
        "backend": "litellm",
        "model": "deepseek-flash",
        "context_window_tokens": 1000000,
        "max_context_tokens": 900000,
        "max_output_tokens": 12288,
        "per_run_token_budget": 1800000,
        "max_tool_calls": 256
      }
    }
  },
  "latest_host_run_id": "host_asset_url_bafd3a744caf88caff06_handoff_036508131d799cb8",
  "latest_host_status": "succeeded",
  "host_terminal_status": "finished",
  "confirmed_findings": 14,
  "candidate_findings": 3,
  "confirmed_classes": 8,
  "input_coverage": 0.1471,
  "endpoint_coverage": 0.9808,
  "cache_hit": 0.8747,
  "uncached_tokens": 1880308,
  "uncached_tokens_per_confirmed_finding": 134307.7,
  "prompt_tokens_median": 95882,
  "compactions": 0,
  "host_turns": 109,
  "host_model_calls": 120,
  "tool_stats": {
    "calls": 171,
    "invalid_arguments": 8,
    "failures": 8,
    "duplicate_calls": 1,
    "identified_calls": 135,
    "unknown_identity_calls": 0,
    "reused_result_calls": 1,
    "intentional_refresh_calls": 0,
    "duplicate_ratio": 0.007407407407407408
  },
  "host_memory": {
    "sample_available": true,
    "periodic_sample_count": 8,
    "first_rss_bytes": 724340736,
    "final_rss_bytes": 709996544,
    "final_peak_rss_bytes": 805621760,
    "rss_growth_bytes": 0,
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
  "cvss_completeness": 0.9286
}
```
