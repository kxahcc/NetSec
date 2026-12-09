# Agent 验收评分卡 eng_r170_dvwa_20261125

- Profile: `dvwa`
- Report: `reportdoc_5d553e3b9da8b138ade7:r1`
- Build: `3f0c9ecc0840` dirty=`False`
- Model: `deepseek_official/deepseek-flash`
- Overall: **FAIL**
- Score: `0.66`
- Generated: `2026-11-24T18:24:18.069746Z`

## 维度

| 维度 | 状态 | 名称 |
|---|---|---|
| A | FAIL | 授权、Scope 与输入契约 |
| B | PASS | Recon、资产与阶段交接 |
| C | FAIL | Host 执行与会话完整性 |
| D | PASS | 假设与模型决策 |
| E | FAIL | 工具、技能、知识与 MCP |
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
| A04 | A | 代码与模型身份可复现 | {'commit': '3f0c9ecc0840743826182b30b062683dd569d903', 'dirty': False, 'provider': 'deepseek_official', 'model': 'deepseek-flash', 'run_bound': True, 'matches_service': True} | {'commit': 'non-empty', 'dirty': False, 'provider': 'non-empty', 'model': 'non-empty', 'run_bound': True, 'matches_service': True} | PASS |  |
| B01 | B | 已批准资产全部完成 Recon | 0 | 0 | PASS |  |
| B02 | B | Recon 完成并进入 Host | {'stage1': True, 'stage2': True} | {'stage1': True, 'stage2': True} | PASS |  |
| C01 | C | 存在 Host run | 1 | >=1 | PASS |  |
| C02 | C | 最新 Host run succeeded | budget_exhausted | succeeded | FAIL | Host run 非成功终态 |
| C03 | C | Host target loop finished | budget_exhausted | finished | FAIL | target loop 未正常收尾 |
| C04 | C | 运行结束后无活动任务 | 0 | 0 | PASS |  |
| C05 | C | 运行结束后无活动租约 | 0 | 0 | PASS |  |
| C07 | C | Report Writer 已完成 | 0 | 0 | PASS |  |
| C08 | C | Report Writer 无阻塞任务 | 0 | 0 | PASS |  |
| C06 | C | Host 成功终态与覆盖完成/真实 partial 读数一致 | {'host_status': 'budget_exhausted', 'workspace_completion_ready': False, 'workspace_completion_blocker_count': 0, 'truthful_partial': True, 'report_partial': True} | {'host_status': 'succeeded', 'completion_consistent': True} | FAIL | Host 成功终态既未完成覆盖，也没有一致的 truthful partial 报告 |
| D01 | D | decide 阶段由模型提案 | {'model': 233, 'platform': 0} | {'model': '>0', 'platform': 0} | PASS |  |
| D02 | D | 假设闭合率 | 0.957 | 0.8 | PASS |  |
| D03 | D | 从未测试的假设 | 0 | 0 | PASS |  |
| E01 | E | 能力搜索转化诊断 | 0.0 | 0.25 | WARN | 搜索是可选决策点；resident/direct 能力已完成工作时，检索后合理放弃候选不应作为阻断失败。该读数只用于诊断检索排序与查询意图。 |
| E06 | E | discovered capability 精度 | 0.0 | 0.1 | WARN | 搜索结果中实际采用的不同能力占比偏低；需在下一轮检查检索排序与查询意图 |
| E03 | E | 检索知识实际参与结论 | 0.0 | 0.5 | FAIL | 有知识检索但没有 claim 引用 |
| E04 | E | 工具失败后修复比例 | 0.455 | 0.8 | WARN | 工具失败后的修复率偏低 |
| E05 | E | 无效参数调用 | 10 | 0 | WARN | 存在可以被 schema/提示阻断的无效参数 |
| F01 | F | 证据 artifact 可解析率 | 1.0 | 0.95 | PASS |  |
| F02 | F | Judge 方言非法行 | 0 | 0 | PASS |  |
| F03 | F | 已接受 finding 未被报告丢弃 | 0 | 0 | PASS |  |
| G01 | G | 报告与 judgement ledger 一致 | True | True | PASS |  |
| G02 | G | 导出与页面同源 | True | True | PASS |  |
| G03 | G | 未分类 finding judgement | 0 | 0 | PASS |  |
| H01 | H | 原始输入 payload 执行覆盖率 | 0.233 | 0.85 | WARN | 发现过但未直接喂值的输入仍存在（非阻断；风险相关性由 H07 判定） |
| H02 | H | 端点覆盖率 | 0.793 | 0.85 | FAIL | 发现过但未请求的端点仍存在 |
| H03 | H | 未判读输入单元 | 4 | 0 | FAIL | 存在没有适用性判读的输入单元 |
| H07 | H | 模型声明风险相关输入处置率 | 0.486 | 0.95 | FAIL | 模型保留为风险相关的输入/类别尚未全部获得终态或带依据的收窄； unresolved=19 |
| H04 | H | 未访问攻击面端点 | 5 | 0 | FAIL | 存在已发现但未访问的同源端点 |
| H05 | H | confirmed finding 数 | 20.0 | 21 | FAIL | 业务结果数量未达到 profile 目标 |
| H06 | H | confirmed 漏洞类别数 | 9.0 | 8 | PASS |  |
| I01 | I | confirmed finding 最小字段完整率 | 1.0 | 0.95 | PASS |  |
| I02 | I | confirmed finding CVSS 覆盖率 | 0.95 | 0.8 | PASS |  |
| I03 | I | 报告进入 final | draft | final | WARN | 报告可读但仍处于草稿/审核阶段 |
| J01 | J | provider cache hit | 0.831 | 0.9 | FAIL | 上下文前缀仍不经济或 provider 未有效缓存 |
| J08 | J | 每个 confirmed finding 的未缓存 token | 121852.0 | <=250000.0 | PASS |  |
| J02 | J | prompt token 中位数 | 80349.0 | <=48000.0 | FAIL | 常规上下文仍然过大 |
| J03 | J | 上下文末次/首次增长倍数 | 1.71 | <=2.5 | PASS |  |
| J04 | J | transcript compaction 次数 | 0.0 | <=8.0 | PASS |  |
| J05 | J | Host turns | 116.0 | <=40.0 | FAIL | 任务轮次过多，存在无效探索或证明结算过晚 |
| J06 | J | Host model calls | 131.0 | <=45.0 | FAIL | 模型调用成本偏高 |
| J07 | J | 重复工具调用比例 | 0.005 | <=0.1 | PASS |  |
| J09 | J | Host 周期维护后的 RSS 增量 | 69906432.0 | <=268435456 | PASS |  |
| K01 | K | report API latency | 2438.0 | <=3000.0 | PASS |  |
| K02 | K | events API latency | 1359.0 | <=5000.0 | PASS |  |
| K03 | K | runtime API latency | 547.0 | <=3000.0 | PASS |  |

## 核心读数

```json
{
  "provenance": {
    "schema_version": "netsec.agent_acceptance_provenance/1",
    "health_schema_version": "netsec.control_plane_health/2",
    "build": {
      "schema_version": "netsec.control_plane_build/1",
      "commit": "3f0c9ecc0840743826182b30b062683dd569d903",
      "checkout_head": "3f0c9ecc0840743826182b30b062683dd569d903",
      "build_revision": "3f0c9ecc0840",
      "started_at": "2026-11-24T15:15:59.071058+00:00",
      "dirty": false,
      "dirty_file_count": 0,
      "worktree_status_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "package_sha256": "cf89accc2771c7ef135a6e80e86d479f76849bc4a5a47f2084f5d403bf96e90c",
      "source": "package_manifest"
    },
    "control_plane_build": {
      "commit": "3f0c9ecc0840743826182b30b062683dd569d903",
      "checkout_head": "3f0c9ecc0840743826182b30b062683dd569d903",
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
  "latest_host_run_id": "host_asset_url_bafd3a744caf88caff06_handoff_3661e11446f7aa12",
  "latest_host_status": "budget_exhausted",
  "host_terminal_status": "budget_exhausted",
  "confirmed_findings": 20,
  "candidate_findings": 1,
  "confirmed_classes": 9,
  "input_coverage": 0.2326,
  "endpoint_coverage": 0.7931,
  "cache_hit": 0.8314,
  "uncached_tokens": 2437046,
  "uncached_tokens_per_confirmed_finding": 121852.3,
  "prompt_tokens_median": 80349,
  "compactions": 0,
  "host_turns": 116,
  "host_model_calls": 131,
  "tool_stats": {
    "calls": 229,
    "invalid_arguments": 10,
    "failures": 8,
    "duplicate_calls": 1,
    "identified_calls": 183,
    "unknown_identity_calls": 0,
    "reused_result_calls": 0,
    "intentional_refresh_calls": 4,
    "duplicate_ratio": 0.00546448087431694
  },
  "host_memory": {
    "sample_available": true,
    "periodic_sample_count": 8,
    "first_rss_bytes": 739999744,
    "final_rss_bytes": 809906176,
    "final_peak_rss_bytes": 876027904,
    "rss_growth_bytes": 69906432,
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
  "cvss_completeness": 0.95
}
```
