# G5.4C 领域深度展示收口审计

状态：**VERIFIED**。  
完成日期：2026-12-23  
最终代码提交：`c2ff3f635ff3eb3af5ed0e8ea772e96c08fa1751`  
最终 Kali 部署：`build_revision=c2ff3f635ff3`，最终包
`netsec-agent-runtime-v3-feat-runtime-v3-capability-expansion-c2ff3f635.zip`。

本阶段把 14 个能力域的结果展示统一到一条共享链路：

```text
Capability handler → NormalizedCapabilityResult → typed API
→ Project Capability Results → CapabilityResultPanel → typed renderer registry
```

实现不增加 Kernel/Judge/Evaluator 分支，不增加领域 workflow，不从自由文本解析 Finding/Verdict，
不伪造 Evaluator 成功，不把 `unknown/blocked/unavailable/truncated/unclassified` 改写成正常结果。

## 1. 交付范围

- **数据合同**：沿用 `NormalizedCapabilityResult` 的 `assets / coverage / signals / relations /
  delivery / evidence_ids / artifact_ids / truncated / unclassified`；前端 TypeScript 类型同步。
- **有界 API**：`GET /runtime-v3/projects/{project_id}/capability-results` 支持
  `run_id / result_kind / capability_id / asset_type / asset_value` 过滤，默认最新优先，过滤在
  分页前生效；资产值按规范 asset 身份比较（域名/IP 等大小写与尾点归一）。
- **独立资产回查**：资产来源抽屉用 `asset_type + asset_value` 单独查询匹配结果，不依赖前 500 条
  结果集，不受结果列表截断影响。
- **共享展示组件**：`CapabilityResultPanel` 展示头部、对象、覆盖、信号、显式关系、交付/官方
  状态、来源与运行边界、证据/产物引用及原始技术 JSON；列表卡显示交付/覆盖摘要与首个信号。
- **领域注册表**：`domain-result-registry.ts` 覆盖 10 个展示组、14 个能力域和字段优先级；
  未知 `result_kind` 落到“其他能力结果”，保留 `unclassified` 标签。
- **页面接入**：Assets 页新增“能力结果”页签；资产抽屉展示精确匹配结果；Project Tasks 的 Run
  详情新增“能力结果”页签；结果可回溯 Run、能力版本、动作 ID、证据、产物与脱敏边界。
- **双语与布局**：中文/英文 locale 完整同步；1440×1000 与 390×844 均为 `minmax(0,1fr)` 约束，
  长 ID、ARN、域名、路径和技术字段可换行。

## 2. 10 组 / 14 域覆盖证据

领域展示清单见 `docs/design/g54c-domain-result-cards.md`，覆盖：

1. Recon / OSINT
2. Web / API
3. Whitebox / Vuln / Repair
4. Crypto / RE / Pwn
5. Forensics / Adversarial
6. Host / AD
7. Cloud / IAM / Exposure
8. Supply Chain / SBOM / Build
9. Exploitation / E2E / Sustained
10. Competition / Benchmark / Evaluator

前端合约测试读取 `tests/fixtures/runtime-v3/g51b-domain-holdouts.json` 的 14 个 `domain_id`，并
验证 `agent/tools/capability_outputs.py` 的 110+ 公开能力输出全部能落入已知展示组；唯一保留
未知组的是内部规划能力 `assessment.plan.propose → assessment_plan_proposal`，它保持诚实未知，
不会被前端伪装为领域结论。

## 3. 本阶段发现并关闭的问题

1. **分页总数未绑定**：`Pagination` 未传 `total`，页面显示“0 条结果”且无法正确翻页；修复为
   `total={filtered.length}`，浏览器验证 62 条 / 6 页且第 2 页 active=2。
2. **默认排序会先暴露最旧 500 条**：project capability results 改为最新优先，避免有界请求截断
   时丢失最新结果；API 合同测试验证过滤发生在分页前。
3. **结果域筛选漏掉未知组**：过滤选项纳入 `unknown`，真实 `tool_error` 结果可在“其他能力结果”
   中查看，5 条均保留“未分类观察”。
4. **资产匹配大小写/尾点不一致**：后端新增 `asset_value` 规范资产比较；资产抽屉精确回查 4 条
   匹配结果，不依赖客户端取前 500 条后猜测。
5. **空分区只显示标题**：React 空 children 数组被当作 truthy 导致“分析信号/对象”空态不显示；
   修复为 `Children.toArray(children).filter(Boolean)`，空态明确写出“该结果没有额外分析信号”
   或“没有可展示的结构化对象”。
6. **资产来源抽屉长 ID 挤压**：运行、观察、证据、产物 ID 改为有界标签列表，长 ID 可换行并
   提供完整 title；抽屉内部 `scrollWidth == clientWidth == 480`，无横向溢出。
7. **加载中页签显示假 0**：页签计数在对应查询返回前显示省略号，避免误报 0 条。

## 4. 自动门禁与真实浏览器验收

### 4.1 干净全量门禁

- 在干净提交 `c2ff3f635ff3eb3af5ed0e8ea772e96c08fa1751` 上执行
  `python tests/gates/release_regression_gate.py --output output/g54c-final-release-gate.json`：
  `dirty=false`、`passed=true`、`failures=[]`。
- unit：`1389 passed, 2 skipped`；guard：`42 passed`；Runtime V3 R1 gate：`322 passed`；
  frontend typecheck 与完整 build/i18n/runtime-labels/user-copy/table-paging/observed-values/
  page-glossary/time-format/number-format/runtime-analytics/bundle-budget 全通过。
- 首轮门禁曾出现一次 Windows 临时目录 `os.replace` 的 `WinError 5`；该测试单独复跑通过，
  未修改门禁或放宽断言，随后同提交干净重跑得到上述全绿结果。

### 4.2 真实 Kali 部署与浏览器矩阵

- 包校验：SHA256、55 个必需路径、manifest、SBOM 与 shell 入口语法检查通过；
  Kali `/health` 回读 `build_revision=c2ff3f635ff3`、`status=ok`。
- 真实浏览器会话 `output/acceptance/g54c_ui_audit.js` 对 11 路由 ×
  zh-CN/en-US × 1440×1000/390×844 共 44 状态采样：
  - 横向溢出 `0`；
  - 裸 i18n key `0`；
  - page error `0`；
  - console error `0`；
  - 非 2xx 失败请求 `0`。
- 真实项目 `g54a-dvwa-live` 共 62 条规范化结果，初始加载 12 张卡、6 页分页；
  页面同时显示真实 302 与 200、Provider、执行环境、耗时、覆盖与证据引用。
- 交互结果（中英文各一套）：
  - `tool_error` 类型筛选返回 5 条，全部保留 `unclassified`，并触发服务端过滤 URL；
  - “其他能力结果”域筛选返回 5 条未分类结果；
  - `recon.http.probe` 能力筛选返回 3 条并触发服务端过滤；
  - 结果详情抽屉包含来源与运行边界、证据引用、产物引用及原始技术字段；
  - 资产抽屉按 `asset_type + asset_value` 回查 4 条结果，抽屉内部无溢出；
  - Run 详情“能力结果”页签按 `run_id` 回查 1 条真实结果。
- 关键证据：`output/acceptance/g54c-ui-audit.json`、
  `output/playwright/g54c-results-unknown-zh-CN.png`、
  `output/playwright/g54c-result-drawer-zh-CN.png`、
  `output/playwright/g54c-asset-drawer-final-c2ff3f635-zh-1440.png`、
  `output/playwright/g54c-run-results-zh-CN.png`、
  `output/playwright/g54c-final-assets-zh-CN-390.png`。

## 5. 边界与未冒充项

- 本阶段验证了真实可控的 Web/Recon/OSINT/执行类结果展示链路与全部 10 组注册表；
  官方平台、真实云账户、外部 OSINT 凭据与官方 Evaluator 的外部 live acceptance 仍属于
  **G5.4B（TODO）**，没有用 fixture 冒充 live。
- G5.5A 无遗留/能力矩阵审计与 G5.5B 发布冻结仍保持 TODO；`G5.4B` 是 `G5.5B` 的未满足前置。
- `skills/` 与 `knowledge/` 未改动；默认 Knowledge 保持本地 BM25 + SQL graph。

## 6. 清理

- 本机 `cleanup_dev_tmp.py --older-than-hours 0 --apply`：清理 14 项、释放 `7,736,623` bytes
  （约 7.4 MiB），剩余可用 `72,259,735,552` bytes，`errors=[]`；13 个既有 0-byte ACL 目录按
  策略保留。
- Kali `cleanup_dev_tmp.py --older-than-hours 0 --apply`：清理 0 项、释放 0 bytes，
  `errors=[]`，`/home` 剩余约 `17.10 GB`；另删除 4 个临时部署目录和 8 个退场 zip/sha 文件
  （包与校验文件约 `87.84 MB`，不含已清空的目录），仅保留当前 `c2ff3f635` 包与校验文件。
- 浏览器会话与 SSH 隧道已关闭；`output/` 审计证据和运行状态未清理。
