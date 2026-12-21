# R4 基线对账与插入阶段复审计（2026-12-20）

状态：审计完成。结论分为两部分：

1. 前序插入阶段 R3.5、R3.6、R4.0–R4.2 的运行时、合同、API、测试与 Kali 证据复核；
2. 原 R4 主体任务 V4.1–V4.7 的逐项基线对账。

> 历史快照说明：本文件记录 V4.1 开工前的基线缺口。V4.1、V4.2、V4.3、V4.4 后续已分别按
> `docs/audit/v4.1-implementation-audit-2026-12-15.md` 与
> `docs/audit/v4.2-implementation-audit-2026-12-20.md`、`docs/audit/v4.3-implementation-audit-2026-12-20.md`、
> `docs/audit/v4.4-implementation-audit-2026-12-21.md` 完成实现、浏览器矩阵与 clean gate 收口并为
> VERIFIED；V4.5 已按 `docs/audit/v4.5-implementation-audit-2026-12-21.md` 收口为
> VERIFIED；V4.6 已按 `docs/audit/v4.6-implementation-audit-2026-12-21.md` 收口为
> VERIFIED，仅 V4.7 仍保持 PARTIAL，以路线图和闭口台账的当前状态为准。
> 2026-12-21 的独立交叉复核及补口记录见
> [`docs/audit/v4.1-v4.4-closure-recheck-2026-12-21.md`](v4.1-v4.4-closure-recheck-2026-12-21.md)。

审计基线：当前分支 `feat/runtime-v3-capability-expansion`，文档 HEAD
`5ccb37fad37daecf266711149b12943dfb42b1de`（与 `404d7544c` 代码树一致，仅新增路线
文档提交）；Kali `build_revision=5ccb37fad3`。本轮没有执行真实外部模型 live run。

## 1. 验证证据

- 当前 HEAD 定向回归：**528 passed，1 skipped**。覆盖 R3.5 仓库/V2 退场、R3.6 Web
  Intelligence/BM25、R4.0–R4.2 模型/材料/前端合同、项目读模型/API、能力包、跨领域
  holdout、真实域 fixture、竞赛/headless、任务 adapter、资源策略与领域角色配置。
- 代码树与干净提交 `404d7544c` 一致；该提交上完整 release gate：
  `passed=true`、`dirty=false`、`failures=[]`；unit 1116 passed / 2 skipped；guard 42；
  Runtime V3 R1 gate 306；golden/fault 19/19；前端 typecheck/build/bundle-budget 通过。
- Kali 实际 API 快照（2026-12-20）：
  - `/health`：`status=ok`、`build_revision=5ccb37fad3`；
  - `/runtime-config`：`retrieval.strategy=bm25`、`graph_expansion_enabled=true`、
    `semantic_enabled=false`、`reranker_enabled=false`、`external_search_enabled=false`、
    `knowledge_graph.provider=sql`；
  - `/model-provider`：`deepseek_official / deepseek-flash`、`backend=litellm`、
    `configured=true`、22 个 role profile；
  - `/model-provider/models`：`deepseek-flash` 1M 上下文、393,216 最大输出、输入
    $0.300/M、输出 $1.200/M、cache read $0.006/M、7 档 reasoning effort；
  - 产品 SQLite：`netsec.runtime_v3_product_schema/4`，存在
    `runtime_v3_project_materials` 表；生产项目列表为空，无测试数据污染。

## 2. 前序插入阶段复核

| 阶段 | 复核结果 | 新发现/边界 | 结论 |
| --- | --- | --- | --- |
| R3.5 | 仓库分层、`agent/`↔`services/` 边界、V2 runtime/路由/config/history 退场、测试/门禁归位均通过；架构与 legacy-removal 合同测试通过 | 前端仍保留数百条旧 V2 i18n 文案与 134 条旧 settings action/readiness 映射；`/system/status` 仍返回 `worker_pool_role: "retired"`。这些不是执行路径，但属于仓库洁净度残留，登记为 V4.5-03 | 运行时与依赖边界收口有效；前端死文案清理转入 V4.5，清理前不能宣称“全仓无 V2 痕迹” |
| R3.6 | `services/web_intel` 服务边界、跨服务能力结果合同、默认 BM25 + SQL graph、Hybrid 显式启用、设置与部署接线均在；`test_web_intel_service.py`、`test_knowledge_retrieval_policy.py` 通过；Kali `/runtime-config` 实际值与默认策略一致 | 无可选 Docker Knowledge 栈的 live 验证（既有环境边界，未改变） | 保持 **VERIFIED** |
| R4.0 | LiteLLM canonical transport、模型目录 API、7 档 reasoning effort、`model_config.py` 职责拆分、token 估算与 V3 上下文压缩语义均在；生产模型目录/配置 API 正确 | 无新运行时阻塞缺陷 | 保持 **VERIFIED** |
| R4.1 | 产品 schema `/4`、file/archive/Git 材料、归档安全边界、Run manifest freeze、`inputs/` 物化、SSH SHA-256 staging、`workspace.git.*` 能力包均在；材料/工作区/Provider 测试通过 | 无新运行时阻塞缺陷 | 保持 **VERIFIED** |
| R4.2 | 模型目录设置、角色搜索/思考强度、项目材料面板、Run provenance、双语与项目页布局均在；前端合同与 build 通过 | 设置页的通用 readback 缺陷归属 V4.5（见下），不改变 R4.2 材料/模型产品化结论 | 保持 **VERIFIED** |

R3.5 的根因不是架构跑偏，而是旧前端翻译/设置 action 映射未随 V2 路由一起物理清理。它应在
V4.5 中以“生产源码/API 不再保留旧 V2 语义”的机械检查收口，而不是继续作为隐藏债务保留。

## 3. V4.1–V4.7 逐项基线对账

当前结论：**V4.1–V4.7 没有任何一项达到 VERIFIED，全部为 PARTIAL**。后端已有较多真实
producer、合同与 deterministic 测试，但产品页面、readback、全局资源矩阵与领域深度仍有
可复核缺口。

| Task | 当前状态 | 已有真实基线 | 主要缺口（后续收口项） |
| --- | --- | --- | --- |
| V4.1 Assets & Attack Surface | VERIFIED（基线时 PARTIAL） | `ProjectReadModel` 可从 Run 事件归一化累计 `assets/coverage/findings/reports/dossier`；`/projects/{id}/assets`、`/coverage`、`/findings`、`/read-model` API 与 `test_runtime_v3_project_read_model.py` 存在；Project Management 显示读模型计数 | **V4.1-01（已关闭）**：`AssetsPage.tsx` 仍调用 `api.runtimeV3Runs` + 单 Run `api.runtimeV3Run`，从选中 Run 的 ViewModel 自行聚合 endpoint，不消费项目级 `/assets`、`/coverage`、`/read-model`；未展示覆盖状态矩阵（`observed_negative/unknown/blocked/unavailable`）、`unclassified_observation_count`、provenance 筛选及可选图/表格切换 |
| V4.2 Run Analytics | VERIFIED（基线时 PARTIAL） | `/runtime-v3/runs` 提供 run 级计数、token/cache/cost/contract failure；`RunViewModel.harness_metrics` 由 `project_harness_metrics` 生成并经过 H6.1 测试；Analytics 页面已有 KPI、Run 列表与单 Run breakdown | **V4.2-01（已关闭）**：页面未消费 `harness_metrics` 的 context/delegation/memory/recovery/cache 缺测字段；无异常卡；无 provider cache 遥测时 `runtimeV3CachePercent` 回落 `0`，未显示“未采集”；缺少到 AgentTree/具体步骤/证据的下钻 |
| V4.3 Reports & Evidence | VERIFIED（基线时 PARTIAL） | `RuntimeV3RunPanel` 已有 findings、timeline、evidence、artifacts、report markdown 与客户端 Markdown 下载；后端 `/projects/{id}/reports`、`/dossier`、delivery outcomes 与 `test_runtime_v3_project_read_model.py` 存在 | **V4.3-01（已关闭）**：`ReportsPage.tsx` 只展示 Run 汇总与 `RuntimeV3RunsPanel`；未调用 `/projects/{id}/reports` 或 `/dossier`；缺 Project Dossier + Run Report 双视图、项目级导出、显式 ProofChain 来源视图；报告 `source_sha256`/`content_sha256` 未在产品页展示 |
| V4.4 MCP / Skills / Knowledge 目录与项目矩阵 | VERIFIED（基线时 PARTIAL） | `ProjectResourcePolicyDrawer` 提供 capability_packs/environment_profiles/skills/mcp_connectors/knowledge_collections 五类项目启用矩阵；`runtime_v3_resource_inventory.py` 与 resource-policy 测试验证 allowlist/显式 opt-in；Skills/Knowledge 有独立全局页面；MCP 设置支持 connector 探针、schema hash 与工具目录 | **V4.4-01（已关闭）**：`09148cf98`、`e49b8b416`、`a18a96e6b` 已补齐统一资源目录工作区、跨 MCP/Skills/Knowledge health/version/usage/project binding 读模型、项目只读启用矩阵、资源健康/项目策略 Assessment/WorkItem 前提与 Kali 全矩阵浏览器验收；clean gate 见 V4.4 审计 |
| V4.5 System Settings 清理与真实 readback | PARTIAL（有真实缺陷） | Settings 的 model/roles/MCP/data/tools/credentials/connection 七域已接真实 API、`check` 端点与测试；模型、角色、R4.2 材料设置经过浏览器验收 | **V4.5-01**：`runtime_config_view.py:28` 调用 `database_runtime_status()` 未传 live engine，SQLite 配置因此返回 `active.database.connected=false`，与 `/system/status` 的 `database_connected=true` 冲突；`SettingsPage.tsx:119` 的 `runtimeDatabase?.connected ?? ...` 会把 `databaseReady/dataReady` 误判为 false。**V4.5-02**：`runtime_v3_tool_inventory.py:71,118` 同时把可调用 MCP server 与 tool schemas 累加到 `external_mcp_callable`；Kali 实测 `external_mcp_total=117`、`external_mcp_callable=120`，Settings 页面实际显示 `324/321`。**V4.5-03**：`settings-action-codes.ts` 134 条旧映射及 `i18n.tsx` 的 `cockpit.*`(129)、`governance.*`(50)、`settings.preflight.*`(39)、`settings.remediation.*`(89)、`settings.readiness.*`(40) 等旧键无 producer 使用；`locales/generated.ts` 仍含 engagement/V2/worker-pool 文案；`route_platform_status.py:76` 仍返回 `worker_pool_role: "retired"` |
| V4.6 能力域 Wave A（Recon/OSINT、Web/API、Crypto、Host/AD、CTF/Benchmark） | VERIFIED（基线时 PARTIAL） | 19 个领域 Role、47 个 capability pack、104 个 pack-declared capability（108 个 ID）已在注册表；新增 RDAP/ASN/受限 Nmap、OSINT registry、WebSocket/gRPC 传输、Crypto 分析/Z3/Sage、LDAP/SMB/Kerberos/WinRM 与 declarative CTF adapter/evaluator 合同均有真实 handler、preflight、normalizer、fixture 与同一 AgentKernel 路径测试 | **V4.6-01（已关闭）**：`926e9c74a` 至 `9f2a0b09a` 已补持久项目资产/关系投影、ASN/source registry、WebSocket/gRPC 实时传输、Z3/Sage provider、SMB/Kerberos/WinRM/LDAP provider、真实 preflight 与双语工具目录；clean gate `9f2a0b09a`、Kali readback 和中英文浏览器矩阵通过。`adapters.yaml` 仍不伪造生产官方 endpoint；官方平台 live 仍属 R5/T5 |
| V4.7 能力域 Wave B（Whitebox/Vuln/Repair、Reverse/Pwn、Forensics、Cloud/Adversarial、Exploitation/E2E、Misc） | PARTIAL | 40 个 pack 中有真实 handler、结构化解码与 bounded/redacted evidence 路径；`test_runtime_v3_cross_domain_holdout.py`、`real_domain_holdout.py`、`capability_depth_wave3–7.py`、`capability_depth_agent_path.py` 等覆盖 deterministic 路径与证据进入模型的过程；无固定 workflow 分支 | **V4.7-01**：按 28 号矩阵仍缺领域深度：Whitebox/Vuln 缺跨语言 taint/fuzz/build graph；Reverse 缺 JADX/Ghidra decompiler provider；Pwn 缺 heap/exploit reliability；Cloud 缺 live inventory graph/read-only 分类；Adversarial 缺 C2/tunnel/检测遥测 connector；Exploitation/Pentesting/E2E 缺 exploit-session、identity/pivot/attack-chain provider；Repair 缺更深构建回归 holdout；Forensics 缺 live memory acquisition/binary hive 深度。上述缺口需按域补 fixture/holdout 与矩阵状态，不能用“有 shell”替代支持声明 |

### 3.1 当前实现中值得保留的正确基线

- 不存在为每个领域另起一套 Kernel/主循环的实现；所有 capability 走同一 ToolRuntime、Policy、
  EvidenceLedger、Judge/Outcome 与 ViewModel。
- 40 个 pack 均有 descriptor/input schema，测试执行的是 handler 和真实 ToolRuntime 路径，
  不是只断言字符串存在。
- H6.1/H6.2、上下文压缩、预算/取消/恢复、delegation、memory isolation 与 R1 golden/fault
  门禁仍在，R4 前置工作没有把这些机制改写成 workflow DSL。
- `skills/` 是外部能力语料，未被误删；当前 19 个 Role 的 pack 引用全部可从安装注册表解析。

## 4. 建议的后续收口顺序

1. **先修 V4.5-01/02/03**：修复 SQLite readback 的连接语义、纠正 MCP callable 指标并补回归
   测试；删除无 producer 的 V2 action 映射/i18n/`worker_pool_role` 字段并加机械 guard。该步
   小且直接影响 Settings 可信度，应在 V4.1 页面读模型接入前完成。
2. **收口 V4.1/V4.2/V4.3 的产品→后端接线**：让 Assets、Analytics、Reports 直接消费项目
   read model、harness metrics、reports/dossier API，并用有数据的 fixture 做浏览器空/错误/
   未知/正常状态验收；保留后端已有证据链，不在前端重新判定 Finding。
3. **收口 V4.4（已按 V4.4 审计完成）**：补全 MCP 全局目录工作区与跨 MCP/Skills/Knowledge 的
   health/version/usage/project binding 视图及浏览器验收。
4. **按矩阵收口 V4.6，再 V4.7**：逐域补真实 handler/provider 深度、fixture/holdout 与离线
   evaluator 证据；每个域的缺口和成熟度同步写回 capability matrix。所有新增只落
   Role/Skill/Pack/Provider/Adapter，不修改 Kernel、命令解析、Judge 或前端业务分支。
5. 上述全部形成 `VERIFIED` 后再进入 R5 G5.1–G5.5；真实外部模型 live acceptance 单独在 R5
   采集，不能用本轮离线测试替代。

## 5. 环境边界

- 本轮没有执行真实外部模型端到端 live run，也没有声称任何比赛/官方平台已通过。
- 默认模型仍为 `deepseek-flash`，未使用 `pro`；`skills/` 未改动。
- 可选 Docker Knowledge 栈仍未启动验证；默认 SQLite BM25 + SQL graph 已验证。

## 6. V4.0 前置收口补记（取代上文已解决项）

上文保留为 2026-12-20 首次基线审计的历史记录。其后的实际处理结果如下：

- **提前 R4 页面接入已撤回**：`2feea6aef` 在 V4.0 之前提前接入 Assets/Analytics/Reports/MCP
  页面与资源目录；该实现已由 `ea7cd8ef4` 完整回退，不再作为 V4.1–V4.4 的进度或验收证据。
- **V4.5-01/02/03 已解决**：`b6257ab4c` 修复 `/runtime-config` SQLite readback、MCP callable
  双计、旧 settings action/readiness/cockpit/governance/preflight 映射与 `/system/status` 的
  `worker_pool_role` 字段；`a8cf47762` 修复 Kali 实测发现的 `/system/status` `database_mode`
  误报（现复用统一 `database_runtime_status()` 并传入真实 Knowledge engine），新增
  `test_runtime_v3_settings_readback.py` 回归。
- **R3.5 剩余前端旧语义已清零**：`1649674a4` 删除无消费者 `asmDepth.ts`/`reviewLabels.ts`，
  将 `generated.ts` 从 3,232 个 key 收敛到 304 个仍被引用的 key，增加未使用生成 key 与旧 V2
  产品文案机械门；补齐 observation kind/status 与 artifact media type 双语映射；清退旧
  workspace 别名、旧 path 重定向与 `CONSOLE_ENTRY_PATHS` 旧入口；`skills/` 外部语料未动。
- **V4.0 总体设计门已提交**：设计提交 `74e6bb52e` 新增
  `docs/design/v4.0-r4-product-capability-experience-design.md`，覆盖 R4 能力域、页面与操作
  逻辑、项目级 read model/API/producer、真实关系图、缓存/缺测语义、配置归属、i18n、状态矩阵
  与 V4.1–V4.7 退出条件。当前状态为待用户确认，确认前不得开始 V4.1 主体页面实现。
- **干净全量门禁通过**：`74e6bb52e` 上的首次干净门禁与 `a8cf477624764f480a56417d2c7e047b14e59c1d`
  上的最终收口 gate 均通过；最终 `dirty=false`、`passed=true`、`failures=[]`；unit 1120
  passed / 2 skipped、guard 42、Runtime V3 R1 gate 306、golden/fault 19/19、前端 typecheck 与
  build 通过。
- **Kali 与浏览器回读通过**：Kali 已更新到 `a8cf477624`；`/health`、`/system/status`、
  `/runtime-config` 均为 SQLite connected，retrieval=`bm25` + SQL graph，semantic/reranker=false；
  `/model-provider` 为 `deepseek_official / deepseek-flash` + LiteLLM，22 个 V3 角色；
  `/tool-inventory` 外部 MCP `117/117`、missing 0；`/app/` HTTP 200。Playwright/Edge 真实页面
  烟测显示设置页正确显示 SQLite 与 22 个角色、无旧 Worker 文案，报告页为中文空态、无裸
  `Verdict/Claim/Evidence/Artifact`，console error=0；截图见
  `output/playwright/r3.5-pre-v4.0-{agent,settings,reports}.png`。
- **状态不夸大（历史基线）**：该基线记录时 R4.0–R4.2 基础保持 VERIFIED，V4.1–V4.7 仍为
  PARTIAL；截至 2026-12-21，V4.1–V4.6 已按各自审计与 clean full gate 收口为 VERIFIED，
  仅 V4.7 仍为 PARTIAL，领域深度缺口仍按 28 号矩阵执行。真实外部模型 live acceptance
  仍未执行，仍属 R5/T5。

## 7. V4.5 收口补记（2026-12-21，取代上文 V4.5 初始基线状态）

上文 V4.5 行为 2026-12-20 的开工前历史缺口；V4.5 已按
`docs/design/v4.5-system-settings-and-global-policy-design.md` 和
`docs/audit/v4.5-implementation-audit-2026-12-21.md` 完成并收口为 **VERIFIED**：

- 原 V4.5-01/02/03（SQLite readback、MCP 双计、旧 V2 设置空壳）已关闭，并继续由回归与
  机械检查保护；
- 新增真实消费者：通用 Kernel 执行预算账本、动态资源型准入、触发器全局配额、本地通知
  出站与保留、策略审计；
- 修复角色模型配置中的假配置：全局预算继承、reasoning effort/temperature/max output、
  role fallback chain、预算上限与实际模型调用完整贯通；
- Settings 增加“运行与配额”域、模型/角色/Data 合同条、全局预算回填与工具调用预算；
- clean full gate 提交 `6c1656f80b89ef0fd5289bc6711fb6ff69328537` 通过（unit 1209 passed /
  2 skipped、guard 42、R1 316、golden/fault 19/19、前端 build），Kali 生产与隔离浏览器验证
  通过，390px 无横向溢出。
