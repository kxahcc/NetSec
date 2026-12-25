# 能力结果与测试矩阵（R0 冻结基线）

状态：R0 设计基线已冻结（2026-12-18）；G5.5A 已于 2026-12-24 按
[`28-unified-capability-matrix.md`](../runtime-v3-contracts/28-unified-capability-matrix.md)、
G5.1B holdout、G5.4C 结果展示与当前注册表复核。本文件保留 R0 结果期望和测试分层；当前
14 域状态、边界 owner 与无未归属判定以
`tests/fixtures/runtime-v3/g55a-capability-closure.json` 和 G5.5A 审计为准。表中“剩余边界”
是已归属的扩展方向，不是未归属 TODO。

2026-12-24 的扩展本地 Live Campaign 已为 35 个必需能力提供真实 Flash `objective_verified`
证据，并在 9 个场景中实际观测 40 个能力；其中 Web+browser、API 契约、ELF/PE/Mach-O/APK、
ELF core、Host/AD 文件面、Supply chain、扩展 Forensics、Recon 和本地 OSINT 均获得 live
结果链证据。覆盖与仍未 live 的边界见
`docs/audit/r5-expanded-domain-live-validation-audit.md`；该证据不替代 G5.4B 外部 live。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)

## 1. 矩阵用途

这张矩阵用来同时回答四个问题：

1. 某个域是真正有 provider/handler，还是只靠 shell/通用工具；
2. 它能产生哪些结构化结果，进入哪个 Evidence/Projection 和页面；
3. 它已有哪一层测试，缺哪一层；
4. 下一步应补能力深度、结果 schema、页面映射还是 holdout/live 证据。

任何功能/页面/能力进入实现前，必须在矩阵中找到对应行、结果生产者和验收测试；
新增领域、工具或 Benchmark 不允许绕过矩阵。

## 2. 测试与成熟度分层

### 2.1 测试层

| 层 | 含义 | 最低要求 |
| --- | --- | --- |
| T0 Contract | schema、manifest、preset/role/skill/tool descriptor、capability 参数与结果 schema | 单测与负例；不通过不得进入运行 |
| T1 Provider | 真实 handler/provider 在 fixture/local/env 上可执行，错误/超时/不可用可观察 | provider 单测或集成 fixture |
| T2 Result/Projection | 工具原始结果被规范化为结构化 observation/evidence/result，并被项目读模型或页面投影 | 规范化 fixture、去重、脱敏、来源测试 |
| T3 Golden Trace | 固定场景下 agent loop、context/memory/cache、delegation、Judge/Evaluator、恢复/清理可重放 | 确定性 golden trace、故障注入、离线回放 |
| T4 Product Browser/API | 真实 API + 浏览器页面、状态矩阵、桌面与 390x844 可操作 | 浏览器实测/契约测试，不得只验路由加载 |
| T5 Live | 真实模型、真实目标或真实官方 evaluator 的最终验收 | 仅在 T0-T4 和既有 release/holdout 门禁通过后执行 |

### 2.2 能力状态口径

- **架构支持**：存在真实 capability/provider/schema，但可能缺结果投影/产品路径；
- **产品集成**：结果进入项目投影/API/页面，具有状态与 provenance；
- **验收成熟**：golden trace/holdout/故障注入通过；
- **live 验证**：真实模型和目标/官方 evaluator 端到端通过。

四者不得互相替代；页面不能因为“有 provider”就宣称能力成熟。

## 3. 跨领域结果与测试矩阵

### 3.1 网络、主机、云与攻击面

| 能力域 | 当前已有依据（G5.5A 复核） | 必须产出的结构化结果 | 主要页面 | 测试证据 / 剩余边界归属 |
| --- | --- | --- | --- | --- |
| Recon / OSINT | 28 号矩阵：Recon partial、OSINT partial；有 DNS/reverse-DNS/TLS/TCP/HTTP、CIDR/wildcard scope、Nmap XML 归一化、OSINT source provenance | 规范化资产身份（domain/IP/CIDR/ASN/host）、服务/端口、证书/TLS、技术栈、来源/置信度、覆盖状态、资产关系和 first/last seen | 项目管理概览、资产与攻击面、项目任务/报告 | T1 provider fixture；T2 资产规范化和去重；T3 动态 Recon/OSINT 委派与项目累积；T4 coverage 状态；T5 live 资产发现 |
| Web / HTTP / Browser | 28 号矩阵：Web implemented；按 subject namespace 隔离的 HTTP cookie jar 与浏览器会话、通用表单登录、source/file | endpoint/URL、方法/参数/表单、身份隔离会话、认证/session 引用（脱敏）、响应摘要、客户端行为、artifact/evidence refs、候选漏洞 | 资产与攻击面、项目任务、报告与证据 | T1 浏览器/HTTP 真实 fixture 和多身份隔离测试；T2 endpoint/session 规范化；T3 多 Role 调度和证据链；T4 资产页面投影；T5 live authorized target |
| API | 28 号矩阵：API 作为 Web 子域，OpenAPI/Swagger/GraphQL/AsyncAPI/gRPC 检查 | endpoint/operation/schema、auth/role/object/state 观察、契约差异、请求/响应 artifact | 资产、项目任务、报告 | T1 OpenAPI/GraphQL/gRPC fixture；T2 API 契约结果；T3 动态 Web/API 委派；T4 API 资产/报告投影 |
| Host / AD | 28 号矩阵：Host/AD implemented for bounded fixtures；SSH/LDAP/LDIF/身份/委派/SPN/pre-auth 分析 | host/identity/resource、服务/配置、权限/信任关系、发现候选、baseline/readback/cleanup（如有副作用） | 项目资产、项目任务、报告 | T1 真实 SSH/LDAP fixture；T2 trust edge 规范化；T3 多角色/跨运行项目记忆；T4 资产关系和清理状态 |
| Cloud / K8s / IaC | 28 号矩阵：Cloud partial；resource scope、IAM policy、K8s/Terraform/Dockerfile/Compose metadata | cloud resource/account/cluster、IAM/角色/权限边、配置/策略事实、misconfiguration 候选、resource scope/provenance | 项目资产、项目任务、报告 | T1 fixture provider 和 resource scope 拒绝测试；T2 resource graph/结果；T3 权限路径/证据；T4 项目资产/报告 |
| Adversarial / Detection | 28 号矩阵：Adversarial partial；network-scoped command provider、通用 JSONL 与 Suricata EVE / Zeek 导出日志 | 行动/检测事件、检测 connector、网络端点、时间线、目标状态、遥测/告警摘要、cleanup/恢复证据 | 项目任务、运行分析、报告 | T1 检测/遥测 fixture；T2 事件/告警/端点投影；T3 审批/并发/清理；T4 项目报告；active C2/tunnel 仍为边界 |

### 3.2 密码、逆向、二进制、取证与杂项

| 能力域 | 当前已有依据（G5.5A 复核） | 必须产出的结构化结果 | 主要页面 | 测试证据 / 剩余边界归属 |
| --- | --- | --- | --- | --- |
| Cryptography | 28 号矩阵：implemented；变换、数论、RSA 结构分析、Python/OpenSSL/CLI | input/output artifact、变换链、算法/参数/密钥分析、脚本与可复现结果、verifier/evaluator 结果 | 项目任务、报告、artifact | T1 crypto primitives/CLI fixture；T2 结果结构化；T3 题目→角色调度；T4 报告/证据；Z3/Sage 深度为后续项 |
| Reverse Engineering | 28 号矩阵：partial；ELF/PE/Mach-O/APK、符号/反汇编、r2 pdc 有界函数反编译、r2/gdb | 二进制身份、file/arch/strings/sections/symbols、函数/调用、有界伪代码引用、动态行为、artifact | 项目任务、报告 | T1 二进制 fixture；T2 结构结果 schema；T3 r2 pdc decompile provider/角色 holdout；T4 artifact read/report；高保真 JADX/Ghidra 仍为边界 |
| Binary / Pwn | 28 号矩阵：partial；mitigation、deBruijn、ROP、ELF core/register、persistent process、重复执行成功率测量 | binary/mitigation、崩溃/寄存器/控制流、ROP/chain/脚本、远程进程交互、有界 reliability 结果与 flag/答案验证 | 项目任务、报告、artifact | T1 binary/process fixture；T2 exploit proof/reliability 结构化结果；T3 多角色 Crypto/RE/Pwn 调度；T4 artifact/report；自动 heap exploitation 为边界 |
| Forensics | 28 号矩阵：implemented for bounded fixtures；file/archive/pcap/SQLite/browser/MBR/GPT/Volatility/registry | timeline、IOC、复原文件、artifact hash/来源、结构化取证事实、flag/answer 候选 | 项目任务、资产（可扩展）、报告 | T1 bounded fixtures；T2 timeline/IOC 结果；T3 角色调度和记忆隔离；T4 报告；live acquisition 为缺口 |
| Misc / Generic CTF | 28 号矩阵：implemented via generic tools；shell/Python/QuickJS/archive/flag/artifacts | 可复现脚本、编码/变换链、答案/flag 候选、artifact、官方验证结果 | 项目任务、报告 | T1 通用工具/QuickJS；T2 结果 schema 可扩展到 misc；T3 读取题目/调度/提交；T4 结果页 |

### 3.3 白盒、漏洞与修复

| 能力域 | 当前已有依据（G5.5A 复核） | 必须产出的结构化结果 | 主要页面 | 测试证据 / 剩余边界归属 |
| --- | --- | --- | --- | --- |
| Whitebox / Source | 28 号矩阵：source index/search、Python/JS/TS source graph、dependency lockfile/SBOM、patch diff、SARIF/OSV | file/symbol/line、调用/数据流、dependency/config 事实、候选 finding、source artifact/evidence | 项目任务、报告、资产（可选） | T1 repo fixture；T2 source ref/结果 schema；T3 静态→动态验证；T4 report；跨语言 taint/holdout 仍是缺口 |
| Vulnerability Discovery | 28 号矩阵：partial；source search、patch diff、SARIF 2.1.0 / Semgrep JSON / OSV normalization、shell/HTTP | hypothesis/candidate、repro action、evidence artifact、baseline/after/cleanup、impact/severity rationale、Judge verdict | 项目任务、报告、资产 | T1 scanner/fixture；T2 Semgrep JSON→资产与 candidate→finding 规则；T3 多步探索/证据；T4 report；不把 scanner 输出直接判 finding，active taint/fuzz 仍为边界 |
| Exploitation / Pentesting / E2E | 28 号矩阵：partial；HTTP/browser/shell/evidence/evaluator；持久会话与多身份隔离 | 可重复 PoC、载荷/利用链、前后状态、影响范围、清理/readback、project asset/finding 关联、身份隔离 session | 项目任务、报告、项目资产 | T1 exploit fixture；T2 PoC/proof schema；T3 多身份会话/跨角色调度、并发 mutation；T4 项目报告/资产；跨主机 pivot/attack graph 仍为边界 |
| Repair | 28 号矩阵：partial；workspace write/replace、validated diff、project manifest/test graph、JUnit | patch/diff artifact、受影响文件/测试、before/after 测试结果、回归/失败原因、cleanup/recovery | 项目任务、报告、artifact | T1 repo/patch fixture；T2 patch/test 结果；T3 修复→回归 golden trace；T4 report |

### 3.4 专业竞赛、Evaluator 与 Agent 组织

| 能力域 | 当前已有依据（G5.5A 复核） | 必须产出的结构化结果 | 主要页面/入口 | 测试证据 / 剩余边界归属 |
| --- | --- | --- | --- | --- |
| Competition / Headless | H5.1 已实现 CompetitionHarness/ChallengeSession/Adapter-Evaluator、多 Role AgentInstance 调度、官方反馈闭环、可恢复 paused session 与 typed result bundle；产品页面投影仍由 R2/R4 承接 | problem/attachments 读取、根/子 AgentInstance 树、提交 attempt、官方 evaluator status/score/feedback、answer/flag/solution、result bundle | headless CLI/API、专业任务、项目任务、报告 | H-M5 离线 golden/隔离/恢复/时限已通过；剩余 T4 产品投影与成功 live acceptance 后的 T5 官方平台验证 |
| Benchmark / CTF Adapter | 现有 declarative adapter/evaluator contract；项目仍有 legacy benchmark_mode/proof_channels 输入 | adapter/submission contract、official submission id/attempt/redacted payload hash、evaluator 反馈、official final verdict | 专业模式、项目任务、报告 | T1 adapter contract；T2 result/projection；T3 多角色 Benchmark/CTF golden trace；T4 专业任务页；T5 官方平台 live |
| Live-environment Sustained Operation | H2.3 已实现 Sustained Operation/Durable Run 协调器，H5.2 已接入冻结 live policy、RoE/risk 映射、审批/raw/mutation 控制、baseline/cleanup 与恢复；产品跨 Run 连续性聚合页面由 R2/R4 承接 | Sustained Operation/WorkSession 状态、TargetContext=live、范围/RoE/预算/时间窗、Run 链与调度、checkpoint/cursor、waiting/resume、连续资产/发现覆盖、审批/清理/health | 项目管理、项目任务、资产、运行分析、报告 | H-M5 离线审批/清理/续跑 golden、重启恢复与边界已通过；剩余 T4 产品投影与离线门禁后的 T5 live acceptance |
| Agent orchestration / Preset × Role | 现有 Runtime V3 role catalog、delegation prototype、capability pack search/activate、context builder、memory ports | AgentInstance/root-child tree、Preset/TargetContext/ContinuityMode/Role/EffectiveProfile hash、delegation request/result、thinking effort/额度、tool/skill activation、context/cache/memory metrics | Agent 对话、专业模式、项目任务、运行分析 | H-M1/M2/M3/M4：配置注册表、常驻基础工具、渐进披露、上下文/缓存、分层记忆、隔离/并发/恢复；先离线 golden/fault gate |

### 3.5 Harness 可观测性与成熟度门

| 能力域 | 当前已有依据 | 必须产出的结构化结果 | 主要页面 | 测试证据 / 剩余边界归属 |
| --- | --- | --- | --- | --- |
| Harness Metrics | H6.1 已实现 Run-event 纯投影、context sample、provider cache 真实性、delegation/memory/recovery 统计与 typed gates；H6.2 已完成 R1 golden/fault 清单与离线 clean-commit 门禁 | `HarnessMetricsReport`：model usage/cache、context、active tools、delegation quality、memory isolation、recovery、gates/status | Run 详情/运行分析/报告的数据源；产品可见扩展由 R2/R4 承接 | H6.1 真实 Kernel/缺测/失败回归与 H6.2 R1 gate `300 passed`、T3 unit `4048` + guard `187` + replay `87` + frontend 通过；无未决失败 |

## 4. R0 能力结果对象的最低公共契约

### 4.1 所有结果共同字段

无论哪个域，供产品投影使用的结构化结果至少应能追溯到：

```text
project_id / session_id / run_id / agent_instance_id
capability_id / provider_id / capability_version
target_ref（规范化资产/端点/资源）
action_id / observation_id / observation_status / trust_level
structured_result（按能力 schema）
artifact_refs / evidence_refs
observed_at / duration / environment_id
effect_class / mutation / baseline / cleanup / readback（如适用）
redaction / secret_policy
```

缺少最小公共字段的结果只能是原始工具输出，不能进入项目级资产图、finding 或成熟报告。

### 4.2 能力 schema 的具体归属

- capability manifest 声明 `result_schema`（或等价版本化 schema）与 `output_kinds`；
- Pack 版本和 schema 版本可独立演进，但 Run 要冻结实际使用版本；
- Frontend 只消费稳定 product read model，不解析 provider 原始输出；
- 每个新结果字段必须有 producer、projection、page mapping 和 fixture，否则不展示；
- 脱敏/截断/artifact 指针遵循统一规则，flag/secret/凭据不进入列表明文。

## 5. R0 之后的能力扩展顺序

按照“基础平台 -> 代表域 -> 结果/页面 -> 其余域”的顺序推进：

1. **H 系列**：AgentInstance/Preset/Role、基础工具、渐进披露、上下文/记忆、多 Agent 和竞赛编排；
2. **代表性垂直切片**：Recon/OSINT + Web/API（项目累积资产/发现/证据）、Crypto/CTF/Benchmark headless 提交、Host/AD bounded fixture；
3. **结果生产补齐**：资产规范化/覆盖、项目 finding/dossier、evaluator submission trace、运行效率 anomaly；
4. **深度扩展**：RE/Pwn/Whitebox/Repair/Cloud/Adversarial/Forensics/OSINT 的 provider、结果 schema、holdout 和 UI 映射逐项升级；
5. **成熟基线**：每个域按 T0-T5 矩阵报告，不以“路由存在”或“工具存在”冒充能力完成。

## 6. R1+ 模块级详细设计的待落实项（不重开 R0）

下列内容属于模块级 schema/字段设计，不改变已冻结的 R0 边界：

- 首批代表性垂直切片按路线图落实：Recon/OSINT + Web/API（项目累积资产/发现/证据）、
  Crypto/CTF/Benchmark headless 提交、Host/AD bounded fixture；
- 资产/覆盖/项目记忆的具体规范化字段由 BP-M2/BP-M8 与 H-M4 补齐，但权威边界不变：
  domain pack 声明并归一化自身结果，平台负责 canonical identity、证据绑定与项目投影；
- Competition/benchmark 结果 bundle 的高层字段已由产品蓝图确定为 answer/flag/solution、
  官方 verdict、Run/report/artifact 引用、trace summary 和 truthful terminal reason，
  精确 schema 在 H-M5 模块设计冻结；
- 各域“允许展示的原始证据”与“必须脱敏/只显示摘要”的边界在对应结果 schema 中逐项声明，
  但必须服从平台统一 secret/redaction 规则。
