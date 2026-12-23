# G5.4C 领域结果展示小设计卡（10 组 / 14 域）

状态：**详细设计卡已冻结并完成实现（G5.4C VERIFIED，2026-12-23）**，作为实现与浏览器验收的输入；
最终证据见 `docs/audit/g54c-domain-presentation-closure-audit.md`。
上游框架：`docs/design/g54c-domain-presentation-closure-design.md`；数据合同：
`packages/contracts/netsec_runtime_v3_contracts/capability_results.py`。

## 0. 共享结果阅读契约

所有领域使用同一条数据链：`Capability handler → NormalizedCapabilityResult → typed API →
ProductResultPanel`。UI 不从自由文本解析结论，不增加领域 workflow，不把未知值补成 0，
也不把 `unavailable/blocked/truncated/unclassified` 改写成成功。

- API：`GET /runtime-v3/projects/{project_id}/capability-results`，按 `run_id/result_kind/
  capability_id/asset_type/asset_value` 有界过滤（资产值按规范身份比较），默认最新优先；
  工作区按结果类型、能力或运行重新向服务端取数，结果域筛选只作用于已载入结果。
- 共享组件：`CapabilityResultPanel` 负责头部、对象、覆盖、信号、显式关系、交付状态、
  来源/环境、证据/产物引用和技术原文折叠；`CapabilityResultsWorkspace` 负责过滤、分页、
  详情抽屉和空错状态；列表卡额外显示交付/覆盖摘要与首个信号，资产抽屉按精确资产
  身份单独查询匹配结果。
- typed registry 只按 `result_kind / capability_id` 映射 10 个展示组和字段优先级；
  未知 kind 走通用 renderer，不丢失观察。
- 证据身份只由平台字段提供：`evidence_ids`、`artifact_ids`、`coverage`、`delivery`；
  前端不生成新的 evidence、finding、verdict 或 evaluator 结果。
- 公共状态词固定为：`observed`、`observed_negative`、`unknown`、`blocked`、`unavailable`、
  `truncated`、`unclassified`、`pending`、`accepted`、`rejected`、`unverified`。

## 1. Recon / OSINT（reconnaissance、osint）

- **用户问题**：看到了哪些域名、地址、ASN/CIDR、端口、服务和公开来源？证据来自哪个 Run，
  哪些只是未验证候选或已截断？First/last seen 与来源是否清楚？
- **结果事实**：`dns_records`、`dns_reverse`、`network_expansion`、`tls_certificate`、
  `tcp_probe`、`recon_nmap_xml`、`recon_rdap_record`、`recon_asn_record`、
  `osint_entities`、`osint_source_profile`、`osint_correlation`、`osint_source_registry`。
  资产主要为 `domain/ip/cidr/service/certificate/url/organization/registry_entity/asn`。
- **布局**：顶部显示观察类型、provider、目标、状态、时间、耗时；主体先显示对象卡片
  （类型 + 规范值 + port/product/version/certificate/ASN/vetted/reputation 等优先字段），
  再显示覆盖状态、OSINT 关联信号与显式关系；缺失/截断信号固定在“限制”区。
- **交互**：结果抽屉可展开原始结构化字段；资产抽屉只展示与所选资产匹配的结果；支持
  分组、运行、能力过滤与分页，不触发新侦察。
- **边界**：公开 OSINT 只是来源事实，不能自动提升为项目可信事实；registry 未加载时显示
  `unavailable` 原因，网络扩展显示 sample/truncated，不伪造完整主机清单。
- **验收**：真实 A1 DVWA 结果可读；TLS/RDAP/ASN/Nmap/OSINT 正例与无结果/截断例均有字段
  与限制展示；1440/390、中文/英文无溢出与裸 key。

## 2. Web / API（web_api）

- **用户问题**：哪些 URL/API 端点可访问？HTTP 状态、标题/登录入口、响应截断、GraphQL/
  gRPC/WebSocket 传输状态是什么？是否只是 GET/读取而非提交或修改？
- **结果事实**：`http_response`、`osint_http_response`、`browser`、`web_session`、
  `api_schema`、`api_graphql_schema`、`api_asyncapi`、`api_grpc_proto`、
  `api_openapi_diff`、`api_websocket_transcript`、`api_grpc_health`、`api_grpc_response`。
- **布局**：对象区展示 URL 状态、cookie 名称（只名称不泄漏值）、HTTP 方法/状态与
  operation/channel；覆盖区显示 `http_status`、`body_truncated`、`login_form_present`；
  gRPC/WebSocket 显示 rpc status、frame count、sent/received bytes、close code；
  `delivery` 若存在沿用 Deliver 条款。
- **交互**：可按结果类型和能力过滤；点击 Run/证据跳转沿用现有项目任务/报告入口；
  技术详情可折叠；不提供前端拼接请求或重放按钮。
- **边界**：响应正文只通过 Evidence/Artifact 读取；cookie 值永不进入结果结构；
  `body_truncated/response_truncated/timed_out` 必须显式显示；3xx 在其状态语义下不伪装
  200，验证结论仍由独立 Judge/Verdict 决定。
- **验收**：A1 的 `/` 302 与 `/login.php` 200、A2 的 robots/dvwa 结果能在结果卡片与
  资产抽屉互相追溯；API 契约/传输失败样本明确显示状态和限制。

## 3. Whitebox / Vuln / Repair（whitebox_vuln_repair）

- **用户问题**：源码/依赖/SARIF/补丁修改了哪些实体，定位到哪个文件/行/规则，是否完成
  构建或验证？哪些分析语言或扫描范围未覆盖？
- **结果事实**：`source_index`、`source_graph`、`source_search`、`process_result`、
  `vuln_sarif_report`、`dependency_lock`、`patch_diff`、`workspace_patch`、`repair.*`。
  资产为 `source_repository/source_file/source_symbol/source_module/vulnerability/package/
  advisory/dependency` 等。
- **布局**：对象区先展示 repository/file/module/symbol 与 rule_id/level/locations；
  覆盖区展示 file/symbol/import/call counts、analysis_limitations、parse_error；
  Repair 展示 before/after 摘要与 verification 状态，不渲染未经证明的“成功修复”。
- **交互**：关系区显示 imports/calls/contains/affects；严格转义代码片段并限制高度；
  只读检查与可应用 patch 不混淆，前端没有自动 apply/verify 操作。
- **边界**：跨语言 taint/AST 不完整必须保留分析限制；缺失 parser 显示 blocked/unavailable；
  构建/测试未执行不能显示 verified。
- **验收**：source graph、SARIF、OSV、patch/repair 正反例；移动端长路径/长规则 ID
  可换行；结果和来源 Run/证据可回查。

## 4. Crypto / RE / Pwn（cryptography、reverse_pwn）

- **用户问题**：识别了什么算法/密钥/模数/二进制格式/架构/符号/ROP 片段？结果是计算
  结果、模式匹配还是已验证利用；哪些工具缺失或输出被截断？
- **结果事实**：`crypto_rsa_analysis`、`number_theory_result`、`crypto_hash_analysis`、
  `crypto_classical_analysis`、`crypto_xor_analysis`、`crypto_z3_result`、
  `crypto_sage_factorization`、`pwn_elf_core`、`pwn_pattern`、`rop_gadgets`、
  `mobile_apk`、`archive_listing` 及 binary/forensic technical kinds。
- **布局**：对象区优先展示 algorithm/modulus_bits/bits/factors_found/entropy/
  architecture/elf_class/recognized/file_type；Pwn 展示 gadget/pattern count 与条目摘要；
  signals 展示计算验证与缺口，coverage 展示工具解析完成度。
- **交互**：原始二进制内容不做浏览器解析，只展开结构化字段/摘要和 artifact 引用；
  可按能力和结果 kind 过滤，查看来源 Run。
- **边界**：工具 unavailable（如 SageMath）明确显示，不以 Python 近似冒充；
  未验证 flag/exploit 信号保持 candidate/unverified；输出截断不得隐藏。
- **验收**：RSA/数论/哈希/二进制/ROP 正例与 unavailable/parse_error 样本；中英文和
  390px 下长十六进制/符号名不撑破布局。

## 5. Forensics / Adversarial（forensics、adversarial）

- **用户问题**：从哪个 artifact/时间线/遥测源得到何事实？事件数、对象数、时间范围与
  哈希是什么？缺少哪些采集面，输入是否截断？
- **结果事实**：`forensics_summary`、`forensics_sqlite`、`forensics_disk`、
  `forensics_artifacts`、`forensics_browser`、`adversarial_telemetry`、`malware_analysis`、
  `host_linux_baseline` 的相关结构化输出。
- **布局**：对象区展示 artifact/telemetry_source 类型、hash/size/media_type/event_count；
  覆盖区展示 input_truncated、missing collection、provider count；信号区展示
  notable events 与时间线计数；关系区保留 artifact→host/actor 等显式边。
- **交互**：仅提供结构化摘要与 EvidenceDrawer/artifact 下载入口；时间线为只读投影，
  不生成推断事件；缺失采集面用 warning 语义。
- **边界**：不可观测内存/EOI/detectability 不写为阴性；原始链内容不进日志；
  文件哈希与证据引用保持稳定。
- **验收**：forensics 摘要/磁盘/浏览器、adversarial telemetry 正例与 truncated/
  observed_negative 样本；真实 A1 证据链仍可追溯。

## 6. Host / AD（host_ad）

- **用户问题**：哪些主机、身份、组、ACL、委派和协议表面被观察？只读基线是什么，
  哪些协议不可用或变更未清理？
- **结果事实**：`host_linux_baseline`、`ad_identities`、`ad_ldif_directory`、
  `ad_ldap_query`、`ad_smb_negotiate`、`ad_kerberos_preflight`、
  `ad_winrm_identify`；资产为 host/identity/service/domain 等。
- **布局**：身份对象区优先展示 dn、member_count、group_count、privilege/trust；
  协议区展示 target/protocol/port/reachable/tls/rpc_status；基线区展示配置项计数与
  只读边界；cleanup/readback 若有则显示已验证或未验证。
- **交互**：身份关系图/表复用共享 relation renderer；协议不可用显示原因；
  不能在前端执行 LDAP/Kerberos/SMB/WinRM 操作。
- **边界**：只读与写操作明确分组；WinRM/Kerberos 不可用不伪造 identity；
  未清理 mutation 不可显示成功，缺失 AD 域信息保留 unknown。
- **验收**：AD identity/LDIF/LDAP/SMB/Kerberos/WinRM 成功与失败样本；390px 关系表可滚动、
  页面本身不横向溢出。

## 7. Cloud / IAM / Exposure（cloud）

- **用户问题**：哪个 provider/account/region 有什么资源、IAM 关系、网络策略与公网
  暴露？是真实只读导出还是 IaC 静态分析？哪些账户或资源未覆盖？
- **结果事实**：`cloud_inventory`、`cloud_cli`、`cloud_iam_relationships`、
  `cloud_exposure_graph`、`iam_policy`、`k8s_manifests`、`cloud_terraform`。
- **布局**：对象区用 cloud_scope→cloud_resource/cloud_identity/cloud_policy/
  network_exposure 分组；显示 provider/account/region/resource_type/identifier/
  public/public_ip/ports；覆盖与信号区展示 resource_count、truncated、public_exposure_count。
- **交互**：图/表读取显式 contains/exposes_publicly/allows_ingress/attached_to 关系；
  仅显示导出 provenance；不提供“执行云查询/提交策略”按钮。
- **边界**：未授权账户不显示结果；`cloud_cli` 的只读导出与 live inventory 区分；
  公网判定只依据结构化 `public=true`，未知暴露保持 unknown。
- **验收**：云清单/IAM 关系/网络暴露/IaC/K8s 正例与 unavailable/truncated 样本；
  长 ARN/资源名换行且来源 Run/证据可回查。

## 8. Supply Chain / SBOM / Build（supply_chain）

- **用户问题**：依赖包、SBOM、OSV 公告和构建材质/产物之间的关系是什么？哪些
  advisories 受影响、哪些边未解析，构建是否能验证 provenance？
- **结果事实**：`supply_chain_sbom`、`supply_chain_entities`、`supply_chain_relations`、
  `supply_chain_build_provenance`、`supply_chain_osv_records`、`dependency_lock`。
- **布局**：对象区分组显示 package/advisory/artifact/build_material；字段优先
  ecosystem/name/version/licenses/spdx_id/builder_id/build_type/slsa_version；
  覆盖区显示 unresolved/unsupported 边数；关系区显示 dependsOn/affects/produces。
- **交互**：SBOM 图/表等价；过长依赖名与哈希换行；只查看 provenance，不执行构建。
- **边界**：SBOM 格式解析完整度与截断显式；无公告匹配不表示无漏洞；
  未解析关系不能隐藏；外部平台 live 样本未提供时标记 unavailable。
- **验收**：SBOM entities/relations/build provenance/OSV 正例与 malformed/truncated；
  中英文 390px 无页面溢出。

## 9. Exploitation / E2E / Sustained（integrated_pentest_e2e、misc）

- **用户问题**：端到端任务的当前状态、状态变化、关键证据、未验证候选、清理/读回和
  持续 Operation 预算是否清楚？是否还残留不确定或未清理动作？
- **结果事实**：共享 Run/Operation 投影、capability result 的关注点/覆盖/signal，
  以及显式 relations；不新增专用 workflow 结果结构。
- **布局**：结果面板保留对象/关系/信号摘要；外层 Run/Operation 面板展示状态、
  当前 Run、预算、wait/next wakeup、恢复次数、cleanup 与历史；联合视图提供 Run 链接。
- **交互**：只读状态与结果查看；控制仅走既有 Runtime V3 RunControls/Operation 控制 API；
  不在结果卡上重复提供暂停/取消按钮。
- **边界**：未验证 pivot/候选不能标为成功；cleanup_unverified 阻断成功终态；
  跨 Run 连续性来自 OperationCoordinator，不由前端拼接。
- **验收**：真实 A2/A4 与清理实验 Run 可在 Run 详情结果页解释状态、证据、操作历史与清理；
  无残留 lease 时面板明确显示。

## 10. Competition / Benchmark / Evaluator（competition_benchmark）

- **用户问题**：这是 flag 候选、答案、提交还是官方 Evaluator 反馈？是否 accepted/
  pending/rejected/unverified，分数和 submission id 是什么？前端是否伪造了提交？
- **结果事实**：`flag_candidates`、`evaluator`、`evaluator_submission` 及
  `CapabilityDelivery(kind,status,answer_present,answer_sha256,submission_id,score)`。
- **布局**：交付状态卡优先显示 kind/status、官方状态、submission id、score；
  `flag_candidates` 默认 `unverified`，只展示 value_sha256/value_length/pattern hash；
  不把候选徽章写成“已解答”。
- **交互**：只读查看与跳转官方来源 Run/报告；没有假提交按钮、键盘 Enter 自动提交或
  前端评分；原始 answer 仅在交付对象确有值时以有界预格式展示。
- **边界**：只有官方 Evaluator 可给 accepted；缺配置显示 unavailable 原因；
  Base64/hex 等证明材料保留原语言；评分/反馈不重算。
- **验收**：flag_candidates、evaluator accepted/pending/rejected/unreachable 的 fixture
  与 API 回读；英文/中文界面不泄漏 raw i18n key；移动端交付卡不溢出。

## 11. 共享验收矩阵

- 结果 API 与 UI 的域映射必须覆盖 G5.1B 的 14 个 `domain_id`；任何未知 `result_kind`
  仍落在通用 renderer，且保留 `unclassified` 标签。
- 每个组必须具备：正例结果、observed_negative/unknown/blocked/unavailable 之一、
  `truncated` 或缺失证据样本、来源 Run 与 artifact/evidence 引用。
- 浏览器验收：1440×1000 与 390×844、zh-CN/en-US、结果列表与详情抽屉、资产详情
  抽屉、Run 详情结果 tab；0 横向溢出、0 裸 i18n key、0 console/page error、
  0 失败请求。
- 真实 Flash 样本：DVWA A1 结果必须能在项目资产与 Run 详情中展示真实 302/200、
  provider、耗时、证据/产物引用与限制；不得用 fixture 结果覆盖。
