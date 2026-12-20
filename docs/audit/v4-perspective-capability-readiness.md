# V4 视角能力就绪审计（Perspective Capability Readiness Audit）

状态：基线审计完成，作为 V4.1 前置门和 V4.6/V4.7 能力补齐基线。

代码基线：`78d7683ce`（`docs(runtime-v3): freeze single-user concurrency and phase gates`）。本审计没有执行真实外部模型、真实云账户、真实外部平台或官方 Evaluator 的 T5 live 测试；所有结论来自当前代码、配置、fixture/unit/guard 和现有本地 API 证据。

Authority:
[`v4.0-r4-product-capability-experience-design.md`](../design/v4.0-r4-product-capability-experience-design.md)、
[`v4.1-assessment-plan-and-surface-foundation-design.md`](../design/v4.1-assessment-plan-and-surface-foundation-design.md)、
[`28-unified-capability-matrix.md`](../runtime-v3-contracts/28-unified-capability-matrix.md)、
[`repository-architecture.md`](../design/repository-architecture.md)。

## 1. 审计结论摘要

当前注册表包含 **40 个 capability packs、87 个唯一 capability**；19 个领域 Role 均可从 `configs/runtime-v3/domain-agents.yaml` 解析。能力有真实 handler、descriptor 和 fixture 的范围已经明显超过早期版本，但“存在 handler”不能直接等同于“该视角可以进入高工艺产品页面”。

| Perspective | 当前真实能力状态 | V4.1 展示门 | 核心判断 |
| --- | --- | --- | --- |
| **attack_surface** | Recon/Web/API/OSINT 有真实 handler + 结构化 assets/coverage；关系不足 | **available（基础表/矩阵/发现）；关系图受 V4.1-03 门控** | 可以作为 V4.1 首个垂直切片；必须补 relation projection、perspective registry 和 coverage blueprint 接线 |
| **cloud** | 本地 IAM/K8s/Terraform 解析可用；`cloud.cli.run` 只是高风险原始进程入口 | **blocked / 不在 V4.1 开启主视角** | 缺 live provider、只读 command 分类、云资产/身份/暴露关系与 holdout |
| **supply_chain** | 本地 lock/SBOM/OSV/Git/source 解析可用；缺结构化供应链资产/关系 | **blocked / 不在 V4.1 开启主视角** | 当前不能画出有证据的仓库→依赖→包→产物→公告图 |
| **host_ad** | Linux baseline、AD LDIF/身份分析可产 identity assets/signals；无 live 协议/信任边 | **blocked for full perspective** | 可保留结构化结果/任务面板，但不能冒充完整 Host/AD 视角 |
| **source_code** | Git、source index/search/graph、patch diff、JUnit 等 handler 存在 | **blocked for project perspective** | handler 结果尚未进入项目读模型/关系投影，不能先做高级源码视角 |

V4.1 只能对 `attack_surface` 开放主视图；其他视角在项目总览显示 blocked、缺失 capability/provider 和后续前提，不显示空壳 tab。

## 2. 能力注册表的硬事实

- `build_domain_pack_registry` 安装 **40 packs / 87 unique capability IDs**；其中包含基础执行、Recon、Web/API、OSINT、Crypto、RE、Pwn、Forensics、Host/AD、Cloud、Supply Chain、Repair、Vulnerability Discovery、Adversarial 等 pack。
- 87 个 `CapabilityDescriptor` 中，**0 个设置 `output_kinds`**，只有 19 个带 metadata；因此当前无法由 descriptor 证明每个 capability 会产出哪些 entity/relation/coverage/result kind。
- `CapabilityDescriptor` 已有 `scope_type`、`effect_class`、`risk`、`provider_chain`，但多数领域 pack 的 metadata 为空；Coverage Blueprint / capability output 契约需要在 V4.1 增补，不能在 UI 硬编码补洞。
- `ProjectReadModel` 当前包含 `assets`、`coverage`、`findings`、`reports`、`delivery_outcomes`、`runs`、`dossier`；**没有 `relations`、`signals`、`perspectives`、`assessment_focus`、`plans` 或 `work_items`**。
- `NormalizedCapabilityResult` 有 `assets / coverage / signals / delivery`，但项目读模型目前只投影 assets/coverage、确认 findings 和报告，signals 未进入项目总览；关系类型合同尚不存在。
- 现有 Runtime 已有 Run/Operation lease、幂等事件、审批、checkpoint/recovery 和同目标 mutation 串行化基础；产品层尚无全局/项目级 active-run 准入、容量阻塞 API 或持久排队机制。

### 2.1 直接测试引用的缺口（机械扫描，不是最终覆盖率）

用 capability IDs 对 `tests/` 文本做直接引用扫描，发现以下 8 个 ID 没有出现在测试文件中，需要补 direct contract/handler test 或确认间接覆盖：

```text
adversarial.telemetry.timeline
pwn.rop.gadgets
pwn.process.run
recon.dns.reverse
recon.tcp.probe
recon.http.probe
discovery.source.search
discovery.patch.diff
```

此项只说明“当前测试文本未直接引用 ID”，不否定间接测试；在 V4.6/V4.7 能力矩阵升级前必须逐项补 T1/T2 的可复核证据。

## 3. Perspective 逐项审计

### 3.1 attack_surface

#### 当前真实基线

- Packs/capabilities：
  - `recon`：`recon.dns.resolve`、`recon.tls.inspect`、`recon.dns.reverse`、`recon.network.expand`、`recon.tcp.probe`、`recon.http.probe`；
  - `recon-results`：`recon.nmap.xml.inspect`；
  - `web-api`：`web.http.request`、`api.http.request`、`web.session.login`、`web.browser.inspect`、`web.browser.evaluate`、`web.browser.interact`；
  - `api-schema` / `api-graphql` / `api-contract`：OpenAPI/GraphQL/AsyncAPI/gRPC schema 与 diff；
  - `osint` / `osint-corroboration`：HTTP/实体抽取、来源画像、交叉关联。
- Normalizers：
  - Recon：DNS/reverse DNS/network expansion/TLS/TCP/Nmap → domain/IP/CIDR/service/certificate 等 `CapabilityAsset`、coverage 与 signals；
  - Web/API：URL/domain/api_endpoint/api_channel assets，http/browser/session/api schema/contract coverage；
  - OSINT：URL/domain/email/CVE/hash assets、source/correlation coverage/signals。
- 现实证据：`test_runtime_v3_capability_results.py`（5 tests）、`test_web_intel_service.py`（2）、`test_runtime_v3_project_read_model.py`（5）、`test_runtime_v3_extended_security_packs.py`（11）、`test_runtime_v3_capability_depth_wave7.py`（16）等覆盖了真实 handler、normalizer、redaction、fixture、项目重建和多 Run 聚合。

#### 已可用

- `attack_surface` 的资产表、覆盖矩阵、确认发现、来源/provenance 和基础 evidence 下钻都可以直接消费现有 `ProjectReadModel` / `/assets` / `/coverage` / `/findings`；
- `Project/WorkSession/Run/ProjectReadModel` API 已存在；当前 `AssetsPage` 仍从 Run summary/ViewModel 聚合 endpoint，V4.1 必须改为消费项目级 read model/overview；
- 目前没有 `ProjectRelationRecord` 或 relation normalizer/API，因此关系图不能从现有代码直接得到；V4.1 必须先实现显式关系投影（DNS/IP、certificate/SAN、URL/host、TLS/service 等明确字段）。

#### 关键缺口与门控

1. **V4.1-03 关系投影**：没有 canonical relation contract、normalizer、去重、provenance、分页/截断、`/relations` API；在完成前不能开启关系图。
2. **Perspective/Coverage Registry**：没有 `attack_surface.v1` coverage blueprint、`PerspectiveSummary` 或 `assessment_focus`；V4.1 必须新增 typed registry，并把 blueprint refs 传给 Context/Harness；
3. **API/读模型接线**：`AssetsPage` 当前不是项目级 overview/read model 的消费者；V4.1 必须改为使用 `/overview`、`/assets`、`/coverage`、`/findings`、`/relations`；
4. **直接测试缺口**：`recon.dns.reverse`、`recon.tcp.probe`、`recon.http.probe` 在现有测试文件中没有直接 ID 引用；V4.1 需补 handler/fixture test；
5. **signals**：OSINT/Recon 产生 signals，但项目总览/资产页当前不能显示信号候选；V4.1 不将 signal 提升为 Finding，可在任务/结果面板显示或留到后续 run analytics。

### 3.2 cloud

#### 当前真实基线

- Packs/capabilities：`cloud`（`cloud.cli.run`、`cloud.iam.policy.analyze`、`cloud.k8s.manifest.inspect`）、`cloud-iac`（`cloud.terraform.inspect`）、`container-config`（`container.dockerfile.inspect`、`container.compose.inspect`）；
- `cloud.cli.run`：`scope_type=resource`、`effect=external_side_effect`、`risk=high`，provider chain 是 native/container process；当前是原始 cloud CLI 入口，没有只读命令分类或 provider-specific read-only adapter；
- IAM/K8s/Terraform 是本地 Python 解析器，内部输出 `iam_policy`、`k8s_manifests`、`cloud_terraform` 结构化 payload；
- Normalizer：`iam_policy`、`k8s_manifests`、`cloud_terraform` 进入 `_normalize_host_cloud`，可以产生 k8s/cloud assets、coverage、signals；**`cloud_cli` 不在 `_HOST_CLOUD_KINDS`/`_TECHNICAL_PREFIXES` 的显式处理集合中**，不能当作结构化 inventory；
- 测试：`test_runtime_v3_extended_security_packs.py` 验证 resource scope fail-closed、IAM/K8s 结构化输出、cloud scope 拒绝前不执行 provider；尚无 real cloud provider/live inventory/identity/暴露关系 holdout。

#### 判断与缺口

- V4.1 不应开启 cloud 主视角；可以在结构化本地分析（IAM/K8s/Terraform）结果中显示任务级 `ResultPanel`，但不能展示“完整云资产/IAM/暴露图”；
- 需要补：云 provider adapters（AWS/Azure/GCP 等）、read-only command 分类与审批/凭据边界、账号/订阅/区域/资源/网络/IAM principal/role/binding/暴露关系 normalizer、云资产图、真实 fixture/holdout；
- 云资源仍优先用 resource scope，不能用 URL scope 代替；没有资源范围时 fail-closed。

### 3.3 supply_chain

#### 当前真实基线

- Packs/capabilities：
  - `supply-chain`：`supply_chain.lock.inspect`、`supply_chain.sbom.inspect`；
  - `vuln-reports`：`supply_chain.osv.inspect`、`vuln.sarif.inspect`；
  - `exec-whitebox`：`workspace.git.*`（status/log/show/diff/clone/pull）及 shell/Python/source；
  - `whitebox-sourcegraph` / `vulnerability-discovery`：`discovery.source.index`、`source.search`、`source.graph`、`patch.diff`；
- 当前 lock/SBOM/OSV/SARIF 是本地解析器/文件 fixture，没有 package registry、SCA/SBOM 工具 provider、构建 provenance 或 live repository provider；
- Normalizer 现状：`dependency_lock_inventory` 走 `_normalize_technical` 的 `dependency_lock` 分支（surface=repair），`supply_chain_sbom`/`supply_chain_osv_records` 走 `supply_chain_` 技术前缀（surface=technical）；没有 repository/component/dependency/artifact/advisory entities、关系或关系去重；
- 测试：`test_runtime_v3_capability_depth_audit_closure.py` 覆盖 dependency lock/SBOM caps；`test_runtime_v3_capability_depth_wave7.py` 覆盖 OSV/SARIF 投影与截断；`test_workspace_git_capabilities.py` 覆盖 Git 工作区边界；没有端到端供应链资产/关系图 holdout。

#### 判断与缺口

- V4.1 不开启 supply_chain 主视角；不能从当前 normalizer 推断/绘制依赖或构建关系；
- V4.7（Supply Chain 能力 Wave）需新增/完善：repository/commit/ref、manifest/lockfile、package/version、license、SBOM component、build artifact、advisory 等 entity schema；`depends_on`/`resolved_to`/`built_from`/`affected` 等 relation；真实 provider/CLI/MCP 与 fixture/holdout；
- 当前 Git/source/SBOM 的 handler 可继续作为任务级能力，不能冒充项目供应链视角已完成。

### 3.4 host_ad

#### 当前真实基线

- Packs/capabilities：
  - `host-ad`：`host.process.run`（原生/容器进程，高风险）；
  - `host-ad-deep`：`ad.identity.analyze`；
  - `host-ad-ldif`：`ad.ldap.ldif.inspect`；
  - `host-baseline`：`host.linux.config.inspect`；
  - `exec-whitebox`：shell/Python/workspace；
- Normalizer：`ad_identities`、`ad_ldif_directory`、`host_linux_baseline` → identity assets、coverage、signals；`host.process.run` 的 `process_result` 不是结构化 host/identity normalizer；
- 没有 live SSH/SMB/WinRM/Kerberos 协议 provider，也没有 user/group/ACL/trust/pivot 关系模型；测试有 AD identity/AD LDIF/Linux baseline 和 audit closure 的 fixture，但不是 live 协议/关系图 holdout。

#### 判断与缺口

- V4.1 只允许任务级 baseline/LDIF/identity 结果面板；不开放完整 Host/AD perspective 或关系图；
- V4.6 Capability Wave A 需补 live protocol provider/版本、只读/授权/清理语义、身份/ACL/信任 relation、真实 host/AD fixture/holdout；`host.process.run` 不得作为完整 Host/AD 能力的唯一依据。

### 3.5 source_code

#### 当前真实基线

- Packs/capabilities：`exec-whitebox`（workspace file/shell/Python/Git）、`whitebox-sourcegraph`（`discovery.source.graph`）、`vulnerability-discovery`（`discovery.source.index`、`source.search`、`patch.diff`）、`repair`/`repair-projectgraph`/`repair-evidence` 等；
- 真实 handler 可索引/搜索源码、解析 Python/JS 导入与调用、解析 patch diff、读取 workspace、运行 Git，并已有 fixture/cap 测试（`test_runtime_v3_capability_depth_wave3.py`、`test_runtime_v3_capability_depth_audit_closure.py`、`test_workspace_git_capabilities.py`）；
- Normalizer 现状：`source_index`/`source_search`/`source_graph` 不在 `_RECON`/`_WEB`/`_HOST_CLOUD`/`_TECHNICAL_PREFIXES` 的处理集合中；`patch_diff` 仅作为 technical signal/coverage；没有 source entity/relation 和 ProjectReadModel 投影；
- `ProjectReadModel` 没有 source files/symbols/call graph/dependency nodes 或关系；当前源码结果只在 capability result/任务面板层可见。

#### 判断与缺口

- V4.1 不开启 source_code 主视角；V4.7 需要补 source entity/relation/coverage schema 与 normalizer，把 source graph 映射到项目读模型/关系接口；
- Git/source/patch handler 保持为能力基线；不能把“有 source graph handler”直接称为白盒视角完成。

## 4. 跨视角工程缺口（V4.1/后续的前置）

| 缺口 | 当前事实 | 影响 | 归属 |
| --- | --- | --- | --- |
| 无 `CapabilityDescriptor.output_kinds` | 87 个 descriptor 均为空 | 平台无法从 descriptor 计算 capability 产出/coverage 贡献 | V4.1-02（先补 typed registry/descriptor metadata） |
| 无 `CoverageBlueprint` | 代码无 blueprint registry | V4.1 无法给出 attack_surface 期望覆盖/缺口，也不能向模型提供 rubric | V4.1-02 |
| 无 relation contract/projection | `NormalizedCapabilityResult`/`ProjectReadModel` 无 relations | 不能画真实资产/云/供应链/Host 图 | V4.1-03（attack_surface），V4.6/V4.7（其余域） |
| `ProjectReadModel` 无 signals/perspective | signals/capability results 未汇入项目 overview | IAM/K8s/OSINT/技术候选无法在项目总览中呈现，只有原始 capability result/任务面板可用 | V4.1 view 合同 + V4.2/V4.7 面板 |
| 无 Plan/WorkItem/Template/PlanProposal/Trigger | 只有 Project/WorkSession/Run/read model | 不能实现项目总览 quick-start、Agent 结构化提议、建议与自动化业务层 | V4.1-01/04，Trigger 执行归 V4.2 |
| 无产品级并发准入 | Runtime 有 lease/幂等；无 active-run cap/queue | 多会话并发可能无限创建执行线程/资源争用 | V4.1-04 AdmissionService；V4.2 只读触发队列 |
| 前端 Assets 仍读 Run ViewModel 聚合 | `AssetsPage` 当前使用 `api.runtimeV3Runs` + 单 Run `api.runtimeV3Run` | 不是项目级 read model，无法做跨 Run 累计视图 | V4.1-05/06 |
| 前端草稿是单 key | `handoff.ts` 仅按 kind 使用一个 sessionStorage key | 多项目/多会话切换会丢/串草稿 | V4.1-05 scoped draft migration |
| 无 live T5 证据 | 本轮只有 fixture/unit/local API | 不能宣称云/供应链/Host/AD 等真实能力已验证 | V4.6/V4.7 + R5 live acceptance |

## 5. V4.1 门控结论

1. **attack_surface**：允许进入 V4.1 真实项目 surface；以现有 project read model 的 assets/coverage/findings 为基础，关系图必须等 V4.1-03 的关系投影通过 T0–T2 后才开放；没有关系时表格/覆盖仍可用。
2. **cloud / supply_chain / host_ad / source_code**：V4.1 不开放主视图，只在项目总览显示 blocked、缺失 capability/provider/关系原因与配置入口；待 V4.6/V4.7 补齐真实 provider、normalizer、coverage、relations、fixture/holdout 后按相同 DoR/DoD 再开放。
3. 本审计不改变 Runtime 的模型自主/平台确定性分工；它只是为“先能力就绪、再展示”提供基线证据。

## 6. 后续补齐顺序

- **V4.1**：output_kinds/coverage blueprint registry、attack_surface explicit relation projection、Plan/WorkItem/Template/Overview/AdmissionService、前端项目总览与 attack_surface view；
- **V4.2**：WorkItem/Run 派生状态、coverage-gap 建议、TriggerRule 持久只读队列/冷却/配额/审计；
- **V4.6**：补 Recon/OSINT/Web/API/Crypto/Host/AD 的直接测试与 provider/holdout 深度，修复缺少直接测试的能力；
- **V4.7**：补 Cloud live read-only provider、Supply Chain entity/relation/SBOM/构建 provenance、Source graph/Whitebox projection、Forensics/RE/Pwn/Repair 等深度，再开启对应 perspective；
- 每个补项必须更新 `28-unified-capability-matrix.md`、本审计结果和对应 V4.0/阶段小设计卡，不修改 Kernel/Judge/命令解析。
