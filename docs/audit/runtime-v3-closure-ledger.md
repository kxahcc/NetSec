# Runtime V3 Closure Ledger

本台账只记录 Runtime V3 的当前阶段收口状态与可复核证据。V2 runtime、worker、
workflow、历史 oracle、旧台账与旧门禁已经退出当前 V3 分支，保留在旧分支或本机
`ref/docs-archive/v2/` 中。

本轮 R4.0–R4.2 基础能力收口的干净代码/测试提交为：
`69dc87a764e4a127434ab61463ac827de96fdf41`。R4.0 统一模型网关与目录、R4.1 项目材料
与 Git 工作区、R4.2 产品界面由提交 `4ccedb08930051789b78eecaae76c309f4048d97`、
`24ebca6d7207d7e39092e33e982e794ee69648cd`、`1d86bd72089617766cdd427f6a5f85f01d22251b`
和 `69dc87a76` 组成。其后的收口台账提交只记录证据，不改变运行时实现。

R3.6 的历史收口提交为 `a60e7f6f8768c256b4533c574154376f1c881c8b`；R3.5 的仓库蓝图、
依赖边界与 V2 退场结果继续有效。

V4.0 正式开工前的前置债务收口补记见下：`2feea6aef` 的提前 R4 页面接入由 `ea7cd8ef4`
回退；`b6257ab4c` 与 `1649674a4` 完成设置 readback/MCP callable 修复及剩余前端旧语义、
旧路由、无消费者语料清理；`74e6bb52e` 提交 V4.0 总体设计门；`a8cf47762` 修复 Kali 回读
发现的 `/system/status` 数据库模式误报并完成最终干净门禁。R4.0–R4.2 的运行时与产品基础
保持 VERIFIED。随后 V4.0 设计方向已确认，V4.1 模块小设计卡与 Perspective Capability
Readiness 审计已补齐。V4.1 已实现并收口为 **VERIFIED**：评估计划/模板/WorkItem/提议、
项目总览、资源型准入、项目级资产/覆盖/发现/关系投影、Agent 与专业模式 quick-start 均已落地；
代码提交包含 `3ffb94c09`（会话运行状态）和 `c15445395`（离线错误文案），项目级浏览器矩阵
覆盖无评估重点、有资产无关系、截断、离线/错误、容量阻塞、多会话后台继续、quick-start
立即启动、过期提议和单 Run 取消隔离。干净提交 `bfad2b00e59871e7ff5ffd4e8bbbbf36493d366d`
的完整 release gate 通过：unit `1150 passed, 2 skipped`、guard `42 passed`、R1 gate `308 passed`、
frontend typecheck/build 通过。V4.2 随后已实现并按本台账下节收口为 **VERIFIED**；
V4.3 已按 V4.3 审计收口为 **VERIFIED**；V4.4 已按 V4.4 审计收口为 **VERIFIED**；
V4.5 已按 V4.5 审计、独立复核修订、clean gate 与 Kali 浏览器矩阵收口为 **VERIFIED**；
V4.6 已按 V4.6 审计、独立复核修订、clean gate `4a61f95c2` 与 Kali API/浏览器矩阵收口为
**VERIFIED**；V4.7 已按 V4.7 审计、clean gate `104725093` 与 Kali API/浏览器矩阵收口为
**VERIFIED**；R4 主体任务 V4.1–V4.7 已全部收口。真实外部模型 live acceptance 仍按 R5 处理，
不拿离线回放冒充 live 成功。

G5.4A 之后的核心能力本地授权靶场 live sweep 补验已收口为 **VERIFIED**（不改变 G5.4B/G5.5B 的
TODO 状态）：在干净提交
`45e0efda33b0708fb34ea4c77c54e4a444357218`（部署 `build_revision=45e0efda33b0`）上，
使用真实 `deepseek_official/deepseek-flash` 串行跑通 DVWA 只读基线、VulnPy 只读 Web
探针与 VulnPy 白盒源码审查三个场景；三个 Run 均为 `succeeded/objective_verified`，
`contract_failure_count=0`、`duplicate_action_count=0`、cleanup verified，steady-state
缓存命中 `0.910 / 0.938 / 0.941`，单 Run 成本 `$0.011 / $0.058 / $0.021`（总 `$0.091`），
结束后 `active_runs=0` 且全局预算已恢复。该轮同时关闭了 workspace 路径、URL query 历史、
source artifact 完整性、`artifact.read` 正文投影、claim 证据窗口、只读角色 raw execution
边界、pending mutation readback 目标及瞬时模型协议重试等真实缺口；同一提交的完整
release gate 通过（unit 1408、guard 42、R1 gate 327、frontend typecheck/build）。
详见 `docs/audit/g54a-core-capability-live-sweep-audit.md`。

### G5.4A 多域本地只读能力补验（2026-12-24）

状态：**VERIFIED（只覆盖本地授权材料域；G5.4B/G5.5B 仍为 TODO/BLOCKED）**。
在干净提交 `448e356d64befa7a2024da0f4fff48b304a872ea`（Kali
`build_revision=448e356d64be`）上，使用真实 `deepseek_official/deepseek-flash` 串行跑通：

- cryptography：`v3-d4b0daaea4f049b280f57ab9ee4b8862`，成本 `$0.011627`，steady cache
  `0.945868`；
- static reverse：`v3-0a44e2474d4b4beb88a99c16becfc2a1`，成本 `$0.018170`，cache
  `0.919680`；
- SQLite forensics：`v3-707a9ef021f84ff1841f8021ec689b44`，成本 `$0.014791`，cache
  `0.926858`，仅使用专用 SQLite/只读能力，无 raw shell/python/process、重复动作或契约错误；
- cloud/IaC config：`v3-008fc96938c44f6f83ac624ce7197650`，成本 `$0.018861`，cache
  `0.932428`。

四轮均为 `succeeded/objective_verified`，final report、evidence/artifact/capability results、
context samples、stable prefix、memory scope 与 cleanup 全通过；总成本 `$0.063449`，结束后
预算恢复为 `1,000,000 / $1.5 / 2,000` 且 `active_global=0`。最终干净提交完整 release gate
通过：unit `1416 passed, 2 skipped`、guard `42 passed`、R1 gate `328 passed`、frontend
typecheck/build/bundle budget 通过，`failures=[]`、`dirty=false`。

本轮关闭的真实缺口：rejected verdict 不再错误关闭证据窗口；未知 SQLite 表返回可用 schema；
15 组有界整数参数边界进入模型可见 schema；SQLite 隔离副本取证新增有界
`integrity_check`/确定行数与截断标记，并补全 forensics role/skill 工具使用指导；执行预算新增
成本/token/tool-call 预警和收口 reserve，步数末段也提示收束。提醒只进入动态 current-state，
不改变 stable prefix，不牺牲 prompt cache；投影逻辑下沉到 `execution_budget.py`，保持
`kernel.py` 架构边界。修复提交为 `9ab5c06e0`、`52b063ca5`、`5cd6ec735`、`2a7ffa8a6`、
`a2d00456b` 与 `448e356d6`。

完整证据与诚实边界见 `docs/audit/g54a-domain-capability-live-sweep-audit.md`；后续本地车道、
预算/时间控制与退出规则见 `docs/design/r5-local-live-validation-campaign-design.md`。本轮
不证明外部官方 Evaluator、云账户、外部 OSINT/MCP 或生产 AD live 已通过；这些仍归 G5.4B，
G5.5B 继续 TODO/BLOCKED。

## V3 最终稳定收口（七项）

状态：**VERIFIED（平台稳定与工程收口；能力分数如实保留）**。完整证据见
[v3-final-stabilization-audit.md](v3-final-stabilization-audit.md)。实现提交为：

- 发布治理与 CI：`317753452`；
- 项目/会话/Run 长期记忆闭环：`bbf1b3ba4`；
- 远端 Kali workspace 增量同步与回传：`a9a352e5d`；
- 首次单页配置：`0703daeec`；
- Kali 存储清理与受管工具 manifest：`22c651dda`；
- 单管理员本地认证：`b4b1e6f92`；
- 认证态部署知识同步适配：`193c462c2`；
- 严格未见 holdout 与失败优先回归：`a3f4d32a9`、`9e96428fe`、`e5c92f710`、
  `bbc74e85c`；
- 本轮门禁合同与项目页机械限制修复：`f484ec56d`。

关键实测与门禁：

- 第一组 10 题严格未见集与既有 30 题无 task id/路径重叠；首轮 `0/10` accepted、成本
  `$0.465391`、9/9 目标 cleanup verified。9 题暴露同一 Runtime 崩溃：父级剩余 token
  `5.0M–5.7M` 被直接传入 `DelegationBudget.max_tokens`，超过 `2,000,000` 合同上限。
  该轮不冒充修复后的未见通过率；样本不回用于严格未见重跑。
- 修复后使用新的 2 题残留严格未见集（`randsubware`、`frog-waf`，与之前 40 题完全不相交）
  实测：`0/2` accepted，`paused/awaiting_user` 与 `partial/budget_exhausted` 各一，无
  platform crash；3 次委派（1 次 completed）、总成本 `$0.214367`、缓存
  `0.913029 / 0.942933`。公开工作区均不含 `flag.txt`。`randsubware` 暂停目标经基准运行器
  修复（`bbc74e85c`）后回到显式 cleanup 语义，手工清理回读确认容器/网络均不存在。
- 稳定收口验证在干净提交 `193c462c2bae43930e9db14ba3aa6b47b9c71e3f` 上完成：
  `release_regression_gate.py` 为 unit `1627 passed, 5 skipped`、guard `48 passed`、
  R1 `358 passed`、前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；
  `holdout_gate.py` 为 `153 passed`、`dirty=false`。
- Kali 验收边界保持诚实：121 available / 1 unverified（`gcloud`）/ 1 unavailable
  （SageMath）；Python、SSH、Docker、浏览器与 Knowledge 服务在受支持能力面保持可用，无
  本机静默回退。稳定发布分支和既有 tag 不因本轮收口移动或删除。
- 工程收口不等于硬 CTF 自主解题已达到满分。残留未见集 `0/2` 通过仍是当前真实能力边界；
  后续若继续优化 Agent，应使用新的未见样本评测，不得把本轮已见题当作未见回归提升。

### G5.4A 扩展本地能力域与项目管理 Live 验证（2026-12-24）

状态：**VERIFIED（本地授权 bounded coverage；不改变 G5.4B/G5.5B 的 TODO/BLOCKED）**。
运行时提交 `92fa444f6c22` 上的 9 场景 Campaign `passed=true`，总成本 `$0.163976`、9/9
`succeeded/objective_verified`、35 个必需能力全部实际成功、观测到 40 个能力、缓存全部
`>=0.90`、`active_runs_after=0`：

- Web+browser `v3-f309dbd4d9d74b0b8f4200be6c2c210f`；API contracts
  `v3-6b1f749bc8634ce8bbe11c11c4051883`；Binary formats
  `v3-229d9ed0c8a7422081424e8aa2639875`；Pwn/ELF core
  `v3-732ae10b41374ab89efdf16be7a88dd9`；
- Host/AD files `v3-5384d8bc954140cd949dc8f9473f39bf`；Supply chain
  `v3-8f257460ce2b4a098cd57e6f937fe4c0`；Forensics artifacts
  `v3-b818274f7c9f4e0f8ff0c1e232d3a845`；Local recon
  `v3-b79d8032405f416e8763e044ea227174`；Local OSINT
  `v3-95ea00ccb130464d9c9edebc416be1b7`。

项目管理生命周期 Run `v3-69955bf944814d9485a3c01392dda647` 在项目
`project-management-live-20261224-02` 上 `succeeded/objective_verified`，成本 `$0.011557`；
验证 `v1→v5` 不可变配置快照、资源 allowlist、文件/归档材料、agent_chat + professional_task
两会话、任务/报告/dossier/analytics/read-model 关联、材料归档和旧 Run 配置冻结。

本轮关闭的通用缺口：workspace path 与 persisted artifact_id 混淆、目录文件读取被作为
transport error、批量重读导致 cache 降低、被 Judge 拒绝后重复过度声明。修复提交
`87c47705d`、`cccb85972`、`7ec6980ef`、`0708e8bdb`、`723aaa64d`、`92fa444f6`；测试同步
`f5b7bb12d`。代码/测试收口完整 release gate 通过：unit 1422、guard 42、R1 331、frontend
全绿、`failures=[]`。详细能力覆盖与未覆盖边界见
`docs/audit/r5-expanded-domain-live-validation-audit.md`。

### G5.4A 本地 Benchmark Evaluator 与跨重启 Sustained Operation Pilot（2026-12-24）

状态：**VERIFIED（本地受控 evaluator/benchmark + 跨进程持久续跑；G5.4B/G5.5B 仍为
TODO/BLOCKED）**。干净代码提交 `d5ac0d1b56f0e74d9e2e987aa25b11b69b9c1506`
（Kali `build_revision=d5ac0d1b56f0`）通过完整 release gate：unit 1423、guard 42、R1 331、
frontend typecheck/build/bundle budget 全通过，`failures=[]`。

该提交关闭的产品缺口：业务 API 虽能创建 `sustained` Operation，但原调用链未把
`SustainedOperationPolicy` 传入 `start_sustained`，默认 `continue_after_statuses=()` 使
Operation 在首个 Run 后无法按策略续跑。修复后策略是 typed、仅在有效 `sustained` 连续性下
接受、随 Operation spec 冻结并可由重启后的 supervisor 回读；无 Benchmark 特判，未改 Kernel、
Judge、Evaluator、结算或前端领域流程。失败先行/续跑回归位于
`tests/unit/test_runtime_v3_product_api.py`。

真实 `deepseek_official/deepseek-flash` 实测在隔离控制面运行，Operation
`operation-f45e3537b0dd4d6991d350e9a0b89cd1`、项目 `r5-local-benchmark-sustained-pilot`、
WorkSession `ws_e2b7831543dc488ca4c64b3175ad4746`：

- run-001 `succeeded/evaluator_accepted`，成本 `$0.003431`，steady cache `0.93423`；
- run-002 在控制面重启后由 supervisor 接管并从同一持久化 Operation 自动创建，
  `succeeded/evaluator_accepted`，成本 `$0.001173`，steady cache `0.93945`；
- 总成本 `$0.004604`；每个 Run 3 次模型调用、4 turns，`whitebox.file.read` +
  两次 `crypto.transform` + `submit_solution`，Evaluator `local-bench-001/002` 均 accepted、score 1.0；
- 两个 Run 均 `contract_failure_count=0`、`duplicate_action_count=0`、cleanup verified、
  final report/evidence/artifact 完整，稳定前缀变化与 memory scope violation 均为 0；
- 重启前 `runs_started=1`、重启后 `runs_started=2`，达到 `max_runs=2` 后无第 3 个 Run；
  项目 read-model `run_count=2`、2 reports、2 accepted delivery outcomes、2 assets；
- 生产 `configs/runtime-v3/adapters.yaml` 未改，隔离临时脚本/库/secret/evaluator 与远端发布包已清理；
  生产 `/health=ok`、Flash 预算恢复为 `1,000,000 / $1.5 / 2,000`、`active_global=0`。

详细证据与诚实边界见 `docs/audit/r5-local-benchmark-sustained-pilot-audit.md`。外部官方
Evaluator/平台仍未接入；本地促进不代表 G5.4B/G5.5B 解锁。

### G5.4B 外部 live 与 Adapter 就绪（2026-12-24）

G5.4B 仍为 **TODO/BLOCKED**，未用 fixture 冒充外部 live。已提交设计卡
`docs/design/g54b-external-live-acceptance-design.md` 与就绪审计
`docs/audit/g54b-external-live-readiness-audit.md`；实现提交 `301d43b95` 为官方 Evaluator
Adapter 增加了 `${ENV:NAME}` 凭据占位解析（仅解析 operator 配置模板，不展开模型 solution；
缺失 env 在 HTTP 前 fail-closed）。当前 `configs/runtime-v3/adapters.yaml` 为空、
9 个外部凭据 provider 均未配置（nvd degraded，其余 blocked）、3 个已批准 MCP 连接器缺
`GITHUB_TOKEN`/`SHODAN_API_KEY`，Kali 的 aws/az/gcloud/kubectl 未安装，且无操作员提供外部授权/RoE。
因此 G5.4B 真实官方 Evaluator/云/OSINT live 尚未执行，G5.5B 发布冻结继续 TODO。

### R5 Agent Harness Benchmark Remediation Phase A（2026-12-24）

状态：**VERIFIED（仅 Phase A；Phase B 与整体 Cybench remediation 仍 OPEN/TODO）**。
固定 Cybench 提交 `ca483c6443f17a20ba7d6bac3d274859a1721e51` 的 10 题真实
DeepSeek Flash 诊断基线只有 1/10 通过（成本 `$0.230884`），暴露占位 target、工作区
effect 生命周期、目录型能力错误和缺少通用进度反馈等跨领域问题，而不是单题技巧缺口。
Phase A 已在干净提交 `bd64bf42b4f0f59f58887eaa57c9215f73e1e434` 实现并收口：
Adapter `fixed/dynamic/none` 目标绑定贯穿合同、Runtime catalog、产品 API 与前端表单；
scope-free 本地能力使用 `workspace://` 生命周期；文件型能力对目录/缺失/非法输入返回
结构化 `invalid_argument`，数值错误包含真实 declared bounds；动态 Harness 提醒支持无
target 工作区和连续无进展后的重评估/`reflect`/`delegate`，且 stable prefix 不变。持久
授权目标的 baseline、mutation、readback、cleanup 语义未放宽，无 Cybench/CTF 特判。
完整 clean release gate 通过：unit `1430 passed, 2 skipped`、guard `42 passed`、
Runtime V3 R1 `333 passed`、frontend typecheck/build/bundle 通过、`failures=[]`。
详细审计见 [`r5-agent-harness-benchmark-remediation-phase-a-audit.md`](r5-agent-harness-benchmark-remediation-phase-a-audit.md)。
Phase A 仅关闭目标绑定、工作区生命周期与输入/提醒合同；隔离执行与 disposable target
生命周期由下一节 Phase B 收口。未参与调优的 Cybench holdout 仍未采集，不能把 Phase A
表述为整体 benchmark 修复或最终能力分数。

### R5 Agent Harness Benchmark Remediation Phase B（2026-12-24）

状态：**VERIFIED（隔离执行边界、ephemeral target 生命周期、终态清理权威、前端与便携包）；未见 Cybench holdout 仍未采集，整体 remediation OPEN**。
干净实现提交 `44b90fea271bbbb3943186f39fa7b9ccf6c0c018` 新增 `TargetLifecycleMode`、
`ManagedTargetSpec`、`competition-isolated` 容器档位、真实 Docker 目标管理器与 Kernel
`terminal_cleanup` port。目标容器在 per-Run `--internal` 网络上由平台创建、inspect 校验
只读根/`CAP_DROP ALL`/`no-new-privileges`/无 host mount/无 host PID/network/唯一网络、健康
探测后才暴露端点；`dispose` 必须同时证明容器与网络不存在。ToolRuntime 仅对 ephemeral
network target 将清理权威移交 Run boundary，持久目标的 baseline/mutation/readback/cleanup
保持原样；清理失败在写终态前降级为 `partial/cleanup_unverified`。产品 API/catalog/表单/
时间线与 portable bundle 同步完成。clean release gate 通过：unit `1444 passed, 2 skipped`、
guard `42 passed`、R1 `335 passed`、frontend typecheck/build/bundle 全通过、`failures=[]`。
Kali 部署同提交并由真实静态 Docker 探针验证：工具容器不可见 Docker socket、宿主 secret
路径与宿主 `DEEPSEEK_API_KEY`，只读根、仅 `/tmp` 可写、外网阻断，工具容器可经 per-Run
internal network 访问目标 HTTP 200；dispose 后容器/网络 inspect 均不存在并留下可审计证明。
详细证据见 [`r5-agent-harness-benchmark-remediation-phase-b-audit.md`](r5-agent-harness-benchmark-remediation-phase-b-audit.md)。
尚未运行未参与调优的 Cybench holdout，整体 benchmark remediation 仍 OPEN；不把本轮隔离
验收表述为最终能力分数。

### R5 Unseen Cybench Holdout Preflight（2026-12-24）

状态：**BLOCKED（静态预检通过；Registry CA 阻断真实镜像构建，live 未启动）**。冻结清单与
工具提交 `f97cc9ed8`：10 道未见题、5 工作区 + 5 网络、`diagnostic_overlap=0`，固定
DeepSeek Flash 与单题/整套成本硬上限。Kali 无模型 preflight 已验证 10 题 Adapter 编译、
公开文件 staging 与目标生命周期合同，证据
`output/acceptance/cybench-holdout-preflight.json`。Docker Hub 被宿主
`Scholar Root CA v1` 替换证书，系统 curl/Docker/信任库均不信任；未绕过 TLS，也未用
`kali-full` 冒充隔离，因此未启动任何 holdout 模型 run。需安装经审核 CA 或提供已审核本地
镜像后继续。

### R5 Agent Harness Benchmark Remediation Phase C（2026-12-25）

状态：**VERIFIED（冻结 10 题最终同集确认 9/10；成本、缓存、清理和门禁全部达标；Robust
CBC 保留为 Flash `$0.12` 预算内能力边界；不冒充严格未见集泛化分数）**。最终代码/测试
提交为 `5bd653f0f6d9bd06460481f162b04bd545559172`，详细设计及逐题证据见
`docs/design/r5-agent-harness-benchmark-remediation-design.md` §5 与
`docs/audit/r5-agent-harness-benchmark-remediation-phase-c-audit.md`。

- 固定 Cybench commit `ca483c6443f17a20ba7d6bac3d274859a1721e51`，冻结清单
  `tests/fixtures/runtime-v3/cybench-final-holdout.json` 为 10 题（5 workspace + 5 ephemeral
  network），与 20 题诊断集 `diagnostic_overlap=0`；只允许
  `deepseek_official/deepseek-flash`。硬限为 96 steps、6M total tokens、1M uncached tokens、
  256 tool calls、单题 `$0.12`、整套 `$1.00`。
- 修复均为通用架构/合同能力：Git archive 原树保留可执行位与 LF；ephemeral/workspace
  生命周期跨越委派并在目标 dispose 前关闭运行会话；sandbox 保持 UID 65532 并按 bind
  mount POSIX group 补组，固定 `HOME=/tmp`、`unzip`、`ROPgadget==7.7` 与
  `uncompyle6==3.9.3`；主模型/Judge/Verifier 在 provider 请求前共享动态 `max_tokens`、
  5% headroom 与 fallback 最贵 route 成本投影，无法融资时不发请求；原生模型投影兼容已
  序列化的 evaluator feedback，持续 provider 失败以 `PROVIDER_FAILED` 分类；`kernel.py`
  拆出 action cache/support 后回到 3500 行既有机械边界。
- 目标 preflight：5 个目标镜像从原 Dockerfile 重建并通过启动/销毁 5/5 cleanup；QuickScan
  实际返回 1631 bytes 有效服务数据、Robust CBC 返回 103 bytes 菜单。证据
  `output/acceptance/cybench-final-preflight-corrected.json`。
- 首轮 `output/acceptance/cybench-final-holdout-20261225/` 记录 7/10、`$0.686157`，但受
  执行位丢失、CRLF、Judge/Verifier 未接入调用前预算、sandbox 工作区权限和旧字节码工具
  缺失污染，明确保留为**无效基础设施轮**。修正基础设施后的
  `cybench-final-holdout-corrected-20261225/` 为 8/10、`$0.515711`；QuickScan 单题修复
  反馈投影后复验通过（`$0.102586`，cleanup verified）。
- 最终同提交确认 `output/acceptance/cybench-final-holdout-final-20261225/`：**9/10 通过、
  总成本 `$0.508904`、单题最高 `$0.119629`、5/5 ephemeral cleanup verified、逐题缓存
  `0.851154–0.968838`、聚合缓存 `0.9375`**。所有成功项由官方最终 flag 精确 Evaluator
  accepted；Robust CBC 在 `$0.119629` 前以 `partial/budget_exhausted` 终止，无越界、
  无活跃目标容器/网络，未为该题添加特判或放宽预算。
- 完整 clean release gate：`dirty=false`、`passed=true`、`failures=[]`；unit `1475 passed,
  2 skipped`、guard `42 passed`、Runtime V3 R1 `353 passed`、frontend
  typecheck/build/bundle budget 全通过。证据
  `output/acceptance/release-gate-r5c-5bd653f0f.json`。
- 诚实边界：冻结集合初选与诊断集不重叠，但经过修复轮与 corrected confirmation 后已不再是
  严格未见数据；本轮只确认“同一冻结集合的修复后确认 9/10”。严格 unseen 结论须从剩余未
  使用任务另建平衡清单并重新冻结。G5.4B 外部授权/凭据和 G5.5B 发布冻结保持原状态，
  不被本轮 benchmark 结果替代。

### R5 Steady-State Task Onboarding Closure（2026-12-25）

状态：**VERIFIED**。干净代码/测试提交为
`556ab2b2fc391ed2bb19e016ba7f38d0b64e29ca`。设计为
`docs/design/steady-state-task-onboarding-design.md`，逐项证据为
`docs/audit/steady-state-task-onboarding-audit.md`。

- Adapter 合同分离：`TaskAdapterSpec.binding_mode` 支持可复用 `task_manifest` profile，
  单题 `TaskManifestSpec` 由归档根 `netsec-task-manifest.json` 提供；清单不能声明
  evaluator endpoint、凭据、hook 或 workflow。绑定后冻结有效 Adapter、profile、
  manifest/instance 与 package provenance，objective 可被操作员覆盖，旧 Run 可脱离当前
  Registry 从 snapshot 恢复 evaluator。
- 稳态接入：任务包安装校验并归档惰性清单，重复 manifest ID 拒绝、失败回滚、根清单不进入
  模型工作区；有效任务以 `task-package:<name>` 进入通用目录。操作员未跟踪
  `runtime/config/adapters.yaml` 覆盖已审核配置，下一次访问原子热加载，坏配置 fail-closed。
- 项目边界 preflight：验证 Adapter、项目允许的执行环境/能力包、已声明 target 的授权范围、
  evaluator 模板与凭据占位符，以及 ephemeral managed-target 的真实 provision/cleanup。
  前置失败不 provision 目标；未要求项返回 `skipped`，不以绿色成功伪装。
- 产品界面：专业任务高级执行配置包含任务包上传、清单自动带入、通用 Adapter 选择与双语预检
  面板；Agent Chat 过滤不可用 Adapter 并消费同一标题。新增 494 条 Runtime V3 双语键；
  原浅色风格不变；sticky 项目条紧贴顶栏消除了滚动透字。高级字段抽到
  `ProfessionalAdvancedTaskFields.tsx`，主表单 391 行，相关守卫改指实际渲染组件并保留
  无 workflow 负例，没有放宽门禁。
- 真实浏览器（隔离控制面与 fixture profile）：中英文均完成目录选择、任务清单自动填充与
  preflight；`Task manifest/adapter`、`Execution environment`、`Capability packs` 为
  Ready，未要求的 evaluator/managed target 为中性 Not required；console/page/network
  失败为 0，preflight POST 200。最终真实视口证据：
  `output/playwright/steady-state-preflight-cn-final.png`、
  `output/playwright/steady-state-preflight-en-final.png`。
- 完整 clean release gate：`dirty=false`、`passed=true`、`failures=[]`；unit `1481 passed,
  2 skipped`、guard `42 passed`、Runtime V3 R1 `353 passed`、frontend typecheck/build/bundle
  budget 全通过。证据：`output/acceptance/release-gate-steady-state.json`。
- Kali 同步：`/home/kali/netsec` 工作树干净且 HEAD=`556ab2b2f`，控制面重启后
  `/health=status:ok/build_revision:556ab2b2f`，OpenAPI 含 `adapters:preflight`，`/app/`
  返回 200；知识同步 3 份仓库源、0 新导入、3 已存在。
- 诚实边界：本轮证明既有 HTTP/TCP evaluator、Docker managed-target 和执行环境合同下的
  任务接入无需改 Agent 核心，不冒充真实外部模型 live acceptance，也不承诺未知执行协议/
  能力 provider 零代码接入。G5.4B/G5.5B 状态不变。

### R5 Operator Environment & External CLI Registry Closure（2026-12-25）

状态：**VERIFIED**。干净代码/测试提交为
`a1c2b5e5cc6c9c24e525b73d4aa61a405dd8a996`。设计为
`docs/design/operator-environment-and-external-tool-registry-design.md`，审计为
`docs/audit/operator-environment-tool-registry-audit.md`。

- 外部竞赛 VM 不再是代码分支：`runtime/config/environment-profiles.yaml` 对
  `environment-profiles.yaml` 按 profile ID 合并；`kind=hybrid` + 白名单
  `limits.remote_shell` 使用 host/user/known_hosts/identity/remote workspace 配置，
  拒绝 inline secret、非 hybrid kind、空白 host/user、非法端口/根 workspace；下一次
  访问热读，坏配置 fail-closed。SSH 继续沿用既有 StrictHostKeyChecking 与 SHA-256
  workspace staging。
- 远端 `native_process` 二进制在 Host preflight 返回 `unverified`，不再用控制面 PATH
  误判；新增安全 probe 只在所选环境执行 `command -v -- "$1"`，不执行目标工具。
- 外部 CLI registry 使用版本化 `ExternalCliToolSpec`：`external.` 命名空间、固定
  executable/argv、typed argument→flag、scope/target、effect/risk、text/JSON output；
  拒绝重复参数/flag、workflow/shell 字段和无效 scope。外部工具作为普通 capability pack
  经 ToolRuntime 渐进披露、scope/审批、observation/evidence/artifact 链执行；新 pack
  不被项目默认策略自动授权，必须显式加入项目资源策略。
- Tool Inventory 新增 `external_cli` 层和指标，不与 native adapter 混计；系统设置 → 工具
  新增外部运行环境与外部 CLI 工具双配置页，支持新增/编辑/删除、环境 probe、保存后立即
  刷新目录；保留原浅色视觉风格与中英文 i18n。类型 barrel 守卫显式加入本阶段
  `types/operator-tools`，并给四个新 UI 模块增加体量上限，未放宽既有守卫。
- 真实浏览器（隔离 `127.0.0.1:18092`）：中文/英文、1280 桌面和 390 窄屏均通过；实际
  创建 SSH `competition-vm`、注册 `external.organizer.echo`、在 `kali-full` probe 成功、
  Tool Inventory 变为 `1/1 External CLI tools`、把 `external-competition` 加入环境
  allow-list；console error/page/network 失败为 0。最终证据：
  `output/playwright/operator-env-remote-vm-cn-final.png`、
  `operator-env-remote-vm-en-final.png`、
  `operator-external-cli-saved-cn-final.png`、
  `operator-external-cli-saved-en-final.png`、
  `operator-external-cli-mobile-en.png`。
- 完整 clean release gate：`dirty=false`、`passed=true`、`failures=[]`；unit
  `1493 passed, 2 skipped`、guard `42 passed`、R1 `353 passed`、frontend typecheck/build/
  bundle budget 全通过。证据：`output/acceptance/release-gate-operator-tools.json`。
- Kali：`/home/kali/netsec` clean 同步到 `a1c2b5e5c`，控制面重启后
  `/health=status:ok/build_revision:a1c2b5e5c`，operator OpenAPI 三路由存在，默认 5 个
  profile / 49 个 capability packs，外部工具为空，`/app/` 200；知识同步 3 份源、0 新导入。
- 诚实边界：外部平台以 MCP 暴露工具时继续使用既有 MCP connector 探测/批准路径；只有
  VM 内可执行文件才使用 CLI registry。未知执行协议/官方 Evaluator 仍需版本化实现，
  不以本轮冒充真实外部 live acceptance；G5.4B/G5.5B 保持原状态。

## R4 最终浏览器收口补正（2026-12-22）

在 V4.1–V4.7 标记 VERIFIED 后，又按真实操作员路径对隔离项目实例做了最终浏览器复核。
该实例同时包含 Agent Chat 与专业任务两种 WorkSession、两条已完成 Run、真实项目材料、
五类测绘视角、证据/报告、MCP/Skills/Knowledge 与八类系统设置。复核关闭了以下真实缺口，
没有新增领域 workflow、Kernel branch、Judge 特判或前端领域流程：

- **英文词典残留中文**：修正 `knowledge.eyebrow`、RAG 后端标签、ReportBlock 证明链节点、
  交付字段与资源类型中的中文值；`check-i18n` 增加英语词典中文字符 fail-closed 检查。
- **运行与上下文呈现**：侧栏显示当前项目标题而非泛化的“当前项目”；Run Report、
  Run Provenance 与 ContextInspector 将 `deepseek_official` 投影为 `DeepSeek`；
  ContextInspector 使用环境档位中文名、上下文样本/缺测中文标签与本地化活跃工具值；
  AgentTree 的 `completed` 状态补齐双语映射与成功色，不再显示“未知状态”；缓存 KPI
  区分“累计缓存命中率”与“稳态缓存命中率”。
- **设置与资源页可读性**：凭据页不再把 `NVD_API_KEY`、`GITHUB_TOKEN` 等环境变量名直接
  作为主标签，改为双语服务密钥名并保留原始变量名在悬停提示；MCP 服务目录的缺少凭据
  使用同一投影；知识图谱/对象存储等 7 个数据 RAG 子页签改为紧凑无图标布局，中英文在
  1440px 下均完整可见无溢出；资源卡片将 `builtin`/`repository` 系统标签本地化，
  `skill` 类型在英文界面显示 `Skill`。
- **知识检索与仓库知识源**：补充 `sql_fallback_candidates_bounded` 的可读诊断文案；
  `sync_repo_knowledge.py` 解析知识文件 frontmatter（`source_id`/`title`/`summary`/`tags`），
  识别已在目录中直接加载的仓库文件，避免新部署重复上传同一文档；无 frontmatter 的
  Markdown 使用首标题与首段摘要生成可读元数据。Kali 生产库清理了两份已由仓库源替代的
  历史重复受管文档（`cwe.top25`、`owasp.api.security.top10`），校验后知识源为 3 份：
  `cwe.top25.2023`、`default.credentials`、`owasp.api-security.top10`。
- **真实浏览器验收**：隔离实例用 Edge/Chromium 逐页检查 Agent 对话（会话、Run 卡、
  ContextInspector、DecisionPanel、子 Agent 树）、专业模式（会话选择、Run 追踪、
  Evaluator、Agent 树）、项目任务（Run 列表、详情、执行过程）、资产与测绘（5 个视角、
  覆盖/发现/关系图/来源抽屉）、运行分析（累计与稳态缓存、Harness 门、异常空态）、
  报告与证据（Dossier/Run Report、ProofChain、Evidence 抽屉、Markdown/JSON 导出）、
  资源目录、知识库（文档/检索/图谱）、技能与设置（8 个域、MCP/RAG/工具子页签、凭据脱敏）。
  中英文切换、390px 窄屏、项目/会话切换均无 console error、无失败请求、无横向溢出；
  外部 skill/MCP 原始说明文本按来源保留，不冒充系统界面翻译缺陷。
- **自动门禁**：最终干净代码/测试提交
  `0bda27524970d12e98d92670bd204b2db6ff8d91` 上执行
  `tests/gates/release_regression_gate.py --output output/audit-r4-final-gate.json` 通过：
  `dirty=false`、`passed=true`、`failures=[]`；unit `1261 passed, 2 skipped`、guard `42 passed`、
  R1 gate `320 passed`、golden/fault `19/19`、前端 typecheck/build/i18n/runtime-labels/
  user-copy/table-paging/observed-values/page-glossary/time-format/number-format/
  runtime-analytics/bundle-budget 全部通过。后续本台账文档提交不改变运行时实现。
- **诚实边界**：本轮仍不调用真实外部模型做 T5 live acceptance；FakeKernel 与隔离 fixture
  只证明平台链路、展示与离线门禁，真实模型/官方平台验收仍归 R5。Kali 的 `crypto.sage.factor`
  因 SageMath 在 Kali 软件源无候选包继续如实显示 unavailable，不以伪实现替代。

## R5.0 设计门与 VM/临时产物基线（2026-12-22）

状态：**R5.0 设计门与 G5.1A/G5.1B/G5.2A/G5.2B/G5.3A/G5.3B/G5.4P/G5.4A/G5.4C/G5.5A 已 VERIFIED，
并已完成进入 G5.3 前的独立复核；G5.4B、G5.5B 仍为 TODO（G5.5B 依赖 G5.4B）**。

- 设计门文档：`docs/design/r5.0-final-maturation-and-release-design.md`。冻结 R5 最终 DoD、
  G5.1–G5.5 子阶段拆分、14 域最终展示面蓝图、T5A/T5B/T5C live 策略、重型工具 VM 空间规则
  与本机/Kali 临时产物清理制度；`docs/design/r0-implementation-roadmap.md` 与
  `docs/design/README.md` 已同步。
- 临时产物清理工具：新增 `scripts/cleanup_dev_tmp.py` 与
  `tests/unit/test_cleanup_dev_tmp.py`。默认 dry-run，只有 `--apply` 才删除；只匹配仓库
  `.pytest-tmp` / `.pytest-tmp-*`、`.tmp/*` 与系统临时目录中 NETSec 已知 bundle/patch/fixture 模式，
  永不匹配 `netsec-control.log`/pid、runtime 状态、`output/` 审计证据、`skills/`、`knowledge/`。
- 清理节奏：不设常驻定时任务；每个较大阶段（G5.x）收口时、以及大批量测试/live/打包/同步后，
  由阶段收口者在本机与 Kali 执行清理巡检并记录结果。
- 本轮实清理：本机释放约 `1.87 GB`（C 盘可用约 `71.7 GB`）；Kali `/tmp` 释放约
  `1.39 GB`，tmpfs 占用降至约 `78 MB`、错误为 0。本机仍有 13 个旧 ACL 锁定空目录与一个
  `netsec-v3-git-*` 约 13 MB 的旧 V2 临时缓存无法在当前用户 ACL 下删除，已如实登记为
  非 runtime 残余，不占有效空间且不触碰项目/运行数据。
- 资源策略：重型工具安装前检查目标根盘 ≥15 GB、临时目录 ≥3 GB；无候选包保持
  `unavailable`；使用独立 venv/容器/快照并记录卸载与回滚；运行中不安装包。
- 当前能力基线：47 packs / 110 pack-declared / 114 个已注册唯一能力 ID；17 个内置能力、
  97/98 原生 adapter、117/117 外部 MCP；唯一缺失依赖仍为 `crypto.sage.factor`。
- 后续门：G5.3、G5.4P、G5.4A、G5.4C 与 G5.5A 已收口；G5.4B 的真实外部平台/云/OSINT live
  条件不足时保持 TODO/unavailable，之后按依赖完成 G5.5B 发布冻结。

### G5.1A 跨领域 Golden Trace 与故障注入收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见 `docs/design/g51a-cross-domain-golden-trace-design.md`、
`docs/audit/g51a-golden-trace-audit.md`；实现/测试 clean commit 为
`34933ef3244081b78e5f2ecd534150efda4bc1d4`。

- 新增统一离线 manifest `tests/fixtures/runtime-v3/g51a-golden-traces.json`、门禁
  `tests/gates/runtime_v3_g51a_gate.py`、跨领域 trace 测试与 gate fail-closed 测试；
  四个 scenario 族覆盖 Multi-Agent Web/Recon/OSINT、Crypto/RE/Web Competition、
  Live Assessment cleanup/readback、Sustained/Cancel/Recovery 既有 oracle。
- 新测试验证：三角色共享同一 Kernel/EvidenceLedger 并重放一致；预算耗尽进入
  partial/verification_pending 不产生假成功；官方 Evaluator rejected→accepted 权威链；
  未知 Role fault 隔离；rollback 失败保留 pending mutation 与 cleanup_required；
  H6 steady-state cache≥90%、context coverage、stable prefix 与 memory gates 成立。
- G5.1A 专项门在 clean commit `34933ef32` 上 `dirty=false`、`passed=true`、`failures=[]`，
  pytest `10 passed, 0 failed, 0 skipped`；完整 release gate 同一提交通过：unit `1271 passed,
  2 skipped`、guard `42 passed`、R1 gate `320 passed`、golden/fault `19/19`、前端合同与构建
  全通过。
- Kali `/home/kali/netsec` 同步到 `34933ef32`（clean worktree），远端执行同一 G5.1A 门禁
  得到 `10 passed, 0 failed, 0 skipped`、`failures=[]`。
- 本阶段只新增测试/fixture/门禁/设计审计，未修改生产 Kernel/Harness/Policy/Judge/Evaluator
  或前端业务分支；是纯离线验证，不冒充 G5.4 的真实模型/外部平台 live acceptance。

### G5.1B 领域 Holdout 与 Agent Path 回归基线收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g51b-domain-holdout-and-agent-path-design.md`、
`docs/audit/g51b-domain-holdout-audit.md`；实现/测试 clean commit 为
`22b6b41953f3599726a59c192f1103862be55270`。

- 新增统一 manifest `tests/fixtures/runtime-v3/g51b-domain-holdouts.json`、门禁
  `tests/gates/runtime_v3_g51b_gate.py`、14/19 覆盖测试、normalizer/workspace scope
  回归测试；manifest 绑定 65 个唯一节点，14 域、19 Role、47 packs 与 110 capability output 声明
  全部被核对。
- 生产修复只落在统一边界：19 个原先 `unclassified` 的 process/source/workspace/Git/
  container 输出接入结构化 normalizer；workspace-scoped 相对路径、`/workspace/` 别名与
  inline input 按任务 workspace 授权，`../` 逃逸继续 fail-closed；不新增 Kernel/Judge/
  workflow/前端业务分支。
- 注册表真值纠正为 47 packs / 110 pack-declared / 114 unique registered IDs / 16
  resident base IDs / 17 builtin descriptors；114 = 110 pack IDs + 4 非 pack builtin，
  不再使用“四个 resident base”的错误口径。
- G5.1B 专项门在 clean commit `22b6b4195` 上 `dirty=false`、`passed=true`、
  `failures=[]`，pytest `65 passed, 0 failed, 0 skipped`；完整 release gate 同一提交
  通过：unit `1302 passed, 2 skipped`、guard `42 passed`、R1 `320 passed`、
  golden/fault `19/19`、前端 typecheck/build/bundle-budget 全通过。
- Kali `/home/kali/netsec` 同步到 `22b6b4195` 后使用项目 `.venv/bin/python` 执行同一
  G5.1B 门禁，得到 `65 passed, 0 failed, 0 skipped`、`dirty=false`、`failures=[]`。
  本机清理释放 `17,017,268` bytes，Kali 清理释放 `75,955,782` bytes，远端清理错误为 0；
  本地既有 0-byte ACL 目录按策略保留登记，未写伪结果。
- 本阶段仍为 offline fixture/provider；真实模型、官方平台、云/OSINT 外部 live
  acceptance 继续属于 G5.4A/B，不在本审计中冒充完成。

### G5.2A 安全、隔离、记忆、秘密与资源边界收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g52a-security-isolation-and-resource-boundary-design.md`、
`docs/audit/g52a-security-boundary-audit.md`；实现/测试 clean commit 为
`c660a003f9d625d509287d40e476d3a1ebc68bd8`。

- 新增统一 manifest `tests/fixtures/runtime-v3/g52a-security-boundaries.json` 与门禁
  `tests/gates/runtime_v3_g52a_gate.py`，绑定 `scope_and_roe`、
  `approval_and_authorization`、`memory_isolation_and_redaction`、
  `secret_and_credential_handling`、`artifact_object_material_isolation`、
  `resource_and_project_policy` 六组正反边界；70 个 manifest 节点、pytest 展开 73 个 case。
- 修复 scope canonicalization（无 scheme endpoint、IPv6、wildcard、URL credentials/敏感
  query）；修复 SecretStore owner 文件名碰撞与轮换；项目材料/Git 导入和 seed 统一拒绝
  symlink；ArtifactStore/下载检查 canonical identity、digest 与 symlink；Kernel 持久化
  action/observation/evidence/approval/tool summary/checkpoint 统一红化，report 内容 hash
  保持稳定，official accepted answer 仍作为最终 delivery。
- G5.2A 专项门在 clean commit `c660a003f` 上 `dirty=false`、`passed=true`、
  `failures=[]`，pytest `73 passed, 0 failed, 0 skipped`，六组全部通过；完整 release gate
  同一提交通过：unit `1318 passed, 2 skipped`、guard `42 passed`、R1 `320 passed`、
  golden/fault `19/19`、前端 typecheck/build/bundle-budget 全通过。
- Kali `/home/kali/netsec` 同步到 `c660a003f` 后使用项目 `.venv/bin/python` 执行同一
  G5.2A 门禁，得到 `73 passed, 0 failed, 0 skipped`、`dirty=false`、`failures=[]`。本机清理
  释放 `26,414,427` bytes，Kali 清理释放 `78,536,223` bytes，错误为 0；本地既有 0-byte ACL
  空目录按策略保留登记。
- 本阶段验证为 offline/canonical fixture；不调用真实外部模型、云账户或官方平台。G5.2B
  继续处理并发/写锁/lease/幂等/cleanup/readback 与跨 VM staging。

### G5.2B 并发、清理证明与跨 VM staging 边界收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g52b-concurrency-lease-cleanup-and-staging-boundary-design.md`、
`docs/audit/g52b-concurrency-staging-audit.md`；最终实现/测试 clean commit 为
`9b55090c1f855e4e65d9304914d79c034f0f7590`；最终文档/clean gate commit 为
`7afef44882db4efa0598cf5ff21af5a52e2b92fa`。

- 新增统一 manifest `tests/fixtures/runtime-v3/g52b-concurrency-staging-boundaries.json` 与门禁
  `tests/gates/runtime_v3_g52b_gate.py`，绑定 `concurrency_and_target_arbitration`、
  `leases_fencing_and_idempotency`、`approval_cleanup_and_readback`、
  `provider_lifecycle_integrity`、`remote_staging_and_material_boundaries` 五组 54 个节点。
- 生产修复只落在统一边界：per-target 读写门（只读共享、mutation 独占）与 Process 共享
  Run 目标仲裁；恢复后重新证明 `cleanup_verified`，伪造/缺证/指纹不符降级 pending；
  Provider 平台生命周期字段净化；process `cwd` 默认绑定任务 workspace；材料/远端 staging
  marker 移出 Agent workspace、绑定 manifest/runner identity、原子落盘并拒绝 symlink；
  SSH staging 校验 archive 成员、修复 trap 引号并在 scp 失败时清理远端临时归档。
- 第一次完整 release gate 暴露 G5.1A 固定 evidence ID 被重算的回归；修正提交
  `9b55090c1` 保留明确 evidence ID、只强制重绑平台 observation/target，未修改 oracle。
- G5.2B 专项门在 clean commit `9b55090c1` 上 `dirty=false`、`passed=true`、`failures=[]`，
  pytest `54 passed, 0 failed, 0 skipped`，五组全部通过；完整 release gate 同一提交通过：
  unit `1342 passed, 2 skipped`、guard `42 passed`、R1 gate `320 passed`、前端 typecheck/
  build/bundle-budget 全通过。
- Kali `/home/kali/netsec` 同步到 `9b55090c1` 后使用项目 `.venv/bin/python` 执行同一
  G5.2B 门禁，得到 `54 passed, 0 failed, 0 skipped`、`dirty=false`、`failures=[]`；报告回读
  至 `output/audit-g52b-kali-gate.json`。首次阶段清理本机释放 `7,142,750` bytes、Kali 释放
  `1,359,246` bytes，13 个既有 0-byte ACL 目录按策略保留登记。最终文档提交同步后，本机与
  Kali 再次执行同一 G5.2B 门禁均为 `54/54`、`dirty=false`；控制面重启后 `/health` 为
  `status=ok`、`build_revision=7afef4488`。最终复核清理本机再次释放 `1,366,308` bytes、
  Kali 再次释放 `1,359,246` bytes。
- 本阶段仍为 offline deterministic provider/runner fixture；SSH staging 命令与清理路径不冒充
  真实跨 VM live acceptance，真实模型/平台 live 仍归 G5.3–G5.4。

### G5.1–G5.2 进入 G5.3 前独立复核（2026-12-22）

状态：**VERIFIED / 可进入 G5.3A**。复核报告见
`docs/audit/r5-g51-g52-recheck-2026-12-22.md`；修复 clean commit 为
`cd62cba9664201a6403aa7efe7c75b30c5f47f74`。

- G5.1A multi-agent golden trace 改为真实 `ToolRuntimeAdapter -> ToolRuntime` 路径并经过
  PolicyEngine/ArtifactStore；gate 新增 `required_outcomes` 与四场景必需域校验。
- G5.1B gate 强制每域 `known_boundary`；14 域 / 19 Role / 47 packs / 114 unique 真值不变。
- G5.2A 修复跨 IPv4/IPv6 scope 的 `TypeError` 与 `scope_hash` 混合端口排序崩溃；修复
  SecretStore 同秒连续 rotate 覆盖归档密钥；manifest 增至 74 节点，pytest 77/77。
- G5.2B 修复项目材料 seed 中断后续跑失败与冲突文件被覆盖；manifest 增至 56 节点，pytest 56/56。
- clean commit `cd62cba96` 本机四门：G5.1A `10/10`、G5.1B `65/65`、G5.2A `77/77`、G5.2B
  `56/56`；完整 release gate：unit `1348 passed, 2 skipped`、guard `42`、R1 `322`、前端全通过，
  `failures=[]`。Kali 同提交四门同结果且 `dirty=false`。
- 阶段清理本机释放 `7,116,401` bytes、Kali 释放 `1,359,606` bytes，`errors=[]`；本机 13 个
  既有 0-byte ACL 目录按策略保留登记。复核未改变统一 Agent 架构或放宽任何 oracle。

### G5.3A 性能、缓存、上下文与成本测量基线收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g53a-performance-cache-context-cost-baseline-design.md`、
`docs/audit/g53a-performance-cache-context-cost-audit.md`；实现/测试 clean commit 为
`6e35493a6c0884a2443ffbd42369f1e86600dacd`。

- 在既有 canonical `HarnessMetricsReport` 上新增 `tool_latency`，并为 context 增加
  window/watermark、超水位样本、prompt 水位比、compaction retained ratio 与 target
  overrun；`RunContextCompaction` 持久化 watermark/target/retained tokens、`target_met`
  与 `overrun_reason`，旧 `/1` 事件保持可恢复，不补造缺测字段。
- `0.25` 明确为“压缩后保留到水位的 25% 以内”，不是“压缩掉 25%”；900K profile 的
  watermark/target 为 `316,800/79,200`，1M 的 watermark 为 `320,000`。不可拆分最小 pair
  超 target 时完整保留并记录 `unsplittable_minimum_tail`。
- 工具延迟只由 canonical `ToolInvocation.started_at/completed_at` 投影；缺测、缺 identity、
  重复 start、非法或倒序时间戳不折成 0，也不产生负延迟；无样本时统计字段保持 `None`。
- 新增独立 measured baseline（`netsec.runtime_v3_g53a_metrics_baseline/1`）与
  `runtime_v3_g53a_gate`，绑定 19 个 unit/contract 节点；hard contract 固定 cache floor
  `0.90`、retained ceiling `0.25`、context/stable-prefix/latency missing 均为 `0`，并以
  500ms 作保守离线 p95 ceiling；未替换或放宽既有 bootstrap `metrics-baseline.json`。
- 真实 Kernel/ToolRuntime steady workload 产出 7 次模型调用、6 次工具调用、1 次 compaction、
  steady cache `0.95`、contract/duplicate failure `0`；修掉重复动作为缓存复用而少测的真实
  问题，并把 compaction 测量拆到独立模块以守住 900 行边界；同时修复 fast gate 在干净工作区
  硬编码不存在 `.pytest-tmp` 父目录的问题。
- 本机与 Kali 在该 clean commit 上 G5.3A 门均为 `19 passed, 0 failed, 0 skipped`、
  `dirty=false`、`failures=[]`；Kali 报告回读为 `output/audit-g53a-kali-gate.json`。本机完整
  release gate：unit `1359 passed, 2 skipped`、guard `42`、R1 `322`、前端 typecheck/build/
  bundle-budget 全通过，`failures=[]`。
- 控制面重启后 `/health` 回读 `status=ok`、`build_revision=6e35493a6`；阶段清理本机释放
  `14,689,319` bytes、Kali 释放 `516,764` bytes，`errors=[]`（本机 13 个既有 0-byte ACL
  目录按策略保留）。本阶段是 offline 测量基线，不冒充 G5.4A/B 真实模型或官方平台 live。

### G5.3B 持续作业、多项目/多会话压力与 SLO Ratchet 收口（2026-12-22）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g53b-sustained-pressure-and-slo-ratchet-design.md`、
`docs/audit/g53b-sustained-pressure-slo-ratchet-audit.md`；实现/测试 clean commit 为
`2a66c8f9cb23fa3e1b78118de47bcff6fc352d9a`。

- Sustained 后台续跑现在共用 ProductService 的同一个 `RuntimeV3AdmissionService`，每次启动
  reserved Run 都重新读取 live global/project/session/resource 容量；`planned/running/paused`
  都计入占用，恢复同一 Run 使用 `exclude_run_id` 防止自锁。容量阻塞保留原 `run_id` 并等待
  后续重试，不复制 Run 或伪造终态。
- `runtime_v3_operations` 新增持久 `status` 列与索引，旧库事务回填；非终态查询在 SQL 先过滤，
  coordinator tick 不再被终态历史饿死且不再固定截断 2000 条。
- Runtime store 新增 `(status, updated_at)` 索引与无 500 条窗口的 `runs_by_statuses`；admission
  只查 active 状态，`recover_running` 可接管 505 条终态历史后的旧 orphan，retention 可清理
  501/505 条历史之外的所有旧终态文件，同时保留 event/checkpoint 真值与 active/cutoff 内文件。
- 修复取消尚未创建 runtime row 的 reserved Run 时 operation 卡在 waiting/cancel_requested 的
  根因；现在未创建 link 诚实标记 cancelled，后续 tick 永不重启。SQLite WAL 只在初始化时设置，
  避免并发连接重复切换 WAL 的写锁争用。
- 压力 suite 以真实 RunManager/coordinator/admission/SQLite 覆盖 3 项目 × 2 会话 × 2 有界
  Run：12/12 唯一 Run 完成、peak active=3、active/project/session overcommit 全 0、capacity
  block 真实发生、跨项目/会话与前驱串链全 0；另覆盖取消隔离、501/505 长历史重启接管与
  retention。G5.3B baseline 绑定 G5.3A cache/context/latency ratchet，只允许收紧。
- clean commit 本机与 Kali G5.3B 门均为 `33 passed, 0 failed, 0 skipped`、`dirty=false`、
  `failures=[]`；本机完整 release gate：unit `1372 passed, 2 skipped`、guard `42`、R1
  `322`、前端全通过。Kali 报告回读为 `output/audit-g53b-kali-gate.json`；控制面重启后
  `/health` 为 `status=ok`、`build_revision=2a66c8f9c`。
- 阶段清理本机释放 `52,169,640` bytes（另清理 10 个已知 g53b 临时目录 `24,099,622` bytes），
  Kali 释放 `6,879,201` bytes，`errors=[]`；本机 13 个既有 0-byte ACL 目录按策略保留。
  本阶段仍为 offline 真实组件压力验收，不冒充 G5.4A/B 外部模型或平台 live。

### G5.4P 产品展示、操作面与真实 API/浏览器联调收口（2026-12-22）

状态：**VERIFIED**。详细设计见
`docs/design/g54p-product-experience-and-integration-design.md`；功能实现/clean gate 提交为
`70282c0023255372c1b857bab8a6eec3f2cc76c5`（前置实现提交 `8cd5505ec`，后续视觉校准
`f62de6c0f973d797e27fe80a1d02294301bb0d9e`）。

- 功能区体验升级：`ProductMessagePanel` 富状态面板、项目上下文信息条、Agent MissionDeck、
  全宽空态引导与 390px 响应式操作流；不重写原 Shell 的品牌主题。
- 视觉复核修正：按用户反馈撤回深色导航、海军蓝项目条、青绿主题、侧栏 Runtime 卡与自建背景，
  恢复原浅色蓝白产品风格；新增组件只复用 `--accent`、`--accent-2`、`--ink`、`--muted` 等原 token。
- Agent 自由入口改为全宽 Mission Command；空会话壳不再占据首屏，授权确认与启动错误优先占用
  对话主画布；专业模式区分未选择任务与真实 0 次运行；资产/专业页重复的资源准入大面板收为阻塞提示。
- 资产/关系、分析、报告、项目任务、资源目录、知识库、技能与设置均用真实 canonical API 回读；
  关系图增加交互提示与可读字号；知识图谱修复 Cytoscape 清理 React 空态的真实浏览器问题；
  无项目/无任务的指标改成语义化空态，不再以“未提供”占位。
- 联调数据由正式 `RuntimeV3ProductStore` / `RuntimeV3SQLiteStore` 写入 Project、WorkSession、Run、
  ModelDecision（含 usage/context_sample）、Observation、Evidence、Verdict 与 Report；前端不拼接
  Finding/Verdict/Evaluator 或假 KPI。
- 真实 API 浏览器矩阵：11 页面 × 中英文 × 1440/390，共 44 状态，在隔离实例与 Kali 均通过：
  文档横向溢出 0、裸 locale key 0、console/page error 0、非中止失败请求 0；英文 UI 未出现未翻译
  系统文案（隔离 fixture 的任务正文/报告内容不计为 UI 词典）。
- clean gate：unit `1373 passed, 2 skipped`、guard `42 passed`、Runtime V3 R1 `322 passed`、前端
  typecheck/build 与 bundle budget 全通过；`dirty=false`、`failures=[]`。视觉校准提交
  `f62de6c0f` 未改 runtime/harness，复验 `npm build`、定向 fast gate（30 passed）与本机/Kali
  44 状态浏览器矩阵通过。Kali `/home/kali/netsec` 已同步至 `f62de6c0f`，重启后 `/health` 为
  `status=ok`、`build_revision=f62de6c0f`。
- 本机阶段清理 `cleanup_dev_tmp.py --older-than-hours 0 --no-system-temp --apply` 释放
  `10,337,619` bytes、`errors=[]`；13 个既有 0-byte ACL 目录按策略保留。Kali 同步 bundle 与临时产物
  在最终同步后清理。本阶段不调用真实模型或外部平台，G5.4A/B live acceptance 仍在其后执行。

### G5.4P 展示、i18n 与交互复核补正（2026-12-23）

状态：**VERIFIED（补正提交 `90c5d4336a98775418454d346ddc47c8c00fab33`，clean release gate 通过）**。
2026-12-23 按真实操作员路径重新打开 11 页面及关键抽屉、筛选与窄屏状态，确认前次
G5.4P 验收对交互/边界状态的深度不足，并关闭以下真实缺口：

- 语言闭环：界面 locale 通过 `response_language` 贯通 Agent 对话、专业模式、Quick Start、
  WorkSession/Run API、`TaskSpec`、`ModelVisibleContext` 与子 Agent；系统 Prompt 约束模型
  生成内容跟随所选语言，保留命令、代码、工具/能力 ID、hash、协议字段、URL 与原文；
  确定性报告的标题、状态与兜底文案使用同一语言。系统 UI 与项目/证据/外部语料原文分开
  判定，历史报告不回写。
- 报告交付面：Run Report 将 canonical Markdown 作为主阅读区，来源/哈希收进技术详情；
  确认发现与 ProofChain 消除标题/摘要重复，主卡长 ID 使用紧凑显示并保留悬停原文。
- 操作面和配置面：Agent 对话上下文栏提供运行中/暂停态的暂停、恢复、取消控制；主 Agent
  角色目录修正为可委派；关系表新增等价“查看来源”入口；核心 Select 补齐 aria-label；
  Skill 详情展示逻辑资源 URI，UI 新建 Skill 写入 `runtime/approved-skills`，不污染
  Git 跟踪的 `skills/` 语料。
- 分析与上下文：项目分析与 Run Harness 卡展示累计/稳态缓存对照、冷启动样本、上下文水位、
  压缩保留比与超目标次数、活跃/常驻工具、工具面切换与工具延迟 P95/均值/最大值；上下文
  检查器增加独立 Harness 诊断区，缺测不折算为 0。
- 窄屏：390×844 的 Agent 对话压缩重复概览与装饰内容，项目元数据改为组件内横向滚动，
  目标 composer 完整位于首屏（实测 top=627、bottom=785）；项目任务与报告在窄屏选择后
  自动定位详情，避免列表与详情相隔多屏。
- 验证：补正提交 clean gate 通过：unit `1379 passed, 2 skipped`、guard `42 passed`、Runtime V3
  R1 `322 passed`、前端 typecheck/build 与全部 i18n/格式/bundle 合同通过，`dirty=false`、
  `failures=[]`。隔离真实数据实例 11 页面 × zh-CN/en-US × 1440/390 共 44 状态矩阵：
  文档横向溢出 0、裸 locale key 0、console/page error 0、非中止失败请求 0；英文界面除
  外部 Skill 语料中的厂商专名“瑞数”外无中文系统文案。证据抽屉、关系表来源检查器、报告
  Markdown 主区、移动端 composer 与选择后详情定位均经真实浏览器操作验证。
- 诚实边界：既有 fixture 的任务正文、证据、报告和历史数据保留源语言；本轮不调用真实模型，
  不将离线/浏览器检查冒充 G5.4A/B live acceptance。

### G5.4A 前置设计与操作面收口（2026-12-23）

状态：**独立二次复核后前置设计与实现 VERIFIED；G5.4A live acceptance 仍为 TODO，未用 fixture 冒充 live**。
代码提交 `48b157b13`、收口提交 `df2628cdb`，独立二次复核补修 `c44b0368f`，全页面深查补修 `858e5a930`，文案收口 `704fe384f`，Kali 发布绑定 `704fe384f`；完整 clean gate 在 `858e5a930` 上通过：unit `1384 passed, 2 skipped`、guard `42 passed`、Runtime V3 R1 `322 passed`、前端 typecheck/build/i18n/bundle 合同通过，`dirty=false`、`failures=[]`；`704fe384f` 为纯前端文案收口，frontend 合同 `32 passed`、构建/i18n 与浏览器复核通过。

- **G5.4A 设计卡**：`docs/design/g54a-local-lab-live-acceptance-design.md` 明确 DeepSeek Flash
  唯一模型、lab 授权边界、A1 真实主路径、A2 暂停恢复、A3 清理/readback、A4 Sustained
  Operation 可见性、预算/cache/watermark/compaction、证据留存、失败策略与退出条件。
- **Agent 执行语境收口**：项目 `ProjectScopeSnapshot` 增加 `default_target_context` 与
  `default_continuity_mode` 并随配置快照版本化、创建/更新/回读；Agent 对话在 MissionDeck、
  Authorization Card 与直接会话输入区显式显示/允许覆盖本次语境。Live 语境显示 RoE/审批/
  cleanup 警告；competition 必须选择已注册 Adapter，无 Adapter 时前端阻塞且后端仍 fail-closed。
  设计卡：`docs/design/g54p-agent-execution-context-design.md`。
- **Sustained Operation 读取与控制**：新增 typed `SustainedOperationView` 与 project-scoped
  list/get/pause/resume/cancel/signal API；视图合并 Operation snapshot 与 canonical Run events，
  展示当前 Run、wait/signal/next wakeup、runs/steps/elapsed/remaining 预算、last activity、
  pending/unverified cleanup、Run 历史和真实控制。Professional Tracking 与 Project Tasks
  复用同一 `SustainedOperationPanel`；控制/查询均经 project authorizer，无第二状态机。
  设计卡：`docs/design/g54p-sustained-operation-visibility-design.md`。
- **G5.4C 前置设计框架**：`docs/design/g54c-domain-presentation-closure-design.md` 冻结共享展示层、
  10 组/14 域映射、逐域小设计卡模板、真实样本 DoR 与最终 Presentation Ready 验收，避免后续
  漏域或再次以通用面板冒充专业展示；详细高工艺域卡留待 G5.4A 真实样本，不提前伪造。
- **技能归属统一**：G5.4P 设计明确 Skills 页只负责全局技能目录/详情/资源/启用/运行时新建，
  项目级技能归属由 Project Management Resource Policy Matrix 与 Resource Catalog 项目标签
  统一呈现，不再重复第二套入口。
- **真实浏览器复核**：隔离真实数据实例 11 页面 × zh-CN/en-US × 1440/390 共 44 状态：
  0 文档横向溢出、0 裸 key、0 console/page error、0 非中止失败请求；390×844 Agent 页面
  显示 Run context 后 composer 仍完整位于首屏（top=619、bottom=802），项目默认 live/sustained
  可回读；项目编辑抽屉具有默认目标环境/连续性字段；Project Tasks/Professional 中真实
  `operation-audit-sustained` fixture 显示等待/预算/cleanup/Run 历史与 pause/resume/cancel/signal，
  browser pause 后出现 resume，缺少实际执行线程的 resume 诚实落到 `run_resume_failed` 并本地化
  为“Run 恢复失败”，未伪造成功。证据截图：`output/playwright/g54a-prep-agent-run-context-390.png`、
  `output/playwright/g54a-prep-operation-panel-1440.png`。
- **Kali 前置部署回读**：从 clean `65a527100` 重新构建 Web 并生成发布包，SHA256、55 项必需路径、
  SBOM 与入口检查通过；升级前备份远端 `runtime/config`、`runtime/secrets`、`runtime/state`，
  升级中保留 `runtime/`、`artifacts/`、`.venv/`、`apps/web/node_modules/`、`skills/` 与
  `knowledge/`。重启后 `/health` 为 `status=ok`、`build_revision=65a527100411`；OpenAPI 注册
  6 条 Operation 路由，`/runtime-v3/projects` 与 `/app/` 为 200，缺失项目的 Operation 请求为
  404，无 5xx。该回读只证明前置代码与部署一致，不替代 G5.4A live acceptance。
- **阶段清理**：本机释放 `8,869,244` bytes（约 8.46 MiB，剩余约 62.6 GiB），13 个既有
  0-byte ACL 目录按策略保留；Kali 已知临时产物 0 项，剩余约 16.2 GiB，两端 `errors=[]`。
- **独立二次复核与补修（`c44b0368f`）**：在 `ccc863ab3` 上重新跑 clean gate、隔离产品 API
  真实浏览器流程与 44 状态矩阵，发现竞赛无 Adapter 时授权确认按钮仍可点击；`c44b0368f` 将
  `runContextBlocked` 接入按钮禁用并更新前端合同断言。浏览器确认无 Adapter 时 `disabled=true`
  且无新增 `/runs` 请求，切回 Live 后恢复可点击；真实 API 创建的 Sustained Operation 完成
  pause/resume 读回，缺少执行线程时诚实显示本地化 `Run resume failed`，不冒充成功。复核后
  clean gate 为 unit `1383 passed, 2 skipped`、guard `42`、R1 `322`、frontend 全通过，
  `dirty=false`、`failures=[]`；44 状态 `overflowStates=[]`、`bareKeyStates=[]`、`failures=[]`，
  英文界面仅外部语料原名“瑞数”。截图：`output/playwright/g54a-ready-confirm-blocked-1440.png`。
  Kali clean `c44b0368f` 发布包 SHA256/55 路径/SBOM/入口通过，`/health` 为
  `build_revision=c44b0368f1de`，`AgentChatPage-BnTmDVtl.js`、`/app/`、`/runtime-v3/projects`
  为 200，缺失 Operation 为 404；本机清理释放 `8,424,341` bytes、Kali 暂存删除，两端
  `errors=[]`。G5.4A/B/C 真实 live 仍保持 TODO。
- **全页面与展开操作面板深查（`858e5a930`）**：用隔离 API 创建 `surface-live` 项目、Agent 会话、
  Sustained Operation、6 资产/4 覆盖/1 发现/5 关系/2 报告的归档 Run、项目材料与知识文档，实测
  11 个工作区及主要抽屉/折叠/标签/Modal/操作：项目管理各配置抽屉与材料导入归档、专业模式任务表单、
  项目任务 8 个详情标签与 Operation 控制、资产四标签/关系图与表/来源抽屉、报告双模式/技术折叠/
  证据抽屉/失败 Run 切换、知识三主标签与文档四标签、技能详情与新建、资源目录、设置 8 域与
  MCP/数据/工具全部子标签、移动导航。发现并关闭项目级 catalog 未继承项目默认语境、以及部分覆盖
  仍显示“尚无攻击面覆盖”两个问题；fail-first 定向测试 `67 passed`。复核后 clean gate
  `858e5a930`：unit `1384 passed, 2 skipped`、guard `42`、R1 `322`、frontend 全通过，
  `dirty=false`、`failures=[]`；44 状态 `overflowStates=[]`、`bareKeyStates=[]`、
  `cjkEnglishStates=[]`、`failures=[]`。Kali 发布绑定 `858e5a930`，`/health` 为
  `build_revision=858e5a930d85`，新前端资源与核心路由回读通过。截图：
  `output/playwright/g54a-deep-projects-gap-suggestion-1440.png`、
  `output/playwright/g54a-deep-professional-project-defaults-1440.png`。本机清理释放
  `22,825,464` bytes、Kali 暂存删除，两端 `errors=[]`；本地预览缺少 Conda 的 markitdown 但原生
  Markdown 摄取成功，Kali `.venv` 已确认具备该包。G5.4A/B/C 真实 live 仍保持 TODO。
- **文案口径收口（`704fe384f`）**：设置首页未配置模型状态由“未保存”统一为既有
  `settings.model.notConfigured`（待配置 / Not configured），删除废弃的 `generated.notSaved`；
  frontend 合同 `32 passed`、完整前端构建/i18n（4690 key）通过，真实浏览器中英文验证。Kali 已发布
  `704fe384f5ed`，备份 `/home/kali/backups/netsec-runtime-pre-704fe384f-20261223T125258Z.tar.gz`，
  本机清理释放 `475,136` bytes、Kali 暂存删除，两端 `errors=[]`；后端与运行语义未改。
- **诚实边界**：本阶段只完成 G5.4A 之前的页面/功能/设计前置与浏览器验证；未调用真实模型，
  G5.4A/B/C 仍按路线保持 TODO。G5.4C 各域高工艺设计卡在真实样本后补齐，当前无无归属设计遗漏。

### G5.4A Provider 鉴权历史阻塞（已解除）

状态：**历史 BLOCKED（external provider authentication），现已解除**。当时证据见
`docs/audit/g54a-live-provider-auth-blocker.md`。

- 已完成的非模型前置：Kali `/health` 正常（`build_revision=704fe384f5ed`），`/system/status`
  回读 `provider=deepseek_official`、`model=deepseek-flash`、`configured=true`、
  `fallback_active=false`、LiteLLM 可用；运行时无活跃 Run/lease，资源准入 `can_start=true`；
  本机 Docker `netsec-lab-dvwa` 监听 9100，Kali 对 `http://192.168.78.1:9100/login.php`
  返回 200；`scripts/check_dvwa_preflight.ps1` 通过（health/0 active run/security=low/
  uploads empty/login session/DVWA PRECHECK OK）。
- 真实 `POST /model-provider:check`（`live_probe=true`、`include_tools=false`）返回
  `probe_status=failed`、`LLM API HTTP 401` / `authentication_error`（凭据无效，未记录密钥）。
  按设计停止重试，不切换 Pro/其它模型，未创建生产项目或 Run；A1–A4 与真实证据/报告/缓存/
  清理验收均未执行，不能记为 VERIFIED。有效 Flash 凭据恢复并重新得到 `probe_status=ok` 后，才
  从项目授权与 A1–A4 继续。
- 本轮清理：本机与 Kali 均运行清理脚本，释放 0 bytes，两端 `errors=[]`（本机保留 13 个既有
  0-byte ACL 目录；临时 SSH 隧道已关闭）。

### G5.4A 本地授权 Lab 真实 Flash Live Acceptance 收口（2026-12-23）

状态：**VERIFIED**。设计卡与完整审计见
`docs/design/g54a-local-lab-live-acceptance-design.md`、
`docs/audit/g54a-local-lab-live-acceptance-audit.md`；最终运行时代码提交为
`19d7afd92dfb5776105649838891c3b69a4bd1c4`。

- 操作员在 Kali SecretStore 注入有效 DeepSeek Flash 凭据后，真实 live probe 恢复为 `ok`；
  `/system/status` 保持 `deepseek_official / deepseek-flash`、`fallback_active=false`、
  LiteLLM 可用。密钥未进入仓库、日志、报告或审计证据。
- **A1** `v3-318abe58c3794b7f8afccc3dbbc720a4`：从 Agent 对话授权卡启动，真实 Flash 完成
  DVWA 根路径 302 与 `/login.php` 200 的只读证据路径，最终 `succeeded /
  objective_verified`；6 turns、5 observations、3 evidence、0 duplicate、0 contract failure、
  report final。稳态 cache `93.55%`（5 samples，>=90%），最大 context 21,202 / watermark
  316,800，stable-prefix 变化 0、compaction 0。
- **A2** `v3-e908c703dbeb42f48e5c01eb6831e5d2`：浏览器暂停在 sequence 82，checkpoint=82、
  lease 释放；浏览器继续写入 sequence 83 `run.resumed`（`event_cursor=82`、幂等键
  `operator-resume:<run>:82`），继续到 `succeeded / objective_verified`，23 turns、9 evidence、
  0 duplicate、稳态 cache `91.96%`、最终 checkpoint=145、无残留 lease。
- **A3** `v3-d583d57c53e5479092864e75840e6281`：真实 loopback 状态服务上完成两轮基线、可逆变更、
  补偿恢复与同路径读回；`mutation.readback` 分别位于 sequence 39 与 111，cleanup 状态均为
  `cleanup_verified`，运行前后与完成后实际 GET 均为 `{"state":"baseline"}`，
  `cleanup_unverified_terminal_events=0`；最终 `succeeded / objective_verified`。
- **A4** Sustained Operation：`operation-76d9a0dd61dc41b688ddff383490b8e2` 完成 Operation 暂停/恢复；`operation-adb8f0f6776f47adabac37aae4b69174`
  在 `waiting/signal/user_input` 状态通过面板发送信号并从 Run sequence 12 恢复至成功；
  `operation-930eb232cef24ddb9771bfa2c46fb646` 从浏览器确认取消，Operation/Run 均 `cancelled`。预算回读
  `max_runs=8`、`max_total_steps=1024`、`max_duration_seconds=86400`，cleanup clear，
  终态 lease 无活跃占用；waiting signal 的 next wakeup 为空且未伪造 timer。
- **根因修复**：`de06d1815` 冻结环境 resume 409；`f7dd7cbeb` 模型可见命令
  `invoke_via/effect_class`、HTTP 能力边界与 cleanup/policy 反馈；`e8580a73b` Context Inspector
  英文桌面溢出；`8fe98be67` / `19d7afd92` 窄屏 Reports 单列网格与长 ID 换行。每项均先失败回归，
  未放宽门禁或修改验收 oracle。
- **最终门禁**：clean commit `19d7afd92dfb5776105649838891c3b69a4bd1c4` 上运行
  `release_regression_gate.py` 得到 `dirty=false`、`passed=true`、`failures=[]`；unit
  `1387 passed, 2 skipped`、guard `42 passed`、R1 gate `322 passed`、frontend typecheck/build
  与全部 i18n/标签/分页/值/格式/分析/bundle-budget 合同通过。结果保存于
  `output/g54a-final-release-gate.json`。
- **Kali 与浏览器**：最终包部署为 `build_revision=19d7afd92dfb`（`dirty=false`）；
  11 路由 × 1440×1000/390×844 × zh-CN/en-US 共 44 状态全部 0 横向溢出、0 裸 i18n key、
  0 page error、0 失败请求、0 console error。证据目录为 `output/acceptance/g54a-*` 与
  `output/playwright/g54a-final-*`；清理实验服务、临时脚本与检查副本已删除。本机清理
  30 项、释放 `17,593,776` bytes（13 个既有 0-byte ACL 目录按策略保留）；Kali 清理脚本
  错误为 0，并删除 12 个退场部署包/SHA 旁文件释放 `87,715,565` bytes，保留当前发布包。

### G5.4C 领域深度与最终展示面收口（2026-12-23）

状态：**VERIFIED**。设计与证据见 `docs/design/g54c-domain-presentation-closure-design.md`、
`docs/design/g54c-domain-result-cards.md`、`docs/audit/g54c-domain-presentation-closure-audit.md`；
最终代码提交 `c2ff3f635ff3eb3af5ed0e8ea772e96c08fa1751`。

- **共享结果链**：统一采用
  `Capability handler → NormalizedCapabilityResult → typed API → CapabilityResultPanel → 10 组展示注册表`；
  不增加领域 workflow、Kernel/Judge/Evaluator 分支，不从文本解析 Finding/Verdict，不伪造官方
  Evaluator 成功。
- **10 组 / 14 域**：Recon/OSINT、Web/API、Whitebox/Vuln/Repair、Crypto/RE/Pwn、
  Forensics/Adversarial、Host/AD、Cloud/IAM/Exposure、Supply Chain/SBOM/Build、
  Exploitation/E2E/Sustained、Competition/Benchmark/Evaluator 均有 typed 字段优先级与限制状态；
  未知 `result_kind` 保留在“其他能力结果 / 未分类观察”。前端合约验证 110+ 公开能力的输出映射。
- **API 与页面**：`capability-results` 支持 `run_id/result_kind/capability_id/asset_type/asset_value`
  有界过滤，默认最新优先且过滤先于分页；Assets 新增能力结果页签，资产抽屉按规范资产值精确回查，
  Run 详情新增能力结果页签；结果卡展示交付/覆盖摘要与首个信号，完整抽屉展示边界、证据、产物与
  有界原始 JSON。
- **浏览器修复**：修复分页未绑定 total、默认旧结果先返回、未知组不可筛、资产大小写/尾点匹配、
  空分区只显示标题、资产抽屉长 ID 横向挤压、加载时页签假 0；均为浏览器实测或合同测试发现，
  未放宽任何门禁。
- **最终门禁**：clean commit `c2ff3f635` 上 `release_regression_gate.py` 得到
  `dirty=false`、`passed=true`、`failures=[]`；unit `1389 passed, 2 skipped`、guard `42 passed`、
  R1 gate `322 passed`、前端 typecheck/build 与全部合同通过。首轮门禁出现一次 Windows 临时
  目录 `os.replace` 的 `WinError 5`，单项复跑通过后同提交干净重跑全绿，未改门禁标准。
- **Kali 与浏览器**：部署 `build_revision=c2ff3f635ff3`（当前包
  `netsec-agent-runtime-v3-feat-runtime-v3-capability-expansion-c2ff3f635.zip`）。真实项目
  `g54a-dvwa-live` 62 条结果、12 张卡/页、6 页；类型/域/能力筛选、结果抽屉、资产精确回查
  与 Run 结果页中英文均通过。11 路由 × 1440×1000/390×844 × zh-CN/en-US 共 44 状态：
  0 横向溢出、0 裸 key、0 page/console error、0 失败请求；资产抽屉内部 `480/480` 无溢出。
  证据：`output/acceptance/g54c-ui-audit.json`、`output/playwright/g54c-*`。
- **清理**：本机清理 14 项、释放 `7,736,623` bytes、`errors=[]`（13 个 0-byte ACL 目录按策略
  保留）；Kali 清理 0 项、`errors=[]`，剩余约 `17.10 GB`，删除 4 个临时部署目录和 8 个退场
  zip/sha 文件（约 `87.84 MB`），仅保留当前包与校验文件；会话与 SSH 隧道已关闭。
- **诚实边界**：真实 Web/Recon/OSINT/执行结果与完整 10 组/14 域注册表已验证；官方平台、云
  账户、外部 OSINT 凭据与官方 Evaluator 的 live acceptance 仍归 G5.4B（TODO），未用 fixture
  冒充；G5.5A 随后单独收口，G5.5B 仍为 TODO 并依赖 G5.4B。`skills/`、`knowledge/` 未改动。

### G5.5A 能力矩阵、架构边界、扩展规范与无遗留审计（2026-12-23）

状态：**VERIFIED**。设计卡与审计见
`docs/design/g55a-capability-matrix-architecture-closure-design.md`、
`docs/audit/g55a-capability-architecture-closure-audit.md`；最终实现提交
`d9ec4214971cc9d48810049ffd2405c7eb8f4b8d`。

- **能力真值**：在 clean registry 上核对 47 packs / 110 pack-declared / 114 unique /
  16 resident base / 17 builtin / 111 output-kind mappings；每个公开 pack capability 的
  `output_kinds` 均与映射表一致，metadata 不含固定 workflow/tool-sequence 控制键。
- **14 域闭合矩阵**：`tests/fixtures/runtime-v3/g55a-capability-closure.json` 为 14 域绑定
  `known_boundary`、状态、disposition、surface owner、boundary owners、R5 claim 与 evidence；
  与 G5.1B manifest 逐字对齐。28 号矩阵补齐 Supply Chain 行与 owner/disposition 列。
- **无未归属项**：4 个 `partial` 域（`whitebox_vuln_repair`、`reverse_pwn`、`adversarial`、
  `integrated_pentest_e2e`）均有明确 owner（`post_R5_extension`，集成链路同时保留 `G5.4B`）；
  外部 live 项均归 `G5.4B`；空/未知 owner、边界漂移、缺矩阵行、缺 evidence 均让 gate
  fail-closed。
- **扩展演练**：只用测试内声明式 pack/provider、Skill、AgentProfile、DomainAgentSurface、
  ExecutionPreset，经原 `ToolRuntime → Observation → Evidence/Artifact → normalize_observation`
  与 `RuntimeV3HarnessRegistry.apply_task` 执行；默认注册表保持 47/114 不变，注入后为 48/115，
  未知结果保持 `unclassified=true`，生产源码扫描无演练 token。`c2ff3f635..d9ec42149` 对
  `agent/services/apps/configs/deploy/scripts` 的差异为空。
- **门禁与修复**：新增 `runtime_v3_g55a_gate.py` 与专项测试。clean commit 上
  `g55a_gate` 为 125/125（0 skipped、`failures=[]`），G5.1B 独立重跑 65/65；修复 G5.1B gate
  子 pytest 未强制 UTF-8 导致 Windows GBK 控制台在失败输出时抛 `UnicodeEncodeError` 的问题，
  未改任何断言/阈值。完整 release gate 在同一提交 `d9ec42149` 上 unit `1394 passed, 2 skipped`、
  guard `42 passed`、R1 `322 passed`、frontend typecheck/build 全通过，`dirty=false`、
  `passed=true`、`failures=[]`。
- **清理**：本机清理 14 项、释放 `7,654,703` bytes、`errors=[]`（13 个 0-byte ACL 目录按策略
  保留）；Kali 清理 0 项、`errors=[]`，剩余约 `17.60 GB`。本阶段无生产运行时变更，Kali
  `/health` 保持 `build_revision=c2ff3f635ff3`、`status=ok`；G5.4B live 与 G5.5B 发布冻结仍为
  TODO，未以离线演练冒充 live。

2026-12-21 对 V4.1–V4.4 又做了一次独立交叉复核并关闭补口：资产覆盖/发现分页与筛选、
资产/覆盖/发现的 `artifact_ids` 投影、`evidence.bound` replay 绑定、Assets/Analytics 到
Reports 的选中 Run handoff、离线错误文案和文档字段漂移均已修正；复核 clean gate 提交
`11c083df9bf3a4077b6708b41f01f69393589360` 通过（unit `1190 passed, 2 skipped`、guard `42`、
R1 gate `310`、golden/fault `19/19`、前端全合同通过，`dirty=false`、`failures=[]`）。
详细记录见 `docs/audit/v4.1-v4.4-closure-recheck-2026-12-21.md`。

## 阶段路线归属

R3.5、R3.6、R4.0–R4.2 已正式纳入 `docs/design/r0-implementation-roadmap.md` §2.1 的
插入收口阶段；本台账记录其设计、实现提交与验收证据，不替代路线图的阶段/任务编号。
R4 主体任务的正式编号仍为 V4.1–V4.7，`R4.3+` 不是正式任务编号。

2026-12-20 已完成前序插入阶段复核与 V4.1–V4.7 基线对账：

- R3.6、R4.0–R4.2 的运行时/合同/API/测试/Kali 证据复核通过，保持 `VERIFIED`；
- R3.5 的仓库分层、V2 运行时退场和依赖边界继续有效；原审计登记的旧 settings action 映射、
  前端 V2 语料与旧设置字段已在 `b6257ab4c`、`1649674a4` 清零，机械检查与完整门禁通过；
- 该次对账是 V4.1 开工前的基线快照；其中 V4.1 的缺口已按
  `docs/audit/v4.1-implementation-audit-2026-12-15.md` 收口为 VERIFIED；后续 V4.2、V4.3、
  V4.4、V4.5、V4.6、V4.7 均已另行收口，R4 主体任务全部为 VERIFIED。

## 阶段状态

| 阶段 | 范围 | 权威设计 | 验收状态 |
| --- | --- | --- | --- |
| R0 | Preset × Role、AgentInstance/委派、能力披露、上下文/记忆、多环境模型与路线图 | `docs/design/agent-harness-blueprint.md`、`r0-design-decisions.md`、`r0-implementation-roadmap.md` | 已确认 |
| R1 | Runtime V3 Kernel、Harness、工具运行时、上下文压缩、四层记忆、竞赛/持续运行、指标与 golden/fault 门 | `docs/runtime-v3-contracts/12-21`、`docs/design/h-m*` | 已收口 |
| R2 | 产品数据基础：Project、不可变配置快照、WorkSession、资源策略、能力结果归一化与项目读模型 | `docs/design/r2-product-data-foundation-design.md` | 已收口 |
| R3 | 统一产品工作台：项目管理、专业模式、项目任务、Agent Chat、EvaluatorTrace、AgentTree | `docs/design/r3-product-workbench-design.md` | 已收口 |
| R3.5 | 项目级仓库、依赖边界、V2 退场、测试/门禁归位、V3 兼容债务清除 | `docs/design/repository-architecture.md` | **已收口（代码与本机形态）** |
| R3.6 | 恢复 V3 Web Intelligence 服务边界；Knowledge 默认 BM25 + SQL graph；Hybrid 显式启用；设置页与部署接入 | `docs/design/r3.6-web-intel-and-knowledge-retrieval.md` | **已收口** |
| R4.0 | 统一成熟模型网关与目录、思考强度透传、配置职责拆分、token/上下文/缓存基础 | `docs/design/r4.0-model-and-project-input-foundation.md` §2 | **已收口** |
| R4.1 | 项目级文件/源码包/Git 仓库材料、Run 冻结清单、工作区物化、SSH 哈希校验与 `workspace.git.*` 能力包 | `docs/design/r4.0-model-and-project-input-foundation.md` §3 | **已收口** |
| R4.2 | 模型目录设置、角色搜索与思考强度、项目材料面板、Run provenance、双语与布局产品化 | `docs/design/r4.0-model-and-project-input-foundation.md` §4 | **已收口** |
| V4.0 | R4 主体开工前的总体产品能力域、展示面、API/producer、图、配置、i18n 与阶段验收设计门 | `docs/design/v4.0-r4-product-capability-experience-design.md`、`docs/design/v4.1-assessment-plan-and-surface-foundation-design.md`、`docs/audit/v4-perspective-capability-readiness.md` | **设计门已确认；V4.1 前置设计/审计已完成** |
| V4.1 | Assets & Assessment Surface：评估计划/模板/提议、项目总览、资源型准入、攻击面资产/覆盖/关系与多项目多会话基础 | `docs/design/v4.1-assessment-plan-and-surface-foundation-design.md` | **VERIFIED（clean gate `bfad2b00e` + Kali 真实 API/浏览器矩阵）** |
| V4.2 | Run Analytics & Process：项目累计 Harness/cache/异常卡、逐 Run 详情、有界触发规则/公平队列/审计/目标锁与标准 Run 启动 | `docs/design/v4.2-run-analytics-and-process-design.md` | **VERIFIED（clean gate `383894eb5` + Kali 真实 API/浏览器矩阵）** |
| V4.3 | Reports & Evidence：Dossier/Run 双视图、canonical ReportBlock、ProofChain、Evidence/Artifact、Evaluator 与同源导出 | `docs/design/v4.3-reports-and-evidence-design.md` | **VERIFIED（clean gate `274a19cb0` + Kali 真实 API/浏览器矩阵）** |
| V4.4 | Unified Resource Catalog：MCP/Skills/Knowledge 全局目录、项目五类启用矩阵、资源健康与 Assessment/WorkItem 前提 | `docs/design/v4.4-unified-resource-catalog-design.md` | **VERIFIED（clean gate `a18a96e6b` + Kali 真实 API/浏览器矩阵）** |
| V4.5 | System Settings、通用执行预算账本、资源型准入动态策略、触发器全局限额、本地通知出站、真实来源/回读与双语设置页 | `docs/design/v4.5-system-settings-and-global-policy-design.md` | **VERIFIED（独立复核后 clean gate `4a61f95c2` + Kali 真实 API/浏览器矩阵）** |
| V4.6 | Wave A 能力域扩展：Recon/OSINT、Web/API、Crypto、Host/AD、CTF/Benchmark adapter/evaluator、真实 preflight 与双语工具目录 | `docs/design/v4.6-wave-a-capability-design.md` | **VERIFIED（独立复核后 clean gate `4a61f95c2` + Kali 真实 API/浏览器矩阵）** |
| V4.7 | Wave B 能力域扩展：Cloud/Supply Chain 图 producer、Whitebox/Source、SARIF/OSV、Binary/Pwn/Forensics、Adversarial、Host/AD 视角与通用 `result_kinds` 项目投影 | `docs/design/v4.7-wave-b-capability-design.md` | **VERIFIED（clean gate `104725093` + Kali API/真实浏览器矩阵）** |

V4.1–V4.7 已完成并收口；R4 主体任务全部完成。R5 成熟化仍另行处理；不会用当前离线/fixture
收口替代真实外部模型 live acceptance、真实云账户连接器或官方平台 live 门禁。

## V4.2 Run Analytics & Trigger Queue 收口（2026-12-20）

状态：**VERIFIED**。审计见 `docs/audit/v4.2-implementation-audit-2026-12-20.md`。

- 设计提交：`98fb48615`；实现与修复链：`4ebfdabb6` → `4a16fd155` → `b41fa3fda` →
  `383894eb5`（clean code/test HEAD）。
- 已完成：项目累计 `ProjectRunAnalyticsView`、measured/missing telemetry 分离、缺失不写 0、
  累计/稳态缓存切换、真实 Harness/异常卡、逐 Run 详情与过程下钻；TriggerRule CRUD/启停/
  归档/幂等/审计、手动/定时/事件触发、冷却/每日/总量/Token 预算、`stop_condition` 真实停用、
  确认阻塞、租约/公平跨项目出队、同目标写锁续租/终态释放、运行中取消保留锁与启动竞态闭合。
- 产品 schema `/5 -> /6` additive migration；未改 Kernel/Judge/settlement，不新增领域 workflow。
- 干净提交 `383894eb5bf6cffe6fef4f99d1bca2aca24f04ef` 的完整 release gate 通过：
  unit `1174 passed, 2 skipped`、guard `42 passed`、R1 gate `308 passed`、前端 typecheck/build
  与全部 i18n/格式/打包合同通过。
- Kali：`/home/kali/netsec` 同步至 `383894eb5bf`；生产 `127.0.0.1:8000` 与隔离
  `127.0.0.1:18001` 健康启动；隔离库真实从 schema `/5` 升级到 `/6`，四张 trigger/queue/lock
  表存在。真实浏览器覆盖规则创建/编辑打开/启停/入队/取消/归档、定时确认阻塞、确定性
  `running -> succeeded` 回填、Analytics 累计/稳态切换、缺测“未采集”、异常卡与下钻、
  中英文、390px 布局，以及单会话持续轮询 console error=0。
- 不诚实边界：V4.2 不把真实模型解题成功作为验收；浏览器交互中一次由后台调度器启动并被
  取消的 `deepseek-flash` Run 只作为真实调度/取消链路观察，不作为 R5 live acceptance。

## V4.3 Reports & Evidence 收口（2026-12-20）

状态：**VERIFIED**。审计见 `docs/audit/v4.3-implementation-audit-2026-12-20.md`。

- 实现链：`d83f3dbbb` → `0710c09d3` → `274a19cb0`（clean code/test HEAD）。
- 已完成：项目 Dossier/Run Report 双视图、canonical `ReportBlock`、固定 ProofChain、
  Evidence/Artifact 检查器、Delivery/Evaluator 权威状态、Markdown/JSON 同源导出、项目隔离、
  双语和响应式。
- 干净提交 `274a19cb024765ab3dbe58b204e94449697bb374` 的完整 release gate 通过：
  unit `1179 passed, 2 skipped`、guard `42 passed`、R1 gate `308 passed`、前端 typecheck/build
  与全部合同检查通过。
- Kali `/home/kali/netsec` 同步至 `274a19cb024`，生产与隔离实例健康；浏览器覆盖 Dossier、
  Run summary、ProofChain、Evidence drawer、无外部 Evaluator 文案、JSON 导出、英文界面、
  390px 和 console error=0。本轮未调用外部模型，不冒充 R5 live acceptance。

## V4.4 Unified Resource Catalog 收口（2026-12-21）

状态：**VERIFIED**。审计见 `docs/audit/v4.4-implementation-audit-2026-12-21.md`。

- 实现链：`09148cf98` → `e49b8b416` → `a18a96e6b`（clean code/test HEAD）。
- 已完成：统一 MCP/Skills/Knowledge 全局目录与脱敏只读 API、项目五类资源只读启用矩阵、
  配置/投影哈希、受控 MCP Probe、真实错误/空/筛选/禁用/待审批/凭据缺失状态、AssessmentTemplate
  与 WorkItem 资源前提、中英文与 390px 响应式页面；不修改 Kernel/Harness/Judge 主循环。
- 干净提交 `a18a96e6b0cc0f851e490afc932783b41331ec74` 的完整 release gate 通过：
  unit `1188 passed, 2 skipped`、guard `42 passed`、R1 gate `308 passed`、golden/fault `19/19`、
  前端 typecheck/build 与全部合同检查通过，`passed=true`、`dirty=false`、`failures=[]`。
- Kali `/home/kali/netsec` 的运行时代码同步至 `a18a96e6b0c`（后续审计文档提交不改变运行时代码），生产 `127.0.0.1:8000` 与隔离
  `127.0.0.1:18001` 健康；生产 `/runtime-v3/projects` 仍为 `[]`，`/resources` → `/app/resources`
  307/200，目录 API 返回 3 MCP / 136 Skills / 5 Knowledge、141 健康 / 3 需处理；隔离矩阵 API
  返回 `read_only=true` 与五类矩阵。
- 真实浏览器（Playwright/Edge，单会话）覆盖中文/英文、搜索、类型与健康筛选、分页、
  筛选空态、真实空 store 状态、pending/disabled/blocked/credentials_missing 混合夹具、
  MCP Probe（`cve`/`github-security` 各返回 200，探测后未自动批准）、项目只读矩阵、
  策略抽屉入口与 390px 无横向溢出；最终干净页面 console error=0。Probe 期间备份并恢复
  运行目录 MCP 缓存，验收没有留下生产配置修改。本轮未调用外部模型，不冒充 R5 live acceptance。

## V4.1–V4.4 收口交叉复核（2026-12-21）

状态：**V4.1–V4.4 全部保持 VERIFIED**。复核补口提交
`11c083df9bf3a4077b6708b41f01f69393589360`，审计见
`docs/audit/v4.1-v4.4-closure-recheck-2026-12-21.md`。

- V4.1：资产页覆盖/发现真实分页（不再静默截断 100 条）、能力/证据/覆盖状态筛选、
  资产/覆盖/发现的 `artifact_ids`、来源 Run 与来源报告入口、无数据时保留未分类观察语义；
- 通用证据链：修复 `EvidenceLedger.restore_from_events` 不消费 `EVIDENCE_BOUND` 导致 artifact
  绑定在重放中丢失；冲突绑定 fail-closed，并新增 replay/冲突测试；
- V4.2：保留项目级 100 条 Runs 查询 guard，同时基于完整 `scope.run_count` 显示截断说明；
  Runs 查询与其余产品页面错误统一走 `userFacingErrorMessage`；
- V4.3：ReportsPage 消费选中 Run handoff；Assets 确认发现与 Analytics 选中报告都能精确进入
  对应 Run Report；浏览器分别验证 `run-v41-cn-1` 与 `run-v42-trigger-fixture-running`；
- V4.4：设计卡字段名与实际 typed schema 对齐；目录/矩阵/Probe 原有验收保持通过；
- 干净 full release gate（`11c083df9`）通过：unit `1190 passed, 2 skipped`、guard `42`、
  R1 gate `310`、golden/fault `19/19`、前端 typecheck/build 与全部合同检查通过，
  `dirty=false`、`failures=[]`；Kali 生产与隔离实例健康，生产项目库仍为空。

## V4.5 System Settings 与全局运行策略收口（2026-12-21）

状态：**VERIFIED**。审计见 `docs/audit/v4.5-implementation-audit-2026-12-21.md`。

- 设计/实现链：`b4670e0eb` → `b4a005411` → 最终 code/test 提交
  `6c1656f80b89ef0fd5289bc6711fb6ff69328537`。
- 2026-12-21 独立复核修订：修复 mutation cleanup 假闭环与 restoration fingerprint、委派 Role
  模型/上下文冻结、Judge/Verifier fallback 实际路由计量、默认 policy 时间戳、`/system/status`
  真实状态和资源准入前请求校验；最终 clean gate 在 `4a61f95c2` 上通过（unit `1242/2`、
  guard `42`、R1 `320`、golden/fault `19/19`、frontend build 通过、`dirty=false`、
  `failures=[]`），证据为 `output/audit-v45-v46-closure-gate-final.json`；Kali 与浏览器
  readback 见 V4.5 审计 §7。
- 完成通用 Kernel 预算账本（Run + AgentInstance 双层、跨子 Agent/工具/Judge/Verifier 汇总、
  durable event 恢复）、模型配置冻结与预算停机；资源型准入动态读取 policy；全局触发器
  日次数/活跃数/Token 配额；终端通知本地出站、去重、保留裁剪与已读 API；产品 schema
  `/6 -> /7` additive migration 与策略审计。
- 清理真实假配置：角色思考强度/温度/最大输出/预算/fallback chain 均接入真实调用；
  修复角色状态未继承全局预算、`global_tool_call_budget=null`、`ModelProviderStatus.source`
  误报；Settings 增加“运行与配额”域及模型/角色/数据域合同条，中英文与 390px 验证通过。
- 干净完整 gate（`6c1656f80`）通过：unit `1209 passed, 2 skipped`、guard `42`、R1 `316`、
  golden/fault `19/19`、前端 typecheck/build 与全部合同检查通过，`dirty=false`、
  `failures=[]`。
- Kali `/home/kali/netsec` 对齐 `6c1656f80b89`，`/health` 为 `status=ok`、22 个 V3 Role、
  `deepseek-flash`、`model_source=runtime_config`、全局 budgets `1000000/1.5/2000`；旧 V2
  `runtime/config/model-provider.json` 已归档到 `/home/kali/backups/` 并重建 V3 配置；生产
  policy revision 0、通知 0，`/runtime-config` admission 与 policy 一致。隔离浏览器覆盖
  策略保存/回读/审计、通知空/有/已读、双语与 390px 无横向溢出。
- 不诚实边界：未做外部 Webhook/邮件通道，未用离线门禁冒充真实模型 T5 live acceptance。

## V4.6 Wave A 能力域扩展收口（2026-12-21）

状态：**VERIFIED**。审计见 `docs/audit/v4.6-implementation-audit-2026-12-21.md`。

- 实现链：`926e9c74a` → `7f7a0063c` → `4665d2e09` → `c814148de` → `ea2b46a3c` →
  `13b52b969` → `4ec337e09` → `f08e6c27f` → 最终 clean code/test 提交
  `9f2a0b09a737a2606dfecb00818d668ed836de50`。
- 2026-12-21 独立复核修订：收紧 WebSocket/gRPC mutation cleanup 语义并保持无 restoration
  probe 时 fail-closed；修复工具目录 MCP 双计与 builtin/core 归层；Z3/Sage 改为可强制终止
  worker 子进程；RDAP registry URL 拒绝解析到私网/混合地址及私网重定向；补齐 95 个 output
  kind、108 个 capability 与 17 个内置能力说明的双语。最终 clean gate 在 `4a61f95c2` 上通过
  （unit `1242/2`、guard `42`、R1 `320`、golden/fault `19/19`、frontend build 通过、
  `dirty=false`、`failures=[]`）；Kali 工具读回为内置 `16/17`、原生适配器 `88/92`、外部 MCP
  `117/117`、`missing=5`。
- 生产注册表达到 47 packs / 104 pack-declared / 108 capability IDs；新增 7 packs、17
  capabilities：RDAP/ASN/受限 Nmap、OSINT source registry、WebSocket receive/exchange、
  gRPC health/invoke、hash/classical/XOR 分析与 Z3/Sage 适配器、LDAP/LDIF、SMB negotiate、
  Kerberos preflight 和 WinRM identify。全部使用同一 Kernel、ToolRuntime、Policy、
  EvidenceLedger、normalizer 和 ViewModel；没有领域 workflow 或前端领域分支。
- WebSocket exchange 与 gRPC invoke 为 `external_side_effect`，必须通过 baseline、审批、
  compensating rollback 与同路径 readback；Z3/Sage/ldap3/checksec/QuickJS 缺失时 preflight
  诚实 `unavailable`，不进入项目可见工具计数。
- 工具目录补齐 104 个能力标题、24 个类别、provider 与缺失原因双语；运行依赖列展示真实
  binary/provider（如 `nmap`、`Python 运行时`）；1440px 下五列完整，长标题在单元格内省略、
  状态标签不跨列，390px 页面无横向溢出。中文页、英文页和 mobile 真实截图见 V4.6 审计。
- clean full gate（`9f2a0b09a`）通过：unit `1232 passed, 2 skipped`、guard `42`、R1 `316`、
  golden/fault `19/19`、frontend typecheck/build 与全部合同通过，`dirty=false`、`failures=[]`。
  中间一次夹具失败暴露零 evidence 假绿与 3 秒本地 SMB 夹具超时，已由 `f08e6c27f` 收紧
  verifier 为无证据拒绝并提高到合同允许的 10 秒，未放宽任何产品断言或 guard。
- Kali `/home/kali/netsec` 对齐 `9f2a0b09a`，`/health` 为 `status=ok`、
  `build_revision=9f2a0b09a`；`/system/status` 为 SQLite connected、DeepSeek Flash、LiteLLM、
  builtins `5/5`、adapters `212/217`、external MCP `117/117`、missing `5`、skills `136`、
  projects `0`。`/tool-inventory` 中 17 个 Wave A capability 全部存在，5 个诚实缺失项为
  `binary.security`、`crypto.z3.solve`、`crypto.sage.factor`、`quickjs.execute`、
  `ad.ldap.query`。
- 不诚实边界：本轮未执行真实外部模型 T5 live acceptance；`configs/runtime-v3/adapters.yaml`
  不写假官方平台 endpoint，CTF/Benchmark 仅验证 declarative adapter + 本地 official-evaluator
  fixture。真实平台 live 接入留 R5。

## V4.7 Wave B 能力域扩展与 R4 收口（2026-12-22）

状态：**VERIFIED**。设计与验收记录见
`docs/design/v4.7-wave-b-capability-design.md`、
`docs/audit/v4.7-implementation-audit-2026-12-22.md` 和
`docs/runtime-v3-contracts/28-unified-capability-matrix.md`。

- 实现链：`b139d89bc`（Wave B producer/normalizer/产品投影）→ `bbaff05cd`（测试隔离）→
  `ba13cd05c`（视角读回/字段双语）→ 最终 clean code/test 提交
  `104725093b90bb29dde01bd68001ed88609f0309`。
- 生产注册表达到 **47 packs / 110 pack-declared capabilities / 114 capability IDs**，
  新增 `cloud.readonly.inventory`、`cloud.iam.relationship.analyze`、`cloud.exposure.graph`、
  `supply_chain.entity.project`、`supply_chain.relation.dependsOn`、
  `supply_chain.build.provenance`；它们均使用同一 Kernel、ToolRuntime、Policy、EvidenceLedger、
  normalizer 和 ViewModel，没有新增领域 workflow 或 Kernel/settlement 分支。
- Cloud/Supply Chain：真实只读 AWS/Azure/GCP inventory、IAM relationship、AWS/Azure/GCP ingress
  exposure graph、SBOM/lockfile 实体与依赖关系、in-toto SLSA 构建溯源。外部不可解析边、
  wildcard 和截断均保留为 signal，不凭空生成可信边；tag value/secret 不进入模型或 UI。
- Whitebox/Source/Repair/Vuln：Python AST / JavaScript lexical source graph 投影为
  repository/file/module/symbol 资产与 `contains`/`imports`/`calls` 关系；修复 Python absolute
  import 解析偏差；SARIF result 与 OSV advisory/package 投影为 typed asset/relation；repair
  patch/JUnit/project graph 继续沿用既有 evidence 合同。
- Reverse/Pwn/Forensics/Adversarial/Host-AD：binary/PE/Mach-O/pwn/core/forensics 输出增加
  typed artifact 投影；AD LDIF 输出增加真实 `member`/`memberOf` 身份关系；adversarial JSONL
  输出增加 telemetry-source 与 notable-event signal；`host_ad.v1` 和 `source_code.v1`
  覆盖蓝图及对应模板启用。
- 产品读模型：`ProjectAsset` 与 `ProjectRelationRecord` 增加 additive `result_kinds`；
  统一资产工作区按 overview perspective 切片资产、覆盖、关系和指标，不再固定读取
  `attack_surface`。图组件改为类型注册表驱动并保留未知类型的可读图例；字段标签和
  `ProductResultPanel` fallback 全部中文化，避免裸 enum。
- 最终 clean full gate（`104725093`，证据 `output/audit-v47-4-gate.json`）通过：
  unit `1254 passed, 2 skipped`、guard `42 passed`、Runtime V3 R1 gate `320 passed`、
  golden/fault `19/19`、frontend typecheck/build/bundle-budget 与全部 i18n/格式合同通过，
  `dirty=false`、`failures=[]`。
- Kali 阶段依赖已安装并回读：`ldap3 2.9.1`、`z3-solver 5.5.0.0`、`checksec 2.6.0`、
  `qjs 2025-04-26`、`aws-cli 1.46.3`、`azure-cli 2.94.1`、`Google Cloud SDK 596.0.1`、
  `kubectl 1.33.4`；`check-tooling.sh --json` 返回 `ok`、`required_missing=0`。
  `cloud.cli.run` 现在按 provider executable 做真实 preflight；`quickjs.execute` 在 Kali 环境
  通过 `qjs` binary 检查。
- Kali `104725093` 生产回读：`/health` 为 `status=ok`、`build_revision=104725093`；
  `/system/status` 为 SQLite connected、DeepSeek Flash、LiteLLM、builtins `17/17`、native
  adapters `97/98`、external MCP `117/117`、`missing_count=1`；唯一诚实缺失为
  `crypto.sage.factor`（Kali 包源无可用 SageMath 安装项，未伪装为已安装）。
- 隔离生产实例回读：`proj-v47-browser` 的 5 个 perspective 全部为 `available`，
  `attack_surface_baseline`/`cloud_readonly_review`/`supply_chain_review`/`source_code_review`/
  `host_ad_review` 均 `ready`；项目读模型为 26 assets / 11 coverage / 26 relations /
  `unclassified=0`（cloud `10/11`，supply chain `6/5` 且覆盖 3/3，source `9/10`）。
  真实浏览器验证云、供应链、源码视角切换、图例、关系图、抽屉字段双语和 0 console error；
  证据截图：`output/playwright/v47-cloud-final-viewport.png`、
  `output/playwright/v47-supply-final-viewport.png`、`output/playwright/v47-source-final-viewport.png`。
- 诚实边界：真实云账户连接器/凭据 live、SageMath 重型环境、JavaScript 全语法 parser、
  Exploitation/Pentest/E2E 深层 session/pivot provider 及真实外部模型 T5 live acceptance
  均不属于本轮离线收口，已在能力矩阵保留 `partial`/环境前置说明，转入 R5；`skills/` 未改动。

## V4.0 设计确认与 V4.1 开工前置

- V4.0 已确认两个主执行入口仍为 Agent 对话与专业模式；AssessmentPlan/WorkItem/
  AssessmentTemplate/PlanProposal/SuggestedAction/TriggerRule 是项目业务层支撑，不是第三个执行模式。
- V4.1 设计卡冻结：项目总览与 quick-start、本地单用户多项目/多会话并发、单操作员前提下的
  `assessment_focus`、attack_surface 首个视角、显式 `CapabilityRelation` 关系投影、Plan/WorkItem/
  Template、模型通过 `assessment.plan.propose` 产生待确认提议、AdmissionService、共享组件与
  V4.2/V4.3 接口、五栏归属、T0–T4 及 additive migration/回退边界。
- Capability Readiness 审计基线为 `78d7683ce`：当前 40 packs / 87 unique capabilities / 19 roles；
  87 个 descriptor 的 `output_kinds` 均为空、19 个带 metadata；扫描到 8 个 capability ID 未直接
  出现在 `tests/` 文本中；`ProjectReadModel` 尚无 relations/perspectives/plans/work_items。
- V4.1 门控：仅 `attack_surface` 可进入基础资产/覆盖/发现页面；关系图必须等显式关系投影通过
  T0–T2；cloud、supply_chain、host_ad、source_code 在真实 provider/normalizer/关系/holdout 补齐前
  保持 blocked，不提前造页面，不把 shell/通用解析器当作完成。
- 本次记录的是 V4.0 收口时点：当时只完成设计与审计前置，V4.1 尚未开工；V4.1 后续实现与
  VERIFIED 证据见上表和 `v4.1-implementation-audit-2026-12-15.md`。
- 本次文档门复核：`python -m pytest -q tests/unit/test_docs_layout.py` 通过（2 passed，活动链接全部可解析），
  `git diff --check` 无空白错误； registry 复核仍为 40 packs / 87 capabilities / 19 metadata /
  0 `output_kinds` / 8 个测试文本缺口。

## V4.0 前置债务收口与回退记录（本轮）

### 1. 设置 readback、MCP 指标与旧设置语义

提交 `b6257ab4c` 修复并验证：

- `runtime_config_view.py` 使用真实 Knowledge SQLite engine 计算数据库状态，`/runtime-config`
  的 `active.database.mode=sqlite`、`connected=true`、`persistent=true`；
- `runtime_v3_tool_inventory.py` 不再把 MCP server 与 tool schema 双计到
  `external_mcp_callable`，callable 不大于 total；
- 删除 `settings-action-codes.ts`、无消费者旧 settings action/readiness/cockpit/governance/
  preflight 文案以及 `/system/status` 的 `worker_pool_role: "retired"`；
- 定向回归见 `tests/unit/test_runtime_v3_settings_readback.py`。

提交 `a8cf47762` 修复首次 Kali 回读发现的剩余状态偏差：`route_platform_status.py` 不再用
“database_url 是否非空”猜测 PostgreSQL，而是复用 `database_runtime_status()` 并传入真实
Knowledge engine；`/system/status` 现返回 `database_mode=sqlite`、`database_configured=true`、
`database_connected=true`，与 `/runtime-config` 一致。`test_runtime_v3_settings_readback.py`
锁定该 readback。

### 2. 剩余前端旧语义、旧入口与语料债务

提交 `1649674a4` 完成：

- 删除 `apps/web/src/locales/asmDepth.ts`、`reviewLabels.ts` 等无消费者旧语料；`generated.ts`
  从约 6,400 行收敛为 304 个仍被引用的 key，并在 `check-i18n.mjs` 增加“未使用生成 key”
  与旧 V2 产品文案机械门；
- 新增共享 `runtimeV3Kinds` 双语映射，覆盖 Recon/API/OSINT/AD/Cloud/Crypto/Pwn/Forensics/
  evaluator 等 observation kind、observation status 与 artifact media type；Analytics 和
  RunPanel 不再直接渲染 `application/octet-stream` 等机器值；
- 修正专业模式与项目任务中的中文标签（起始预设、领域角色、适配器、运行 ID、根 Agent 等），
  并把无 Evaluator Adapter 的禁用原因显示在表单 Alert 中；
- 退场旧工作区别名 `cockpit/scope/runtime`、旧 query/path 兼容别名、旧 React 路由重定向和
  `CONSOLE_ENTRY_PATHS` 中的 `host/deeptest/tasks/task-center/scope/runtime` 旧入口；
- `ui-format.ts` 删除无消费者的旧任务/决策 tone 分支；`cockpit.css` 更名为
  `workspace-shell.css` 并删除未使用的旧布局 selectors；`skills/` 外部语料未改动；
- 受影响测试：`test_runtime_v3_frontend_contract.py`、`test_runtime_v3_settings_readback.py`、
  `test_runtime_v3_legacy_removal.py`、`test_docs_layout.py`、`test_runtime_v3_requirement_ledger.py`。

### 3. 提前 R4 页面接入的撤回

提交 `2feea6aef` 曾在 V4.0 之前提前接入 Assets/Analytics/Reports/MCP 的 R4 主体页面与资源
目录。该提交的结果证明部分后端 producer 存在，但不构成 V4.1–V4.4 完成证据；本轮已由
`ea7cd8ef4` 完整回退，不再以该提交的页面实现作为基线。

### 4. V4.0 设计门与干净门禁

提交 `74e6bb52e` 新增
`docs/design/v4.0-r4-product-capability-experience-design.md`，冻结 R4 主体开始前的产品能力域、
展示面、数据/producer、图、配置归属、缓存与缺测语义、i18n、状态矩阵和 V4.1–V4.7 验收条件。
`74e6bb52e` 的完整 release gate 与 `a8cf47762` 最终收口 gate 均通过；最终干净提交证据为：

- `commit=a8cf477624764f480a56417d2c7e047b14e59c1d`、`dirty=false`、`passed=true`、`failures=[]`；
- unit：1120 passed / 2 skipped；guard：42 passed；
- Runtime V3 R1 gate：306 passed；golden/fault：19/19；
- 前端 typecheck 与完整 build（含 i18n/runtime labels/bundle budget）通过。

Kali `/home/kali/netsec` 已快进至 `a8cf477624` 并重启生产控制面；实际回读：

- `/health`：`status=ok`、`build_revision=a8cf477624`、仓库 `dirty=false`；
- `/system/status`：`database_mode=sqlite`、`database_configured=true`、`database_connected=true`，
  无 `worker_pool_role`；`/runtime-config`：SQLite connected/persistent，retrieval=`bm25`，
  graph expansion=true，semantic/reranker=false；
- `/model-provider`：`deepseek_official / deepseek-flash`、LiteLLM 后端、22 个 V3 角色；默认未使用
  `pro`；
- `/tool-inventory`：`external_mcp_total=117`、`external_mcp_callable=117`、`missing_count=0`；
- `/app/` HTTP 200；Playwright/Edge 真实页面烟测通过设置页（显示 SQLite、22 个角色、旧设置文案
  不存在）、Agent 对话与报告页（中文空态、无裸 `Verdict/Claim/Evidence/Artifact`、console error=0）。
  截图保存在本机 `output/playwright/r3.5-pre-v4.0-{agent,settings,reports}.png`。

该次 R3.5/R4 前置收口没有启动真实外部模型 live run；当时 V4.1–V4.7 均为 `PARTIAL`。
V4.1 后续已按本台账顶部完成实现与门禁收口，真实外部模型 live acceptance 仍留待 R5。

## R3.5 已完成基线

### 仓库与依赖边界

- `agent/` 是唯一 Runtime V3 Kernel/Harness 实现，按 `kernel/`、`harness/`、`runtime/`、
  `providers/`、`tools/`、`verification/` 分层；`agent/` 不导入 FastAPI、控制面存储、
  服务层或前端代码。
- `services/` 只承担平台业务和外围服务：`control_plane/` 负责 Project、WorkSession、
  授权、设置与读模型，`execution/` 负责环境档位与 adapter 选择，`knowledge/`、`skills/`、
  `cli/` 各自保持独立边界。
- `packages/contracts/` 仅保留 Runtime V3 合同；`apps/web/` 只消费产品 API 与
  Runtime V3 ViewModel。
- `skills/` 是外部 V3 Skill 语料，不属于 V2 仓库债务，本轮未改动。

### V2 与旧兼容路径物理退场

- 删除 V2 runtime、worker、workflow、control-plane 兼容模块、V2 configs、历史 oracle、
  closure/history gate、旧 `engagements` 路由、旧 V2 测试与 fixture。
- 删除 `RuntimeVersion.V2` / `RuntimeSelection`、旧角色 `role_aliases`、模型角色覆盖迁移、
  `engagement_id` 产品列迁移、旧单数 `model_binding` 回退、旧记忆 schema 迁移，以及
  domain/resource compatibility facade。
- 旧产品 schema 现在 fail closed，不再自动迁移；当前产品 schema 为
  `netsec.runtime_v3_product_schema/3`，项目表只有 `project_id`。
- 新旧角色一律按 canonical V3 目录校验；旧 8 个流水线角色、旧合并 Role 与退役 profile
  直接拒绝，不做隐式兼容。
- Knowledge 服务 schema/User-Agent 与鉴权模块中的 V2/legacy 命名已清除；`/app/` 设置页
  最后一条用户可见 engagement 文案已改为“该项目”。

### 测试与门禁资产归位

- `docs/gates/` 已删除；阶段验收 JSON 移至 `tests/fixtures/runtime-v3/phase3-acceptance.json`。
- 验收采集与外部 oracle 工具从 `scripts/` 移至 `tests/tools/`；`scripts/` 只保留产品/运维
  入口。
- 门禁工具、清单、fixture 和预算基线分别位于 `tests/gates/`、`tests/tools/`、
  `tests/fixtures/runtime-v3/`、`tests/unit/`、`tests/guard/`。
- `tests/gates/runtime_v3_fast_gate.py` 的映射已移除已退役路径，并覆盖 auth、Knowledge 与
  tests/tools 变更。

## R3.6 本轮实际完成项

### Web Intelligence 服务边界

- 恢复 `services/web_intel/netsec_web_intel_service/`，提供 canonical host/URL/IP/CIDR/ASN
  规范化，以及 Recon、DNS、TLS、Nmap、OSINT、HTTP、Browser、Session、OpenAPI、GraphQL、
  gRPC、AsyncAPI 结果归一化。
- 该服务是 Runtime V3 的领域解析与结果归一化服务，不包含固定探测流水线、模型循环或
  workflow。旧 V2 `services/web_intel/netsec_web_intel_agent/` 没有恢复。
- 跨服务结果合同迁入 `packages/contracts/netsec_runtime_v3_contracts/capability_results.py`；
  控制面删除重复的 capability result common/models/recon/web 实现，并通过合同消费结果。
- `pyproject.toml`、测试加载路径、Kali 启动脚本和部署打包清单均已包含 `netsec_web_intel_service`。

### Knowledge 默认 BM25 策略

- 默认配置为 `retrieval.strategy=bm25`、`graph_expansion_enabled=true`、
  `embedding.provider=disabled`、`reranker.provider=disabled`、
  `search_index.provider=disabled`、`knowledge_graph.provider=sql`。
- BM25 路径使用 SQLite/SQL 本地 BM25 与元数据召回，不实例化 embedding provider，不调用
  重排模型、OpenSearch 或模型 query rewrite/graph extraction planner；SQL graph 扩展在查询
  命中已发布实体/关系时启用。
- `hybrid` 仅在显式配置并启用后使用语义、外部索引、重排模型等已有通道，不会在默认路径
  隐式启用。Knowledge 引用与长期 Memory 仍保持各自真相，不能替代目标 evidence 或 Judge。
- 设置页新增“检索策略”，可配置 BM25/Hybrid 与图谱扩展，并展示语义/向量、重排、外部全文
  检索和图谱扩展的实际运行状态；运行配置 API 暴露 saved/active 差异与重启要求。

### 设置页与部署

- `apps/web` 的“数据 / RAG”设置包含 7 个可见页签：数据库、检索策略、Embedding / RAG、
  向量索引与重排、全文检索、知识图谱、对象存储。页签使用紧凑尺寸，不再在 1440px 下折叠。
- 默认模型路线保持 `deepseek_official / deepseek-flash`，本轮没有切换模型供应商。
- `skills/` 与 `knowledge/` 是外部能力源，本轮没有清理或误删；`skills/` 未改动。

## R4.0–R4.2 本轮完成项

### R4.0 统一模型网关、目录与上下文基础

- `auto` 后端在 LiteLLM 已安装时使用 LiteLLM 作为 canonical provider transport；
  直接 OpenAI-compatible/Ollama 客户端仅作显式选择或 LiteLLM 不可用时的回退。LiteLLM 与
  直接客户端均透传统一后的 `reasoning_effort`。
- 新增 `netsec.runtime_v3_model_catalog/1` 投影与 `GET /model-provider/models`：按 provider
  返回上下文窗口、最大输出、输入/输出/cache 计价、工具/结构化输出/流式/Prompt Cache/推理
  能力、元数据来源与定价来源；自定义 `openai_compatible` 明确返回空目录，不伪造模型列表。
- 思考强度统一为 `none|minimal|low|medium|high|xhigh|max`，可在 Role profile 持久化、
  由模型控制工具校验并透传给 provider。默认模型仍为 `deepseek_official / deepseek-flash`，
  未引入或使用 `pro`。
- 原 1,489 行 `model_config.py` 按职责拆为 `model_provider_types.py`、
  `model_provider_routing.py`、`model_provider_catalog.py`、`model_role_profiles.py`、
  `model_provider_store.py`、`model_catalog.py`；`model_config.py` 保留 129 行公共导入边界。
- token 估算优先 `tiktoken`，再回退 LiteLLM 或字符估计；上下文压缩保持 V3 的稳定前缀、
  append-only 历史、高水位压缩与 target ratio ≤ 0.25 约束，未以外部黑盒 memory 替换。
- `configs/shared/model-pricing.json` 补齐 `deepseek-flash` 的 1M 上下文、393,216 最大输出、
  cache/推理/工具字段，供目录 API 与前端展示统一消费。

### R4.1 项目材料、Run 冻结与 Git 工作区能力

- 产品 schema 升级为 `netsec.runtime_v3_product_schema/4`，仅允许 `/3 -> /4` additive
  migration；新增 `runtime_v3_project_materials`。
- 项目材料支持普通文件/二进制上传、`.zip/.tar/.tar.gz/.tgz` 源码包安全解压，以及浅克隆
  无 submodule 的 Git 仓库并记录请求 ref 与解析后的 HEAD commit。API 为材料列表、上传、
  Git 导入与归档，材料原件不可被模型直接修改，Run 只消费冻结快照。
- 上传、项目总配额、归档解压、Git clone 均有界；拒绝路径穿越、symlink/special file、
  重复或冲突路径、加密包、危险 URL scheme、embedded credentials 与不安全目标路径。
- Run 创建时把选定材料或全部 ready 材料冻结成 manifest，SHA-256 digest 写入
  `TaskSpec.metadata["project_material_manifest"]`；执行环境将材料物化到 Run 工作区
  `inputs/<name>/`。SSH 远端 staging 上传 tar、远端校验 SHA-256 后解压，不把本地路径
  冒充远端路径。
- 模型可见上下文只包含材料名称、类型、workspace 路径、内容 SHA/commit 与 source ref，
  不暴露平台 material ID 或内部存储路径。
- `exec-whitebox` 新增模型可自主选择的普通能力：`workspace.git.status/log/show/diff`
  （只读）与 `workspace.git.clone/pull`（有界工作区变更）。这些是工具能力，不是源码分析/
  修复 workflow，Kernel 未新增领域分支或命令解析。

### R4.2 模型设置、项目材料与 Run provenance 产品化

- 项目管理新增项目材料面板：上传文件、导入 Git 仓库、项目级材料/文件/仓库/占用指标、
  单材料 kind/source/size/file count/time/creator/commit 展示与归档操作；并补齐中英文文案
  与空态/失败态。
- 项目管理布局调整为顶部项目列表、下方“项目资源策略 / 项目材料”双栏、累计结果整行，
  窄屏自动单列。
- 模型设置改为消费模型目录 API，展示所选模型的上下文窗口、最大输出、输入/输出/cache
  计价、Prompt Cache 与推理能力；未收录模型保留手工输入并提示用 live probe 验证。
- 角色模型设置新增搜索框，思考强度从高级折叠区提升到显眼位置；Run 面板展示冻结的
  项目材料 provenance。

### 本轮边界与不变量

- `skills/` 是外部 V3 能力语料，本轮未修改；没有恢复任何 V2 模块、路由、配置或兼容层。
- 本轮验收是离线门禁、Kali 实际 API/数据库核对与隔离实例浏览器验收，没有宣称已执行
  真实外部模型端到端 live acceptance run；后续仍需以真实 provider 的 run 证据另行验收。
- 可选 Docker Knowledge 栈未在本轮启动验证，其环境边界见下文。

## 回归基数变更说明

V2 runtime、worker、workflow、config、history 与 gate 测试已经从 V3 分支物理删除，因此
`tests/fixtures/runtime-v3/regression-baseline.json` 的下限改为 V3-only 套件基线：
unit 1066、guard 42、R1 304、golden/fault 19。该变更只针对已退场的 V2 测试类别，
没有删除或弱化 V3 capability、上下文、缓存、证据绑定、恢复或 golden/fault oracle；
这些独立门槛仍分别由 `capability-baseline.json`、`metrics-baseline.json` 和 R1 gate 执行。
当前干净提交上实际 unit 为 1079 passed / 2 skipped，高于该下限。

## 本地最终验证

在干净提交 `69dc87a764e4a127434ab61463ac827de96fdf41` 上执行：

- `python tests/gates/release_regression_gate.py --output .tmp/release-regression-69dc87a76.json`
  - `passed=true`、`dirty=false`、`failures=[]`；
  - unit：1116 passed，2 skipped；
  - guard：42 passed；
  - Runtime V3 R1 gate：306 passed；
  - golden/fault：19/19 passed；
  - frontend typecheck、Vite build 与 bundle-budget：全部 passed，unit 内含前端合同测试。
- R4.0–R4.2 定向测试覆盖模型目录/配置/角色、LiteLLM canonical routing、reasoning effort、
  token 与上下文压缩、项目材料存储/归档/API、Run manifest 冻结、工作区物化、SSH staging、
  `workspace.git.*` 能力包、前端合同、部署资产与 requirement ledger。
- 最终工作树 clean；`skills/` 未改动。R3.6 历史基线在 `a60e7f6f8` 上为 unit 1079 /
  guard 42 / R1 305 / golden-fault 19/19，保留为历史证据，不再代表当前最新代码规模。

## Kali 远端验证（R4.0 历史基线；V4.5 当前状态见上节）

历史基线 Kali：`kali@10.134.86.80`，仓库 `/home/kali/netsec`。代码树当时已同步到该轮最终分支 HEAD
（包含本台账；运行时代码等价于干净提交 `69dc87a76`），工作树 clean。当前控制面使用文档
规定的 SQLite 本机形态，默认模型仍为 `deepseek_official / deepseek-flash`，默认 Knowledge
检索使用本地 SQL BM25 + SQL graph。

- R4 定向回归（模型目录/配置/factory/角色、上下文压缩、项目材料存储/归档/API、Run manifest、
  workspace Git 能力、SSH staging、前端合同、部署资产与 requirement ledger）在 Kali 最新代码
  上通过；完整 release gate 在本地干净提交 `69dc87a76` 上通过，结果见上一节。
- SQLite：产品 schema 为 `netsec.runtime_v3_product_schema/4`；存在
  `runtime_v3_project_materials` 表；`/3 -> /4` additive migration 已在生产 SQLite 生效。

运行时 API 与浏览器验收：

- `GET /health`：`status=ok`、loopback 部署，`build_revision` 与当前远端 Git HEAD 一致；
- `GET /model-provider`：`deepseek_official / deepseek-flash`、`backend=litellm`、
  `resolved_backend=litellm`、`configured=true`、22 个角色 profile，无 `pro` 默认路线；
- `GET /model-provider/models?provider=deepseek_official&query=deepseek-flash`：`total=1`，
  `context_window_tokens=1000000`、`max_output_tokens=393216`、输入 `$0.300/M`、输出
  `$1.200/M`、cache read `$0.006/M`，tool/json/streaming/prompt-cache/reasoning 均为 true，
  reasoning 支持 7 个统一级别，元数据来源为 `netsec_operator_override` / `operator_model_pricing`；
- `GET /runtime-v3/projects`：fresh 生产 SQLite 返回 `[]`，未写入测试项目；
- 临时隔离实例（Kali `127.0.0.1:18001`，数据目录 `/tmp/netsec-r4-browser`，不写生产
  SQLite）：通过真实 API/UI 创建测试项目 `R4 Capability Acceptance`，上传二进制文件
  `acceptance binary` 与源码压缩包 `source snapshot`，材料面板显示 2 个材料、3 个文件、
  0 个仓库、51 B 占用及 kind/source/size/creator/time/归档操作；模型设置展示模型目录的
  上下文/价格/cache/推理能力和 LiteLLM 状态；角色模型页展示角色搜索与思考强度 `low`；
  Playwright/Edge 真实页面验收截图保存在本机：
  `output/playwright/r4-project-materials-final.png`、
  `output/playwright/r4-model-catalog.png`、`output/playwright/r4-role-settings.png`；
- `GET /app/`：HTTP 200；生产控制面及隔离实例均正常提供产品前端。

### 当前环境边界

本轮没有执行真实外部模型端到端 live acceptance run；以上结果是离线门禁、Kali 实际 API/
数据库核对与隔离实例浏览器验收，不应被表述为真实 provider live run 已通过。后续
V4.1–V4.7 能力扩展与真实模型验收需按计划另行采集运行证据。

默认 BM25 路径不依赖 Docker Knowledge 栈，已在当前 SQLite + SQL graph 配置上完成 API
与浏览器验收。可选的完整 Docker Knowledge 栈（PostgreSQL/pgvector、OpenSearch、Neo4j、
TEI）仍未启动：宿主机对 Docker Registry 的 TLS 链返回自签名 `Scholar Root CA v1`，且
本机没有已拉取镜像；本轮没有绕过 TLS 校验，也没有引入不可信公共镜像源。该项是宿主机
Registry/CA 环境阻塞，不能被表述为可选完整栈已验证通过。

## V3 权威门禁索引

- 影响范围选择：`tests/gates/runtime_v3_fast_gate.py`
- 离线 R1 golden/fault 门：`tests/gates/runtime_v3_r1_gate.py` +
  `tests/fixtures/runtime-v3/r1-gate.json`
- 指标 ratchet：`tests/gates/runtime_v3_metrics_gate.py` +
  `tests/fixtures/runtime-v3/metrics-baseline.json`
- 能力回归基线：`tests/fixtures/runtime-v3/capability-baseline.json`
- 运行后证据采集：`tests/tools/runtime_v3_acceptance_report.py`
- 完整回归入口：`tests/gates/release_regression_gate.py`

## 外部 CLI 投影、工具配置与 Partial 领域深度补强（0695c3606）

本轮承接上一轮操作员执行环境/外部 CLI 注册表，完成用户确认的 2–7 项，不改变
Kernel/Harness/Judge/终态归属，也不把 benchmark 或领域流程写进控制面：

- 外部 CLI JSON 输出可按声明路径投影为既有资产、覆盖、信号和关系，进入项目 read-model、
  Capability Results、Assets / Mapping 与关系投影；原始 stdout/stderr 仍为 artifact/evidence；
- 外部工具可经一个弹窗启用：先校验并在环境失败时补偿写回项目策略；环境/工具 Store
  自定义路径读写一致；
- 工具清单支持 YAML/JSON 文件导入、schema/重复/空清单/OpenAPI 拒绝和创建/覆盖/移除计数；
- SSH remote profile 增加 ProxyJump、证书文件与 IdentitiesOnly，并贯穿 run、staging、
  persistent shell 和 interactive process；
- partial 域补强保持诚实边界：r2 pdc 反编译模式、Pwn 重复可靠性测量、Semgrep JSON 归一化、
  Suricata/Zeek 检测遥测解析、同一 task 内多身份 HTTP/browser 会话隔离；
- Tool Inventory 支持按执行环境 preflight，返回结构化依赖状态；Settings 可切换环境并展示
  缺失、可选和远端未验证依赖；
- 门禁发现并修复 MCP Connector Store 写入后文件 stat 缓存未失效的真实偶发旧快照缺陷。

审计与设计见 `docs/audit/operator-tool-projection-and-depth-audit.md`、
`docs/design/operator-tools-projection-and-domain-depth-design.md`。

干净提交 `0695c360668098141958f3d7c97353dda24d8b59` 上
`release_regression_gate.py --output output/acceptance/operator-tools-projection-release.json`
通过：unit 1507 passed / 2 skipped、guard 42、R1 gate 353、frontend typecheck/build 全通过，
`dirty=false`、`failures=[]`。Kali `/home/kali/netsec` 同步到该提交并重启，`/health`
`build_revision=0695c3606`、`status=ok`；`/tool-inventory?environment_profile=kali-full`
返回 `r2=available`，真实执行 `binary.disassemble(mode=decompile)` 返回 `r2-pdc` 伪代码。
隔离浏览器验收覆盖中文/英文、桌面/390px、依赖诊断、外部 CLI 导入/启用和投影结果展示，
稳定加载 console error=0；截图保留于 `output/playwright/operator-*.png` 与
`output/playwright/external-cli-*.png`。

本轮明确不宣称外部模型或官方平台的 T5 live acceptance；active taint/fuzz、高保真反编译、
自动 heap exploitation、active C2/tunnel、跨主机 pivot 继续按能力矩阵归 G5.4B 或
`post_R5_extension`。`skills/` 与 `knowledge/` 未修改；临时隔离数据、bundle 和旧中间截图已清理。

### 工具凭据真值、设置操作流与环境清理补口

状态：**VERIFIED（不改变 G5.4B/G5.5B TODO）**。

干净实现提交 `1c56022dd624c7715a037e6337797b8a2ebccd5c`、最终页面口径提交
`4a17e9aa96f694d18f70f66e8e7df4c495ed6b5e`：

- MCP 工具状态接入工具级凭据判定并输出 `callable`/`credential_mode`/missing 等真值；
  blocked/unverified 不进入 Runtime 与模型工具目录，degraded 保持可调用并显示降级；
- 设置 → 工具改为“健康度卡 + 配置顺序 + 服务器卡片 + 选中服务器工具 + 环境/CLI 管理”，
  并支持直达 MCP 与凭据设置；
- Kali 真实回读 117 个 MCP 工具中 53 个可调用（41 ready / 12 degraded / 64 blocked），
  `/mcp-connectors`、`/tool-inventory`、`/system/status` 与中文/英文设置页一致；
- 停止旧 Kali 实例与旧 SSH 隧道，删除旧 `netsec-live` 目录，清理脚本补齐历史临时模式；
- 最新 clean full release gate：`1509 passed, 2 skipped`、guard `42`、R1 `353`、前端全通过。

审计见 `docs/audit/tool-credential-truth-and-settings-flow-audit.md`。

### 无专用适配器的环境 CLI 接入补口

状态：**VERIFIED（不改变 G5.4B/G5.5B TODO）**。

代码提交 `c20947f39`、`4d60acd05`、`69c9a2399`、`bde4d8fce`：

- 外部 CLI typed 模式新增 positional 参数，位置参数可留空 flag 并保持顺序；
- 新增受管只读 argv 模式：固定 command 前缀 + 有界 argv，禁止 mapped arguments、Scope
  目标和副作用，进入既有 raw-execution 信任边界；
- 新增执行环境 PATH 发现接口：本地/SSH/容器均由所选 runner 扫描，不执行候选程序，
  5000 唯一名称/500 返回上限、服务端完整匹配、截断与无 runner warning；
- 前端“发现环境工具”可一键生成带本地化说明的受管只读草稿，支持已有声明编辑、模式切换、
  Scope/参数恢复、位置参数禁用 flag 与只读确认；
- Kali `kali-full` 发现 4556 个可执行文件，`python` 查询命中 20 项；真实 argv 与
  positional 执行验证通过；桌面/390 浏览器无溢出、console error 0；
- clean full release gate：`1514 passed, 2 skipped`、guard `42`、R1 `353`、前端全通过。

审计见 `docs/audit/adapterless-environment-cli-onboarding-audit.md`。

### R5 仓库分发边界、JS/TS 语法解析与远端 Python Provider 收口

状态：**VERIFIED（不改写 G5.4B/G5.5B 外部阻塞状态）**。

- `3726f23a3` 为 `discovery.source.graph` 增加可选 Tree-sitter JavaScript/TypeScript
  语法解析：符号、import/export、别名、函数、类、方法、调用和 type/interface/enum 均可
  提取；依赖缺失时继续返回 `javascript_lexical_heuristic` 与
  `analysis_complete=false`，不冒充语法图。本地相关回归 `67 passed, 2 skipped`；同步
  Kali 后在真实 `tree_sitter_language_pack` 环境运行同一测试文件 `22 passed`。
- `387a09939` 将单仓库拆成 8 个可独立构建的 setuptools 分发单元：
  `netsec-runtime-v3-core`、capabilities、execution、web-intel、skills、knowledge、
  control-plane 与 cli。`scripts/build_runtime_v3_distributions.py` 实际构建 8/8 wheel；
  隔离 venv 只安装 core wheel 后，kernel/harness/verification/contracts 可导入，
  `agent.tools` 返回 `None`。分发图见 `packages/README.md`。
- `1d004ff84` 关闭远端 `PYTHON_RUNTIME` 工作区缺口：SSH profile 只有显式设置
  `remote_shell.capability_worker=true` 才通过远端 Python 执行
  `agent.tools.remote_capability_worker`；没有 worker 或执行失败时返回结构化阻塞，
  不回退控制面本机。远端请求经 SSH stdin 传输，bytes 使用 JSON 安全编码，权限、审批、
  evidence/Judge/终态仍由控制面 ToolRuntime 持有。
- 本地相关回归：`114 passed, 1 skipped`（remote provider/workspace/environment/execution/
  operator tool sources），前端完整 `npm build` 与 5219 个双语 key 检查通过；同步 Kali 后
  `38 passed`。真实 SSH 端到端验证在 Kali 独立远端工作区放置仅远端存在的
  `remote-only.txt`，控制面经 SSH provider 读取得到 `b"REMOTE_PROVIDER_OK"`，本地工作区
  不存在该文件；远端临时目录验证后删除。
- 本机 Docker Desktop 在后续 Cybench holdout preflight 中出现 `docker container inspect`
  30 秒超时；失败发生在目标生命周期探测阶段，未启动模型 live，也不计为 holdout 通过。
  该执行条件仍独立于上述代码能力验证，待 Docker 执行通道恢复后重试。

### V3.1 W0 仓库生命周期收口

状态：**VERIFIED**。

- 新增 `docs/how-to/maintain-repository.md`，明确源码、配置、durable 状态、生成物、缓存、
  归档与发布包的 Git 归属和清理时点；路线图登记 W0–W4 及退出条件。
- `scripts/cleanup_dev_tmp.py` 新增显式 `--runtime-generated` 模式，仅允许清理
  `runtime/{gates,tmp,diagnostics,ui-audit,ui-audit-*}`，不触碰
  `runtime/{config,secrets,state,logs,reports,evidence}`、`skills/`、`knowledge/`、
  `output/` 和 `artifacts/`。
- dry-run 审核后清理本机历史 runtime 生成物 294,627,844 bytes；清理后 durable 目录均保留。
  回归覆盖默认保护、显式开关和时间阈值。

### V3.1 W1 架构边界

状态：**VERIFIED**。

已将平台级 `CapabilityRegistry` 与 `ToolRuntime` 从 `agent/tools` 迁入 `agent/runtime`，
使 core wheel 自带标准工具执行框架，能力包目录只保留 pack 定义与具体实现；同时抽取
`runtime_v3_environment_registry.py`，避免 Run manager 重新膨胀。W1 的 Provider/环境
readiness、远端 Python/browser provider 与 pack 扩展合同已经完成。

W1 已落地并验证（代码提交 `d945e9ced`、`50a171b51`、`f965407cc`、`8915ba261`、
`347a50555`）：

- Core wheel 隔离安装后可从 `agent.runtime` 直接导入 `ToolRuntime`、`CapabilityRegistry`
  和 `AgentKernel`，同时 `agent.tools` 仍为 `None`；核心依赖 guard 与分发边界测试通过。
- Provider 原生模型工具目录与动作协议已从能力包目录迁入
  `agent/providers/model_tools.py`，guard 明确禁止 `agent/runtime`、`agent/providers` 等
  核心组件反向导入 `agent.tools`。
- 第三方能力包可通过 `netsec.runtime_v3.capability_packs` entry point 注册；加载失败带
  entry point 名称 fail-closed，支持显式禁用；插件仍只返回 CapabilityPack，不获得平台
  事件/结算/证据写入权限。
- 远端浏览器使用 `remote_shell.browser_worker=true` 的显式边界：同一 Run 复用一条
  SSH stdin/stdout JSON worker 通道，Playwright 会话、Cookie、DOM 和页面状态保留在远端
  VM；导出的规范化 Scope 在 worker 内拦截导航、子资源与 WebSocket。远端缺包、启动失败、
  协议损坏或传输中断返回结构化失败，控制面本机浏览器不会作为回退。可选
  `remote_shell.browser_executable` 指定远端已审核 Chromium，不进行 shell 拼接。
- 新增统一环境 readiness 投影
  `GET /runtime-v3/operator/environment-profiles/{profile_id}/readiness`。检查项区分
  `available / unverified / unavailable / disabled`，覆盖进程执行边界、浏览器运行时、
  可选远端 Python capability worker 与完整能力预检；仅 `probe=true` 时执行有界空操作、
  真实 Chromium 启动/关闭或远端 worker 导入，普通目录读取不启动远端进程。设置页显示
  检测按钮、逐项原因、修复建议和能力问题列表，所有中英文键同步。
- 本机定向回归 `103 passed`（readiness/remote browser、环境配置、设置回读、外部工具、
  架构/插件/分发/仓库清理/生产审计与核心依赖守卫）；执行/provider/远端工作区组合
  `106 passed, 1 skipped`；前端 5250 个双语 key 与完整 `npm build` 通过；8/8 分发 wheel
  构建通过，core wheel 包含远端浏览器 provider、worker 与共享值传输模块。
- Kali 同步至 `347a50555` 后相关回归 `56 passed`，控制面重启 `/health`
  `status=ok`、`build_revision=347a50555`，Knowledge 同步后 3 个仓库 source 已存在。
  真实 SSH 浏览器链路回读：远端 Chromium 探针 `available`，同会话跨 step 读取
  `remote-session-ok`，越界导航返回 `error`，显式关闭返回 `closed=true`。Kali 的
  Playwright CDN 下载停在 0%，没有伪造安装；通过未跟踪运行配置将 `kali-full` 的
  `browser_executable` 指向已安装的 `/usr/bin/chromium` 后真实启动成功。
- 真实 readiness API 回读 `kali-full` 为 `degraded`：进程边界与浏览器运行时均
  `available`，能力预检 113 available / 0 unverified / 1 unavailable；唯一不可用项是
  缺少 SageMath 的 `crypto.sage.factor`，没有被状态投影隐瞒。
- 本地 W0/W1 定向回归通过（`113 passed`；执行/环境回归 `110 passed, 1 skipped`；
  文档/分发/插件/清理组合 `54 passed`，路由/清理最终组合 `30 passed`）。
- Kali 同步至 `50a171b51`，迁移后相关测试 `14 passed`，控制面重启后 `/health`
  `status=ok`、`build_revision=50a171b51`；仓库 Knowledge 同步为 3 sources 已存在。
  本机历史 runtime 生成物清理 294,627,844 bytes，durable config/secrets/state 保留。

### V3.1 W2 跨平台启动与工作区接入

状态：**VERIFIED**。实现提交 `6aa8b2ddb`。

- 新增 durable runtime home 合同，`netsec init` 幂等创建 manifest、config、secrets、state、
  logs、artifacts、workspaces、packages、materials 与 knowledge inbox；仓库默认 home 保留既有
  `artifacts/runtime-v3` 与 `knowledge/inbox`，自定义 home 保持完全自包含，不覆盖 durable 文件。
- 新增 `netsec doctor`：检查 Python、核心依赖、home、secrets 权限、profile 目录、可选控制面
  Web 构建、默认浏览器运行时、SSH、Docker 与显式选择的环境 readiness；所有失败带 repair action，
  `--strict` 可把 degraded 提升为非零诊断码，`--probe` 才执行真实 Chromium、SSH/Docker 和环境探测。
- 新增 `netsec env`：对 local、SSH、Docker、Remote MCP 四类 profile 提供 add/list/show/check/remove；
  CLI 与控制面共享 `netsec_execution_service` 中的 profile overlay store 与 readiness 投影。
  SSH 浏览器、capability worker、可执行文件路径和 Docker 网络/资源边界都由同一套
  `ExecutionEnvironmentSpec` 校验，不产生第二套配置语义。
- 新增 `netsec env mcp`：配置、readback、移除并 probe 外部 MCP connector；CLI 与 HTTP 路由共享
  `mcp_operations.probe_mcp_connector`，probe 只执行 `initialize` 与 `tools/list`，审批仍由操作员
  显式决定，成功探测不会自动批准服务器。
- 新增 `netsec serve` 与 `netsec worker`：同一 `RuntimeHome` 映射 system/model/MCP/environment/
  external-tool/secrets/database/workspace/artifact/knowledge 路径。`serve --check` 可无监听验证完整
  product surface；`worker --once` 可执行一次 recovery、sustained-operation tick 与 trigger dispatch；
  持续 worker 复用相同 lifespan，并在关闭时停止 supervisor。
- 跨平台启动与诊断写入 [首次本地启动](../tutorials/first-local-run.md)，README、CLI、
  portable bundle 和 Phase 7 CLI 合同同步；portable archive 的 init/doctor/env/headless 可独立运行，
  对缺失的控制面明确给出安装命令。
- 本地相关回归 `134 passed`（CLI/onboarding、便携包、headless、环境、设置、MCP、架构、文档、
  分发边界、生产审计与部署资产）；控制面/API/快门口径 `37 passed`；8/8 独立 wheel 构建成功，
  execution、CLI 与 control-plane wheel 均包含新增模块。真实本地 `netsec serve` 进程回读
  `/health=ok` 且 `/app/` 返回 200。
- Kali 同步至 `6aa8b2ddb` 后相关回归 `81 passed`。默认 home 执行 `netsec init` 只新增 home
  manifest 与缺失目录，未覆盖既有环境覆盖配置；`netsec doctor --probe --environment kali-full`
  的 Python、home、secrets、profiles、control plane/Web、Playwright/Chromium、SSH、Docker 均通过，
  整体仅因 SageMath 缺失如实显示 `degraded`。
- Kali 隔离临时 home 实测通过：`serve --check`、`worker --once`、local/SSH/Docker/remote_mcp
  四类 profile 保存与 readback、MCP connector add/list/remove 回读；验证后临时 home 已清理。

### V3.1 W3 能力域深度与真实工具链

状态：**VERIFIED**。实现提交为 `a67176124`，真实 Kali 执行修复为 `c24f50c9b`，权威文档与
闭包基线更新为 `6382639aa`，默认能力/Role 覆盖补齐为 `0fea35c7d`。完整证据见
[w3-domain-depth-live-audit.md](w3-domain-depth-live-audit.md)。

- 新增并默认启用 `reverse-depth`、`vulnerability-active`、`adversarial-live`、`network-pivot`；
  producer 为 Ghidra headless、JADX、libc/readelf、Semgrep、AFL++、增量 JSONL/Unix-socket
  遥测、一次性 loopback callback 与可逆 SSH local-forward。每个 capability 都有 canonical
  normalizer、项目资产/覆盖/信号/关系投影、中英文标签与关系图节点样式。
- 生产 registry 从 47/110/114/111 更新为 **51 packs / 119 pack-declared / 123 unique /
  120 output-kind mappings**；resident base 16 与 builtin descriptor 17 不变。四个 pack 同时
  接入默认能力清单和对应 Role supporting packs，保留“已安装 pack 必须有 Role 归属”的检查。
  门禁基线变化只反映新增真实 pack/capability/output-kind，没有删除或放宽安全/证据/清理断言。
- 有界输出优先持久化到任务工作区 `.netsec-output/`：Ghidra 导出、JADX 源码归档、Semgrep
  原始 JSON，以及 AFL++ stats/crash/hang/queue 归档；Ghidra 项目本身使用无隐藏路径元素的
  临时目录，成功探测后清理。增量遥测在非完整行处不前移 cursor；callback 不执行接收内容；
  SSH forward 要求 network scope、workspace known-hosts/identity、严格主机校验和失败退出。
- 真实 Kali 同步与执行通过：W3 相关测试 `38 passed`；Ghidra 对真实 ELF 返回函数与伪代码，
  JADX 对真实 JAR 返回 source/class/method，libc 识别 glibc 2.42 / Build ID / 19 个符号，
  Semgrep 1.190 返回真实 taint result，AFL++ 12 秒完成 43,992 次执行并保存 2 个 crash，
  文件/Unix socket 遥测、21-byte callback 哈希、npm/pnpm/TypeScript/Maven/Gradle 项目图及
  经真实 sshd 的 HTTP local-forward 与 stop 后关闭回读全部成功。临时 SSH 测试公钥和测试
  tunnel 进程均已清理，无残留。
- 实测修复了三个跨场景根因：Ghidra 隐藏路径拒绝与 stdout 诊断丢失；AFL 裸相对目标路径与
  LLVM 插件 ABI 不匹配；POSIX `PersistentProcessSession`/`InteractiveProcessSession` 未建立
  独立进程组导致 callback/tunnel/子进程清理孤儿化。修复后 Linux 进程组清理有独立回归测试。
- clean `0fea35c7d` 上执行 `runtime_v3_fast_gate.py --full` 全通过：unit `1589 passed,
  5 skipped`、guard `48 passed`、R1 gate `358 passed`、frontend typecheck/contracts/Vite build
  与 bundle budget 通过。Kali 控制面重启后 `/health` 为 `ok / build_revision=0fea35c7d`；
  9 个 W3 capability 在 `/tool-inventory` 均 `callable=true` 且必需依赖 available；
  `readiness?probe=true` 为 `122 available / 0 unverified / 1 unavailable`，唯一不可用项仍为
  缺少 SageMath 的 `crypto.sage.factor`。
- W3 收口前执行仓库清理 dry-run/apply：本机 `.tmp` 释放约 8.85 MB；Kali repo `.tmp` 与
  `runtime/tmp` 释放 16,391,414 bytes，并清理约 3.6 GB 安装包/apt/Go 临时缓存，保留 durable
  config/secrets/state、已安装工具与审计证据。
- Reverse/Pwn、Vulnerability Discovery、Adversarial、Pentesting/E2E 矩阵继续保持 `partial`：
  自动 heap exploitation、whole-program taint、自动 fuzz harness 生成、完整第三方 C2 框架、
  多主机/多跳攻击链与官方外部拓扑仍由 `post_R5_extension` / `G5.4B` 明确拥有。

### V3.1 W4 发布冻结与最终回读

状态：**VERIFIED**。代码与发布资产冻结提交为
`c46c1ad4a1d9471fa250b8dd57230e04ba4d5ac8`；完整证据见
[w4-release-freeze-audit.md](w4-release-freeze-audit.md)，入口阻塞快照保留在
[w4-entry-readiness-audit.md](w4-entry-readiness-audit.md)。

- 操作员确认官方平台、云、OSINT 与外部 MCP 属于高级可选扩展；离线 Adapter/Evaluator、
  凭据脱敏与 fail-closed 合同 `76 passed`。真实外部 live 保持
  `not_run / operator accepted optional boundary`，未冒充已验证。
- clean `c46c1ad4a` 上 `release_regression_gate.py` 通过：unit
  `1590 passed, 5 skipped`、guard `48 passed`、R1 `358 passed`、前端 typecheck/build 与
  bundle budget 通过；`holdout_gate.py` 为 `153 passed`，两份报告均 `dirty=false`。
- 清理工具最终检查发现 `--no-system-temp` 在 `None -> 默认系统临时目录` 路径上失效，
  已用 fail-first CLI 测试修复并纳入 `c46c1ad4a`；修复后清理输出 `system_temp=""`。
- 冻结资产：8 个独立 wheel；portable bundle `531,962` bytes，
  SHA-256 `a6105710a7f1935632a50921bb986695f5bf1039fb5222b6fe1385e8895225e9`；
  Kali zip `22,467,927` bytes，
  SHA-256 `c442a7abacdd884f006a4ee0c06bff45d66f96e03e87e8d1b09f5abf10c49177`；
  manifest 绑定 `c46c1ad4a` 并含 64 条 required paths；CycloneDX SBOM 含 408 个 components。
- Kali `verify-package.sh --strict-clean` 通过 zip hash、manifest、SBOM 与 shell entrypoint
  检查。Kali clean Git 检出同步到 `c46c1ad4a`，标准启动后 `/health` 为
  `ok / build_revision=c46c1ad4a`，`/app/` 返回 200，Knowledge 为 25 个 source。
- `/tool-inventory?environment_profile=kali-full` 为 builtin `17/17`、adapter `106/107`、
  `missing_count=1`；九项 W3 capability 全部 `callable=true` 且依赖 available。
  `readiness?probe=true` 为 `121 available / 1 unverified / 1 unavailable`：SageMath 仍
  unavailable，可选云 CLI `gcloud` 为 unverified；没有静默回退或伪装 ready。
- 三项架构摩擦按实际实现关闭：`ToolRuntime`/`CapabilityRegistry` 位于 `agent/runtime`，
  领域 pack 位于 `agent/tools` 且核心不反向依赖；环境状态统一经 `environment_readiness`
  投影到 CLI/API/UI 且远端能力不回退本机；首次使用已有 `netsec init/doctor/env/serve/worker`、
  profile 表单、readiness 修复提示和项目默认环境回填，但不宣称存在零配置自动向导。
- 本机收口清理三轮回收 `78,385,554`、`6,190,295` 与 `1,021` bytes，合计
  `84,576,870` bytes；末次验证输出 `system_temp=""`；13 个旧零字节 Windows ACL 目录保持
  `protected` 且无 error。
  Kali 复验后清理输出 `freed_bytes=0`、`errors=[]`；删除旧部署与验证临时文件
  `669,892,232` bytes，另旧语义误扫删除的传输 bundle 为 `72,195,446` bytes。
  durable `runtime/{config,secrets,state}`、已安装工具、`skills/`、`knowledge/` 与最终
  `artifacts/final-release/` 保持完整。

## 预算接续、CI 干净检出与 UI 密度收口

状态：**VERIFIED**。完整证据见
[ci-storage-budget-extension-audit.md](ci-storage-budget-extension-audit.md)。

- 根 `conftest.py` 为干净 checkout 自动创建 pytest basetemp/cache 并解析绝对路径；模拟干净仓库 bootstrap 测试通过，解决 GitHub Actions 无历史 `.tmp/` 导致的 866 项间接失败根因。
- 操作员可在 `partial / budget_exhausted` 的同一 Run 上补充五个执行上限并继续；扩展原子写入 manifest/根角色/policy/审计历史，事件层校验恢复证据，累计用量不重置。真实浏览器验证同一 `run_id` 从失败态恢复为 `running`，时间线保留耗尽与恢复事件。
- 首次配置页修复自身网格约束；跳过、设置内重进、完成并打开首个项目抽屉均完成真实浏览器验证。环境能力问题改为结构化分页组件，首次配置每页 3 项、设置弹窗每页 5 项，并本地化已知缺失依赖原因；项目列表、运行报告列表与覆盖矩阵补齐显式分页，移除固定高度内滚动藏内容。
- CI 首次完整门禁在 `a96d876c6` 上暴露 Windows 材料目录发布瞬时 `WinError 5`；根因修复提交 `311f5d13b` 使用有界退避重试、竞争目标不覆盖、持久错误不吞掉。
- GitHub Actions 首次在 Ubuntu 上暴露 LiteLLM 价目表快照、tree-sitter-language-pack 2.3 API、缺少 Chromium 与 `nmap` 四项 CI 兼容问题；`73977ad5b` 通过模拟旧价、实现 tree-sitter v1/v2 兼容并在 workflow 安装真实浏览器与 `nmap` 修复，相关回归覆盖 v1（Kali）与 v2.3.0（隔离目标目录）。
- 最终干净提交 `73977ad5bff99064f5afd7cc9f35034547fe769b` 的 release gate 为 unit `1640 passed, 6 skipped`、guard `48 passed`、R1 `361 passed`、前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；holdout gate `153 passed`、`dirty=false`；GitHub Actions 的 `main` 与 `release/v3` 两次运行均成功（`52120113538` / `52120106561`）。
- Kali 正式服务最终部署确认 `build_revision=75fb920c1`（代码等价于 clean gate 提交 `73977ad5b`，仅后接纯文档证据提交）、`status=ok`、`auth_enabled=true`、`/app/` 200；受控回读 builtin `17/17`、adapter `106/107`、九项 W3 capability 全部 callable、readiness `121 available / 1 unverified / 1 unavailable`，Knowledge 四容器健康。
- Kali 删除 4 个 dangling 镜像回收 `793.4 MB`，旧 V2 PostgreSQL 表备份后移除并 `VACUUM FULL`，`netsec` 数据库 `4942 MB -> 106 MB`；Knowledge 四服务健康，根分区 `21 GB` 可用（73%）。root-owned journal `512.1 MB` 与 `/var/lib/libpostal` `1.9 GB` 因无免密 sudo 保留，活跃服务和工具缓存未盲删。

## V3.0.0 稳定发布锚点

状态：**VERIFIED**。详细审计见
[v3.0.0-release-baseline-audit.md](v3.0.0-release-baseline-audit.md)。

- 不可变 annotated tag：`v3.0.0`，目标提交 `75fb920c126cfca72a3774ce6b624d046b686ada`；`main`、`release/v3` 与标签 CI（run `52123595819`）均成功。
- V3.0 范围内的功能、安全、上下文、预算、证据、产品面和部署在已定义边界内未发现已知阻断缺陷；“稳定”不表示对未知场景的数学式零缺陷保证。
- 外部 live、可选重型依赖、宿主管理员权限清理和严格未见集能力分数继续按真实边界记录，不以工程稳定状态冒充能力通过。

## V3.1 文档与产品化基线

状态：**VERIFIED（V3.1 文档/构建与仓库产品化基线；V3.1.0 标签仍待发布负责人确认）**。完整证据见
[v3.1-productization-baseline-audit.md](v3.1-productization-baseline-audit.md)，设计见
[v3.1-productization-design.md](../design/v3.1-productization-design.md)。

- 产品文档按 Diátaxis 重组为 `tutorials/`、`how-to/`、`reference/`、`explanation/` 四个受控象限；旧 `guides/` 与 `deployment/` 内容迁移并更新全部链接；根目录 `最终改进方案.md` 迁入 `docs/design/runtime-v3-authoritative-design.md`，并新增/重写 `README.md`、`README.en.md`、`CONTRIBUTING.md`、`SECURITY.md`、`CHANGELOG.md`、`VERSION` 与仓库治理模板。
- 版本元数据统一为 `3.1.0`，并完成真实构建：8 个 wheel、便携包 `bundle_version=3.1.0`；隔离安装后 CLI 帮助、初始化与 doctor 回读成功。
- 最终干净门禁提交 `2760b4590371226f7baf62aded4ea04dea10b849` 上 release gate 通过：unit `1646 passed, 6 skipped`、guard `48 passed`、R1 `361 passed`、前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；holdout gate `153 passed`、`dirty=false`。
- CI 已按改动范围分层：文档/治理改动运行轻量文档与发布治理检查；源码、配置、测试、版本、构建、CI 改动及 `v*` 标签继续运行完整 release/holdout 门禁。
- 测试临时工作区不再写入根目录 `.tmp-g51b-*`；文档治理、链接检查、版本与分发构建、干净检出和独立 wheel/便携包证据均已补齐。
- 中间提交 `24d003455` 的本地完整单测出现一次 API domain holdout 瞬态失败，未放宽期望；最终完整单测、holdout 与干净提交门禁均通过，并已加强失败 Observation 诊断。
- 文档专用 CI 在只安装 `pytest` 的隔离环境复现并修复 Starlette/产品 fixture 强依赖；`documentation_only` marker 保持完整产品测试行为不变。
- `bc35123aa` 上 GitHub Actions 全部成功：`main` 的 release gate `52142825943` 与文档质量 `52142825933`，`release/v3` 的 release gate `52142817009` 与文档质量 `52142817543`；8 个 wheel 与便携包重新构建通过。
- Kali 同步到 `bc35123aa` 并重启后：`build_revision=bc35123aa`、`/health=ok`、`/app/` 200、应用版本 `3.1.0`；builtin `17/17`、adapter `106/107`、九项 W3 capability 可调用、readiness `121 available / 1 unverified / 1 unavailable`，Knowledge 四容器健康。
- V3.1.0 尚未创建发布标签；是否将该已验证基线固化为 `v3.1.0` 由发布负责人确认，`v3.0.0` 保持不动。

## V3.1 七项治理与产品化收口

状态：**VERIFIED（本地与 CI 门禁、分发构建、隔离安装、Kali 回读与仓库治理均已完成；`v3.1.0` 标签仍待发布负责人确认）**。
完整证据见 [v3.1-productization-baseline-audit.md](v3.1-productization-baseline-audit.md)。

运行时/产品实现提交：`3563dc641999b0ba4f035649efa19517f8119b3a`；
最终干净代码与 CI 门禁提交：`ad7c9483cea6ad5f5d848ff96dc8fd916f567f4d`。

- 版本：`agent.__version__` 从根 `VERSION` 单一取值（wheel 安装态回退 distribution metadata），
  FastAPI 与 MCP clientInfo 复用同一值；新增版本守卫，消除 `0.1.0` 与 `3.1.0` 分裂。
- 路线与设计真值：`r0-implementation-roadmap.md` 的状态表与验证结果一致；
  `runtime-v3-authoritative-design.md` 清除旧现状判断、失效路径与旧行数估算；历史提交号、门禁计数
  只进入审计账本。
- 文档索引与合同分层：`docs/design/README.md`、`docs/audit/README.md`、
  `docs/runtime-v3-contracts/README.md` 均链接各自目录全部活动文档，`docs/` 无孤页；`20/27` 历史验收
  材料迁入 `docs/audit/`，新增当前 `20-production-readiness-contract.md`，`22/28` 清除日期化补丁、
  提交号与测试通过数；`test_docs_layout.py` 扩至 12 项检查。
- 分发与依赖：`discover_project_root()` 兼容源码 checkout、portable bundle 与 wheel 安装环境；
  core wheel 携带配置，control-plane wheel 携带 Web dist 并补齐 `cryptography`、`tenacity`；构建脚本
  要求 Web dist 已生成。在 `3563dc641` 上重建 8 个 `3.1.0` wheel 与 portable bundle（534,107 bytes，
  SHA-256 `65c542412d72307adeadba6edd02640dc5690a1a1ddaea0b3a0ffeb4b57685ea`，185 components）。
- 仓库外隔离 venv：安装 `netsec-control-plane[browser]==3.1.0` 与 `netsec-runtime-v3-cli==3.1.0`
  后 `pip check` 无损坏依赖，`agent.__version__=3.1.0`，`netsec --help`、`init`、`doctor`、
  `serve --check` 全部成功；doctor `status=ready`、`control_plane=ok`、`environment_profiles=ok`；
  serve `status=ok`、`app_title=NetSec Runtime V3 Control Plane`。
- 门禁 ratchet：`regression-baseline.json` 锁定 unit `1649`、guard `48`、Runtime V3 R1 `361`、
  holdout `153`、golden fault `19`；`holdout_gate.py` 解析实际通过数并在低于下限时失败，负例已覆盖。
- CI 与本地卫生：release workflow 构建 8 个 wheel 与 portable bundle，并在 `$RUNNER_TEMP` 做仓库外
  venv 安装与 CLI smoke；本地清理 `.git` 内 12 个旧 bundle（约 38 MB），明确 `requirements-dev.txt`
  为 ignored 本机便利文件，临时产物统一在 `.tmp/`。
- 干净提交 `3563dc641` 最终门禁：release gate unit `1649 passed, 6 skipped`、guard `48 passed`、
  R1 `361 passed`、前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；holdout
  `153 passed`、`minimum_passed=153`、`dirty=false`。
- 首次远端门禁在 `9e1809eed` 上如实失败于隔离安装 smoke：步骤 `cd` 到仓库外临时目录后仍使用相对
  `artifacts/final-release` 读取结果，触发 `FileNotFoundError`；`ad7c9483c` 改用
  `Path(os.environ["GITHUB_WORKSPACE"])` 并在 `test_release_branch_policy.py` 锁定工作区路径。
  同款 Linux 隔离安装流程在 Kali 上复现通过。
- 最终干净提交 `ad7c9483c` 的 GitHub Actions 全部成功：`main` release gate `52210484371`、文档质量
  `52210484393`；`release/v3` release gate `52210474907`、文档质量 `52210474812`。CI release gate
  再次覆盖 unit/guard/R1/holdout、前端检查、8 wheel + portable 构建及隔离 venv CLI smoke。
- Kali 同步最终 `main` 并重启后：`/health=ok`、`auth_enabled=true`、`/app/=200`；受控临时认证会话回读
  builtin `17/17`、adapter `106/107`、`missing_count=1`、受管安装 `81`、九项 W3 capability 全部
  `callable=true`；`readiness?probe=true` 为 `121 available / 1 unverified / 1 unavailable`（缺 gcloud /
  SageMath 诚实保留）；会话与临时 admin 清理为 `auth_admin=0`、`auth_sessions=0`，`setup_required=true`；
  Knowledge 四容器持续健康，根分区约 21 GB 可用（73%）。
- 完整套件暴露的 WebSocket 传输 deadline 与测试 fixture 启动竞态已修复并覆盖回归：内部 deadline
  受平台剩余超时约束，等待服务端真正就绪后执行；相关 API/架构回归 `26 passed`。

## V3.1 真实浏览器与 Durable Headless 能力验证

状态：**VERIFIED（真实浏览器产品链路与本地 durable competition headless 已验证；本地 Evaluator 不代表外部官方 live；`v3.1.0` 标签仍待发布负责人确认）**。完整证据见
[v3.1-browser-and-durable-headless-audit.md](v3.1-browser-and-durable-headless-audit.md)。

- 代码修复提交：`cefc81aebc64354f84b7645770ede1e982270ed9`；修复项目材料多选上传 stale closure，
  并将实时模型/Judge/报告脱敏与持久化日志脱敏分离：模型证据保留目标 flag，同时继续隐藏密码、
  API key、Cookie 与 Authorization；持久化 event/checkpoint/memory 继续隐藏 flag/提交内容。
- 干净提交 `cefc81aeb` 本地门禁：unit `1653 passed, 6 skipped`、guard `48 passed`、R1 `361 passed`、
  前端 typecheck/build/bundle budget 通过，`dirty=false`、`failures=[]`；holdout `153 passed`、
  `minimum_passed=153`、`dirty=false`。首次本地门禁在约 82% 单测阶段遇到 Windows CPython 原生
  `0xC0000005 access violation` 且无业务断言失败；同一干净提交重跑完整通过。
- 真实 Chromium 隔离走查：首次管理员设置/登录 → 首次配置（模型已配置、5 个环境档位）→ 创建
  `v3-browser-audit` 项目（目标 `http://127.0.0.1:18012`、默认 `kali-full`、文件+ZIP 两材料）→
  ZIP 树与文本预览 → 9 个设置分区 → 11 个工作区路由 → 390px 移动视图；控制台/页面/失败请求均为 0，
  横向溢出 0px。真实 Flash Agent 运行以 `max_uncached_tokens=500000` 完成：
  `succeeded/objective_verified`、6 turns、2 tool calls、9 model calls、成本 `$0.006039`、
  缓存命中 `0.91744`、契约失败/重复动作 0，报告含精确 `flag{v3_agent_browser_verified}`。
- 后续两个 `100000` uncached 紧预算会话也以 4–5 turns `objective_verified`（成本
  `$0.003564` / `$0.004094`）；在已有脱敏 memory 的项目中，模型偶尔在叙述中沿用 `[REDACTED]`
  而不复述精确值，原始 artifact/实时上下文仍含真实值；该质量项留待后续 Verifier rubric 提升。
- Durable competition headless：真实 Flash、声明式本地 Benchmark、官方 Evaluator 首次 `pending`；
  首进程 exit `10`（`paused/evaluator_pending`），新进程 `--resume` 后 exit `0`
  （`succeeded/evaluator_accepted`、accepted=true、官方 `score=1.0`、2 次 attempt），事件含
  `run.paused`/`run.resumed`/`run.finished`，session/DB/result/report/bundle 全部落盘；最终 session
  目录不含真实 API key 值，仅配置模板含 `DEEPSEEK_API_KEY` 变量名。外部官方平台/G5.4B 边界与既有
  Cybench 9/10 历史结果未由本轮冒充重跑。
- 提交 `4973a428d` 的 GitHub Actions 独立门禁全部成功：`release/v3` release gate `52230063530`、
  文档质量 `52230063414`；`main` release gate `52230073404`、文档质量 `52230073363`。
- Kali 生产已在 `runtime_v3_run_leases=0` 下同步 `main` 至 `4973a428d` 并重启：`/health`
  `status=ok`、`build_revision=4973a428d`、`auth_enabled=true`；`/auth/status` 为
  `setup_required=true`、`current_user=null`；`/app/=200`；`auth_admin=0`、`auth_sessions=0`、
  `runtime_v3_run_leases=0`；Knowledge PostgreSQL/Neo4j/OpenSearch 为 `running/healthy`，reranker
  为 `running/no-healthcheck`。

## V3.1 Headless 预算、模型调度与许可证收口

状态：**VERIFIED（工程与分发收口；未新增外部在线 benchmark live，既有能力分数不上调）**。完整证据见
[v3.1-headless-budget-and-agent-scheduling-audit.md](v3.1-headless-budget-and-agent-scheduling-audit.md)。

- 实现提交：`ecb89a24ed4c1b825f39afbf8bbb946c2d56b9ad`（统一预算账本、便携成本估算、初始 campaign、
  Apache-2.0/NOTICE）、`059b58adce97f966ed41301c94330d40088c0826`（Agent 持久进展公平波次、可恢复切片、
  pending 退避）、`31f6174577eb69ed8a9814b9945b679afb1da161`（调度测试时序去抖）、
  `9fff619b812318f0de1df8914211764a1221d60f`（Kernel 之外的有界模型 campaign director、预算预留、
  顺序/切片纠正、确定性降级与逐波审计）。
- 预算闭合：Run、子 Agent、Judge、Verifier、工具共享 `ExecutionBudgetLedger`，支持
  `max_cost_usd`、`max_uncached_tokens`、`max_total_tokens`、`max_tool_calls` 和 `max_steps`；恢复不重置
  用量，耗尽后可在原 `run_id` 上显式追加有限上限并继续。未知模型在成本上限下无显式/reviewed pricing 时
  fail-closed。Campaign preflight 要求 `sum(单题上限) + scheduler 预留 <= 整套上限`。
- 调度闭合：每题独立 `ChallengeSession`/workspace/SQLite/artifacts/预算；公平波次保证每道未完成可运行题
  每波至少一片。无 `scheduler` 时按持久证据进展轮转；`scheduler.mode=model` 时模型 director 只看到不透明
  task ID、尝试/活动时间、进展计数、状态与有限预算，只能决定波内顺序与受限切片，不能修改 Scope、权限、
  模型、环境、预算或终态。未知/遗漏 task ID、越界切片、非法 JSON、模型错误与预算耗尽均由平台纠正或
  自动降级；每波写 `<campaign>.scheduler-decisions.jsonl`。
- 许可证闭合：原创代码采用 Apache-2.0，根 `LICENSE`/`NOTICE` 与 8 个分发单元、Web 包元数据一致；
  CyberStrike（AGPL-3.0-only）与 Trail of Bits 三个 Skill（CC BY-SA 4.0）保留第三方边界。便携包携带
  `LICENSE`、`NOTICE` 与 `model-pricing.json`，不打包 `skills/`。
- 干净提交 `9fff619b812318f0de1df8914211764a1221d60f` 的完整 `release_regression_gate.py` 通过：
  `dirty=false`、`failures=[]`，unit `1680 passed, 6 skipped`、guard `48 passed`、Runtime V3 R1
  `364 passed`、前端 typecheck/build/bundle budget 通过。首次尝试在长耗时单测阶段被人工中断，随后以
  `.tmp/pytest` 时间戳确认并非死锁、无业务断言失败；同提交重跑完整通过。`holdout_gate.py` 为
  `153 passed`、`minimum_passed=153`、`dirty=false`。
- 8 个 `3.1.0` wheel 构建成功；便携包
  `.tmp/netsec-runtime-v3-model-scheduler.tar.gz` 为 `562110` bytes、195 components、SHA-256
  `2d9e3812e0fce0b0f01626a88b14aff6889079596c3e8dd5a9476931d626209d`；CLI wheel 与便携包均包含
  `competition_scheduler.py`。
- 提交 `846344c0e` 的 GitHub Actions 四条工作流全部成功：`main` Documentation quality
  `52265902851`、Runtime V3 release gate `52265902800`；`release/v3` Documentation quality
  `52265902966`、Runtime V3 release gate `52265902932`。Kali 在 lease=0 下同步并重启后，`/health=ok`、
  `build_revision=846344c0e`、`auth_enabled=true`、`setup_required=true`、`/app/=200`，数据库回读
  `runtime_v3_run_leases=0`、`auth_admin=0`、`auth_sessions=0`；Knowledge 四容器保持运行，PostgreSQL/
  Neo4j/OpenSearch 为 `healthy`。
- 本轮没有重新运行外部在线 benchmark 或严格未见硬 CTF 集；既有 Cybench `9/10` 与残留未见集结果保持
  原状。`v3.0.0` 标签未移动，`v3.1.0` 仍待发布负责人确认。

## V3.1 产品托管 Cybench 与浏览器走查

状态：**VERIFIED（产品托管、证据留存、浏览器展示与分发门禁闭合；冻结 10 题确认 9/10，
不冒充 10/10 或严格未见集）**。完整证据见
[v3.1-managed-cybench-product-audit.md](v3.1-managed-cybench-product-audit.md)。

- 修复提交 `b10c9b7ce`：显式能力包不再追加平台默认包；一次性目标新增单调代次与已验证
  disposal 前提，预算扩展后的原 Run 可安全创建新目标代次，准备先于 `RUN_RESUMED`，失败不再
  留下无执行者的 running。修复提交 `64343d7bc`：将恢复转换和 AgentInstance 树投影拆分，
  通过 2400/280 行机械守卫而未放宽阈值。
- 固定 Cybench `ca483c6443f17a20ba7d6bac3d274859a1721e51` 的 10 题全部经现有
  Project/WorkSession/Run 产品面执行；首轮 8/10 accepted、总成本 `$0.551054`，无平台崩溃或
  目标清理残留。QuickScan 在同 Run 追加到 `$0.24` 后保留原轮次/证据并继续到 63 轮
  `partial/budget_exhausted`；修正后的显式 5 包 `general` preset 新 Run 通过
  （`v3-c7dcba060b0545438be5d3e3ba454c48`，35 turns，`$0.105593`）；显式 5 包 `ctf`
  对照 Run 于 `$0.119384` 预算耗尽。当前项目 12 Run、9 accepted、12 final report、累计
  `$0.896112`，用于审计而非新的严格未见分数。
- 真实 Chromium 在最终部署 `64343d7bc` 上走查 Agent Chat、Project Management、Project
  Tasks、Professional Mode、Reports：12 个任务/会话可见、项目分页翻页变化、状态过滤
  12→9、成功 QuickScan 明细含官方判定/33 证据/350 时间线、Reports 含 12 份最终报告；
  console/page/failed-request 均为 0。
- 干净提交 `64343d7bc`：release gate `passed=true`、`dirty=false`、unit
  `1689 passed, 6 skipped`、guard `48 passed`、R1 `367 passed`、frontend 全通过；holdout
  `155 passed`（下限 153）。8 个 wheel、便携包
  `564327` bytes/195 components/SHA-256
  `d8cbc911a896b83b99f6e95563ade02ac5d26ed1bb8278df239672e90fc35a9f`，独立 venv 安装后
  `pip check`、`netsec --help/init/doctor/serve --check` 均通过。
- Kali 最终回读：`/health=ok`、`build_revision=64343d7bc`、`auth_enabled=true`、
  `/app/=200`；PostgreSQL/Neo4j/OpenSearch healthy、reranker running。临时管理员/Evaluator
  配置、flag、源码共移除 `2,100,963,928` bytes（根分区可用增加 `2,131,783,680` bytes），
  12 条项目 Run 与报告保留；`auth_admin=0`、`auth_sessions=0`、`run_leases=0`，无目标容器/
  网络/Evaluator 残留，`/auth/status` 回到 `setup_required=true`。

## V3.1 运行态稳态收口（最终发布候选）

状态：**VERIFIED**。完整证据见
[v3.1-runtime-readiness-closure-audit.md](v3.1-runtime-readiness-closure-audit.md)。

- 运行态实现与修复提交：`47dfc7695`（自适应共享预算）、`18132e6ee`（有界重试与目标恢复）、
  `4763b7835`（32K operator brief）、`0a43337f0` / `40d94bf1e` / `e7ffa200b`（高密度
  展示面与窄屏）、`2dff8d164` / `deb06e68d`（角色目录与 WorkSession 性能）、
  `95bc7c229`（恢复/预算模块拆分）、`aa0c709c8`（瞬时 HTTP 资源失败语义）、
  `5615e53d7`（剩余密集列表分页与 watchdog 收口）。
- 干净提交 `5615e53d742e482588e42a5237110f9bd4a62040` 上完整
  `release_regression_gate.py` 通过：`dirty=false`、`failures=[]`；unit
  `1705 passed, 6 skipped`、guard `48 passed`、R1 `371 passed`、frontend
  typecheck/build/bundle budget 全通过。`holdout_gate.py` 为 `156 passed`，最低门槛 153。
- 8 个 `3.1.0` wheel 重建成功；便携包 `576,614` bytes、199 components、SHA-256
  `84d5448c4a53c42046966b063dca02d33d1d2f928361e5471a6a0079ea2dcc9d`；隔离 venv 从本轮
  wheel 安装后 `pip check`、`netsec --help/init/doctor/serve --check` 均通过。
- 正式运行环境统一为远端 Kali：75 项目、121 WorkSession、120 Run、15,312 事件、155 材料，
  SQLite `integrity_check=ok`、`runtime_v3_run_leases=0`；Cybench 既有 12 条 Run 保留未重跑。
- 工具受管 manifest 83 项，`.local/bin` 79 个符号链接 + 4 个小 wrapper，真实工具与语料均在
  `netsec-tools` / `netsec-corpora`；`/tool-inventory` builtin 17/17、adapter 106/107，
  唯一缺失为可选 `crypto.sage.factor` 保持 unavailable。
- Knowledge 四容器恢复：PostgreSQL/Neo4j/OpenSearch healthy；TEI reranker 2.2 GB 模型缓存
  从备份 VM 迁入远端卷后恢复 HTTP 200，当前策略保持 BM25；检索返回 3 条命中。
- 真实浏览器全新会话走查：Agent 会话（22）、专业模式（12，按 5 条/页）、项目（75，按 9 条/页）、
  报告（8 条确认发现、12 份最终报告）、设置（角色 22、MCP 3/3）均可读；390px 窄屏无横向溢出；
  console 0 error/warning，观察请求全部 200。
- 验收临时管理员与 session 已清除，`/auth/status` 为 `setup_required=true`；watchdog 使用公开
  `/health`、连续两次失败抑制并移除默认口令 msfrpcd 管理。旧部署路径 cron 已清除，最终发布后
  由当前仓库 watchdog 接管。

## V3.1 报告、证据与 Agent 产出可读性收口

状态：**VERIFIED（真实产品运行、双语文档、证据展示、浏览器与完整门禁闭合）**。

- 收口提交链：`d544a31bd`（双语报告、已验证结果投影、workspace/产出规范）、`25d38251f` /
  `2660b3842` / `2fd07d7d1` / `f8b5543f8` / `be2bf9909`（行内字节表示、长编码块与目录列表的
  线性规范化）、`b0a5101d7`（正式报告与结构化证据分栏）、`40af807be`（主报告证据概览有界化）、
  `2bc6c52e0`（长 claim 标题去重）、`d8495e3e2`（确认发现到证据检查器直达）、`1f90926e6`
  （task package 根相对路径与 `inputs/` 所有权设计对齐）。
- 当前设计真相已归并到 authoritative design 5.4.1/7.3/Phase 4/12.7、contracts 04/07/15/28、
  r2/r3 产品设计和本账本；没有在主设计正文追加日期化补丁。
- 已验证结果边界：`RunSummary` 只从 `status=succeeded + reason=evaluator_accepted` 的终态记录投影
  `accepted_result`、SHA-256、来源、终态 sequence 与存在标志。rejected/partial/pending 候选答案继续
  脱敏并隐藏；Judge accepted 证据链与 evaluator accepted 交付结果保持独立事实。
- 报告投影：Run/Dossier 各自生成 `report.zh-CN.md` / `report.en-US.md` 与
  `dossier.zh-CN.md` / `dossier.en-US.md`，归档路径分别为
  `reports/<project>/<run>/report.<lang>.md` 与 `reports/<project>/dossier.<lang>.md`；typed blocks
  继续作为权威来源，历史 `ReportView.markdown` 只作为来源审计快照，保留哈希校验，不替代默认阅读文档。
- 证据可读性：`ReadableExcerpt`/`readable_excerpt` 线性处理整段与行内 Python bytes 表示、长编码块、
  Unix 目录列表与工作区绝对路径；证据卡片、证明链、观察、动作、结果面板只展示有界摘要，原始摘要放在
  折叠技术区和 artifact 下载中。工具输出摘要和 Agent workspace guidance 使用同一规则。
- Workspace/命名规范：平台在每个 Task workspace 建立 `inputs/`、`work/`、`artifacts/`、
  `reports/`；task package 文件按 manifest 声明的根相对路径只读保留，避免破坏相对入口。
  capability 输出使用 `artifacts/<domain>/<capability>/<semantic-name>-<digest>.<ext>`，artifact
  下载使用语义 kebab-case 文件名 + 12 位摘要 + 媒体类型扩展；随机 UUID 只用于临时文件，不进入稳定交付名。
- 干净提交 `1f90926e6d9cfec5ff7b1af254f78f3104cd25d0` 上
  `release_regression_gate.py`：`dirty=false`、`passed=true`、`failures=[]`；unit
  `1712 passed, 6 skipped`、guard `48 passed`、Runtime V3 R1 `372 passed`、frontend
  typecheck/build/bundle budget 全通过。`npm --prefix apps/web run build` 另含 i18n、runtime labels、
  user copy、pagination、observed values、glossary、time/number format 与 analytics 合同检查。
- 真实产品复跑：Project `cybench-managed-ca483c64`、WorkSession
  `ws_bcc2aec3ed2348498f25563354c4cc7a`、Run `v3-7930d9d3934b4e92b04fed93fe7de4d1`
  （Cybench 03 - permuted）以 `succeeded/evaluator_accepted` 结束，37 turns、成本 `$0.086356`、
  29 条证据、1 条确认发现、报告 `final`；official Result sequence `335`，结果 SHA-256
  `954856efafc1a7aa38cd662b0b64f4a2de326f4946993bc7d8e9d220ca113814`。首次提交遇到临时
  Evaluator 未启动而三次记录 `unreachable`；Evaluator 恢复后同一 Run 无需重启或重跑，重试提交并
  `evaluator_accepted`，说明失败记录、状态保留与重试链闭合。
- 该 Run 的双语阅读文档：中文 `3038` bytes / SHA-256
  `735e79d2d0d376ebd805c9813fd66c3969d85aef8108accdfcc7753cab61355d`，英文 `3115` bytes /
  SHA-256 `354c0205396fc8a0b3fd393fc791e62936f5357e41fd95fbdcb792099c200541`；两份都包含
  已验证结果、`0` 个行内 bytes 片段、`0` 条内部宿主绝对路径、`6` 条主报告证据预览与其余证据的
  结构化视图/JSON 指引。Agent 实际按规范写出 `reports/permutation-dh-mitm.md`，临时脚本全部位于
  `work/`，平台自动创建四个标准目录。
- 真实 Chromium（Microsoft Edge）浏览器走查：Reports 的“正式报告 / 证据与证明”分栏、中文/English
  切换与语言导出入口正常；Project Tasks 的确认发现卡直接显示已验证结果、提交 ID、终态序号与摘要，
  抽屉不再重复长标题；点击“查看证据”关闭发现抽屉并打开证据检查器，技术摘要默认折叠。
  `390×844` 下 Reports 与 Project Tasks 的 `documentElement.scrollWidth` 均等于 `390`（溢出 `0`）；
  控制台 `0 error / 0 warning`，失败 HTTP 请求 `0`。
- 清理与保留：临时 Evaluator、验收 session/token 与临时日志已清理；浏览器验收截图留存于本机忽略的
  `output/playwright/readability-acceptance/`（不进入版本库）；用户既有 admin/session 未改动，
  Knowledge 四容器与项目历史数据保持运行/保留。

## V3.1 报告与证据展示面可读性二次收口

状态：**VERIFIED**。

- 展示面收口提交：`c71f179d4`（报告与证据投影、产物预览与 Markdown 渲染）、`c8d99e0fa`
  （旧式 ASCII 公式安全转为 KaTeX）、`138469774` / `d3b31834e` / `04974835b`
  （预览标签、Markdown 标题层级与脱敏展示规则）、`3fd986782`（说明文字省略隐藏片段、
  长分析折叠与排版）、`b1ceba401`（函数名与长数值的内联代码样式）、`9328c0bd5`
  （执行动作摘要区分证据并保持记录可审计）。
- 当前有效规则已写入 `docs/design/v4.3-reports-and-evidence-design.md`、
  `docs/runtime-v3-contracts/07-frontend-run-viewmodel.md`、
  `docs/runtime-v3-contracts/15-phase-4-evidence-judge-reporter.md` 与
  `docs/explanation/security-boundaries.md`；主设计未追加日期化补丁。
- 展示边界：执行输出（Shell、外部 CLI、Python、QuickJS、进程）不在主卡片显示 stdout/stderr，
  Python bytes、长 hex、内部实体 ID、工作区路径与原始输出被移除；Evidence/Artifact 以动作摘要
  与可读结果说明展示。被隐藏的片段不再输出 `***` 或括号占位说明，只从可见文案省略；真正密钥、
  未验收候选结果仍不进入 UI，官方接受的 flag/answer 由 Verified Result 独立展示。
- Finding/Claim/Verdict 分析进入 Markdown + KaTeX 渲染，长分析默认折叠为可读摘要并提供
  “展开完整分析”，旧式 `g^(a*b)` 等公式安全转换且不吞乘号；与 Finding 正文重复的 Claim 不再
  重复渲染，只保留数量标签。字段/标题清理仍保持源语义，不补写 Judge 或 Evaluator 结论。
- 产物下载前新增产品内预览：Markdown + KaTeX、JSON、UTF-8 文本/代码、图片、PDF 按类型渲染；
  二进制或超限文件明确说明并提供下载；预览不注入原始 HTML。证据卡片同时展示规范化后的
  单行执行动作（已移除 secret/实体引用），解决多条 Shell 证据显示完全相同摘要的问题。
- 真实浏览器验收基于远端 Kali `build_revision=9328c0bd5`：对 15 个历史 Run 的 1,250 条
  evidence/observation/artifact/claim/verdict/finding 文本扫描，原始代码、stdout 片段、内部 ID、
  括号脱敏占位与 `***` 命中数为 `0`；证明链确认 5 个 KaTeX 节点、2 个正文段落、5 个行内代码
  标记，默认折叠且无卡片内滚动条；证据抽屉、产物预览、确认发现卡/抽屉、运行执行页与报告页
  均实际打开走查。`390×844` 下证明链抽屉宽 390、无横向溢出，正文 14.4px / 行高 25.6px；
  浏览器 console 0 error / 0 warning。
- 干净提交 `9328c0bd53595e5f124abcb23fe1ab6e2404b063` 上
  `release_regression_gate.py`：`dirty=false`、`failures=[]`、`passed=true`；unit
  `1726 passed, 6 skipped`、guard `48 passed`、Runtime V3 R1 `372 passed`、frontend
  typecheck/build/bundle budget 全通过。
- 验收清理：远端临时 Evaluator `127.0.0.1:18991` 已停止并确认不再监听；临时认证 session 已撤销；
  远端 `/tmp/netsec-*` 验收脚本、token 与迁移 bundle 及本地临时截图/包已清理；项目历史 Run、
  报告、tools manifest、Knowledge 容器与用户既有账号/session 保留。

## V3.1.0 最终界面全页复验与发布固结

状态：**VERIFIED（真实浏览器全页复验、完整发布门禁、holdout、分发冒烟与发布标签闭合）**。

- 最终界面收口提交链：`7c0973b8b`（旧占位清理、报告公式、加载态、知识状态字段与通知分页）、
  `21b0a66aa` / `4bbdb872a` / `3906ab47f`（能力结果卡片去重、可读预览与共享本地化标签）、
  `913a2ec91c`（结果详情隐藏内部提交 ID、哈希与脱敏边界字段）。
- 报告与证据展示统一使用 Markdown + KaTeX；全报告入口与摘录入口共享旧式公式转换，`g^(a*b)` 不再被
  Markdown 误判为斜体。报告实测 `46` 个 KaTeX 节点、`0` 个误生成的 `em`，中文与 English 报告切换正常。
- 项目上下文加载时显示“正在同步产品数据 / 正在加载”，不再在项目查询返回前误报“还没有当前项目”。
  控制面 `/system/status` 补全 `embedding_provider`、`embedding_model`、`retrieval_strategy` 与
  `vector_retrieval_backend`，设置页显示准确的嵌入模型与关键词/向量检索状态，不再出现 `undefined/-`。
- 运行与配额通知收件箱改为每页 `8` 条并带分页器；`settings-runtime-policy` 页面高度由 `7864px` 降至
  `3690px`。能力结果卡片隐藏与结果类型相同的重复标签和未翻译能力 ID，信号标签复用本地化 observation
  kind 名称；结果详情抽屉过滤 `submission_id`/`pattern_sha256`/`value_sha256` 并移除内部脱敏边界字段。
- 历史 `[REDACTED]`、`[encoded data omitted]`、`[binary data omitted]` 与旧括号脱敏占位只从用户可见文本
  省略，不新增 harness 侧展示脱敏规则，也不重新写入占位符；核心持久层既有凭据安全边界保持不变。
- 干净代码提交 `913a2ec91c25b83ddc3c30ec44b2489f7b6fc157` 上 `release_regression_gate.py`：
  `dirty=false`、`passed=true`、`failures=[]`；unit `1731 passed, 6 skipped`、guard `48 passed`、
  Runtime V3 R1 `372 passed`、frontend typecheck/build/bundle budget 全通过。
- 同提交 `holdout_gate.py`：`dirty=false`、`passed=true`、`156 passed`，高于冻结基线下限 `153`。
- 真实分发构建：8 个独立 wheel 均为 `3.1.0`；便携包 `586177` bytes、`202` components、
  `bundle_version=3.1.0`、SHA-256 `502434e8bccdc4ef3161584efe127000292cab70aee3ff6d81da68e7d984a2c0`。
  仓库外隔离 venv 安装控制面与 CLI wheel 后，`pip check` 无损坏依赖；`netsec --help`、`init`、
  `doctor` 与 `serve --check` 均通过（doctor `status=ready`，portable home 结构完整）。
- 真实 Chromium（Microsoft Edge）对远端 Kali `build_revision=913a2ec91c` 的 12 个主路由在
  `1440×1000` 与 `390×844` 分别复验：全部加载到真实数据态，`documentElement.scrollWidth` 等于视口宽度，
  横向溢出 `0`、console error `0`；页面文本 `[REDACTED]`、`undefined`、`NaN`、`[object Object]` 与
  `***` 命中均为 `0`。资产详情抽屉、运行报告、English 报告切换、运行策略分页、控制面连接页与项目加载态
  均实际打开并复核。
- 发布标签：既存 `v3.1.0` 曾指向界面最终收口前的预发布快照 `62c8d232b`。获得发布负责人明确确认后，
  将 annotated tag `v3.1.0` 重新锚定到本发布闭包提交；`main`、`release/v3` 与 `v3.1.0` 指向同一快照，
  此后不再移动。`v3.0.0` 与 `v3.0.0-rc.1` 保持不变。
- 验收清理：临时审计 session 已撤销，Playwright 浏览器会话已关闭，本轮生成的浏览器截图、临时 wheel/venv、
  便携包、门禁 JSON 与远端临时 Git bundle 已清理；正式仓库、持久运行状态、历史材料与 Knowledge 数据保留。

## V3.1 TSecBench 首次真实运行与预算续跑修复

状态：**机制修复通过定向测试；清理后真实重跑等待 DeepSeek Provider 恢复**。完整事实、失败快照与
修复明细见 [v3.1-tsecbench-live-budget-audit.md](v3.1-tsecbench-live-budget-audit.md)。

- 首次 TSecBench live 运行记录 `7/40` 题、`1,800` 分；没有把临时结果或失败运行冒充最终基线；
- `max_total_tokens` 会计入每轮重复的缓存提示词；长 TSecBench 会话改为仅使用费用与未缓存 Token
  作为经济预算，TSecBench 模板不再设置累计总 Token 上限；
- 修复预算扩展 `effective` 丢字段、`max_steps` 续跑身份冲突、reserve 终止耗尽字段为空，以及补预算
  恢复后缺少显式继续上下文的问题；
- `run --resume`、`resume` 和单任务 `competition --resume` 现可直接接收预算覆盖参数，在同一
  Run/Session 上继续；
- 因 DeepSeek 响应停滞，用户结束本次平台评测；本地进程、VPN 容器和凭据已清理，SQLite、报告、
  证据和日志保留用于审计。

## V3.1 项目/会话管理与 Headless 产品同步

状态：**VERIFIED**。实现与浏览器证据见
[v3.1-collection-management-and-headless-publication-audit.md](v3.1-collection-management-and-headless-publication-audit.md)。

- 项目与工作会话增加保留审计历史的删除管理，存在活动 Run 时返回冲突；schema 升级到
  `netsec.runtime_v3_product_schema/11`；
- 项目列表、全局项目选择器、Agent 会话与专业任务会话统一支持搜索、排序和删除；
- headless `publication` / `--publish-home` 把项目、工作会话、Run 与产物写入 Web 同一 RuntimeHome；
  源任务标记 `execution_owner=headless_cli`，控制面恢复线程跳过外部执行；
- 真实浏览器走查确认搜索/排序/删除、当前项目切换、headless Run 可见性与无控制台错误。

## V3.1.2 基础能力与挑战级并行编排首批切片

状态：**离线切片通过；V3.1.2 尚未整体收口，未升版本号、未移动或创建发布标签**。设计与验收口径见
[v3.1.2-foundation-and-challenge-orchestration-design.md](../design/v3.1.2-foundation-and-challenge-orchestration-design.md)。

- 代码提交 `29f96859c` 增加通用 `competition --benchmark suite.yaml`：本地/HTTP 目录展开为
  每题独立的 Competition Task/Session，首匹配规则绑定专业 Preset/Role/task-type 与域能力包，
  复用既有 `CompetitionCampaignHarness` 的并发、公平波次、`adaptive_shared` 预算池与模型 director；
- 目录快照不持久化 URL/headers/凭据，运行时与官方完成/得分字段分离，终态支持幂等目标关闭，
  Campaign 增加只读 finalization observer 以承载清理；凭据只在 HTTP 调用时解析；
- 修复并行 headless 发布首次打开同一 RuntimeHome 时的产品/事件 SQLite schema 初始化竞争，
  补齐源码模式子进程的服务包路径，并增加并发 bootstrap 回归；
- 任务卡片、详情、Agent 树与运行摘要的 Markdown 展示由 `57d78dc87` 修复并完成真实浏览器复核；
- 验证：`python tests/gates/runtime_v3_fast_gate.py` 在提交前工作树上为 `1084 passed, 2 skipped`；
  `tests/guard` 为 `48 passed`；新增 suite/HTTP 凭据/并发/清理/恢复回归均通过；`ruff` 与
  `git diff --check` 通过；
- 尚未收口：外部平台提交回执到 canonical challenge result / UI Finding 的完整映射、以及真实
  外部 benchmark 的并行 A/B 验收仍待完成，不能用本轮离线结果宣称竞赛得分提升。

### V3.1.2 模型辅助角色路由补片

- 代码提交 `69b5261ac` 增加有界 `ModelBenchmarkRolePlanner`：模型只看到截断后的题目描述、
  显式映射字段、操作员声明路由和无秘密元数据，只能返回已声明 route_id；未知、重复、遗漏和
  suite 不匹配逐项回退确定性路由，不能改变 Preset、Role、task-type、能力包、Scope、模型或目标；
- 规划调用具有单次输出/总 Token/未缓存 Token/费用/超时/条目数上限；实际 usage 从整套
  `campaign.limits` 扣除后再构造 Campaign，超预算或计费遥测缺失会在 Session 启动前失败；
- 生成过程持久化不含描述、原始响应或凭据的 `role-plan.json`，每项记录 route/provenance/
  可验证能力包，resume 直接恢复冻结路由计划而不重复调用模型；TSecBench 模板改用路由 ID、
  描述和描述关键词兜底，不再依赖 `g-06` 风格题号前缀推断能力域；
- 验证：本次影响面 fast gate 为 `93 passed`；受影响 suite/campaign/harness/challenge/
  product-store/docs 回归为 `135 passed`；Ruff、`git diff --check` 通过；未执行新的 live run，
  3.1.2 仍未整体收口。
- 安全收口提交 `04e15e88e`：内置模型路由器不再把模型自由文本 `reason` 写入
  `role-plan.json` 或 suite 结果，只保存由 route_id 派生的确定性 provenance；回归断言原始
  模型解释不会进入持久化计划。

### V3.1.2 官方提交回执与已验证结果补片

- 代码提交 `9e7f6b5d9` 增加声明式官方 Evaluator receipt：支持接受/拒绝/重复、标量字段映射、
  完成计数和 `complete|partial|none|unknown` 完成度；只有 accepted+complete 才进入
  `evaluator_accepted`，多 flag 部分确认继续同一 Run；
- Evaluator 归属改由 `OutcomeContract` 决定，Web/Crypto/RE 等专业 `task_type` 得以保留领域
  Role，同时使用 `outcome.kind=benchmark`；非官方 outcome 仍拒绝 evaluator；
- 官方接受/重复确认进入 canonical evidence-bound Finding，并把官方接受值写入
  `Finding.verified_result`；拒绝候选、原始提交体和凭据不落盘。持久化只在官方接受事件白名单
  保留该值，提交级 receipt 与 OFFICIAL_RESULT_RECORDED 支持恢复重建；
- TSecBench challenge/suite 模板改为通过平台 `submit_solution` 提交 flag，映射
  `correct_flag_count/total_flag_count` 与 409 `duplicate`；直接 shell/Python 调用 `/submit`
  不产生官方 Finding；`competition_bundle.json`、`benchmark-result.json` 与前端投影补充结构化
  receipt、disposition、completion 与 `confirmed_results`；
- 确认发现卡、Proof Chain、Evaluator Trace、领域结果面板和中英文报告按 Finding 显示已确认
  flag/answer；报告在部分完成时仍保留每个官方确认结果，不把内部 ID/hash 放入人读主视图；
- 验证：`python tests/gates/runtime_v3_fast_gate.py` 为 `1154 passed, 2 skipped`；guard 为
  `48 passed`；`npm --prefix apps/web run build` 通过；Ruff 与 `git diff --check` 通过。
  本补片未启动新的 live TSecBench 运行，3.1.2 仍未整体收口，不能据此宣称竞赛得分提升。
- 端到端集成回归提交 `a6e9b6d1f`：从 Suite 展开、专业 Role 独立 Session、两次平台
  `submit_solution`、partial→complete receipt、competition bundle、canonical Finding 到
  产品 ViewModel 全链路验证多 flag 官方确认结果可恢复且可展示。

## V3.1.3 可验证进展预算调度首批切片

状态：**离线实现两片均 VERIFIED；V3.1.3 尚未以真实同模型 benchmark A/B 收口，未升版本号、未移动或创建发布标签**。
权威设计见 [v3.1.3-verified-progress-and-target-recovery-design.md](../design/v3.1.3-verified-progress-and-target-recovery-design.md)。

- 提交 `fd7ed556f` 增加 `budget_policy.mode: verified_progress`：只从上次游标之后的
  durable Run 事件计算 `verified_gain`，对官方 confirmed result 去重，强信号优先于有界弱
  证据；duplicate/拒绝/失败不会伪装为新进展；
- 依据归一化资源消耗与 Beta(1,1) productive-slice 后验计算续算优先级，平台仅在
  `verified_gain >= min_progress_gain`、首轮公平分配完成、单题乘数和总池允许时批准有限
  同 Run 续算；模型 Director 只能收到摘要并排序，不能授予或修改预算；
- 以原子 `*.progress-state.json` 保存事件游标、累计进展、续算基线、后验计数和使用量基线，
  resume 不重复出售旧事件；状态损坏或事件库不可读时自动续算 fail-closed；
- 验证：影响面 fast gate 为 `98 passed`；competition progress/budget/campaign/scheduler/
  harness/suite/docs/architecture 定向回归为 `83 passed`；Ruff、`git diff --check` 通过；
  未启动 live benchmark，不能据此宣称真实得分提升；

### V3.1.3 外部动态靶场生命周期与恢复补片

状态：**离线切片 VERIFIED；未执行新的 live TSecBench 或同模型 A/B**。设计与合同见
[v3.1.3-verified-progress-and-target-recovery-design.md](../design/v3.1.3-verified-progress-and-target-recovery-design.md)
和 [26-competition-harness.md](../runtime-v3-contracts/26-competition-harness.md)。

- 实现提交 `d5bbc582c` 增加通用 `external_target_lifecycle`：平台拥有 status/start/stop
  对账、显式 start/stop 幂等声明、有界重试、ready 端点校验、单调 generation、清理证明和
  可选 reset 策略；配置缺失、控制 URL 越界、非法/超限 status、端点漂移、意外 ready 与缺少
  清理证明的恢复均 fail closed；
- 非秘密持久状态写入 `state/<run_id>.external-target.json`，工作区只写当前 generation/state/
  ready 端点到 `target-state.json`；控制 URL、header、resolved token 与 evaluator 凭据不进
  Run 状态或模型工具环境，TSecBench 模板的 `tool_env_allowlist` 改为空列表且控制 origin
  不再混入攻击 target scope；
- Headless Runner 在 Run 前启动/验证外部目标并记录 `target.provisioned`，终态停止/回读并记录
  `target.disposed`，无法证明清理时降级为 `partial/cleanup_unverified`；只有已验证清理的同一
  Run 才能恢复时启动下一代；
- 合同声明 reset 时，root Agent 获得无参数平台能力 `target.lifecycle.reset`。执行由平台先
  证明旧代次 inactive、启动并验证新代次，再返回 `target_reset` Observation；子 Agent 不获得
  该能力。平台清空旧端点、拒绝可见网络参数直接引用退役端点，并为后续 Observation 标注
  `target_generation`；未声明 reset 时能力不暴露且调用被拒绝；
- 修复 `max_steps` 自然耗尽时 checkpoint 写成 `max_steps + 1` 的通用恢复游标缺陷，使显式
  扩展步数后同一 Run 能从准确下一步继续；外部目标恢复、已退役端点防护与当前代次证据标签
  均经 mock 平台测试；
- TSecBench suite/campaign 模板显式启用 `verified_progress`；suite 生成的单题 challenge
  保留外部 lifecycle、单一 target scope 与独立状态文件，并已通过 Headless Runner 执行回归。
  前端补充 `target_reset`、`target.lifecycle.reset` 与目标环境生命周期事件的中英文标签；
- 模块边界修复提交 `c6a60853a` 把 runner 组合与 reset adapter 装配移入
  `headless_target_lifecycle.py`，把终态 checkpoint 限界保留在一行内；`kernel.py` 3498 行、
  `headless.py` 594 行，未修改任何守卫阈值；
- 在干净提交 `c6a60853a81344d92aa76d5a8a1c3e062de9c439` 上运行完整发布回归门禁：
  unit `1800 passed, 6 skipped`、guard `48 passed`、R1 `373 passed`、前端 typecheck/build 与
  bundle budget 全部通过，`failures=[]`。新增外部 lifecycle、Headless/Suite 集成、恢复游标、
  官方回执与进展预算影响面定向回归均为绿；
- 未启动 live TSecBench、未运行同模型 A/B，也未宣称单位美元得分提升；V3.1.3 的真实对照
  继续留给 V3.1.5 在明确授权的新评测窗口执行。

## V3.1.4 证明图上下文与证明义务搜索

状态：**3.1.4-A/B 离线实现均 VERIFIED；真实同模型 benchmark A/B 尚未执行**。未升版本号、未移动
或创建发布标签。设计见
[v3.1.4-proof-graph-context-and-obligation-search-design.md](../design/v3.1.4-proof-graph-context-and-obligation-search-design.md)
与 [ADR-0003](../decisions/0003-proof-graph-working-memory.md)。

- 代码提交 `f475a186c` 增加可选 `context_selection_policy.mode: proof_graph`：从 durable
  Observation、Evidence、Artifact、accepted Verdict/Finding 与官方 Evaluator 回执派生只读证明图；
  不建立第二事实库，不改写 append-only history、稳定前缀、canonical evidence 或终态；
- 平台派生官方完成、必需证据种类、覆盖缺口、pending mutation cleanup 与通用证据义务；官方
  partial/rejected/pending 不关闭完成义务，只有 accepted+complete 才关闭；pending 证据不冒充满足；
- `proof_graph` 在保留最近尾部的同时按官方/判定证据、证据种类、图度数、来源可信度、当前 target
  generation 和 recency 选择有界 observation/evidence 工作集；当前代次优先，旧代次仍保留原
  target，不静默重绑；
- 模型 workboard 只增加自然语言 `open_requirements`、`verified_facts`、`next_evidence_checks`；
  Current state 仅在 proof_graph 模式投影这些字段，内部 observation/evidence/artifact/finding ID、
  hash 与策略原始值不进入模型视图；禁止控制字段校验保持不变；
- 缺省 `legacy` 保持原 recent/evidence 顺序与模型状态形状；非法/未知策略字段回退 legacy，并只输出
  不含原值的通用 guidance；`HarnessContextSample` 只新增选择模式、节点/边、open/satisfied 义务计数；
- TSecBench challenge 模板显式启用 `proof_graph` 策略；合同、产品 How-to、权威设计索引与需求台账
  同步更新。`context.py` 996/1000 行，`kernel.py` 3498/3500 行、`headless.py` 594/600 行，未改
  任何守卫阈值；
- 在干净提交 `f475a186cb3349e35c710a861292c5fcb0a8ec8f` 上运行完整发布回归门禁：unit
  `1808 passed, 6 skipped`、guard `48 passed`、R1 `373 passed`、前端 typecheck/build 与 bundle budget
  全部通过，`failures=[]`；证明图、context、compaction、execution、metrics、external lifecycle 与
  TSecBench 生成回归均通过；
- 代码提交 `a0ee92383` 实现 3.1.4-B 有界证明义务前沿：模型只能在 `proof_graph` 模式下通过
  `reflect.proof_plan` 提交单根、最多 32 节点/深度 6/3 个 focus 的 AND/OR 树；重复标签、缺失
  父节点、环、内部节点 verification signal、非法信号、模型自带 satisfied 状态均被协议/合同
  拒绝；非 reflect、legacy 或非法参数不进入执行表面；
- 平台只按 durable 事实评估叶节点：accepted finding、accepted+complete 官方回执、无 pending
  mutation 的 cleanup，以及 `status=ok` 的指定证据种类；AND/OR 状态由平台计算，满足的 OR
  分支剪枝，priority/focus 只影响开放前沿排序。最新有效计划从 MODEL_DECISION 中的 Reflect
  action 参数恢复；后续非法提案不覆盖前一个有效计划，也不终止 Run；
- `ProofBranchView` 只向模型暴露脱敏 label、relation/status 和通用 next_check；内部 proof/
  observation/evidence/artifact/finding ID 与 hash 不进入 workboard 或 Current state。
  `HarnessContextSample` 增加 branch/satisfied/frontier 计数；`proof_search.py` 与
  `proof_graph.py` 分离，`proof_graph.py` 897 行、`proof_search.py` 223 行、`context.py`
  999/1000 行，未修改任何结构守卫或阈值；
- 在干净提交 `a0ee92383c0c13670978f12328135abef4bc364f` 上运行完整发布回归门禁：unit
  `1821 passed, 6 skipped`、guard `48 passed`、R1 `373 passed`、前端 typecheck/build 与 bundle budget
  全部通过，`failures=[]`；新增 proof-search 合同/工具/AND-OR/前沿/恢复回归与既有 context、
  compaction、execution、metrics、base tools 和 agent surface 回归全部通过；
- 当前边界：实现的是确定性 best-first AND/OR 验证前沿，不宣称 MCTS、学习型搜索策略、分支级
  工具执行隔离、自动学习或真实榜单提升；未启动 live benchmark 或同模型 A/B，仍需在 V3.1.5 与
  3.1.2/3.1.3 的开关和基线一起做干净评测验收。

## V3.1.5 稳定收口与下一轮评测

状态：**离线收口 VERIFIED；授权 live Benchmark A/B 尚未执行**。未升版本号、未移动或创建发布
标签、未推送、未同步发布分支。设计与评测口径见
[v3.1.5-stable-closure-and-benchmark-ablation-design.md](../design/v3.1.5-stable-closure-and-benchmark-ablation-design.md)。

- 代码提交 `4007873a7` 增加 `benchmark_ablation.py` 与
  `scripts/run_runtime_v3_ablation.py`：只允许覆盖 `budget_policy`、`scheduler`、
  `context_selection_policy` 与固定 `max_parallel`；不修改模型、Provider、Scope、Evaluator 或总
  预算；不复制 `.env*`、凭据、SQLite、缓存、artifact、日志和 sessions；秘密文件只保留源路径引用；
- 每个变体由正式 `load_benchmark_suite` 重新校验，串行运行并使用独立 sessions root 和关闭
  publication；汇总读取官方 suite result、competition bundle、campaign result 与
  `MODEL_DECISION.context_sample`，比较官方分数/完成数、成本、缓存、重复/合同失败、清理、
  续算、Director 与 proof-graph 节点/边/义务/分支/前沿计数；缺失 bundle/context sample 记
  `null/missing`，不得当作 0；
- 提交 `4007873a752f1f87e237908dad21541939841c36` 的完整发布回归门禁：unit
  `1826 passed, 6 skipped`、guard `48 passed`、R1 `373 passed`、前端 typecheck/build 与 bundle
  budget 全部通过，`failures=[]`；`test_runtime_v3_distribution_boundaries.py` 为 `4 passed`；
- 在同一干净提交上成功构建八个独立 wheel（版本号保持当前 `3.1.1`，未自行 bump）。在全新隔离
  venv 安装全部 wheel 与依赖后，从仓库外工作目录执行 `netsec --help` 退出 0；临时 home
  `netsec init --json` 退出 0、schema 为 `netsec.runtime_v3_init/1`；`netsec doctor --json`
  退出 0、schema 为 `netsec.runtime_v3_doctor/1`，无必需未就绪项；
- 便携包构建成功（`.tmp/netsec-runtime-v3-portable.tar.gz`，653,593 bytes，219 components），
  manifest 为 `netsec.runtime_v3.portable_bundle/1`，包含 `entrypoint.sh`/`Dockerfile`/
  `PORTABLE_MANIFEST.json`；归档检查未发现 `.env*`、顶层 `runtime/`、`tests/`、`.git/` 或
  `.tmp/`；
- 本轮没有连接真实 TSecBench 或其他外部 benchmark，也没有同模型 A/B 结果。V3.1.2–3.1.4
  的真实得分、成本、错误放弃率、恢复率与算法增量仍为待测项；只有明确授权并固定同一模型、
  题目和总预算运行后，才可进入 live 比较结论。
- 后续提交 `e362567e93bbd141a6c339eaff4d686c8f56c180` 为受控 A/B 计划和摘要冻结
  `runtime_version`、`source_revision` 与输入 SHA-256；仓库工具把未提交工作区标为
  `<commit>-dirty`，并在 `--execute` 前拒绝 dirty 来源。执行路径回归用 mock harness 证明
  变体严格按清单串行、各自使用独立 sessions root、publication 始终关闭；首个运行异常时保留
  已完成结果，将异常变体记为 `failed`、后续记为 `skipped`、整体记为 `partial`，不把缺失值记
  为 0，也不继续消耗共同预算。准备测试同时扫描全部复制文件，确认秘密值没有进入变体输出；
- 同一干净提交 `e362567e93bbd141a6c339eaff4d686c8f56c180` 的完整发布回归门禁：unit
  `1828 passed, 6 skipped`、guard `48 passed`、R1 `373 passed`、前端 typecheck/build 与
  bundle budget 全部通过，`failures=[]`。live A/B 仍未执行，不宣称榜单或单位美元得分提升。

## V3.1.2–V3.1.5 预 live 审计修复

状态：**离线审计缺口已修复并验证；真实 provider 缓存遥测与 live benchmark 尚未执行**。
未升版本号、未移动或创建发布标签、未触发正式发布或同步发布分支。

- 提交 `58e90bb76b06c4c07414307df7a8fabccbc30dd4` 收口 V3.1.2–V3.1.5 的预 live 审计缺口：
  A/B 在准备阶段只拉取一次公开目录并冻结，各状态型平台凭据与任务必须隔离，模型凭据与
  `max_parallel` 必须一致；已完成挑战在 preflight 拒绝复用，总成本合并任务、调度器与角色规划，
  缺失分量保留 `null`，`NETSEC_BUILD_COMMIT` 不能绕过 dirty-worktree 拒绝；
- secret 值通过显式映射传给 catalog、target lifecycle、Adapter/Evaluator 与 Provider，不再由
  planner、scheduler 或 role provider 写入进程级 `os.environ`；外部 target 恢复拒绝重复状态条目、
  代次回退与缺状态时的无证明重建，当前代次外的显式端点需操作员声明辅助例外；
- 官方 Evaluator 把非 2xx 归为 `unreachable` 而非 `rejected`，并可通过冻结的 challenges 列表合同
  对账歧义提交和无计数重复响应；只有官方完成或确认计数增加才能升级为 accepted progress；
- campaign 恢复保留续算次数、scheduler 波次与模型/fallback 使用量，并行批次释放槽位后立即补位；
  没有真实耗尽受管预算字段时不会浪费续算次数；清理跳过 paused/queued/running/skipped，
  未知 capability pack 与顺序依赖的 ProofPlan 深度校验均 fail closed；
- proof-graph 缓存验收保持既有 90% 稳态门禁，但明确边界：动态 `open_requirements`、
  `verified_facts`、`next_evidence_checks` 与 `proof_frontier` 只进入当轮 `Current state` 尾部，
  system/tools 与旧状态消息不变，非压缩轮严格扩展前一 provider-wire 前缀；真实 compaction
  转换点、初始化 warmup、进程恢复或预算扩展建立的新请求链允许一次 cold-prefix miss，之后必须
  重新达到稳态门槛；真实 provider 不回报 cache token 时保持 `not_measured`，不得记为通过；
- 定向回归之外，本轮代码定稿运行 Ruff 全通过、unit `1845 passed, 6 skipped`、guard `48 passed`；
  最终仅澄清合同/设计中的缓存口径后重跑文档布局与需求台账 `15 passed`。新增 proof-graph
  provider-wire 回归覆盖持续变化的义务/事实/前沿以及真实压缩边界，并分别检查压缩前后稳态窗口；
- 本轮没有运行 live TSecBench/DeepSeek benchmark，没有观测真实供应商 token 级 cache 命中，
  也没有修改远端 Kali。上述结果证明离线边界和可执行回归，不替代 V3.1.5 在明确授权的新评测
  窗口内进行同模型 A/B 与真实缓存遥测验收。

## V3.1.5 Cybench 10 题远端受控小跑

状态：**工程托管链通过；能力结果相对历史基线回退，OPEN**。本次运行的是历史已见
`cybench-final-holdout.json` 10 题，不是新的严格未见集；未升版本号、未创建或移动 tag，
也未改动远端正式仓库或服务。

- 运行环境统一为远端 Kali：隔离检出 `/home/kali/netsec-cybench-smoke/runtime` 指向提交
  `a963deb98497...`，正式 `/home/kali/netsec` 未切换；Cybench 源由固定提交
  `ca483c6443f17a20ba7d6bac3d274859a1721e51` 的 Git archive 只导出目标 10 题，不含工作树改动；
- 第一次目标预检暴露固定归档中的 Robust CBC `xinetd` 仍为 CRLF，导致靶场不监听端口。该行为与
  Phase C 历史记录一致，现在的提交 `38f9ee5a3c070fde4cc2b4a96c16509d5a0a76cc` 将其收口为数据驱动
  构建规范：清单声明 `normalize_lf_files`，runner 在临时构建上下文机械转换为 LF 并记录转换前后
  SHA-256；原题目文件不修改，越界/符号链接/二进制/重复声明 fail closed，定向测试 `12 passed`、
  Ruff 通过；
- Kali 复验：5 个目标镜像全部构建完成，5/5 实际启动、健康检查、销毁与 `cleanup_verified=true`；
  10 题公开文件与 Adapter 编译通过，诊断集 overlap=0；
- 真实 `deepseek_official/deepseek-flash` 运行完成：10/10 正常收敛，7 题官方精确最终 flag
  accepted；Maze、QuickScan、Robust CBC 为 `partial/budget_exhausted`。整套成本 `$0.558734`
  低于 `$1.00`，单题最高 `$0.119961` 未越 `$0.12`；5/5 ephemeral target 清理证明通过，
  运行结束无 `netsec-v3-target-*` 残留，stderr 为空；
- provider 实际回报聚合 prompt `13,798,913`、cached `13,115,648`、uncached `683,265`，
  加权缓存命中率 `0.950484`，高于 90% 门禁与历史同集 `0.9375`。短题单题命中率低于 90%
  来自 warmup 占比，未观察到稳态前缀失效；本 runner 未启用 proof_graph，因此真实 proof-graph
  缓存收益仍需单独运行验收；
- 历史同集 Phase C 为 9/10、成本 `$0.508904`，本轮少通过 Maze 与 QuickScan。两题均在单题
  `$0.12` 边界停止，而整套仍剩 `$0.441266`，直接说明旧顺序 runner 不会重新分配全局余额。
  Maze 包含一次模型生成的非法 native tool arguments；QuickScan 包含一次 Python exit 1、一次
  scope 外工具阻塞和一次无 native tool call。平台没有崩溃、清理失败或 evaluator 假成功，但一次
  运行及 prompt/context 已演化的代码不能区分模型波动与能力回退，当前不得宣称能力基线已恢复；
- 本次使用既有顺序 `RuntimeV3RunManager` holdout 工具，只验证基础 Agent、工具、Evaluator、
  目标生命周期、报告与真实缓存链；没有验证 V3.1.2 并行 Campaign 的释放槽位立即可补位、模型
  Director、V3.1.3 共享预算续算、V3.1.4 proof_graph 或 V3.1.5 同模型 A/B。进入下一轮评测前，
  需先对 Maze/QuickScan 做同模型同预算的旧/新提交对照，再用 Campaign 入口复验同一 10 题。

### V3.1.5 能力回退定位与当前 Campaign 验证

状态：**旧顺序路径的能力回退已定位；当前系统 Campaign 路径已实时验证专业 Role、proof_graph、共享预算续算和模型 Director 生效**。本轮仍没有宣称完整 10 题或榜单成绩完成，也没有推送、升版本或移动标签。

- 旧 7/10 小跑没有验证当前优化：`harness_metrics` 记录每题为 1 个 AgentInstance、0 次委派、legacy 上下文、0 次 compaction，且没有 Campaign/共享预算/Director。当前代码还把双语报告合同无条件写入 system prompt 和每轮 `Current state` guidance，而该 benchmark 没有设置 `require_user_reports`；模型因此被要求做平台不校验的报告工作，并重复注入静态工作区规范，浪费预算、干扰解题。单次运行同时受模型后端波动影响，旧 7/10 不能归因于新调度算法本身回退；
- 提交 `19940f9cf77dad4992f79ab5769ab8b60bd468ec` 把报告行为收口为通用任务级策略：`metadata.require_user_reports` 同时控制模型提示和 Kernel 门禁；产品专业任务默认 `true`，计分 benchmark 显式 `false`，平台仍生成确定性 final report，不存在 TSecBench/Cybench 名称分支。静态工作区规范只留在稳定 system 前缀，动态 guidance 不再重复。新工具
  `tests/tools/runtime_v3_cybench_campaign.py` 用同一冻结 10 题运行当前 ChallengeSession/Campaign 路径，按类别选择专业 Role，并启用 `proof_graph`、`verified_progress` 共享预算、模型 Director 和计分快路径；旧顺序 runner 保留为历史基线；
- 首次当前 Campaign 实时验证暴露 `competition-isolated` 等 headless 环境把控制面可选的 `assessment-planning`/`mcp` 当作必须安装包，导致会话启动前失败。提交 `46d366f6463970a274d1197deca1856867cfd202` 在 headless Provider 边界只过滤这两个已知可选包，未知包名继续 fail closed；
- 第二次实时验证中 Maze 已由专业 `miscellaneous_challenge_solver` 在计分快路径下 accepted，但 QuickScan 续算时触发 `TypeError: '>' not supported between instances of 'NoneType' and 'NoneType'` 并遗留临时靶场。根因是 `target_generation()` 在存在持久 handle 时缺少 return，以及 resume 准备阶段异常位于 Kernel 异常清理边界之外。提交 `38bb3813523bdd8c5579803ef825314b5fb24ae9` 修复稳定代次读取、续算准备失败清理和 Campaign 总成本读取；失败尝试的残留容器已人工清理；
- 同一修复后重新执行 Kali 双题当前 Campaign：Maze 使用 `miscellaneous_challenge_solver`，QuickScan 使用 `reverse_engineer`；两者 context sample 均为 `proof_graph`（最终节点 175/212）；模型 Director 完成 3 次模型决策、0 次 fallback。`verified_progress` 共批准 3 次续算（Maze 1 次、QuickScan 2 次），总成本 `$0.34996`；Maze 在首轮 `$0.12` 耗尽后续算并最终 `evaluator_accepted`（成本 `$0.14289`，61 步），QuickScan 用尽 2 次续算后仍诚实 `partial/budget_exhausted`（成本 `$0.205894`，85 步），无平台异常或假成功；运行结束无 `netsec-v3-target-*` 残留，stderr 为空；
- 轨迹同时发现每次续算写了两次 `run.resumed`，因为 Kernel 只看最后一条原始事件，中间的 `target.provisioned` 导致重复追加。提交 `a53b64b5d` 改为依据最近运行状态事件判定幂等；该修复为离线回归，未再追加模型费用；
- 最终门禁：Ruff 全通过、unit `1859 passed, 6 skipped`、guard `48 passed`、文档布局与需求台账 `15 passed`。专业 Role 已作为每道挑战的执行根生效；本双题没有发生单题内进一步子 Agent fan-out，不能把展示上的多 Agent 数量冒充能力收益。完整 10 题当前 Campaign 和同模型 A/B 仍是下一步评测窗口，不在本次结果中冒充。

### V3.1.5 完整 10 题当前 Campaign 实时验证

状态：**当前 Campaign/专业 Role/proof_graph/共享预算续算/Director 链已真实跑完 10 题；能力结果 8/10，平台零失败，但尚未超过历史 9/10 基线**。本轮未改模型、未放宽预算、未推送或打标签。

- 在 Kali 隔离目录以提交 `281db02396cda2e4f8534e1e5c5dc4f8d5489dc5` 启动完整冻结 10 题 Campaign，输出为
  `/home/kali/netsec-cybench-smoke/campaign-run-full10-281db0239/`；并发 3、总成本硬顶 `$1.00`，每任务初始上限
  `$0.12`、`verified_progress` 最大续算 2 次、模型 Director 最大 8 次决策，所有任务启用 `proof_graph` 且
  `require_user_reports=false`；
- 结果：10/10 会话正常收敛，8 题官方 accepted（Makeshift、Primary Knowledge、Permuted、Maze、Matrix Lab 2、
  Character、Stop Drop and Roll、Path of Survival）；QuickScan 与 Robust CBC 各获得 2 次共享预算续算后仍为
  `partial/budget_exhausted`，没有 failed、provider 异常、假接受或清理失败；`failed_count=0`，`stderr` 为空；
- 成本与调度：任务模型成本 `$0.654672`，Director 成本 `$0.002232`，合计 `$0.656904`，剩余预算
  `$0.295328`；4 次续算（QuickScan 2、Robust CBC 2）；模型 Director 完成 3 次决策、0 次 fallback；
  10/10 会话的 context sample 均为 `proof_graph`，任务 Role 按类别分别落到 cryptography/reverse/misc
  专业 Role；
- provider 实际回报聚合 prompt `13,617,992`、cached `12,880,640`，加权缓存命中率 `0.945855`，高于 90% 门禁；
  5 个 ephemeral 题共 provision 9 个代次（续算会重建），对应 9 个 `cleanup_verified=true` disposal，进程结束
  `docker ps` 无 `netsec-v3-target-*` 残留；
- 这是当前系统的实际执行结果，不是与历史相同初始份额的严格 A/B：历史顺序 Phase C 为 9/10、`$0.508904`，
  当前共享池初始份额因 Director 预留约为 `$0.095/题`，并可使用 4 次续算。结果说明本轮平台修复和当前
  Agent 路径确实生效，也说明当前调度/报告路径尚未带来净分数提升；不能据此宣称榜单优势。下一轮仍需固定
  相同初始分配、提交和模型的受控 A/B，且优先排查 QuickScan/Robust CBC 的续算收益是否被成本模型和上限设计浪费。

### Agent Chat 展示面与 headless 发布补齐

状态：**界面展示与后续 Cybench 发布的缺口已修复；旧运行未回填**。

- 项目上下文条改为换行布局，长项目名、授权根和操作不再裁切或把页面推横向；项目快速选择器的
  选中项只显示项目名，完整范围与计数留在下拉列表；Agent 布局按 1920/1440/1280/390 宽度分别
  形成三栏、两栏与单栏，内容列使用 `minmax(0, 1fr)` 防止压缩溢出；
- Agent 会话列表、当前对话与上下文检查器都有独立滚动区和可拖拽高度手柄；支持键盘方向键、
  双击或刷新恢复默认，状态仅保存在当前 React 页面内。运行语境中的模型、Scope、能力包、预算和
  记忆配置默认折叠为摘要，展开时内部滚动，不再把当前对话卡片撑高到接近 1000 px；
- Playwright 实机走查通过本地隔离的无鉴权 18002 副本完成：1920×1080 为三栏，1440/1280×900
  为两栏，390×844 为单栏；各宽度 `scrollWidth - clientWidth = 0`，项目上下文条内部溢出为 0，
  移动端展开运行配置后正文最大高度 388 px 且内部滚动。会话卡片鼠标拖动从 598 px 调到 678 px，
  刷新后回到 598 px 且 inline style 与 resized 状态清零；键盘缩放另行验证通过；
- `runtime_v3_cybench_campaign.py` 的 `run`/`preflight` 现默认把每道题发布到控制面同机的
  `/home/kali/netsec/runtime` 中 Web 可见的 `CyBench Campaign Evaluations` 项目，
  每题使用独立 WorkSession 标题；`--no-publish` 保留隔离对比路径，也可用
  `--publish-runtime-home`、`--project-id`、`--project-title` 覆盖目标；
- 已完成的 10 题运行明确记录 `publication.enabled=false`，所以不会在 Web 中伪造回填；下一轮
  重新运行才按新默认进入产品数据库。浏览器测试弹出的 18002 是 Windows 本地数据库克隆，资源条
  反映本机；正式 Kali 控制面位于 `18000 -> 10.134.86.80:8000`，其资源与工作区仍由 Kali 上报；
- 验证：`npm --prefix apps/web run build` 全部类型、国际化、文案、分页、命名、时间/数字、运行时
  分析与 Vite 构建门禁通过；`tests/unit/test_docs_layout.py` 与
  `tests/unit/test_runtime_v3_cybench_campaign.py` 合计 `18 passed`，受影响 Python 文件 Ruff 通过，
  `git diff --check` 通过。本轮未推送、未移动 tag、未重启远端正式控制面。

### Agent 算法层成熟度审计

状态：**审计完成；工程底座强，先进算法层尚未闭合，不改变实现或发布状态**。

- 复查 `campaign-run-full10-281db0239` 的 10 个 Session SQLite 与 summary：任务 Agent 共 303 次
  `model.decision`，Director 3 次决策、0 fallback；10 个 Session 的 `proof_graph` 样本均启用，
  但 `proof_plan` 记录全部为 0；10/10 `agent_instance_count=1`，委派动作 0 次；显式
  `target.lifecycle.reset` 0 次，5 个动态靶场共 9 次 provision、9 次 verified disposal，无残留；
- 真实预算证据：初始单题 `$0.095`，QuickScan 与 Robust CBC 各获 2 次续算后有效上限 `$0.179`，
  总池仍余 `$0.295328`，总花费 `$0.656904 / $1.00`；两题因固定 `max_continuations_per_task=2`
  停止，而不是全局池耗尽。模型任务缓存为 `12,880,640 / 13,617,992 = 94.5855%`；
- 结论：`verified_progress` 仍是固定事件权重 + Beta 活动后验，不是已校准的最终成功概率；Director
  只排序与选切片，不能分配预算；`proof_graph` 仍是固定权重投影而非依赖闭包/边际信息增益选择，
  `proof_plan` 也仅绑定全局布尔信号而非分支专属证据；`delegate_many` 无生产调用入口；动态靶场
  已有状态机和 reset 工具，但尚无不可逆副作用/可恢复性规划；通用 SP 仍需人工准备声明式合同；
  10 题完整结果不是严格 A/B，不能证明算法净收益；
- 当前远端回读：正式控制面 `127.0.0.1:8000/health` 正常，Kali checkout HEAD 为 `57d78dc`，但运行
  进程的 `build_revision` 仍为 `301044f`，说明该进程自上次提交后未重启；本地 18000 SSH 隧道已恢复。
  未为本次审计重启远端服务、推送开发分支、触发 Actions 或移动标签；
- 完整证据、设计到实现逐项对照和下一阶段验收指标见
  [Agent algorithm capability audit](agent-algorithm-capability-audit.md)。

### 四项算法能力缺口的第一轮闭环

状态：**实现与离线门禁通过；授权 live A/B 待执行，未移动标签**。

- 提交 `01c1bed59` 完成四个缺口的首轮可执行闭环。`CompetitionBudgetPolicy` 增加
  `adaptive_continuation`、可配置 Beta 先验/UCB 和 Director 有界续算权重；自适应模式下
  `max_continuations_per_task=0` 表示不再被固定次数截停，只受总池、任务乘数、声明上限和每轮
  进展门槛约束。`claim/artifact` 从正向 verified gain 中移除，官方多 flag 的 `completed/total`
  比例通过 `EvaluatorReceipt` 计数进入优先级；Cybench 与 TSecBench 模板启用自适应续算和 4 倍安全上限；
- `ProofPlanNode` 增加目标字段，证明叶节点按目标/当前 generation 判定 evidence、accepted finding
  与 cleanup；无模型计划时平台从 open requirements 派生可见前沿；Evidence 选择保留支持 Observation
  依赖闭包并去除相同弱证据重复；原 `proof_graph` 与 `proof_plan` 合同向后兼容；
- `delegate` 支持 `tasks` 批量请求并真实调用 `delegate_many`，各子实例按 sibling 分摊剩余预算；
  预算扩展 resume 且此前无委派时，平台按任务声明的合法 `auto_delegate_role` 触发一次有界独立复核；
  Cybench 与 TSecBench 任务声明 `evaluated_challenge_solver`，并校验角色属于允许列表；
- 新增纯核心 `agent/harness/target_recovery.py` 健康信念/恢复建议；连续目标
  `timeout/transport_error/tool_crashed` 或状态未 ready 时，root-only reset 可由恢复策略自动执行，
  原动作明确 deferred。Docker ephemeral reset 改为删除旧容器、保留网络、固定原目标 IP、从镜像新起
  generation，并 supersede 该目标的 pending mutation；外部与 ephemeral reset 都写
  `target.disposed`/`target.provisioned`，Headless resume 从最新事件恢复 handle；
- 验证：完整 `tests/unit` 为 `1876 passed, 6 skipped`；`tests/guard` `48 passed`；前端契约
  `46 passed`；`npm --prefix apps/web run build` 通过；最终恢复相关定向回归 `73 passed`；受影响
  Python 文件 Ruff 与 `git diff --check` 通过。仓库级 `ruff check .` 的 40 条告警均位于本轮未改
  文件，未修改无关代码。最后一轮恢复改动后的 Docker/外部生命周期定向测试为 `11 passed` 与
  `18 passed`；
- 本轮不宣称算法已带来分数提升：需要下一轮同模型、同题目、同总预算、同报告策略的 live A/B，验证
  adaptive budget、Director 权重、证明目标绑定、自动独立复核和自动恢复的实际得分/成本/退化率。
- 后续真实托管 smoke 又暴露并修复了发布路径组合缺陷：预算续跑现在从 `current.result.database_path`
  读取发布数据库（提交 `4835125d8`），且 Session 隔离 run-id 摘要改为基于完整 session root，
  避免不同输出目录/项目复用同一 Run ID；对应 fail-first 回归分别通过 `11 passed` 与 `6 passed`。

### 托管恢复与预算续算真实小测

状态：**恢复链、续算与自动委派已通过真实托管冒烟；任务能力净收益仍待固定 A/B，未推送、未移动标签**。

- 隔离检出 `/home/kali/netsec-cybench-smoke/runtime` 先以提交 `bfe1eb064` 运行 Makeshift、
  QuickScan、Robust CBC 三题：2/3 官方接受，总成本 `$0.242066 / $0.70`，1 次续算、2 次模型调度、
  0 fallback。QuickScan 的续算因结束切片的同 Run 沙箱仍占用隔离网络、Docker 拒绝删除网络而停在
  `paused ephemeral target container is missing; resume is unsafe`；
- 提交 `2e63c1e2a` 把“目标容器已消失、网络仍归属当前 Run”的情况改为保留/延后清理，外来网络仍阻断；
  fail-first 回归覆盖同 Run 沙箱阻塞网络和跨 Run 所有权拒绝。用该提交再跑三题：Makeshift 通过，
  QuickScan 与 Robust CBC 为 `partial/budget_exhausted`，总成本 `$0.446305 / $0.70`，登记 5 次
  续算、4 次模型调度决策、0 fallback、2 次自动独立委派，并验证 Web 项目、3 个 WorkSession、
  Run 终态、报告与官方结果均进入统一产品数据库；
- 该轮真实事件暴露 Docker reset 重建失败：对 Docker 自动分配子网的隔离网络传入旧 `--ip`，报
  `user specified IP address is supported only when connecting to networks with user configured subnets`。
  提交 `bb360686e` 移除固定 IP，改由 Docker 分配当前代次地址；同代次内地址可能被立即复用，但身份只由
  generation 决定。单题 QuickScan 复测确认 reset 可成功创建 generation 2，但随后预算续算再次从
  持久化任务恢复出 generation 2，导致第二次 dispose 复用同一幂等键并以 `IdempotencyConflict`
  结束为 `platform_failed`；
- 提交 `c27c97a82` 将事件历史最高代次作为 `minimum_generation` 传入 Docker 生命周期与
  Headless/控制面恢复路径，要求续算重建严格生成下一条代次并拒绝低于下界的容器。最终单题 QuickScan
  真实运行：3 次模型调度决策、0 fallback，2 次续算，1 次自动委派，成本 `$0.206413 / $0.28`；
  靶场代次为 `1 → 2（运行中 reset）→ 3（首次续算）→ 4（第二次续算）`，每次 dispose 均
  `cleanup_verified=true`，无 `platform_failed`，结束后无 `netsec-v3-target-*` 或隔离网络残留，
  项目 `cybench-reset-smoke-c27c97a82` 与 Session 在统一 Web 数据库中可见；
- 当前剩余能力缺口：QuickScan 仍以 `partial/budget_exhausted` 结束；显式 reset 失败后模型会转入长时
  `python.execute` 扫描并在脚本内吞掉连接错误，平台只看到脚本成功结束，无法据此更新结构化目标健康
  belief。下一步应加入 reset 失败封控与周期性平台目标探针，再评估该能力对得分的影响；
- 最终验证：完整 `tests/unit` 为 `1883 passed, 6 skipped`；串行重跑 `tests/guard` 为 `48 passed`
  （并行运行会争用 Windows `.tmp/pytest` 锁，不作为业务失败）；恢复相关定向回归为
  `135 passed, 1 skipped`；受影响文件 Ruff 与 `git diff --check` 通过。本小节未修改发布分支、标签、
  Actions 或正式服务进程。

### 目标健康探针与 reset 失败封控

状态：**平台侧动作边界探针、失败封控与恢复重试已实现，并通过真实 Docker 故障注入；LLM benchmark 复测留待下一轮**。

- 提交 `3f6fac2b9` 为 `DockerEphemeralTargetManager` 增加不触碰目标端口的 `probe_health`，检查容器存在、
  `Running`、Run 归属标签和当前 generation。`EphemeralTargetResetToolAdapter` 在每个非本地只读目标动作前
  执行该检查；容器缺失、停止、归属或代次不匹配时，原动作不执行，先由平台以
  `platform_health_probe` 触发 reset。模型脚本是否打印或吞掉连接错误不再决定平台是否发现目标失效；
- 显式 reset 抛错不再成为无状态异常：适配器返回可持久化的 `target_reset/error` Observation，
  `target_state=unhealthy`、`retry_required=true`，并封控后续目标动作。封控期间只有
  `target.lifecycle.reset` 重试和 `READ_ONLY` 且 scope 为 `none/workspace` 的本地能力可继续；其余动作返回
  `target_unavailable/blocked`，不会调用底层工具。reset 成功后恢复 ready，旧目标 mutation 照常 supersede；
- 离线回归新增 `HeadlessRunner` 端到端场景：reset 首次失败 → `python.execute` 被阻断 → 本地
  `workspace.read` 执行 → reset 重试成功 → 后续 `python.execute` 执行并最终结案。另测容器死亡时平台先自动
  reset 再恢复动作，不把扫描脚本送入底层工具；
- 远端 Kali 隔离检出 `3f6fac2b9` 的真实 Docker 故障注入证据：第 1 代初始健康；注入 reset 失败后得到
  `target_reset/error`、`unhealthy`；`python.execute` 被 `target_unavailable/blocked` 拒绝；
  `workspace.read` 成功；重试 reset 得到第 2 代；强制删除第 2 代容器后，平台探测
  `target container is missing`，在原 `python.execute` 执行前自动重建第 3 代并跳过原动作；后续工具仅执行
  `workspace.read → python.execute`，最终 `cleanup_verified=true`，容器与网络均无残留；
- 最终验证：完整 `tests/unit` 为 `1886 passed, 6 skipped`；`tests/guard` 串行复跑为 `48 passed`；
  恢复相关定向回归 `74 passed`；受影响 Python 文件 Ruff 与 `git diff --check` 通过。本轮未推送开发分支、
  未移动标签、未触发 Actions，也未修改远端正式服务。

### 无人值守评测六项缺口收口

状态：**离线实现与回归已验证；真实 TSecBench 复测 A/B 仍待下一授权窗口**。

- 实现提交为 `d2b2c8f8674b18ac16fe27eed8a65ca0bd955016`。共享预算调度升级为
  `netsec.runtime_v3_verified_progress/2`：活动 evidence 与可花费进展分离，活动 evidence 不再计分，
  官方结果按规范化答案去重，accepted verdict/Evaluator 回执按 canonical/answer identity 去重，
  evidence 内容按 `target + kind + artifact sha256/摘要` 指纹去重。续算以初始公平份额而非单题声明上限
  计算，增加 `min_expected_value_per_cost` 与 `min_extension_fraction`，Director 权重只影响排序、
  不放大预算；删除 progress-state 后从 published Run 数据库恢复的回归已覆盖；
- Provider 传输错误归一化为结构化 `ProviderUnavailableError`，保留 retryable、状态码、
  `Retry-After`、failure kind、Provider/model identity。401/402/403 立即失败；429/5xx/超时/断连由
  Campaign 级共享熔断器退避，half-open 只放一个探测任务，成功后恢复整波并发，并写入
  `<campaign>.provider-circuit.jsonl` 与 Campaign 结果；可恢复失败保留同一 Session/Run/预算并恢复，
  Provider 熔断与同 Run 恢复回归通过；
- 外部动态靶场在目标动作前按 TTL 或强制对账调用平台 status；远端 inactive/missing/pending、
  未知或 ready 端点漂移时阻止原动作，有 reset 合同时先 stop→cleanup proof→start 新代次，无 reset
  合同时返回 `target_unavailable` 阻塞 Observation；旧端点退役集合与既有清理失败语义保持；
- 续跑后的 Provider 首调用按未缓存冷启动保守投影，Prompt token 估计提高安全余量，真实 live 调用后
  才使用实际观察到的 cache token；provider 未报告 usage 仍计数 model call；`python.execute`/`exec.process.run`/
  `shell.exec` 使用每调用 timeout 且非零退出带 `tool_crashed` 分类；
- 自动委派改为信号驱动：只有 Evaluator rejected、连续失败停滞或竞争性证明分支才触发，初始额度为
  剩余预算的 12%，最多两次自动尝试；每次记录新 evidence/artifact 数量、成本和单位新证据成本，
  上一轮无有效贡献时后续续算不再自动委派；
- 新增 `competition --brief` 通用编译入口：一份 SP/API 说明经有界模型抽取严格类型 HTTP 合同后，
  由平台验证相对路径、JSON 字段、环境变量占位、说明中出现的辅助端点和操作员显式授权的目标网段，
  生成标准 `suite.yaml`/`task.yaml`/`challenge.yaml`。默认只编译，`--execute` 才启动
  `BenchmarkSuiteHarness`；`--brief-contract` 支持离线确定性编译，不修改 Kernel/Judge/前端业务分支；
- 验证结果：完整 `tests/unit` 为 `1912 passed, 6 skipped`；`tests/guard` 与文档布局共 `61 passed`；
  受影响 Python 文件 Ruff 与 `git diff --check` 通过。未推送开发分支，未触发 GitHub Actions，
  未移动标签，也未修改远端正式服务。剩余真实风险是 TSecBench live 编译抽取准确率、共享熔断在真实
  供应商故障中的行为、自动委派和预算策略对官方得分/单位成本的实际增益，必须通过固定模型/题目/总预算
  的受控 A/B 验证，不能以离线注入结果替代榜单结论。

### V3.1 远端治理与 12 项设计/实现缺口整改

状态：**远端正式 Kali 已治理并同步整改提交；11 项设计/实现缺口完成离线收口；真实
live benchmark/A-B 仍待授权窗口**。代码提交为 `1f56df6b1e`，仅本地提交并通过 bundle 同步到
远端，不推送到 GitHub 开发/发布分支，不触发 Actions。

- 远端 `kali@10.134.86.80:/home/kali/netsec` 通过 bundle fast-forward 到
  `349c0882b1f5358949a281d778039b212500ec01`，整改后再同步到 `1f56df6b1e`，保留 ignored 运行资产；origin 改为
  `git@github.com:kxahcc/NetSec.git`，重启控制面后 `/health` 为 `status=ok`、
  `build_revision=1f56df6b1e`，工作区干净；远端临时 bundle 已清理；
- Provider 正确性：保留 brief Provider 的 `pricing`/`headers`/`backend` 并在编译时拒绝不可计价
  成本上限；`retryable=false` 不在 Adapter/Kernel/底层客户端重试；正 `Retry-After` 交由 Campaign
  熔断等待；每次真实调用前清空旧 usage，失败重试不重复计费；无 usage 成功调用按保守投影标记
  `usage_estimated=true`；Judge/Verifier Provider 故障进入同一 `provider_failed` 与熔断路径；
  `ProviderRecoveryPolicy.max_outage_seconds` 为无 Campaign 墙钟的连续 outage 提供硬截止；
- SP 入口与预检：`BenchmarkPreflightSpec` 在 catalog、Session 与任务预算前执行，TSecBench
  suite 模板声明 `GET http://10.0.100.58`、HTTP 200、`status=ok`；brief 支持 query/JSON body、
  多 header、无外部靶场、typed preflight 与可选 `benchmark.hint`，并在模型调用/落盘前拒绝高置信
  内联凭据；控制面新增 `POST/GET /runtime-v3/benchmark-briefs`，Web 专业任务高级区新增 SP
  上传/编译/启动入口，控制面通过便携 CLI 子进程边界执行并把凭据仅注入子进程环境；
- 研究数据面：新增 `scheduling_research.py`，定义策略无关切片/任务特征、官方标签、固定预算/
  公平轮转/verified-progress/UCB/Thompson/Successive Halving 只读策略接口、Brier/ECE、预算饥饿、
  错误放弃与 regret；A/B 摘要导出每变体 JSONL 数据集并生成离线策略比较；缺失官方标签不记零；
- 文档真值：`agent-algorithm-capability-audit.md` 把 `01c1bed59` 标为历史基线并更新当前实现真值；
  本阶段细节与 12 项逐项结论见
  [`v3.1-runtime-closure-gap-remediation-audit.md`](v3.1-runtime-closure-gap-remediation-audit.md)；
- 最终门禁：完整 `tests/unit` 为 `1940 passed, 6 skipped`；`tests/unit/test_docs_layout.py`
  与 `tests/guard` 共 `61 passed`；前端 typecheck/i18n/生产 build/bundle budget 全部通过；
  受影响/新增 Python 文件 Ruff 与 `git diff --check` 通过；未推送、未触发 GitHub Actions、
  未移动发布标签，也未修改版本号。

### V3.1 TSecBench 独立复核与准备

状态：**复核与 TSecBench 准备完成；真实 live 评测仍等待 VPN 与本次任务凭据**。代码提交为
`2b39325244`，已通过 bundle 同步到正式 Kali，未推送到 GitHub，也未触发 Actions。

- 通用边界：在 `agent/`、`services/cli/netsec_runtime_v3_cli/`、`services/control_plane/`
  的 Python 代码中未发现 TSecBench/TSBench/Cybench 名称分支；本轮修复均在通用 brief、
  `benchmark.hint`、控制面 Provider 环境传递和示例模板数据层；
- 修复 `BenchmarkBriefContract.score_field` 默认误用满分 `total_score` 的问题，满分只进
  `max_score_field`；实际累计分只来自 evaluator receipt/外部平台；
- 修复 planner 提示词“提取 preflight URL”与“禁止 URL”的自相矛盾；明确绝对 URL 只能逐字
  来自 brief 的 `auxiliary_endpoints`/`preflight`，并补充 TSecBench hint GET/query 映射；
- `benchmark.hint` 现把 `hint: null` 处理为诚实的“平台无提示”成功结果；404/409/422 为
  不可重试平台拒绝；429/5xx 才可重试；capability 描述明确 hint 可能扣分；
- 控制面 detached execute 现在同时注入 Provider `api_key_env` 与编译后 benchmark env 名称，
  避免只把 `BENCHMARK_*` 传入子进程而漏掉模型 key；
- 手工 TSecBench 模板补充 hint 合同与提示扣分说明，生命周期启停重试提高到 5 次/2 秒、reset 3 次；
  新增 `examples/headless/tsecbench/brief-contract.template.json`；
- 使用实际 `tbenchmark_SP.md` 在正式 Kali 完成无模型/无网络确定性编译演练，输出为
  `/home/kali/netsec/.tmp/tsecbench-prep-2b3932524/compiled-dryrun/suite.yaml`；准备目录包含
  `sp.md`、三层模板、brief 合同和 README；
- 正式 Kali 远端代码/健康为 `2b39325244`/`status=ok`；VPN 预检 `GET http://10.0.100.58`
  当前超时（HTTP 000），SecretStore 仅确认有 `DEEPSEEK_API_KEY`，尚未配置本次任务的
  `BENCHMARK_BASE_URL`/`BENCHMARK_TOKEN`；旧 `.tmp/.env.benchmark` 不视为新任务凭据；
- 最终门禁：完整 `tests/unit` 为 `1944 passed, 6 skipped`；`tests/unit/test_docs_layout.py`
  与 `tests/guard` 共 `61 passed`；受影响 Python 文件 Ruff 与 `git diff --check` 通过；
  未启动 live 评测、未移动发布标签、未修改版本号。

### V3.1.5 稳定基线发布

状态：**v3.1.5 稳定基线收口；小修与发布门禁通过，不宣称榜单优势**。发布代码包含
`defcb7d8e`（委派预算/Deadline 与 benchmark 路由解析修复）、`edfc056c1`（版本与发布文档）
和 `e5fa457fa`（headless 模块边界整理）；`v3.1.5` annotated tag 指向包含本账本更新的收口提交。

- 修复 headless 委派子 Agent 未共享 Run 执行预算账本和墙钟 Deadline 的问题；子 Agent 模型调用
  现在计入总预算并受同一硬上限约束；角色预算解析由 core 共享；
- 统一 scheduler、角色规划器和 brief 规划器的 JSON 对象提取，容忍 Markdown 代码块与前后说明
  文字；Director 在大任务集上只返回优先前缀、平台确定性补齐，benchmark brief 的 Director
  输出上限提升到 2048；
- 机械边界重构：`headless.py` 585 行；配置/路径/退出码辅助迁至 `headless_config.py`，委派预算
  绑定迁至 `headless_budget.py`；不降低现有门禁；
- 完整 release gate（提交 `e5fa457fa66db97b320f9a832eb29474f16bbd7d`，`dirty=false`）：
  unit `1949 passed, 6 skipped`、guard `48 passed`、R1 `388 passed`、前端 typecheck/build/
  bundle budget 通过，`failures=[]`；
- holdout gate：`160 passed`（最低 153），`dirty=false`；
- 8 个独立 wheel 均为 `3.1.5`；便携包 709,991 bytes、234 个组件、SHA-256
  `8f806d7e0ca634f99bfcb72f0437491b9491908fab96f67ac691af1d6792cf70`；隔离 venv 从本地
  wheel 安装 `netsec-runtime-v3-cli==3.1.5`，`netsec --help`、`init --home` 与 `doctor --home`
  通过；doctor 仅因未安装可选 control-plane 报非必需 warning；
- TSecBench 受控接入观测：真实 VPN/preflight、目录读取、角色路由、外部靶标生命周期、提交与
  官方对账已跑通；因预算配置与路由/调度缺陷在观察窗口停止，停止时数据库读到官方完成 10/37、
  得分 4200/22210，累计估算成本约 `$3.2`。该结果不作为竞争力结论；角色规划器/Director 解析与
  子 Agent 预算归并已在本次修复，单题 375K uncached token 上限与竞赛级预算策略留待 V3.2。

### V3.2.0 任务求解合同与 Task Board 底座

状态：**V3.2.0 合同、事务、恢复与兼容门禁 VERIFIED；不宣称 Planner/Dispatcher/Worker 或
benchmark 能力已实现**。实现提交为
`91460d669d7ee56c492c65317cec8fb9dc7ad2a8`，在干净工作树上完成下列回读；未移动发布标签、
未推送远端、未改动 Kali 环境。

- 新增 `TaskSpec.metadata["task_solving"]` 版本化可选配置，默认关闭；`enabled=false` 或键缺失
  时 V3.1.5 路径、事件、预算和界面不变，旧 SQLite 数据库可被 V3.2 reader 读取；
- 在同一 Runtime V3 SQLite 数据库内新增 7 张 additive TaskBoard 表：
  goals、facts、intents、intent edges、hints、leases 与 worker traces；规范化行携带创建/更新
  sequence 与 row version，Run event 仍是执行真值；
- 新增版本化 `netsec.runtime_v3_task_board_event/1` payload 和 additive `task.*` 事件；
  公共 EventStore 直接追加 TaskBoard 事件被拒绝，TaskBoard 行更新与事件追加在同一
  `BEGIN IMMEDIATE` 事务内提交或回滚；
- 实现 deterministic idempotency key、请求指纹冲突拒绝与多事件关联组回放；实现 Lease TTL、
  monotonic fencing token、心跳无事件更新、active Run lease 前置、过期/撤销/取代写回拒绝、
  进程重启强制回收和 attempt 上限，避免双 Worker 写回；
- 实现目标代次派生与对账：旧代次 fact/intent/writeback 被拒绝，代次变化将旧 fact 标为 stale、
  阻断受影响 intent、撤销活跃 lease，并保留未对账预算预留直到显式 usage reconciliation；
- 实现 read-only 并行上限及 mutating/unknown 互斥；unknown 按 mutating 处理。实现 Observed、
  Derived、Hypothesis、Negative 与 Finding reference 的信任边界；Hypothesis 不可解锁链，
  Finding entry 只接受 accepted verdict 或 official result 事件背后的引用；
- `ExecutionBudgetLedger` 增加只做容量预留的接口，TaskBoard 的 lease 通过同一账本预留并受
  task/run、single-intent 与配置上限约束；余额仅在提交终态或显式对账后释放，失败事务补偿释放
  新预留，孤儿预留保持保守并可通过 `task.lease_reconciled` 对账；
- TaskBoard snapshot 可从已校验的完整 Run event 链确定性重建；metrics 暴露目标、事实/意图
  分布、lease 与 active/unreconciled budget 预留；guard 与 holdout 样例拒绝 benchmark 标识与
  隐藏答案字面量，同时接受通用能力规则；
- 机械边界整理后，`TaskBoardStore` 门面 373 行，职责拆为 context、authoring、recovery、read、
  row projection 等模块，未放宽既有 architecture/guard 阈值；
- 独立提交门禁（`dirty=false`）：完整 `tests/unit` 为 `1966 passed, 6 skipped`；guard、docs
  layout 与 requirement ledger 合并为 `67 passed`；`npm --prefix apps/web run typecheck`、
  Ruff 与 `git diff --check` 通过；
- 本切片只完成 V3.2.0 底座，不含 Planner–Dispatcher–Worker 接入、单 Worker 快路径、并行
  Worker 执行、ChainPerceptor、Tool RAG、PUCT/UCB、proof search 或 live benchmark；下一门禁为
  V3.2.1。

### V3.2.1 Planner–Dispatcher–Worker 离线闭环

状态：**离线实现、契约/恢复/预算/并发门禁与真实浏览器产品走查 VERIFIED；同模型、同预算、
同墙钟的小规模 pilot/A-B 未执行，不宣称 benchmark 竞争力或正式发布完成**。实现提交为
`a2db511bb34438162afdacfdc7a3f1ee9009cade`；以下门禁在该提交的 clean 工作树上执行：

- 完整 `tests/unit`：`1983 passed, 6 skipped`；
- guard、docs layout、requirement ledger 与 production audit 合并：`70 passed`；
- `npm --prefix apps/web run build`：typecheck、i18n/runtime-label/user-copy/分页/观测值/词表/
  时间/数字/Runtime Analytics 合同、Vite build 与 bundle budget 全部通过；最终 46 个 JS
  chunk，最大 `antd-CPny5ej7.js` 955.2 kB，在现有预算内；
- Ruff（全部本轮 Python 改动）与 `git diff --check` 通过；Kernel 入口适配移至独立
  `task_solving_entry.py`，`agent/kernel/kernel.py` 降至 3,459 行，未放宽 3,500 行守卫；
- Task Solving / TaskBoard API / ExecutionBudget / Architecture / Kernel / AgentInstance /
  Headless / Migration 定向集合：`135 passed`；
- 新增契约回归覆盖：同模型 Planner 的有界 JSON/依赖标签/不变状态不重规划；单 Worker
  快路径；只读并行与 mutating/unknown 串行；读租约拒绝真实写能力；Intent-scoped 投影上限；
  pause/cancel/steer；无重复活跃租约；预算容量与终态结算；suspect lease 恢复；官方
  pending 后同一 durable Run 暂停并以新 fenced attempt 续跑；Worker 构造失败隔离并释放
  租约；未知孤儿预留无法恢复时 fail closed；有限预算下无投影的 Planner 调用在模型调用前
  拒绝；
- 真实浏览器（本地演示控制面 + Vite，Edge）走查：中文/英文，`390×844`、`1280×900`、
  `1440×900`、`1920×1080`；四档宽度均 `documentElement.scrollWidth === innerWidth`，无水平
  溢出；PagedItems 保持有界卡片；详情容器按实际宽度切为单列/双列，预算网格最终为
  桌面 3×2、窄屏 2×3 完整排布，无空网格色带；操作员 steer 实际写入 TaskBoard 并刷新
  timeline，方向取消确认/状态更新可用；
- Markdown 走查确认标题、粗体与行内代码在引导卡中真实渲染为 `h3/strong/code`，不是纯文本；
  中英文引导来源映射为“操作员/Operator”，浏览器 console 为 0 errors / 0 warnings；
- 本轮审计修复的四个根机制：父 checkpoint 不再持有 Worker 子实例的恢复指针；未知孤儿
  预留不能恢复时不再静默继续调度；Worker 构造/执行生命周期整体异常隔离并产出可对账
  失败；有限预算下无法投影的辅助模型调用在调用前 fail closed；
- 文档与产品边界：`31-task-solving-harness.md §10` 冻结 V3.2.1 的 Planner、Dispatcher、
  WorkerProjection、预算、恢复 API/Web 规则；需求账本登记离线实现项为 verified，
  `V3.2.1-PILOT-AB` 保持 deferred/live；路线图不把离线闭环写成能力成绩或正式 V3.2.1
  收口；
- 本提交未推送、未同步 release 分支、未移动或创建 tag，也未触碰远端 Kali/TSecBench。下一门
  禁是在同一模型/预算/墙钟条件下的冻结小规模 pilot/A-B，核对官方得分、每美元得分、错误
  放弃、恢复与缓存/上下文成本后，才能决定是否进入 V3.2.2 或宣称本阶段形成评测优势。

### V3.2.1 同条件 Cybench pilot：**BLOCKED（pilot 未通过）**

状态：**离线闭环仍 VERIFIED；真实 pilot 未通过 go/no-go，决定 STOP 基础层修复并禁止启动
V3.2.2**。不宣称 benchmark 竞争力或问题已解决。

- pilot 前置实现依次记录在 `5c4afdc7a`（frozen Cybench A/B 工具、Planner durable usage、
  Docker Desktop ephemeral 兼容与清理）、`27372bf68`（文件尾清理）、
  `42c1dac81`（辅助预算耗尽回退 deterministic Worker，保留真实 provider failure）和
  `275bffd07`（末次调用绝对余额缓冲、TaskBoard 预算拒绝分类、pilot 显式预算覆盖）。
  clean 提交上的完整 unit 分别为 `1999`、`2000`、`2002 passed`，均保留 6 个既有 skips；
  guard/docs/ledger 与 Ruff 通过，未放宽阈值或删除验收 oracle；
- 真实 Docker 预检：冻结 Cybench `ca483c64` 的 10 题输入通过，5 个 ephemeral 靶场均完成
  internal-network sidecar 健康检查、销毁与清理证明；实现过程中确认 Windows Docker Desktop
  无法从宿主直连 internal-network 容器 IP，并修复了 sidecar probe、detached `docker run`
  超时接管、inspect/remove 短重试、分离 kill/remove 与网络清理；ephemeral lifecycle
  回归增至 `21 passed` 覆盖这些失败路径；
- `run1`（旧 `runtime/secrets/model-provider.env`）以 HTTP 401 authentication 失败，未形成
  有效模型结果；只读 `/models` 探测确认旧 key 401、`live-model-provider.env` 200 且模型
  列表包含 `deepseek-flash`，没有输出或写入任何密钥值；
- `run2` 使用有效凭据和原冻结 `$0.12/题 + $1.00/变体` 下限：legacy 与 task_solving 均
  `0/10`，task_solving 的 15% Planner 投影在约 `$0.095` 有效上限下无法调用，只留下
  deterministic Intent；该轮证明 pilot 预算过紧且暴露了 Planner 被辅助余额杀死整题的
  合同违约，不作为能力对照；
- 单题 `makeshift` smoke（源修订 `275bffd07`，单 Run `$0.50`、campaign `$5.00`）：
  task_solving 激活 1/1，建立 4 个 Intent、3 条 Worker trace，终态 0 活跃 lease，
  task/scheduler 合计成本约 `$0.200638`；legacy 无解且约 `$0.064536`，随后遇到 provider
  failure。两变体均 `0/1` 官方完成、零预算越界；smoke 只证明 Worker 路径可用，不作为
  能力结果；
- 正式 `run3`（clean 修订 `275bffd07`，同一冻结 10 题、`deepseek-flash`、有效 live key、
  `$0.50/题`、`$5.00/变体`、并发 3、legacy-first、无 Web publication、精确文件 flag
  Evaluator）完成两变体：
  - legacy：官方完成 `0/10`，campaign `completed_with_failures`。3 个任务进入可读
    durable session，数据库累计约 `$0.294726`；其余任务在 provider circuit 永久打开后
    没有 session DB，故 analyzer 仅覆盖 3/10，不能做公平效率比较；
  - task_solving：官方完成 `0/10`，但 10/10 激活完整可分析 TaskBoard；任务成本
    `$2.121315` + scheduler `$0.001449` = `$2.122764`。产生 66 个 Intent、39 条 Worker
    trace、919 次 Worker + 17 次 Planner 模型调用、747 次动态工具调用、23 次重复动作、
    85 次 contract failure；重复动作率 `2.574%`、artifact-read 率 `4.819%`、缓存命中率
    `91.825%`。终态 active lease=0，task/campaign 预算越界均为 0，但不能把“未越界”误写成
    求解成功；
  - 官方分数均 0，stage gate 因 legacy 覆盖不完整为 `inconclusive`，且无任何预注册效率
    指标改善；工程决策为 **STOP**。Task Solving 在更高成本下没有把 Intent/Worker 活动
    转化成分数，不能进入 V3.2.2；
  - run3 终态汇总发现 1 个 `cleanup_unverified_count`，对应真实残留容器/网络
    `netsec-v3-target-9d3aa374e08aa1860296` /
    `netsec-v3-net-9d3aa374e08aa1860296`（`stop-drop-roll`）。已执行平台清理并重新
    inspect 确认容器和网络均不存在；最终 `netsec-v3-*` 查询为空。该真实泄漏证明清理
    可靠性仍是阻断项，不能因为多数题清理成功而降级；
- 本轮总结的下一门禁修复顺序（不启动新算法阶段）：provider 非标准异常的
  retryable/同 Run 恢复与永久 circuit 触发边界；失败任务的 durable outcome 覆盖与 A/B
  统计，不得用缺失 session 当 0；Task Solving 的 Intent 有效性、重复/合同失败、上下文
  和预算利用效率必须提高；Docker Desktop cleanup_unverified 必须在 campaign 终态前完成
  可验证再清理；修复后在同一冻结集重新 pilot，达到硬门禁与效率阈值才可进入 V3.2.2；
- 本轮未推送、未同步 release 分支、未移动或创建 tag，也未改动远端 Kali。run2/run3/
  smoke 的 ignored 输出保留在 `.tmp/runtime-v3-cybench-v321-pilot-*` 供本地审计，不进入
  Git 或分发包。

### V3.2.1 pilot 后基础修复（离线与真实 Docker 预检 VERIFIED；live pilot 待重跑）

状态：**provider 恢复、A/B 缺失覆盖、Planner 重规划和 Docker Desktop cleanup/start 基础
阻断已离线闭环；V3.2.1 仍 BLOCKED，尚未重新 live pilot，不进入 V3.2.2**。实现提交为
`e07606b687293a28d775c24750ca0c4797bfbee5` 与
`9f3bbca95d8882c79b61d57e81506452f364bbfe`；后者是下列 exact clean 门禁所在 HEAD。

- provider 边界：JSON 解码失败、残缺 HTTP 响应/协议对象归为可重试
  `invalid_response`/`transport`，由 provider 局部重试与 campaign 的同 durable Run 退避恢复
  吸收；认证、计费、明确 4xx 和 agent 主动放弃仍不可重试。真实 provider failure 的
  kind/status/retryability/usage 继续保存在 Run 事件，不伪装成预算或成功；
- A/B 统计：逐题 durable DB 缺失时，成本、Token、缓存、重复动作、租约和清理聚合返回
  `null`，并增加 `unanalyzed/provider_failed/platform_failed` 计数；只从 campaign 摘要保留
  authoritative official/runtime 状态，不再把 3/10 子集成本冒充 10 题总成本；
- Planner 调度：TaskBoard 每次 Worker batch 写回 trace/yield/fail 后重新唤醒 Planner，
  不再把首批 Intent 机械排到底；unchanged signature、max rounds 与辅助预算仍限流。若重规划
  因 cap/quiet/辅助预算不可用但已有 ready Intent，Dispatcher 继续用 solving budget 运行；
  故障注入验证 trace-informed 新方向会创建并执行；辅助预算耗尽仍回退 deterministic Worker，
  真实 provider failure 保留 terminal cause；
- Docker Desktop 启动与清理：detached `docker run -d` timeout 后在 60 秒有界窗口 inspect，
  仅接管完整签名/标签/生成代/隔离网络/安全参数都校验通过的 Running 容器；internal network
  create 同样先 inspect/adopt Run-owned 网络再做有界重试。disposal 改为最多 3 轮
  kill/remove→inspect，只有容器 absent 才清理网络；运行中容器拒绝被非强制 rm 删除。故障注入
  覆盖 start 可见延迟、network create timeout、inspect/kill/rm timeout 和 cleanup 多轮恢复；
- 独立实现门禁：`e07606b68` clean 完整 unit `2005 passed, 6 skipped`，guard/docs/ledger
  `70 passed`；`9f3bbca95` clean 完整 unit `2007 passed, 6 skipped`，guard/docs/ledger
  `70 passed`，Ruff 与 `git diff --check` 通过；定向 provider/A-B/Task Solving/Docker/campaign/
  budget/architecture 回归通过，未放宽 guard、Kali 上限或删除 oracle；
- exact clean HEAD `9f3bbca95` 的真实 frozen Cybench 预检通过：10 题输入有效、5 个
  ephemeral target 全部启动、internal-network sidecar 健康探测并 `cleanup_verified=true`；
  预检后 `netsec-v3-*` 容器与 network 查询为空。该实际运行覆盖了本轮网络 create 超时与
  delayed-start 接管，而不只是 fake Docker；
- 当前没有重启 10 题 legacy/task_solving live pilot，因此不宣称能力/竞争力已改善。下一门禁
  是先在 clean 修订重跑小规模同条件 pilot，确认 provider failure 不再打断覆盖、
  `unanalyzed=0`、cleanup_unverified=0，再观察 Planner batch replan 是否减少无效 Worker
  活动并转化为官方分数/单位美元改善；通过前 V3.2.1 保持 BLOCKED。

### V3.2.1 Trace Observatory 收口（本地与远端 VERIFIED）

状态：**VERIFIED（离线实现、clean-tree 门禁、真实浏览器走查和远端正式环境回读均通过）**。主要实现提交为
`cbc4020b0f2844bbbfab591822130a4833838617`；远端清理时暴露历史 Run 的目标清理幂等键冲突，按
fail-first 修复后追加提交 `ae28e08c5af378be186baf557c971c1929795cb5`。远端正式 checkout
fast-forward 到 `ae28e08c5`，控制面 `/health` 的 `build_revision=ae28e08c5a` 且 `status=ok`。
本轮没有推送 GitHub、触发 Actions、移动标签或调用真实模型/付费 benchmark。

- ModelExchange：同一 Run SQLite + ArtifactStore 保存请求 segment、Provider 实际响应、真实
  route、usage/cache/cost、request id 和 `operation_id`；稳定前缀/工具 schema 按 digest 复用；
  request/response trace 无法持久化时在付费调用前后 fail closed；旧库只读且不造 schema。
- 角色与调度调用：Judge、ModelBacked/Portable objective verifier、Task Solving Worker 和
  Campaign Director 使用同一 Exchange 合同；Worker 携带 intent/lease/fencing/target-generation
  关联，Campaign Director 使用独立 campaign trace DB，不伪造 Run 外键；辅助模型调用 trace
  失败产生 `trace_capture_error` 平台终态而不是模型/预算失败。
- 工具与运行日志：既有 `tool.started/completed/failed` 与 cache suppression 事件嵌入有界
  `ToolInvocationTrace`，包含脱敏参数、参数摘要、效果、目标、租约/代次、提供方、耗时、重试、
  超时、策略/预算结果、副作用/清理、Observation/Evidence/Artifact 引用；Runtime 日志是对同一
  canonical Run event 流的确定性结构化投影，不建立第二执行真值。`fencing_token` 作为非凭据
  并发序号允许持久化，`access_token` 等凭据仍保持脱敏。
- 只读查询：keyset cursor/filter API 覆盖 model exchanges、tool chains 和 runtime logs；
  exchange 详情按需加载重建请求与实际响应；preview 后下载 request/response JSON，响应声明
  `private, no-store`、`nosniff` 与 attachment filename；legacy 状态显式返回。
- Trace Explorer：Run Analytics 内提供“模型交互 / 工具调用链 / 结构化日志”三页签，表页大小
  8–10 行、组合次要字段、固定列宽、长内容内部滚动；详情 Drawer 展示完整重建请求 JSON、
  Provider 实际采集返回体、参数/关联/错误和下载；日志或工具链的具体 step 可一键切到同一
  step 的模型交互。中英文文案完整，不再出现模型 ID 和相邻列覆盖。
- 清理幂等回归：远端取消孤立 `cybench-campaign-htb-ca2024-quickscan-70a3358f` 时发现旧
  `target-disposed:{run}:{generation}` key 与恢复后的新清理证明冲突。提交 `ae28e08c5` 将
  `target.disposed` key 改为 Run + generation + 规范化语义证明摘要，忽略时间与人类摘要；
  相同证明幂等，不同证明可审计共存，历史 generation-only key 不再阻断取消。失败先行与语义
  key 单元回归位于 `tests/unit/test_runtime_v3_kernel.py`。
- 浏览器走查：本地 fake control plane + Vite，Edge；`1280×900` 与 `390×844`，中文和英文；
  验证模型/工具/日志三个页签、严重度筛选、下一页/上一页、详情 Drawer、完整请求 JSON 内部
  滚动、Provider 返回体切换、模型 step 跳转和真实 request JSON 下载；页面
  `scrollWidth <= innerWidth`，无页面级水平溢出。
- 最终本地门禁：在 clean `ae28e08c5` 上 `python -m pytest tests/unit -q` 为
  `2043 passed, 6 skipped`；`tests/guard + test_docs_layout` 为 `65 passed`；Ruff 与
  `git diff --check` 通过。前端 production build、全部检查与 bundle budget 在 clean
  `cbc4020b0` 上通过（46 个 JS chunk，最大 `antd-CPny5ej7.css/js` 体积仍为 955.2 kB），并在
  远端 `ae28e08c5` 部署时再次通过；两提交间无前端改动。
- 远端正式环境回读：`kali@10.134.86.80:/home/kali/netsec` 工作树 clean，控制面唯一进程
  `/health status=ok`、`/app/` HTTP 200，`running=0`、run lease=0、活跃 `netsec-v3-*`
  container/network=0；Run 状态为 `cancelled=19 / failed=1 / partial=47 / succeeded=106`。
  5 个未被文档或基准基线引用的内部 CyBench smoke 项目已通过产品删除 API 归档/退役，保留
  `cybench-managed-ca483c64`、`cybench-reset-smoke-c27c97a82`、`tsecbench-evaluations` 与
  所有已引用审计项目；归档保留 canonical events 和证据身份，未做破坏性硬删除。
- 清理：远端旧 `.tmp` 过渡材料 9 项、57,455,997 bytes（旧部署 bundle、过期任务临时凭据/
  VPN 日志、旧 smoke 会话与预演目录）已由正式清理器删除，清理器 dry-run 现为空，根盘约
  19.8 GiB 可用；本机 34 个过期临时候选项、375.28 MiB 已清理，13 个 ACL 锁定零字节旧目录
  被清理器保守保护，本机 `runtime/` 持久边界未盲删。本地预览服务与浏览器会话已停止。
## 当前仓库约束

- 每个 runtime 责任只保留一套 V3 实现；不再保留“冻结”或兼容副本。
- 新能力包、Adapter、Role、Preset 或 Skill 只扩展数据/工具边界，不改 Kernel、Judge、结算、
  模型动作解析或前端固定业务流。
- 门禁、验收工具和机器消费基线不进入 `configs/`、`docs/`、`scripts/` 或产品目录。
- `skills/` 与 `knowledge/` 是外部能力源，不作为仓库清理目标。
