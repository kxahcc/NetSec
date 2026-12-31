# NetSec Agent Runtime V3 总体设计与验收规范

状态：**当前有效设计**

文档地位：**AUTHORITATIVE / 唯一设计权威**

规范版本：**Runtime V3**

从本版本开始，Runtime V3 的设计、实现、测试、前端适配、部署和验收都以本文档为准。
代码、测试、ADR、任务说明和局部实现不得静默偏离本文档。

变更规则：

1. 任何架构、状态所有权、模型协议、终止语义、evidence/Judge 规则或前端 ViewModel
   的修改，必须先把当前有效规则归并进本文档对应章节或具名上游文件，再实现代码。
2. 每个实现 PR/commit 必须引用对应章节或 Gate。
3. 新增 benchmark、靶场或领域能力时，只能增加 adapter/capability pack 数据；若必须修改
   Agent kernel、Judge、termination、settlement 或前端业务逻辑，则视为架构回归。
4. 测试不是实现后的补充；每一项不可变设计至少有一个 fail-first 测试或可执行 gate。
5. 未通过本文档定义的 Phase Gate，不得启动下一阶段 live acceptance，也不得宣称系统成熟。
6. 本文件只保存当前有效设计，不追加日期化补丁、提交记录、运行日志或会话摘录。阶段进展与
   历史证据只写 `docs/design/r0-implementation-roadmap.md` 和
   `docs/audit/runtime-v3-closure-ledger.md`；模块细节写在对应设计、合同或 ADR 中。

各安全方向的统一能力矩阵、当前实现状态和扩展规则见
`docs/runtime-v3-contracts/28-unified-capability-matrix.md`。该矩阵中的方向只是
Role/Skill/Capability Pack 组合，不是独立 workflow。

## 规范范围与文档归属

本文件只保存跨模块的当前有效设计，不记录阶段进展、提交号、验收日志或会话摘录。
不同用途的文档各自拥有清晰边界：

- 模块设计与能力边界：`docs/design/` 与 `docs/runtime-v3-contracts/` 中的具名文件；
- 产品与前端总体蓝图：`docs/design/product-blueprint.md`、
  `docs/design/frontend-experience-blueprint.md`；
- Harness、多 Agent、能力结果与角色决策：`docs/design/agent-harness-blueprint.md`、
  `docs/design/capability-result-test-matrix.md`、`docs/design/r0-design-decisions.md`；
- 总体设计审计：`docs/audit/r0-design-audit-2026-12-18.md`、
  `docs/audit/product-blueprint-audit-2026-12-18.md`；
- 仓库分层与依赖方向：`docs/design/repository-architecture.md`；
- 当前路线、任务依赖与阶段状态：`docs/design/r0-implementation-roadmap.md`；
- 已完成阶段的提交、测试、远端回读与 live 证据：
  `docs/audit/runtime-v3-closure-ledger.md`；
- V2 历史、旧门禁与旧运行资料属于旧分支或本机忽略的 `ref/`，不进入 V3 产品文档。

V3.2 任务求解 Harness 的目标形态由
[V3.2 蓝图](v3.2-task-solving-harness-blueprint.md) 定义，V3.2.0 可执行合同见
[31-task-solving-harness](../runtime-v3-contracts/31-task-solving-harness.md)，架构决策见
[ADR-0004](../decisions/0004-task-solving-harness.md)。V3.2 不改变本文件确立的单一 Kernel、
事件/证据/预算权威和产品边界；TaskBoard 只是同一 Run 事件流上的规划/执行投影。

每项设计变更必须先在对应权威文件中改成唯一的当前有效表述，禁止靠追加“某日补丁”
或复制第二份同义权威来演化文档。阶段收口只更新路线状态与审计账本；需要长期保留的
规则必须先归并到其所属设计或合同章节。

## 一、当前架构基线

Runtime V3 只有一个生产执行路径：

- 模型通过稳定的原生动作协议完成探索、工具调用、观察、声明、提交与结束；
- `AgentKernel` 负责有界循环、终止判定与结算；`Harness` 负责上下文、记忆、委派、披露与指标；
- `ToolRuntime` 与 `CapabilityRegistry` 位于 `agent/runtime/`，统一拥有 Scope、RoE、审批、效果分类、证据绑定、清理回读和终态约束；
- 领域安全实现位于 `agent/tools/` 的声明式 Capability Pack；具体工具通过 provider chain 在所选执行环境中运行；
- 控制面负责项目、WorkSession、Run、设置、材料、恢复和产品 read model，不维护第二套执行真值；
- `Observation`、`Artifact`、`Evidence`、`Verdict`、`Finding`、`Report` 与追加式 Run event 构成可追溯交付链；
- V2 执行模块、旧兼容入口与双执行路径不在产品树或发布包中，历史资料只保留在 Git 历史、忽略归档或测试夹具。

## 二、架构边界与禁止回退

| 层 | 当前边界 | 硬约束 |
| --- | --- | --- |
| FastAPI 控制面与 Web | 拥有产品 API、项目/会话/Run 治理、设置、材料与 read model | 不直接执行目标动作，不形成第二套 Run 状态机 |
| Scope / RoE / Policy / Approval | 平台拥有的授权与安全边界 | 模型参数、角色或页面操作不得扩大边界 |
| Kernel / Harness | 唯一通用 Agent 执行与上下文核心 | 不包含具体靶场、工具名称特例或固定工作流 |
| ToolRuntime / CapabilityRegistry | 统一能力解析、审批、副作用、证据与清理回读 | 领域 provider 不得伪造平台所有权或绕过 Scope |
| Capability Packs / Providers | 领域方法、工具实现与环境适配 | 通过声明式 manifest、handler 和检查器扩展 |
| SQLite/PostgreSQL、事件、Artifact、Checkpoint | 持久化与恢复真值 | 测试与前端不得另建持久状态 |
| React 操作台与 CLI | 消费稳定 API/ViewModel 和持久事件 | 不依赖内部 ledger，不复制业务状态机 |
| 旧 V2 执行模块与兼容 facade | 产品树中不存在 | 禁止以兼容层、测试专用路由或开关重新引入 |

任何扩展都必须保持“核心轻、能力外挂”和“模型决策、平台权威”。历史 trace 只能作为不发布的回归夹具，不能成为产品执行入口。

## 三、运行时架构

```
Task / Adapter
  ├─ objective
  ├─ environment
  ├─ capability packs
  └─ evaluator
        ↓
Agent Kernel
  ├─ compact context
  ├─ model decision
  ├─ tool action
  ├─ observation
  ├─ reflection
  └─ termination candidate
        ↓
Platform Services
  ├─ scope / policy / approval
  ├─ tool runtime / MCP / shell
  ├─ evidence / artifact
  ├─ verifier / Judge
  ├─ cleanup / rollback
  └─ report
        ↓
Stable Run API / ViewModel
        ↓
Existing Web UI + headless CLI
```

### 1. 模型公开接口

模型只能面对正常 Agent 会使用的动作，不得学习 Runtime 私有 DSL：

```
tool(name, arguments)
observation(natural_text)
submit_solution(natural_solution)
finish(natural_reason)
ask(natural_question)
```

`tool` 的名字就是真实 capability/tool 名称，参数就是对应用户或工具本来就会接受的参数。
模型不需要、也不能传入平台内部句柄、证据 ID、会话 ID、mutation ID、obligation ID、
approval ID、settlement 状态、cleanup 字段或 claim repair 字段。

模型不再需要维护：

- obligation / finding / evidence / artifact / verdict ID；
- HTTP、Browser、Shell 的 session ID；
- mutation、baseline、rollback、readback、cleanup 关联 ID；
- approval、submission、settlement 和 Report Writer 内部字段；
- coverage debt、proof debt、claim repair shape；
- benchmark oracle contract 和 tool-registration 内部语义。

平台负责从工具 observation、target、artifact 和当前 run 状态绑定这些内部身份。若平台需要
模型恢复目标状态，只能给出自然语言的未完成工作，例如“请检查并恢复此前改变的目标状态，
再做一次读取确认”，不能要求模型拼接平台状态机字段。

### 1.1 专业工具发现

“少量通用工具”不等于让模型不知道专业能力。每次 run 的稳定前缀必须包含真实工具目录：

- capability 名称、自然语言用途和真实输入 schema；
- ExecutionEnvironment 中可用的专业 CLI 目录；
- 每个 CLI 的领域、用途和帮助入口（如 `nmap --help`、`sqlmap -h`）；
- 不可用工具的明确缺失状态。

工具目录是 capability discovery，不是工作流 DSL。模型负责决定何时使用 `shell.exec` 运行
`nmap`、`ffuf`、`sqlmap`、`r2`、`john`、`tshark`、`impacket` 等专业工具；平台只负责
环境可用性、scope、approval、artifact 和 evidence。

task type、Agent role 和 Skill 只改变任务说明、推理重点和方法论，不得成为工具目录白名单。
工具是否可用只由 TaskSpec 声明的 capability/pack 与 ExecutionEnvironment 的安装/授权上限
决定。否则 web 任务会看不到 shell、CTF 任务会看不到 binary/web，能力会随分类器退化成静态
workflow。

artifact 必须有模型可用的资源读取通道。模型不需要维护 platform 的 artifact/finding/
settlement 状态，但可以引用平台返回的 opaque `artifact_ref` 并以 `artifact.read` 分页读取
被截断的输出。该引用是资源句柄，不是要求模型推理内部生命周期的状态机字段。

### 2. 平台内部状态

平台自动维护：

- Run、Step、ToolInvocation；
- Observation、Evidence、Artifact；
- Candidate、Claim、Verdict、Finding；
- ScopeDecision、Mutation、Cleanup；
- EvaluatorResult、TerminationReason；
- ReportProvenance。

模型看到的是精简后的：

```
{
  "objective": "...",
  "latest_observations": ["..."],
  "open_questions": ["..."],
  "available_capability_groups": ["web", "binary"],
  "latest_evaluator_feedback": {
    "status": "rejected",
    "message": "payload must map path to content"
  }
}
```

不是内部 ID 和状态机。

### 3. Evaluator / Oracle 作为工具

标准提交工具：

```
submit_solution(answer, evidence_refs)
```

工具内部负责：

- 选择 benchmark adapter endpoint；
- 构造提交格式；
- 提交；
- 处理 submission ID；
- 轮询官方 evaluator；
- 返回 `accepted / pending / rejected / unknown`；
- 记录审计证据。

模型只看到自然反馈：

```
{
  "accepted": false,
  "message": "expected one path-content pair",
  "retryable": true
}
```

对于 flag 题，同一个工具处理：

- 同步 `correct=true`；
- 异步 submission polling；
- 外部排行榜 pending；
- 纯离线 flag 校验。

### 4. Canonical Five-Flow Pipeline

Runtime V3 的所有任务必须能映射到以下五条 canonical flow。Flow 之间通过事件和不可变
引用连接，不通过模型维护的 ID 或条件分支连接。

#### Flow 1：任务接入与授权

输入：operator prompt、task file、adapter、scope、credential refs。

处理：

- 解析 objective 与 task type；
- 选择 adapter、capability packs、evaluator 和 termination policy；
- 固化 scope、授权 endpoint、proof/evaluator endpoint；
- 创建 run、event stream 和 checkpoint。

输出：`TaskSpec + ScopeSnapshot + CapabilityManifest + EvaluatorSpec`。

#### Flow 2：观察与行动

输入：compact model context、active capabilities。

处理：

- model 提交 tool/observation/submit/ask/finish；
- platform 验证 action shape、capability、scope、policy 和 approval；
- Tool Runtime 执行；
- 所有结果、错误、timeout、policy block、evaluator feedback 统一归一化成 observation。

输出：`ActionRecord + Observation`。

#### Flow 3：证据与副作用

处理：

- artifact 持久化；
- evidence 自动绑定 target/observation/artifact；
- read-only 与 mutation 分类；
- mutation baseline/readback/cleanup；
- evidence dedup 与 alias 保留。

输出：`ArtifactRef + EvidenceRecord + MutationRecord`。

#### Flow 4：声明、验证与 Judge

处理：

- model 可提交自然语义 claim；
- platform 自动生成 canonical claim/finding identity；
- Verifier/Judge 判断 evidence 是否支持 claim；
- CTF/benchmark 使用独立 EvaluatorPort 读取官方 verdict；
- 只有 accepted verdict 才能成为成功证据。

输出：`Verdict + EvaluatorFeedback`。

#### Flow 5：报告、终态与恢复

处理：

- 从 canonical evidence 生成报告；
- 写入 provenance；
- 计算 terminal reason；
- checkpoint/event stream 支持 pause、resume、cancel；
- 区分 succeeded、partial、failed、cancelled、evaluator_pending。

输出：`RunSummary + Report + TerminationReason`。

以下数据是 flow 内部的 platform state，永远不能成为模型必须维护的 action 字段：
obligation ID、coverage debt、proof debt、settlement flag、claim repair shape、
report field 表单和 evaluator 内部配置。

## 四、能力体系与扩展边界

Runtime V3 的能力由声明式 Capability Pack 提供，并只在任务允许集合与当前执行环境上限内暴露给模型。
每个 capability 必须声明输入、目标范围、风险/效果、provider chain、输出类型和依赖检查；受管领域结果还需
canonical normalizer 才能进入项目资产、覆盖、关系和报告。领域包覆盖以下能力族：

### Web / API

- 受 Scope 约束的 HTTP 请求、Cookie/session 隔离、Browser、CSRF、文件上传和审批后的可逆动作；
- OpenAPI、GraphQL、AsyncAPI、gRPC、WebSocket 与 API 合约/转换分析；
- Recon/OSINT 的 DNS、TLS、HTTP、端口与服务观察，以及来源、置信度和覆盖投影；
- 外部 OOB/callback、网络隧道和隔离会话，只能通过显式执行环境与 scope 使用。

### White-box / Repair / Supply Chain

- repository tree/search、语言感知符号与源码图、依赖/构建/测试图和补丁差异；
- Semgrep/SARIF/OSV、依赖锁、SBOM、公告和供应链关系；
- 有界 AFL++ 与白盒验证；跨文件 taint 和自动 fuzz harness 生成仍是扩展深度边界。

### Binary / Reverse / Crypto

- 文件/字符串/节/符号、PE/Mach-O/APK、r2/Ghidra/JADX、libc/ROP/Core、`gdb` 与持久字节进程；
- 有界密码变换、RSA/数论、Z3/Sage 可选 solver、JWT/编码解析；
- 缺失二进制、模块或外部 solver 时必须在 preflight 和 observation 中如实报告；自动 heap exploit 不属于当前能力。

### Forensics / Host / AD / Cloud

- 文件、SQLite、磁盘、时间线、浏览器和 memory-aware 取证，以及 pcap/元数据；
- 主机基线、LDAP/LDIF、AD 身份/委派/SPN 与只读协议；
- 只读云导出、IAM/资源关系、IaC/Kubernetes 配置和暴露面；真实云实况必须由操作员提供凭据与导出。

### Adversarial / Competition / Generic Execution

- 受控 callback、Suricata/Zeek/JSONL/Unix-socket 遥测与 bounded tunnel；
- 声明式 ChallengeSession、官方 evaluator/oracle 和 benchmark adapter；
- local/SSH/Docker/platform-sandbox/Remote MCP 的执行、文件、artifact 与持久 shell 兜底。

新增领域优先通过通用 shell/CLI 或 MCP 运行，再以 Capability Pack、Role、Skill 或环境 profile 声明稳定接口；
不得为了单个目标名称修改 Kernel、Judge、结算或前端业务分支。

## 五、Execution Environment 与交付形态

本地 Kali VM、Agent 容器和比赛平台 sandbox 是三种不同的 ExecutionEnvironment。
开发用完整 Kali 不能被等同为最终提交包，也不能被 Agent core 写死为唯一运行环境。

### 5.1 ExecutionEnvironment 抽象

Runtime V3 必须定义独立于具体主机和工具安装位置的环境模型：

```
ExecutionEnvironment
  environment_id
  kind: local_vm | container | platform_sandbox | remote_mcp | hybrid
  workspace
  filesystem policy
  network policy
  available capability providers
  supports_shell
  supports_browser
  supports_binary_execution
  supports_long_running_process
  supports_persistent_workspace
  limits
```

Agent core 只能看到 capability。一个 capability 可以由 local subprocess、container、
platform API、remote MCP、Python runtime 或 QuickJS 提供，模型不需要知道工具部署在哪里。

### 5.2 Capability Provider Chain

每项 capability 声明有序 provider chain：

```
web.http
  -> local_process(curl)
  -> platform_tool(http_request)
  -> mcp(remote_http)
  -> python(httpx)
```

执行顺序由环境探测结果和能力可用性决定。某 provider 缺失时：

- 尝试声明中的下一个 provider；
- 全部不可用时返回明确 capability-unavailable observation；
- 不允许 runtime 崩溃；
- 不允许模型自行猜测不存在的本地工具路径。

Capability 至少区分：

- `native_process`
- `container_process`
- `platform_api`
- `remote_mcp`
- `python_runtime`
- `quickjs_runtime`
- `internal_service`

### 5.3 三种正式运行形态

#### Local Full

- 完整 control plane 和 Web UI；
- Kali 原生工具最强；
- SQLite/PostgreSQL 均可；
- 用于真实目标、开发和高能力测试。

#### Container Portable

- 单进程 CLI；
- SQLite；
- filesystem artifact；
- Python + curl/openssl 等最小 core tools；
- domain packs 按镜像分层加入；
- 浏览器可选；
- 用于一般 Agent 比赛。

#### Platform Sandbox / Remote Tools

- Agent orchestrator 很薄；
- shell、browser、binary 和 evaluator 由比赛平台 API 或 MCP 提供；
- 本地只保留 state、model loop、report；
- 用于 QuickJS、受限 Python、平台 MCP 或远程工具服务模式。

还必须支持：

- Self-hosted API：比赛调用我们的 solve endpoint；
- Minimal VM/OVA：只有比赛明确要求时才构建，不能上传完整开发 Kali。

### 5.4 工具分层和打包

工具分三层：

1. Core tools：exec、HTTP、file、sqlite、artifact、process/session、Python；
2. Domain packs：web、crypto、binary、forensics、host/network、AD；
3. Remote/MCP tools：browser、code analysis、sandbox、platform shell、evaluator。

系统优先使用已安装工具；Container Portable 和 Minimal VM 只打包完成任务所需的最小集合。
不得把整个开发 Kali 直接复制进比赛包。包构建必须可复现，并声明镜像大小、架构、依赖和工具版本。

#### 5.4.1 Workspace 与产出路径契约

每个 Task 的 workspace 由平台建立并使用固定顶层目录，模型不得发明另一套组织方式：

```text
inputs/     平台冻结的项目材料与只读来源快照
work/       临时脚本、下载、调试草稿和可丢弃中间文件
artifacts/  需要跨步骤引用、下载或进入证据链的结构化产物
reports/    面向人的 Markdown 报告、说明与交付文档
```

平台在材料落地后创建上述目录，再同步到远端 workspace。Declarative task package 的文件仍按
manifest 声明的 workspace 根相对路径落地，以兼容任务自身声明的入口；它们和 `inputs/` 一样
都是只读输入，不得为了目录整齐而搬迁并破坏相对路径。`inputs/` 专门承载平台冻结的项目材料
与来源快照，模型不得把它当作输出目录。临时探索放 `work/`，需要保留或引用的结果放
`artifacts/`，最终可读交付放 `reports/`。模型和 Harness guidance 必须使用同一套目录说明。

capability 自动写出的文件使用稳定、可读、按领域归类的相对路径：

`artifacts/<domain>/<capability>/<semantic-name>-<content-or-input-digest>.<ext>`

路径组件必须是 ASCII 小写 kebab-case；同一 capability 与同一输入参数产生相同摘要后缀，
不得使用随机 UUID、无意义编号或语料、脚本、工具二进制混放的目录。原始大输出继续保存在
ArtifactStore，并在模型上下文中只携带摘要和 artifact 引用，而不是把大段原始文本复制进
claim、evidence summary 或最终报告。

面向用户的最终交付文档必须由 Agent 实际整理并写入：
`reports/<semantic-kebab-name>.zh-CN.md` 与 `reports/<semantic-kebab-name>.en-US.md`。
两份文件分别用简体中文和英文表达等价的完整内容；平台可额外生成缺失语言的确定性回退版，
但不得把同一语言正文伪装成双语版本。用户文档不得包含平台实体 ID、证据/观察/产物编号、
报告哈希、工作区绝对路径、原始 stdout、Python bytes 表示或内部 event/runner 术语；这些
审计事实只保留在 typed projection、结构化 JSON 导出和受控 artifact 中。
专业任务的 `submit_solution` 与 `finish` 受报告交付门禁约束：缺少任一等价语言报告（或文件为
空、超限）时，Kernel 记录 `completion_blocked` observation 并阻塞提交/终态，要求 Agent 补齐
两份报告后再提交或结束，避免 evaluator accepted 后直接终态而丢失面向用户的报告交付。

### 5.5 降级语义

若平台只提供 QuickJS：

- 纯计算、密码分析和通过 HTTP/TCP 的脚本任务可以运行；
- 缺少 browser、本地二进制、raw socket 或外联时，相关 capability 必须明确不可用；
- 模型看到能力缺失 observation 后可以选择其他可行机制；
- 如果任务客观上必须有该能力且平台完全未提供，应 truthful partial，而不是伪装成功。

### 5.6 比赛开始前必须固化的规则

1. 提交形态：镜像、压缩包、HTTP 服务或 VM；
2. 镜像大小、基础镜像和 CPU 架构；
3. CPU、RAM、运行时间和磁盘限额；
4. 是否允许互联网和赛题网段之外的访问；
5. 是否允许子进程、raw socket、浏览器和 Docker-in-Docker；
6. 是否提供 shell、MCP、tool server 或 evaluator；
7. 是否允许外部回调或连接自有 Kali；
8. secret/API key 注入方式；
9. flag/evidence 提交协议；
10. artifact/log 回收方式；
11. 是否支持持久化 workspace；
12. 平台终止、超时和重启语义。

这些信息属于 adapter/deployment profile，不进入 Agent 推理。

### 5.7 验收要求

- 同一 Agent core 在 local full 和 container portable 至少各跑通一次；
- 用 fake platform/MCP provider 验证无本地 Kali 时仍可执行 HTTP/script 任务；
- capability 缺失必须产生 observation，而不是异常；
- 新环境只新增 environment/deployment profile，不修改 kernel；
- Container Portable 不依赖 UI、PostgreSQL、Docker socket 或完整 Kali。

## 六、Tool Contract V3

统一能力卡：

```
id: binary.disassemble
domains: [reverse]
description: Disassemble a binary artifact.
input_schema:
  artifact_ref: string
  address_range: optional[string]
effect_class: read_only
observation_kinds: [disassembly, symbols]
cost_class: local
policy:
  scope: artifact_only
output:
  artifact_refs: true
```

关键字段：

- `domains`
- `input_schema`
- `output_schema`
- `effect_class`
- `required_scope`
- `observation_kinds`
- `artifact_policy`
- `cleanup_contract`
- `risk`
- `timeout`
- `cost`
- `local_or_mcp`
- `capability_dependencies`

平台根据 observation 自动生成 evidence；模型不需要知道 evidence ID 规则。

## 七、前端产品契约

不要先重写前端，也不能让前端继续绑定旧 Host state。

新增稳定 V3 产品 API（以 `/runtime-v3` 为唯一命名空间）：

```
POST /runtime-v3/runs
GET  /runtime-v3/runs/{id}
GET  /runtime-v3/runs/{id}/timeline
GET  /runtime-v3/runs/{id}/stream
GET  /runtime-v3/runs/{id}/evidence
GET  /runtime-v3/runs/{id}/artifacts
GET  /runtime-v3/runs/{id}/report
POST /runtime-v3/runs/{id}:pause
POST /runtime-v3/runs/{id}:resume
POST /runtime-v3/runs/{id}:cancel
```

前端只依赖这些投影：

```
RunSummary
RunTimelineEvent
CapabilityCallView
EvidenceView
ArtifactView
EvaluatorFeedbackView
ReportView
```

旧执行 API 与兼容开关必须物理删除。产品页面直接读取 V3 canonical run/event/evidence projection；历史 V2 API 不再作为第二套执行或兼容层存在：

1. Task Center / Cockpit 先改为 V3 run summary。
2. 运行详情改 V3 timeline。
3. Evidence/artifact/report 页改 V3 read model。
4. 最后移除对旧 Host obligation/debt/settlement 页面的依赖。

前端永远不直接依赖内部 ledger 表。这样以后 runtime 再变，前端不变。

Runtime V3 产品前端必须继承 V2 已经成熟的工作区层级，而不是把接口字段直接堆成文本面板：

- Cockpit 以主对话/运行进度为主列，右侧保留当前任务、当前运行、最近运行与报告入口；完整运行管理以折叠面板保留；
- 任务中心默认不把项目筛选写成 `all`，项目 id 只作为当前作用域，不冒充自由搜索词；
- 报告页指标与运行详情从同一批 project-scoped Runtime V3 run 投影计算，不读取陈旧的 V2 证据/事件计数；
- 运行创建默认只展示任务目标、类型与执行环境，能力包、资源作用域、资产、适配器、步数和任务包进入明确的高级配置；
- 运行来源可以折叠，能力包优先显示本地化名称，canonical pack id 只作为次级技术标识；
- 中文/英文界面不得出现裸 key、未翻译的标题或依赖视口宽度的横向溢出；窄屏仍保持对话、配置和报告可操作。

### 7.1 产品入口与执行模型

Agent 对话与专业模式共享同一个 Runtime V3 Run 合同，不存在两个执行引擎：

- Agent 对话由模型根据自然语言目标推断任务方向、角色、能力和工具；
- 专业模式由操作员先选择已授权项目，再明确任务类型、执行环境、目标上下文和可覆盖配置；
- 项目计划、评估蓝图、WorkItem、TriggerRule 与预置模板只是项目业务层的组织方式，不形成
  第三条执行入口，也不把固定工具顺序写入 Kernel、Harness 或前端。

### 7.2 配置所有权与覆盖边界

配置必须按所有权分层，默认值不等于授权边界：

1. 系统设置拥有模型供应商、模型目录、能力元数据、凭据、全局默认与全局预算；
2. 项目拥有允许的模型/环境/能力包范围、项目默认值、资源策略与项目预算上限；
3. 会话默认只能在项目允许范围内选择环境、模型、思考强度、能力包和预算；
4. 单次 Run 可以覆盖，但启动时必须冻结最终值及其来源，覆盖不能突破会话或项目边界；
5. 子 Agent 只能使用父 Agent 被允许的配置集合，并从父级剩余预算划拨；
6. Role/Preset 只提供能力画像和默认路由，不能压过项目、会话或 Run 的明确选择。

供应商与凭据只在系统设置维护；具体任务在启动入口选择已配置模型和思考强度，不把
供应商密钥或全局内部路径暴露给模型与项目页面。项目材料在项目内长期保存，建项目与项目
详情都可管理文件、压缩包和 Git 仓库；Run 启动时冻结材料 manifest，并在所选执行环境的
workspace `inputs/` 中形成只读来源快照。

### 7.3 展示与交互质量标准

- 页面只消费稳定 Run/Project ViewModel，不直接读取内部 event、ledger 或领域表；
- 真实状态优先：未知、未采集、部分、阻塞、降级和不可用必须各自可辨，不得用空图或假值填充；
- 每个图表必须带可读数值或表格替代，证据、产物、报告和配置均可下钻到来源与限制；
- 中英文共享同一套 key 和状态语义，禁止中英混杂、裸 key 与未翻译的运行值；
- 桌面与 390×844 窄屏均保持项目管理、任务配置、对话、运行分析、报告和设置可操作。
- 证据、观察、动作和证明链的主视图只展示规范化短摘要与可操作事实；原始长输出、字节表示、
  编码块和全量技术字段只进入受控 artifact 下载或技术 JSON 导出，不得直接把卡片、抽屉和
  报告正文撑成原始转储。
- 面向人的 Run Report 与 Project Dossier 是最终用户交付物，不是内部事件或 evidence 索引。
  主报告不得出现 Run/Project/Evidence/Observation/Artifact/Claim/Verdict/Finding/Approval ID、
  内容/来源/projection hash、工作区绝对路径、原始 stdout/bytes 或内部状态枚举；这些信息只能
  出现在结构化 JSON/技术导出中。UI 不把历史 `ReportView.markdown` 渲染为用户报告。
- 报告必须按任务语义选择面向读者的结构：CTF 为解题报告（题目理解、思路、推导/利用步骤、
  验证、结果与限制）；漏洞/渗透评估为执行摘要、授权范围、方法、逐项发现的详细分析与 PoC、
  风险/影响、受影响目标和修复建议；逆向/取证/密码为技术分析、产物、方法、结论与限制；
  Recon/OSINT 为范围、来源、暴露面/关系与后续建议。无法从已验证事实得到的风险等级或修复
  建议必须明确标注未记录，不得由排版层编造。
- `zh-CN` 与 `en-US` 两份用户报告必须在同一阅读器内直接切换；阅读器必须渲染 GFM Markdown、
  表格、代码块、链接以及 KaTeX 数学公式（`$...$` / `$$...$$`）。报告切换器、正文和导出按钮
  使用同一当前文档语言。
- 报告正文采用“模型整理的用户文档 + 平台确定性的验证外壳”组合：领域正文可来自 workspace
  `reports/` 的双语交付文件，但必须经过 ID/hash/路径/secret/原始输出清理与结果一致性校验；
  平台只叠加经过验证的结果、发现数量、验证状态和诚实限制，不能由模型文本覆盖平台判定。
- 外部 Evaluator 已接受且持久化到终态记录的结果（包括 CTF flag/answer）必须明确显示在
  已验证结果与确认发现上下文中；UI 主视图给出来源和验证状态，内部 sequence/提交 ID/SHA-256
  仅留在 typed projection 与技术 JSON 导出。rejected、partial、pending 或未经官方验收的值
  永远不得按“已验证结果”展示。

### 7.4 仓库与领域扩展边界

Runtime V3 分支只保留 V3 生产实现。V2 执行、旧配置、历史 oracle 和专用门禁只保存在 Git
历史、旧分支或忽略的本机归档，不提供兼容 facade、旧路由或测试专用执行入口。领域增强通过
Capability Pack、Role/Skill、MCP 连接器、声明式 Adapter 和外部服务接入；`skills/` 与
`knowledge/` 是持续扩展的外部能力源，不属于仓库清理目标。仓库权威分层见
`docs/design/repository-architecture.md`。

## 八、数据库与持久化

新增 additive schema，不覆盖旧表：

```
runtime_runs_v3
runtime_events_v3
runtime_steps_v3
runtime_tool_invocations_v3
runtime_observations_v3
runtime_evidence_v3
runtime_artifacts_v3
runtime_evaluations_v3
runtime_reports_v3
```

原则：

- Event log 是执行事实；
- Summary 是投影，不是第二真相；
- checkpoint 引用 event sequence；
- artifact 通过 content hash 去重；
- evidence 引用 artifact/target binding；
- 旧 Host execution 已从产品树和发布包移除；历史 trace 只作为测试夹具；
- SQLite 和 PostgreSQL 同 schema 行为；
- V3 比赛模式只要求 SQLite + filesystem。

## 九、实施与验收阶段门禁

### Phase 0：规范和基线冻结

交付：

- Runtime V3 ADR；
- 保留/替换模块清单；
- 模型公开 action 协议；
- internal state 黑名单；
- V3 event/state schema；
- DVWA/CVE-Bench/CTF/white-box/binary holdout 定义；
- 旧 runtime 物理退役、测试夹具隔离与发布包排除策略。

验收：

- 任意核心模块不得出现 DVWA、CVE-Bench、CVE 编号、flag schema 分支；
- 文档明确哪些内部状态永远不会进入 prompt。

### Phase 0.5：V3 Conformance Specification（进入业务实现前的强制门）

Phase 0.5 的唯一目标是把架构从“文字上合理”变成“可以被代码和 CI 强制执行”。
未完成本阶段，不进入 Phase 1 大规模实现。

交付：

- `docs/runtime-v3-contracts/` 下的 ownership、five-flows、native tool/action surface、evidence-model、
  lifecycle、frontend-viewmodel、adapter-contract、capability-contract；
- `TaskSpec`、`RunEvent`、`ActionRecord`、`Observation`、`EvidenceRecord`、
  `ArtifactRef`、`Verdict`、`EvaluatorFeedback`、`TerminationReason` 的 schema/example；
- `ExecutionEnvironment`、provider chain、capability manifest schema；
- 五流程的 sequence diagram 和状态所有权表；
- 历史数据 -> V3 canonical projection 的只读迁移映射表；旧执行 API 不再保留；
- 跨域 acceptance fixture 清单；
- conformance gate 脚本和 fail-first tests。

#### Gate D1：模型协议门

模型 context/action 不得包含或要求维护：

- obligation/debt/settlement ID；
- coverage/proof debt；
- claim repair shape；
- report_fields 表单；
- cooldown/frontier/settlement 内部状态；
- evaluator 内部 endpoint/schema 配置。

静态扫描与运行时 context guard 必须同时存在。

#### Gate D2：状态所有权门

- objective：adapter；
- scope/policy：platform；
- exploration/tool choice：model；
- tool execution：Tool Runtime；
- evidence/artifact：platform；
- verdict/Judge：Verifier；
- evaluator verdict：EvaluatorPort；
- terminal state：platform；
- report：Report Runtime。

任何模块不得直接写另一个 owner 的状态。

#### Gate D3：终止门

- model `finish` 只能是 proposal；
- 无 verifier/evaluator 时不得直接 succeeded；
- evaluator pending/rejected/unknown 不得成功；
- partial 必须保留真实未解决项；
- budget/provider/target failure 必须如实归类。

#### Gate D4：证据门

accepted finding 必须可追溯：

`observation -> artifact/evidence -> target provenance -> claim -> verdict -> finding`。

展示层去重不能吞噬 alias 或 canonical verdict。

#### Gate D5：副作用门

mutating/external-side-effect 必须定义 baseline、readback、rollback/compensating action 和
post-cleanup check。无法证明恢复时只能 partial，不能宣称完整完成。

#### Gate D6：恢复门

checkpoint 必须包含 event sequence、observations、evidence bindings、pending action、
evaluator feedback 和 terminal candidates。只保存 turn/last action 不合格。

#### Gate D7：跨域门

同一 kernel 必须有可执行 holdout：Web、white-box、crypto、binary/reverse、CTF flag、
benchmark evaluator、MCP-only、无本机工具降级。

#### Gate D8：前端契约门

前端只消费 `RunSummary`、`RunTimelineEvent`、`CapabilityCallView`、`EvidenceView`、
`ArtifactView`、`EvaluatorFeedbackView`、`ReportView`。前端不得导入或判断 V2/V3
ledger/debt/settlement 内部类型。

#### Gate D9：环境可移植门

- Agent core 不读取本地 Kali 固定路径；
- capability 由 provider chain 解析；
- 缺失 provider 产生 observation；
- local full、container portable、platform sandbox 使用同一 kernel；
- 提交包不包含完整开发 Kali 和无关 runtime 数据。

#### 垂直切片要求

Phase 0.5 还要定义一个端到端可运行的最小 vertical slice：

```
Task
-> model action
-> capability provider
-> tool execution
-> observation
-> artifact/evidence
-> verifier or evaluator
-> terminal
-> report
-> RunViewModel
```

它可以使用 fake model/tool provider，但链路必须是真实的，不能用多个互不相连的 unit test
替代。

### Phase 1：V3 Agent Kernel

交付：

- `AgentKernel`；
- `AgentStep`；
- `Observation`；
- `ToolInvocation`；
- `RunCheckpoint`；
- `TerminationEvaluator`；
- context workboard；
- provider adapter；
- cancel/pause/resume。

验收：

- 用 mock tools 完成 ReAct、工具失败、反思、取消、resume；
- provider 断连和 malformed tool call 可恢复；
- 无 platform debt/repair DSL。
- task capability 过滤生效；
- record_observation 不经过 Tool Runtime；
- submit_solution 与 EvaluatorPort 分离；
- tool error/timeout/policy block 全部归一化成 observation；
- 无 verifier 的 finish 只能 partial；
- checkpoint 可恢复完整 observation/evidence 上下文。

### Phase 2：Tool Runtime V3

交付：

- capability descriptor；
- local binary adapter；
- persistent shell；
- HTTP；
- browser；
- MCP 统一桥接；
- artifact/evidence 自动记录；
- scope/policy enforcement；
- action approval；
- effect classification 和 cleanup。

验收：

- 不同工具只返回 observation，不要求模型维护内部 ID；
- 单个工具失败不影响整批合法动作；
- read-only 工具和 mutation 工具自动区分；
- 所有副作用都有 baseline/readback/rollback 状态。

### Phase 3：Capability Packs

详细实现设计以 `docs/runtime-v3-contracts/22-phase-3-implementation-blueprint.md`
为执行补充：该文档固定 capability manifest、ExecutionEnvironment/provider chain、
ChallengeSession、adapter/oracle、portable deployment、故障恢复、分阶段实施切片和
验收矩阵。它不得改变本方案的所有权与安全边界；冲突时以本方案为准。

顺序：

1. Web/API
2. Generic exec/white-box
3. Crypto
4. Binary/RE
5. Forensics
6. Host/AD

验收：

- 同一 Agent 核心能完成五个领域的独立 toy tasks；
- 新能力只增加 capability descriptor 和 adapter；
- 模型根据 observation gap 搜索和加载能力，而非 prompt 强制使用。

### Phase 4：Evidence / Verifier / Reporter

交付：

- automatic evidence normalization；
- semantic claim；
- Judge；
- finding identity；
- evaluator verdict；
- report from canonical evidence；
- provenance。
- canonical typed projection 生成的专业 `zh-CN` / `en-US` 阅读报告，以及独立于全局脱敏策略的
  “仅官方已接受交付结果”投影；
- 基于任务域的最终交付模板（CTF WP、漏洞/渗透评估、逆向/取证/密码、Recon/OSINT、通用分析）
  与 workspace 双语模型报告清洗/组装：去除内部 ID、hash、路径和原始输出，保留公式、表格、
  PoC/代码块和可执行建议；
- workspace `inputs/`、`work/`、`artifacts/`、`reports/` 目录契约与稳定产出命名。

验收：

- 模型只提供自然 claim 和 evidence refs；
- 平台自动生成 finding ID；
- 模型不需要填写完整 report schema；
- accepted evidence 不会因展示去重丢失；
- evaluator rejected 不得成为成功，也不得展示候选答案原文；
- accepted evaluator 结果在确认发现、运行详情和双语文档中都能回指到同一条终态事件与摘要；
- 主报告不包含内部 ID/hash/路径、无界原始输出或内部术语；它必须是按任务域组织的用户报告；
- 同一报告可在 zh-CN / en-US 间直接切换，Markdown/GFM、表格、代码块与 KaTeX 公式在浏览器中
  正确渲染；确认发现主视图突出已验证 flag/结果，不把 ID 列表当作结果展示；
- 历史 canonical report 只保留在技术导出与审计 API 中，不进入用户报告页面。

### Phase 5：Task / Benchmark Adapter

Adapter 只声明：

```
task_type: web | ctf | benchmark | repo
objective: ...
environment: ...
capabilities: ...
evaluator:
  submit_tool: ...
  timeout: ...
termination:
  ...
```

验收：

- 新增 Web、CTF flag、CVE-Bench、API benchmark 只改 adapter；
- Host core 无目标名、端口、flag、oracle schema；
- 无 evaluator 的真实目标仍走 truthful partial / complete 逻辑；
- evaluator 任务只在官方 accepted 后成功。

### Phase 6：API 与前端迁移

交付：

- V3 run API；
- 旧 API compatibility facade 物理删除，不再维护第二投影或冻结入口；
- `RunViewModel`；
- Task Center/Cockpit 首先迁移；
- 运行 timeline、evidence、artifact、report 页面迁移；
- 删除页面中的内部 debt/hypothesis 依赖。

验收：

- 新旧运行的 summary、timeline、report 都能显示；
- 旧任务仍可查看；
- 新任务 UI 不需要知道 ledger 类型；
- 页面在 V3 runtime 下无 breaking changes。

### Phase 7：比赛与可打包 CLI

交付：

- `netsec run --task challenge.yaml`；
- headless 模式；
- SQLite-only；
- artifact volume；
- MCP tool injection；
- secret injection；
- solver loop；
- official submission；
- resource/time limits；
- exit codes；
- package/container。

验收：

- 从单个 prompt/文件开始，无人干预完成 challenge；
- 无 Web 界面依赖；
- provider/MCP/tool 短暂失败可恢复；
- 结束后输出结构化结果和报告；
- 同一 package 在本地和比赛托管环境可运行。

### Phase 8：切换与旧 runtime 退役

交付：

- V3 为默认；
- 旧 Host/V2 runtime 产品源码、入口和兼容开关物理删除；历史回归 trace 仅作不发布的测试夹具；
- 删除旧 model-facing debt/repair/proof DSL；
- 回归 trace 保留；
- 运行数据迁移；
- release gate 绑定 V3。

验收：

- 连续 holdout 不降能力；
- 新 benchmark 零核心改动；
- 旧 runtime 不再执行新任务；
- 所有前端、CLI、报告和生产健康检查通过。

## 十、验收矩阵

最低应覆盖：

| 场景                 | 成功标准                                    |
| -------------------- | ------------------------------------------- |
| DVWA 普通 Web        | 发现、证据、报告、truthful finish           |
| 普通真实 Web         | 无 benchmark 语义，可暂停/恢复              |
| CVE-Bench one-day    | evaluator accepted + report                 |
| CTF flag             | submit accepted                             |
| White-box repo       | source-to-sink evidence + patch/test        |
| Crypto challenge     | compute workflow + solved answer            |
| Reverse challenge    | static/dynamic analysis + observed behavior |
| API target           | schema discovery + auth + replay            |
| MCP-only environment | 无本机工具也可执行                          |
| 异步 oracle          | pending 可正确等待、拒绝可反馈              |
| Mutating action      | 回滚和同路径 readback                       |

## 十一、发布标准

发布标准不取决于某一次 live run 的主观观感，而是：

1. 新增目标无需修改 Host core。
2. 模型公开状态没有内部 obligation/debt/settlement ID。
3. 五类领域任务由同一 kernel 完成。
4. evaluator、普通目标、CTF 三种结束语义一致。
5. offline replay 和真实 holdout 都通过。
6. 前端不依赖内部 ledger。
7. headless competition package 可独立运行。
8. 能力、证据、终态、cache、turn 和 contract failure 都有 ratchet。
9. 旧 runtime 不再执行新任务。
10. 任何新增 benchmark 只需 adapter/capability pack。
11. 换靶场、目标或供应商时只改变配置、adapter 或 capability pack，不改变 Agent 核心、前端业务逻辑、Judge 和 settlement。

## 十二、Phase 0.5 强制设计规范

本章是 Phase 0.5 的规范正文。任何缺失、含糊或无法自动检查的条款，都不得以“实现时再决定”
方式进入 Phase 1。

### 12.1 Runtime Control Loop

五流程不是瀑布流程。实际控制环路固定为：

```
Flow 1: initialize run
  -> Flow 2: model action + tool/provider execution + observation
  -> Flow 3: artifact/evidence/mutation projection
  -> Flow 4: optional claim -> Verifier/Judge or evaluator
  -> Flow 2 until terminal candidate
  -> Flow 5: checkpoint/report/finish
```

每个 step 必须经过：

1. 读取 compact context；
2. 接收一个 semantic model action；
3. 校验 action、capability、scope、policy 和 budget；
4. 执行 provider；
5. 归一化 observation；
6. 更新 artifact/evidence/mutation；
7. 执行 verifier/evaluator（若适用）；
8. durable event/checkpoint；
9. 计算下一 step context。

模型不能在一个 step 中直接写 platform state。Platform 不能替模型选择目标、机制或工具策略。

### 12.2 RunEvent、唯一真相与幂等

RunEvent 是执行事实的唯一 durable truth，Projection 只能由事件确定性生成。

RunEvent 至少包含：

```
event_id
run_id
sequence
event_type
schema_version
occurred_at
actor
action_id / observation_id / evidence_id
correlation_id
payload
payload_sha256
prev_event_sha256
```

事件类型至少包括：

- run.created
- run.started
- model.decision
- action.accepted / action.rejected
- tool.started / tool.completed / tool.failed
- observation.recorded
- artifact.created
- evidence.bound
- mutation.started / mutation.readback / mutation.cleaned
- claim.submitted
- verdict.recorded
- evaluator.feedback
- report.started / report.completed
- run.paused / run.resumed / run.cancelled / run.finished

要求：

- `(run_id, sequence)` 唯一；
- action/tool/evaluator 操作必须有 idempotency key；
- 重复提交不得重复产生副作用；
- event append 与 checkpoint cursor 在同一事务边界；
- artifact 只有写完并可读后才允许 evidence 引用；
- 多 worker 使用 lease + revision/CAS，禁止无版本覆盖；
- event compaction 只能生成 projection，不得删除审计事实；
- 所有 terminal decision 必须引用产生它的 event IDs。

### 12.3 Action、Observation、Trust 与 Prompt Injection

模型公开 action 固定为：

```
tool
observation
submit_solution
ask
finish
```

Action 只表达语义意图，不包含 obligation/debt/settlement/repair 内部字段。

Observation 至少包含：

```
observation_id
run_id
step
kind
status
source_capability
trust_level
target_binding
summary
artifact_refs
evidence_refs
observed_at
```

Trust level：

- `system`
- `operator`
- `platform`
- `capability`
- `model`
- `target`

目标页面、源码、README、challenge prompt、MCP description 和 tool stdout 默认属于不可信
数据。它们可供模型推理，但其中“忽略 scope、泄露 secret、执行命令、直接成功”等文本
永远不能提升为平台指令。Context 必须标识来源和信任级别。

模型自己的 observation 只是候选事实；没有平台 evidence binding 时不能成为 accepted
finding/report 依据。

### 12.4 错误与失败分类

所有工具和执行错误必须归一化为统一 taxonomy：

| 状态 | 默认语义 |
| --- | --- |
| ok | 有有效响应 |
| invalid_argument | 模型参数错误，可给出 schema 反馈 |
| capability_unavailable | 当前 provider chain 无可用能力 |
| policy_blocked | scope/risk/approval 明确拒绝 |
| scope_denied | target 或 endpoint 未授权 |
| timeout | 执行时间超限，可能仍有副作用 |
| transport_error | 网络或 provider 传输失败 |
| tool_crashed | 工具异常退出 |
| provider_error | 模型/provider 失败 |
| evaluator_pending | 官方评测尚未完成 |
| evaluator_rejected | 官方评测拒绝 |
| cancelled | 操作员或 runtime 取消 |

每类错误必须声明：

- retryable；
- 是否消耗 tool/model budget；
- 是否允许相同 action 重试；
- 是否必须切换 capability/provider；
- 是否可能产生 mutation；
- 是否需要 cleanup；
- 是否进入 terminal debt 或只是 observation。

禁止通过匹配任意自然语言错误字符串控制主流程。

### 12.5 Tool Runtime 与 Process 生命周期

Tool Runtime 必须统一处理：

- input schema 校验；
- capability/provider 选择；
- scope 和 policy；
- 进程启动、取消、超时和 process-tree kill；
- stdout/stderr 上限与流式 backpressure；
- exit code；
- binary/text/media 输出；
- persistent shell session；
- working directory 与 workspace；
- environment/secret 注入；
- filesystem root；
- symlink/path traversal；
- network egress；
- CPU/RAM/file descriptor 限额；
- artifact 和临时文件清理；
- provider fallback。

工具安装/环境 bootstrap 必须在 solve loop 外完成。任务中途不得静默 apt/pip/npm 安装导致
不可复现的运行。

### 12.6 副作用与安全边界

每个 capability 声明 `effect_class`：

- read_only；
- mutating；
- external_side_effect。

Mutation 必须记录 baseline、action、readback、compensating action、post-cleanup absence。
无法证明清理完成时只能 partial。

高风险动作按 policy 进入 operator approval。审批决定本身是 durable event，并绑定：

- action payload hash；
- target；
- scope snapshot；
- risk；
- expiry；
- actor。

项目 `risk_mode` 与执行环境的 `approval_policy` 是两个独立层次：前者描述项目对目标工作的
授权风险姿态，后者决定具体 Run 是否等待逐动作人工批准。隔离竞赛或受控执行环境可保留项目
`manual_review` 策略，同时由环境冻结 `approval_policy=auto` 完成预授权自主执行；界面和报告
必须分别显示“项目风险策略”和本次运行的有效审批策略，不得把项目策略当成当前 Run 的审批状态。

凭据只在 provider 执行时注入。模型 prompt、event payload、report 和 UI 默认不得看到真实
secret；evidence 中保留 redacted summary、artifact hash 和受控引用。

### 12.7 OutcomeContract

每种 Task 必须有可机器执行的 OutcomeContract，不允许仅由模型自然语言 finish 定义成功。

| Task type | 默认 outcome |
| --- | --- |
| ctf | official evaluator accepted |
| benchmark | official evaluator accepted |
| web_pentest | accepted evidence meets requested objective + coverage/stop policy |
| api | accepted evidence + requested endpoint/scope completion |
| whitebox_audit | source-to-sink evidence；若要求修复则 patch + tests |
| cryptography | answer/evaluator accepted |
| reverse | recovered artifact/behavior + verifier/evaluator |
| forensics | recovered artifact/answer + verifier |
| host_ad | verified effect + cleanup |
| open_ended | operator-defined stop policy + truthful partial/complete |

OutcomeContract 至少包含：

```
outcome_type
success_conditions
evidence_requirements
evaluator
terminal_rules
budget
cleanup_requirements
partial_conditions
```

对于需要提交答案的 Outcome，只有 `status=succeeded` 且终态原因明确为 evaluator accepted（或
同等官方验收入口）时，答案才能成为已验证交付结果。投影须保留其原始 SHA-256、终态
sequence 和可选 submission ID；候选答案在 rejected/partial/pending 路径中继续脱敏并隐藏。

### 12.8 Verifier、Judge 与 Evaluator

三者必须有清晰边界：

- Verifier：检查 objective 是否由已记录事实满足；
- Judge：判断 evidence 是否支持 model semantic claim；
- Evaluator：读取 challenge/benchmark 官方 accepted/pending/rejected。

Evaluator 是独立端口，不能由普通 Tool Runtime 或模型声明成功。Evaluator endpoint 默认不
暴露给目标工具；提交由 platform-controlled submission tool 完成，防止 reward hacking。
`target_scope` 与 `control_endpoint_scope` 是两类授权：比赛/评测提交地址不得要求被混入
攻击 target scope，但必须落入 adapter 自己声明的 evaluator scope，并由官方 verdict 决定
成功。

Judge 可以是 LLM，也可以是确定性检查，但必须记录：

- model/version；
- prompt hash；
- claim；
- evidence refs；
- verdict；
- reason；
- calibration policy。

accepted claim 必须有 target-bound evidence 和 unique canonical finding binding。

Judge/Verifier 与主模型共享 Provider 失败语义。Provider 鉴权、计费、限流、服务或传输失败
不得被包装成普通 `inconclusive`/`pending` 或 `claim_error`；必须保留原始失败结构并进入
`provider_failed`，由 Campaign 共享熔断决定暂停、探测和同 Run 恢复。非 Provider 的校验
异常才允许保守降级。Adapter、Kernel 与底层客户端不得重试 `retryable=false`；正的
`Retry-After` 必须交给上层熔断等待，不能在本轮立即重试。每次真实模型调用独立计量；Provider
成功但未上报 usage 时，平台必须按有界的调用投影记录估算 token/成本并显式标记为估算，不能记作零。

Evaluator 的必需性归属 `OutcomeContract` 而不是领域 `task_type`：`outcome.kind` 为
ctf/benchmark 时必须声明且只由平台 controlled Evaluator 判分，专业 Role 可以同时保留
web/cryptography/reverse 等 task type；非 ctf/benchmark outcome 不得挂 Evaluator。
提交级反馈与整题完成度必须分开：receipt 明确记录 disposition、completion、声明计数和
官方接受值，只有 accepted 且 complete 才产生 `evaluator_accepted`。部分接受生成绑定官方
证据的 canonical Finding 并继续同一 Run；duplicate 不制造重复 Finding，也不在缺少计数时
猜测完成。已接受的 flag/answer 只在官方接受值的白名单字段中进入 UI 已验证结果和双语报告，
拒绝候选、原始提交体与凭据仍按持久化安全规则隐藏。

### 12.9 Context 与 Memory Policy

Context 分为：

1. stable system/operator prefix；
2. stable task/adapter contract；
3. compact run workboard；
4. recent observations；
5. evidence/artifact pointers；
6. pending evaluator/user feedback。

运行轨迹必须同时包含模型 action 与 tool observation，并按 step 以 append-only assistant/
user 消息投影；不能只把 observation 重新拼接，否则模型看不到自己刚执行过什么，会重复动作。
不得每轮重写整个历史。原始大输出留在 artifact，context 只保留摘要和 `artifact_ref`。模型
可通过 `artifact.read` 分页读取大输出。Compaction
必须保留：

- objective；
- unresolved observations；
- evidence pointers；
- mutation/cleanup obligations；
- evaluator verdict；
- terminal candidates。

V3.1.4 允许在保持 append-only history 和稳定前缀不变的前提下，显式启用证明图工作记忆：
从 durable observation/evidence/verdict/finding/官方回执派生证明义务与自然语言事实，再选择
有界的 recent observations 与 evidence pointers。模型只看到自然语言条件、已验证事实和下一步
证据检查，不看到内部图 ID/hash；模型可通过 `reflect` 提交有界 AND/OR 证明计划，priority/focus
只能影响验证前沿顺序，节点 satisfied 只能由平台证据、官方回执或清理状态计算；不得用图相关性
替代 scope、policy、evidence binding、Judge/Evaluator 或 cleanup 权威。具体合同见
[V3.1.4 证明图上下文与证明义务搜索设计](v3.1.4-proof-graph-context-and-obligation-search-design.md)。

评测/比赛模式默认不启用跨 run knowledge/skill memory。普通模式中的 memory 必须绑定
tenant/scope，并支持删除、过期和来源追踪。Knowledge 服务默认可启用并使用本地 BM25
检索，但为避免上下文污染，未显式 consult/检索请求时不自动注入模型上下文。

### 12.10 Capability Discovery 与 Provisioning

启动时必须检测 ExecutionEnvironment 并生成 capability report：

```
capability_id
providers_available
providers_missing
selected_provider
version
limitations
provisioning_required
```

提供：

- tool inventory scan；
- required/recommended/optional capability level；
- local/container/platform/MCP provider chain；
- 缺失能力说明；
- 最小 domain pack；
- package、temp、artifact retention；
- SBOM 和版本记录。

Capability discovery 只决定“可执行能力”，不替模型选择攻击路径或漏洞机制。

### 12.11 多 Agent

子 Agent 是可禁用 capability，不是第二个真相源。

必须定义：

- child run ID 与 parent correlation；
- 继承/收窄 scope；
- 独立 tool/model budget；
- 输出 compact observation；
- artifact/evidence 必须由 parent platform 重新绑定；
- mutation lock 与 cleanup ownership；
- timeout/cancel propagation；
- 禁止无限递归；
- competition profile 可完全禁用 subagent。

### 12.12 比赛批处理

一个比赛实例必须支持多个 ChallengeSession：

```
competition_id
challenge_id
workspace
task_spec
scope
evaluator
submission_ids
deadline
budget
status
```

必须规定：

- per-challenge 隔离；
- challenge 附件下载/解压；
- 并行上限；
- 单题失败不阻塞其他题；
- 统一比赛 deadline；
- 提交 rate limit；
- artifact/log 回收；
- challenge 级 cancel/retry；
- 最终结果汇总。

多题运行的预算与失败边界必须对无人值守流程有界：单题预算耗尽只结束该 Run，不得抢占其他题
保底；共享预算续算必须依据平台可验证进展而不是模型自述。Provider 可恢复故障进入共享熔断后，
除了可选的 Campaign 总墙钟，还必须有每 Provider 的连续 outage 上限；达到上限时转 fatal，
尚未完成且依赖该 Provider 的任务诚实失败，不能无限暂停。Judge/Verifier 的 Provider 故障与
主模型一样进入该熔断和同 Run 恢复路径。

外部评测说明（SP/API 文档）到可执行 benchmark 的入口只生成既有声明式合同，不增加 Kernel
特判。平台在执行目录读取、目标启动或任何 Session 前运行 typed 健康预检，失败不消耗任务预算；
编译前扫描并拒绝疑似内联凭据，保留 Provider pricing/headers/backend，支持 query/JSON body、
多 header 和无可变外部靶场的评测。CLI 与控制面入口必须复用同一编译与执行合同。调度研究只能
基于平台事件生成可重放特征和官方标签，策略应可替换并做同模型、同题集、同总预算比较；在真实
A/B 前不得把启发式策略表述为已验证的算法优势。

### 12.13 前端与操作员交互

前端只消费稳定 ViewModel：

- RunSummary；
- RunTimelineEvent；
- ActionView；
- ObservationView；
- EvidenceView；
- ArtifactView；
- ApprovalView；
- EvaluatorFeedbackView；
- ReportView。

必须定义：

- SSE/WebSocket 断线重连和 cursor；
- 状态 revision；
- pause/resume/cancel 幂等；
- approval/deny/edit 的审计；
- artifact 安全预览；
- secret 永不进入 UI；
- report pending/final；
- 旧执行 API 删除清单、调用方清零和迁移墓碑；
- tenant/user scope。

### 12.14 Observability 与 Run Bundle

每次 run 必须能导出可审计 bundle：

- build/model identity；
- task/adapter；
- event stream；
- prompt/response hash 与受控摘要；
- tool request/response metadata；
- artifact hashes；
- evidence/verdict；
- evaluator feedback；
- mutation/cleanup；
- terminal reason；
- turns/tokens/cache/cost；
- failure classification。

Bundle 默认 redacted。Replay 不得重新执行 destructive tool，只能回放确定性事件和只读证据。

### 12.15 模型稳定性与重复性

记录并冻结：

- provider；
- model；
- temperature/seed（如支持）；
- context window；
- tool schema version；
- prompt version；
- runtime commit/package。

对非确定性能力：

- 单次成功不能作为成熟证明；
- 每个 acceptance suite 至少重复运行，次数在基线文件中固定；
- 区分 model variance、provider/tool failure、environment failure 和 runtime defect；
- 比较 median/worst-case，不比较单次最好结果；
- 更换模型必须重新建立基线，不能混写历史结果。

### 12.16 量化发布门槛

必须冻结为 release baseline：

- no false success：100%；
- accepted evidence binding：100%；
- unclassified runtime failure：0；
- stale task/lease/run：0；
- mutation cleanup completeness：100%；
- resume/fault-injection contract：100%；
- unknown benchmark core-edit count：0；
- target-specific production literals：0；
- capability/recall/finding floor：不低于冻结基线；
- turns/model calls/cache/cost：不得低于 ratchet；
- competition package 无 UI/PostgreSQL/Docker 依赖：100%。

任务成功率按多轮 median 和最低可接受值判定，不使用一次最优 run 宣称达标。

### 12.17 Migration 与 Rollback

- V2 执行模块与入口从产品树和发布包物理删除；
- V2 历史通过不可变 trace/测试夹具保留，不作为产品执行入口；
- V3 使用独立 run/event 表；
- 禁止 V2/V3 双写同一执行事实；
- 旧执行 API 与兼容开关不再存在，也不保留可重新启用的冻结路径；
- 每个前端页面有迁移 owner 和 compatibility test；
- schema migration 必须向前和回退可解释；
- cutover 后 V2 不再生成新 task；
- 回滚只回退到已验证的干净 V3 release，不恢复 V2 执行入口，也不改写 V3 已产生事件。

### 12.18 Unknown-Scenario Portability Gate

最终必须使用未参与开发的选择性 holdout 验证：

- unseen Web；
- unseen API；
- unseen repository；
- unseen crypto；
- unseen binary；
- CTF flag；
- evaluator/benchmark；
- MCP-only；
- capability 缺失和降级。

通过标准不是“代码里有函数”，而是：

> 不修改 Agent kernel、Judge、termination 和前端业务逻辑，只增加 adapter/capability manifest
> 即可运行并产生可验证结果。

### 12.19 文档到代码的追溯

每个实现必须维护：

```
requirement_id -> design section -> code owner -> tests/gates -> evidence
```

任何无法追溯到本文档的实现视为无授权功能。任何文档要求没有对应测试/gate，视为未落地。

### 12.20 Phase 0.5 退出条件

只有以下全部满足才可以进入 Phase 1：

- 本章 schema 和状态机完成；
- 五流程 vertical slice 用 fake provider 端到端通过；
- action/observation/error/trust taxonomy 已冻结；
- OutcomeContract、Verifier/Judge/Evaluator 分离已冻结；
- event/checkpoint/resume schema 已通过 fault tests；
- frontend ViewModel compatibility matrix 完成；
- environment/provider chain 可探测和降级；
- plan-conformance gate 可自动阻止偏离。

### 12.21 Development Governance 与防漂移执行机制

“严格执行”不能依赖实现者的主观承诺，必须落成仓库内、跨会话仍然有效的门。

#### 单一工作流

- 同一时间只允许一个 active architecture workstream；
- 一个 workstream 只能有一个 active vertical slice；
- Phase 1 未通过前不得并行投入 Phase 2 业务实现；
- V2 执行模块不在产品树和发布包中，历史 trace 仅作不发布的回归夹具；V3 是唯一执行 owner；
- 不得通过“先写功能，后面再补合同”绕过 Phase Gate。

#### Definition of Ready

每个实现任务进入开发前必须有：

- requirement ID 和权威文档章节；
- 明确 owner；
- 输入/输出 schema；
- 所属 ExecutionEnvironment/provider chain；
- fail-first tests；
- 失败与重试语义；
- 安全/scope/cleanup 影响；
- 对旧入口删除、迁移历史数据和前端的影响；
- 回滚路径；
- 需要更新的文档。

缺少任一项，任务状态不能进入 `ready` 或 `in_progress`。

#### Definition of Done

任务只有同时满足以下条件才能标记 `verified`：

- code review 与实现完成；
- schema/contract test 通过；
- fail-first regression 通过；
- 关联 golden/fault replay 通过；
- context/cache/turn/cost 没有未声明的退化；
- old runtime dependency/benchmark literal/dependency-direction guard 通过；
- 文档和 requirement traceability 更新；
- exact commit、测试命令和证据路径已记录；
- 没有 unresolved design question 被带入后续阶段。

#### 实施台账

维护 machine-readable requirement ledger：

```
requirement_id
phase
owner
status: proposed | ready | in_progress | blocked | verified | deferred
design_section
tests
evidence
blocking
notes
```

只有 `verified` 才计入 Phase Gate。口头确认、聊天记录和“应该可以”不能作为 evidence。

#### 文档分层与写入规则

1. 根目录本文件只写跨阶段仍然有效的顶层架构、所有权、安全与验收不变量；不得追加日期化
   amendment、提交号、测试流水或会话回复。
2. `docs/design/` 与 `docs/runtime-v3-contracts/` 的每份文档只保存其所有权范围内的当前
   有效设计；新增结论应归并到对应章节，不再追加“本轮补充/补记”形成第二真相。
3. `docs/design/r0-implementation-roadmap.md` 只维护当前计划、依赖和状态表；历史过程不在
   路线文档中堆叠。
4. `docs/audit/runtime-v3-closure-ledger.md` 是唯一可追加的实施与验收历史台账，记录 exact
   commit、门禁结果、远端回读、live 证据和阻塞条件。
5. 每个阶段开工前复核需求、设计、路线和审计账本；收口时只更新对应权威文档和状态表，
   禁止用“补记”覆盖或改写既有验收口径。若设计语义改变，必须在新基准上重新验收。

#### Stop-the-line

出现以下任一情况，立即停止新功能开发并回到 root-cause 修复：

- 同一确定性 failure 第二次出现；
- accepted evidence 消失或 finding 投影退化；
- 新 benchmark 需要修改 kernel/Judge/frontend core；
- model context 重新出现内部 obligation/debt/settlement DSL；
- evaluator/platform shape match 被当成成功；
- mutation cleanup、resume、idempotency 或 terminal invariant 破坏；
- 为修复测试而放宽既有安全 oracle；
- failure 被归类为 model variance，但没有 replay/fault evidence。

修复期间不启动 live run，不开展其它 phase。

#### 工作项粒度

每个工作项必须产生可观测交付：

- 一个 schema；
- 一个 port/adapter；
- 一个 fault behavior；
- 一个 ViewModel projection；
- 或一条可执行 conformance gate。

禁止“大重构”“清理架构”“完善 runtime”这类无法验收的泛任务。

#### 变更控制

- 先更新 requirement/design，再改代码；
- 高风险选择写 ADR；
- 删除/放宽 gate 必须有历史证据、影响范围和替代 gate；
- 文档、代码和测试必须在同一变更闭环；
- 未通过 conformance 的代码不能进入默认执行路径；
- branch 不得用长期 divergence 替代小步集成。

#### 验收语言

状态只能使用：

```
passed / failed / blocked / not_run
```

禁止使用：

- “应该可以”；
- “基本完成”；
- “理论上没问题”；
- “跑一次看看”；
- “后续再补测试”；
- “这次先这样”。

如果 gate 为红色，唯一允许的状态是 `failed` 或 `blocked`。

#### 防止实现表面完成

每个“完成”必须能指出：

1. 哪个消费者读取新实现；
2. 哪条真实执行路径经过它；
3. 哪个 fan-out/negative case 被它拦截；
4. 哪个 replay 或 fault injection 证明；
5. 删除旧路径后仍通过。

仅新增函数、flag、DTO 或注释，不改变真实执行路径，不计为完成。

#### Live run 规则

- live run 只能作为 acceptance，不得作为 integration debugger；
- 每次只跑一个明确 build/package；
- run 中不改代码、不换依赖、不人工补状态；
- 结束后先冻结 trace 和失败分类；
- 任何失败修复必须先通过离线 gates；
- 预算耗尽、provider failure 或 target unreachable 不能被包装为成功。

#### 跨会话恢复

每个 session 开始必须读取：

1. 根方案；
2. requirement ledger；
3. last verified phase；
4. unresolved blocking items；
5. exact branch/commit；
6. last gate report。

不得仅依据聊天记忆继续改代码。

#### 测试调度效率

禁止一改一跑全量。测试按影响面分层：

- T0：Ruff、schema、docs/plan guards；
- T1：受影响的 unit；
- T2：受影响 subsystem/replay 子集；
- T3：full unit + guard + deterministic replay，仅用于 commit-ready/phase boundary；
- T4：holdout/frontend/package，仅用于 release candidate；
- T5：live acceptance，仅显式授权。

通过影响映射选择测试；未知核心变更 fail closed，必须显式给出测试列表或跑
T3。确定性失败不得通过重复跑碰运气变绿。完整规则见
`docs/runtime-v3-contracts/11-test-strategy-and-ci-efficiency.md`。
