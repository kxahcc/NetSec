# G5.4B 外部授权 Live 验收与 Adapter 就绪设计卡

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

## 1. 目标

验证 Runtime V3 在**真实外部权威边界**上的闭环能力，而不是继续使用本地 fixture：

1. 官方平台/官方 Evaluator：真实提交/轮询/反馈链路、唯一成功权威、 truthful terminal；
2. 云只读能力：授权账户/区域上的只读 inventory、IAM/资源关系与配置分析；
3. OSINT/外部情报源：授权实体/域名上的来源归因、凭据/限速与证据边界；
4. 外部 MCP/连接器：已批准工具的凭据状态、工具目录与运行时拒绝语义。

G5.4B 不以“Adapter 能解析配置”代替“真实平台 live 通过”；任何没有真实外部权威反馈的结果都不能宣称
已通过真实外部验证。官方平台/云/OSINT/MCP 连接器属于可选高级扩展，不是普通本地竞赛或授权
靶场发布的前置；操作员明确接受“本次不包含真实外部 live”时，G5.4B 可以按离线 mock 合同
门和诚实 blocked/unavailable 边界关闭，并在审计账本记录该范围决定。G5.5B 发布冻结仍依赖
G5.4B 的边界关闭与 G5.5A 的无遗留关闭。

## 2. 当前可离线完成的 Adapter 就绪

`services/control_plane/netsec_control_plane/runtime_v3_adapters.py` 负责从
`configs/runtime-v3/adapters.yaml` 声明式加载 `TaskAdapterSpec`；每个 Adapter 的
`EvaluatorContract` 明确 submission URL/method/body 编码、oracle 轮询与 response 状态映射，
且 URL 必须落入 evaluator 自身声明的 scope。Adapter 不得写入 Kernel、Judge 或领域 workflow。

官方 Evaluator 在生产凭据上的基本就绪要求：

- `configs/runtime-v3/adapters.yaml`、文档、日志、事件和报告永远不写真实密钥；
- submission/oracle 的 `headers` 与 operator-authored `body_template`/`raw_body` 支持
  `${ENV:VARIABLE_NAME}` 占位符，在 Evaluator 调用时从运行时进程环境解析；
- 环境变量缺失或为空时，在发出任何 HTTP 请求前 fail-closed 返回
  `unreachable / required evaluator credential environment variable is missing: NAME`；
- 占位符解析只发生在 operator-authored 请求模板上，**不会**解析模型 solution 中的同形文本，
  防止模型通过 `${ENV:...}` 诱导凭据外发；
- 解析后的密钥只存在于当次请求的内存中，不进入 `TaskAdapterSpec`、事件、反馈消息或模型上下文。

运行时 Secrets 由既有 `SecretStore`/Settings > Secrets 管理；真实值不进 Git。模型 provider 初始化
会把已配置的 SecretStore 环境注入进程环境（`secret_environment`），Evaluator 运行时只按变量名解析。

## 3. 外部验收面与所需操作员输入

### 3.1 官方 Evaluator / 平台

在 `configs/runtime-v3/adapters.yaml` 或运行时等价配置中提供：

- 一个明确的 `adapter_id`、task type、outcome/termination 合同；
- `submission`（URL、method、body mode/template、headers）；
- 可选的 `oracle`（状态轮询 URL/频率/等待上限）；
- response 状态映射（accepted/pending/rejected/unknown、message/score/submission_id 路径）；
- evaluator `scope_targets` 与 target/scope 授权证据。

授权与凭据要求：

- 操作员给出明确授权/RoE 的外部靶场、平台、账户或挑战范围；
- 不能把公开可访问或“看起来是测试环境”当作授权；
- 认证值通过 Settings > Secrets 或 Kali 受控环境变量提供（例如
  `NETSEC_EVALUATOR_TOKEN`），配置中只写 `${ENV:NETSEC_EVALUATOR_TOKEN}`；
- 在缺少真实 endpoint、凭据或官方反馈时，Adapter 不启动或保持 `unavailable`，
  不得用 fixture/本地 mock 冒充官方 live。

### 3.2 云只读能力

若 G5.4B 包含云 live：

- 操作员提供只读凭据/角色、目标账户、区域与允许的资源范围；
- Kali 需要在 R5.0 §6 的磁盘阈值内安装并使用经确认的云 CLI/Provider（aws/az/gcloud/kubectl），
  安装过程不进入 Agent 主循环，不引入不可信来源；
- 只允许只读枚举与 IAM/配置分析；写操作必须有单独授权、清理/readback 证据；
- 云资产/关系/证据/报告必须可由同一 Runtime V3 证据链回查。

### 3.3 OSINT / 外部情报源

- 操作员提供授权实体/域名/组织的范围与用途；
- 需要授权的外部源（GitHub、Shodan、VirusTotal、SecurityTrails、Censys、VulnCheck、
  Vulners、AttackerKB、NVD 等）通过 SecretStore/受控 env 配置；缺失时 truthful unavailable；
- 公共源使用时遵守可达性、限速、来源归因和不再分发约束；
- 不发起未授权的第三方目标探测，不把公开数据当作权限扩大。

### 3.4 外部 MCP 连接器

- 已批准连接器（当前为 cve、github-security、osint）工具目录可回读；
- 连接器所需 required credentials 缺失时，调用必须 fail-closed 并展示可读原因；
- 工具调用证据、凭据脱敏和不可用原因进入同一 Run 事件链。

## 4. 预检与验收流程

1. **离线前置**：跑 `runtime_v3_adapter_config`、`runtime_v3_task_adapters`、安全/隔离/凭据脱敏
   相关 gate；确认 Adapter schema、scope、官方权威与 fail-closed 测试通过。
2. **外部输入登记**：操作员提供授权范围、RoE、endpoint/账户/区域、secret 名称（不提供值时也需
   说明实际存放在哪一侧）与允许时间窗口。
3. **只读预检**：确认凭据已配置、CLI/连接器可用、scope 检查、磁盘阈值、网络出口；记录不可用项。
4. **真实外部 live**：按每个授权域执行一次最小、可审计的真实请求/提交；使用真实 `provider/model`
   身份与成本/缓存记录；官方 Evaluator/平台反馈作为唯一接受权威。
5. **证据与边界**：保存 Run ID、事件/证据/artifact、提交 attempt、官方反馈、不可用原因、
   成本/预算与清理结果；不以本地 fixture、手工声明或模型自述替代权威反馈。
6. **清理**：清理本机与 Kali 临时包、staging、bundle、数据库临时文件；保留 runtime 状态、
   审计 output 与生产日志；记录阈值告警与不可删除残余。

## 5. 退出条件（G5.4B 标 VERIFIED 前）

- 所有被列为 G5.4B 发布范围的外部域已完成真实授权 live，或有操作员明确确认“不在本次范围”
  的边界并完成对应离线 mock/fixture 合同门且不冒充完成；
- 官方平台/Evaluator 的 accepted 只来自真实官方反馈；pending/rejected/unknown/unreachable
  均保持 truthful terminal；
- 没有任何密钥、token、凭据值进入 Git、事件、反馈或报告；
- Adapter/云/OSINT/MCP 的不可用项有明确原因与 owner；
- 受影响 gate、Kali 回读、审计文档与清理记录完成。

G5.4B 未满足上述条件前保持阻塞；G5.5B 发布冻结不得开始或宣称通过。
