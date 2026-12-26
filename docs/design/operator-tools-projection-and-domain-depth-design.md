# 外部工具投影、依赖诊断与 Partial 领域补强设计

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

权威上游：

- `docs/design/operator-environment-and-external-tool-registry-design.md`
- `docs/design/capability-result-test-matrix.md`
- `docs/runtime-v3-contracts/04-capability-and-environment.md`
- `docs/runtime-v3-contracts/28-unified-capability-matrix.md`

## 1. 总体原则

1. 执行环境、工具声明、项目授权、结果投影、Perspective 展示分别由既有边界拥有；
2. 模型决定探索与工具选择，平台决定 scope、effect、evidence、coverage、cleanup、Judge 和终态；
3. 外部 CLI 不是一个 benchmark 分支，也不进入 Kernel；它编译为普通 `CapabilityPack` 与
   provider handler；
4. 任何输出展示必须来自声明式映射和既有 normalizer，前端不凭空计算资产、关系或结论；
5. 新能力优先扩展现有 capability/provider 的参数和能力深度，不在 Harness 里加固定调用序列。

## 2. 外部 CLI 结果投影

### 2.1 数据流

```text
operator external tool manifest
  -> ExternalCliToolSpec
  -> CapabilityPack + CapabilityDescriptor
  -> ToolRuntime 固定 argv 执行
  -> stdout / stderr artifact + evidence
  -> ExternalCliResultProjection（有界 JSON path）
  -> 既有 CapabilityAsset / Coverage / Signal / Relation
  -> Project read model（资产/覆盖/关系）
  -> Capability Results / Assets / Reports 页面
```

### 2.2 合同与边界

- 仅 `output_mode=json` 且声明 `result_projection` 时执行投影；
- `root_path` 和每个 section 的 `items_path` 只接受简单点分 JSON 路径，禁止任意表达式；
- 每个 section 最多投影 256 条；文本、嵌套深度、对象键数量和单条属性值均有上限；
- 无效行或缺失 required 字段保留为 `external_cli_projection_error` 信号，不伪造实体；
- 原始 stdout/stderr 仍由 ToolRuntime 捕获为 artifact/evidence，截断状态向 observation 传播；
- 关系实体进入既有 Project Relation projection，候选 signal 不自动成为 confirmed finding；
- 未登记到 Perspective 的结果类型/coverage surface 在对应工作区作为未归属数据保留可见，
  避免已采集数据因展示注册表滞后而消失。

### 2.3 前端展示

- 新结果归入通用 `external_tools` 结果组，不宣称属于某个固定安全域；
- 自定义 capability ID、asset type、coverage surface 和 attribute key 使用原始可读标识回退；
- 结果卡保留 provider、environment、duration、evidence、artifact、truncation 与错误状态。

## 3. 一键启用与配置一致性

- 启用动作的输入只有执行环境 profile、项目、能力包和操作员身份，不包含任意策略覆盖；
- 前端先读取项目 `resource-policy` 与 `environment-profiles`，计算是否确实需要变更；
- 写入顺序是先项目策略、后环境 allowlist；环境写入失败时补偿回写原项目策略；
- 单次确认即可完成，重复确认幂等；
- Store 的路径参数必须同时决定读写范围，避免测试或隔离部署写到 A 却读 B；
- file-backed Store 的写入必须让读缓存失效；MCP Connector Store 同样遵守该规则。

### 3.1 无代码外部 CLI 接入

- 竞赛方提供的是可执行文件而不是平台适配器时，运行本身继续走通用
  `shell.exec`/`exec.process.run`，不为每个工具写专用适配器；
- 操作员配置提供两种无需改代码的具名能力方式：
  - `typed`：声明固定 flag、位置参数、switch/repeat/json 和精确 target_argument，
    由现有 Scope/Policy/ToolRuntime 执行；
  - `argv`：保留固定命令前缀，模型追加有界只读 argv；仅允许操作员确认的只读效果，
    不声明 Scope 目标，进入既有受信执行环境边界；
- “发现环境工具”只扫描所选环境的 PATH，不运行候选二进制；支持本地/Kali、远端 SSH 与
  容器执行环境，服务端全量匹配后再有界返回；
- 前端发现弹窗按环境展示候选、声明状态和操作，一键生成本地化草稿；切回 typed 时恢复
  Scope 与参数列表，位置参数模式自动禁用 flag；保存前仍需操作员审核与只读确认；
- 外部工具仍通过能力包在项目/环境中显式启用，并继续使用 `capability.search` 渐进披露，
  不改变 Kernel、Judge、结算或前端领域分支。

## 4. 工具清单导入

- 输入只接受三种结构：版本化 document、`tools` 数组、单个 tool object；
- YAML 与 JSON 均由同一 schema 校验；未知 schema、空列表、重复 capability ID、OpenAPI
  文档、非法 command 首项及不合约的 invocation 声明都拒绝；
- `replace=false` 按 capability ID 合并，`replace=true` 替换操作员清单；
- 返回 imported/created/replaced/removed 计数，便于 UI 明确展示实际效果；
- 文件读取只填充预览，不隐式保存；用户确认才原子写配置。

## 5. SSH 远端 VM 高级连接

`kind=hybrid + limits.remote_shell` 继续采用显式白名单：

- `host / user / port / known_hosts_file / identity_file`
- `certificate_file`
- `proxy_jump`
- `identities_only`
- `remote_workspace / timeout_seconds`

所有 SSH/SCP 调用共享同一参数构造器，恒启 `BatchMode=yes` 与
`StrictHostKeyChecking=yes`。密钥只以文件路径引用，不允许内联密码、任意 `ProxyCommand`
或未知配置键。UI 中高级字段位于已审核 SSH 区块，不改变默认本地执行环境行为。

## 6. 依赖诊断

- `CapabilityPreflightItem.dependencies` 记录 provider、依赖类别、名称、状态、是否 optional 和原因；
- 依赖类别包含 binary、Python module、remote-provider 校验与 handler；
- 远端 SSH 环境中的 binary 依赖标为 `unverified`，由远端实际执行验证，不用控制面宿主 PATH 误判；
- `/tool-inventory` 接受 `environment_profile`，返回当前探测环境、汇总 metrics 与逐能力依赖；
- `/runtime-v3/operator/environment-profiles/{profile_id}/readiness` 统一投影进程边界、
  浏览器运行时、远端 Python worker 与能力预检状态；未执行 live probe 时保持
  `unverified`，缺失能力保持 `unavailable`，不会把配置声明伪装成已实测可用；
- UI 提供环境选择、缺失/可选/远端校验提示，并把能力包来源放在能力标识下方，便于定位配置；
- 所有新增键和状态在中英文 locale 中同步，表格内部可横向滚动但不造成页面级横向溢出。

## 7. Partial 领域深度补强

### 7.1 Reverse / Pwn

- `binary.disassemble` 保持 objdump 默认行为；`mode=decompile` 走有界 `r2 pdc`，返回函数名、
  地址、大小、backend、截断标志和伪代码；
- `reverse.ghidra.decompile` 通过 Ghidra headless 导入真实二进制并执行审查过的 post-script，
  返回函数入口、名称、伪代码、截断标志与哈希；Ghidra 项目在无隐藏路径元素的临时目录中运行，
  有界导出文件保留在任务工作区 `.netsec-output/`；
- `mobile.apk.decompile` 通过 JADX 处理 APK/DEX/JAR/class，抽取 source/package/class/method
  声明并把选定源码与资源写入有界工作区归档；截断和解析错误不伪装为完整反编译；
- `pwn.libc.inspect` 从真实 ELF/glibc 读取 glibc 版本、Build ID、malloc/free/hook/system/
  setcontext 等符号，为模型后续设计 heap exploit 提供结构化能力面，但不宣称自动生成 exploit；
- `pwn.process.run` 支持 1–20 次重复执行与 `success_marker`，报告成功次数、成功率和逐次状态；
- 可靠性测量只报告运行事实，不替代 exploit 开发、清理证明或官方验收。

### 7.2 Whitebox / Vulnerability

- `vuln.sarif.inspect` 自动识别 SARIF 2.1.0 与 Semgrep JSON，统一映射到有界漏洞资产；
- Semgrep scan errors 保留在 payload，malformed/unsupported 输入 fail-closed；
- `vuln.semgrep.scan` 运行审查过的跨语言 taint 规则（Python、JavaScript/TypeScript、Java、Go）
  或操作员工作区规则，保留原始 JSON 报告并把结构化 finding 交给 canonical SARIF/Semgrep
  normalizer；不把扫描命中直接升级为 accepted finding；
- `vuln.afl.fuzz` 只对工作区内已插桩二进制执行 1–60 秒有界 AFL++ 运行，采集
  `fuzzer_stats`、crashes、hangs 与 queue，保存有界归档，并把崩溃样本身份投影为候选资产；
- `repair.project.inspect` 的类型感知构建图覆盖 Python/uv、Node/npm/pnpm、TypeScript、
  Rust/Cargo、Maven、Gradle、Make 与测试面，生成 build manifest/project/command/test surface
  资产以及 workspace/reference/module/subproject 关系；
- JS/TS 已使用可选 Tree-sitter 语法解析，缺包时显式声明词法降级；whole-program taint、
  自动 fuzz harness 生成和更深 holdout 仍由矩阵声明边界。

### 7.3 Adversarial / Detection

- 在既有 JSONL 遥测入口识别 Suricata EVE 与 Zeek；
- `adversarial.telemetry.tail` 按字节 cursor 增量读取工作区 JSONL，按完整行推进并在行尾未完成
  或单行超过上限时保持 cursor 不前移；`adversarial.telemetry.socket` 从工作区挂载的 Unix
  domain socket 采集有界时间片；
- `adversarial.callback.listener` 启动、等待、查询和停止一次性 loopback listener；只记录
  peer、字节数、SHA-256 与大小截断，不执行接收内容，并纳入进程组清理和 stop readback；
- 提取 connector、detection alerts、网络端点与 notable events，并投影到既有 telemetry asset/coverage；
- 完整第三方 C2 框架适配、多主机 beacon 编排与外部检测 holdout 仍归后续扩展，不因上述
  listener/telemetry 能力存在而冒充完成。

### 7.4 Integrated Pentest / E2E

- 同一 task 的 HTTP 会话与 browser driver 以 `session_identity` 划分 namespace；
- 缺省身份保持 `default` 兼容现有行为；显式身份只允许便携标识符；
- 多个身份的 cookie jar 与 browser session 互不串扰，可服务多身份授权流程；
- `network.tunnel.forward` 提供具有 `network` scope 的可逆 SSH local-forward：known-hosts 与
  identity 必须是工作区文件，恒启 `BatchMode=yes`、`StrictHostKeyChecking=yes` 与
  `ExitOnForwardFailure=yes`；start 验证 loopback listener，status 报告运行/验证状态，stop
  关闭隧道并要求 readback 证明监听恢复；
- 单个 SSH local-forward 的可逆执行不能替代多主机/多跳 live attack chain、真实凭据链和
  官方平台验收；这些仍归 G5.4B 与外部环境边界。

### 7.5 工具凭据真值与设置页操作路径

- 外部 MCP 的服务器批准只决定“该服务器目录可被发现”，不能替代工具级凭据判断；
  每个工具统一输出 `credential_mode`、`credential_source`、providers、required/optional、
  missing 和实际 `callable`；
- `blocked`（缺少必需凭据）与 `unverified`（未确认依赖）fail-closed，不进入 Runtime 的
  `McpToolAdapter` 和模型工具目录；`degraded`（仅缺可选凭据）仍可调用，但在目录与结果中
  保留降级提示；公开来源显示为无需密钥；
- Tool Inventory、`/system/status`、MCP 目录与设置页共用同一真值，不再把目录总数当作
  可调用数；
- 设置 → 工具按“当前执行环境 → 健康度 → 缺失原因 → 配置入口”组织：顶部显示内置、
  原生适配器、外部 MCP、外部 CLI 四类健康度与配置顺序；MCP 先显示服务器卡片，再查看所选
  服务器的工具；执行环境与外部 CLI 放在同一管理层，不再与库存表重复嵌套；
- “配置 MCP 服务器”和“配置凭据”直接切换到对应设置域，用户无需在多个页面猜测入口。

## 8. 测试与门禁分工

- 合同/provider/normalizer 测试验证 schema、scope、truncation、错误与结构化实体；
- project read-model 测试验证外部结果进入资产、覆盖、signal 和 relation；
- 前端合同与 Vite build 验证 i18n、标签回退、路由、响应式与预算；
- 真实 Kali 验证 `/health`、工具 inventory/readiness、Ghidra/JADX/libc/Semgrep/AFL 执行、
  遥测/callback、项目构建图以及真实 SSH local-forward 的建立、HTTP 转发与 stop 关闭；
- POSIX 会话清理必须验证子进程组被终止，不能仅依赖父进程已退出或端口短暂不可连接；
- 完整 release gate 验证所有 unit、guard、R1 gate、frontend 与干净工作树；
- 外部模型/官方平台 T5 live 不由本设计的离线 fixture 替代。
