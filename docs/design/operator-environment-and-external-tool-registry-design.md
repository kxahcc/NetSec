# 操作员执行环境与外部 CLI 工具注册表

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

## 1. 目标

竞赛方、靶场平台或企业实验环境经常提供自己的执行 VM、预装工具目录和官方判定器。
这些外部条件必须通过操作员配置接入，不能要求为了某场比赛修改 Agent Kernel、
Harness、Judge、前端页面分支或仓库中的已跟踪大文件。同时，外部条件不能被伪装成
“系统代码缺失”：系统只负责保持通用边界，具体主机、凭据路径、工具清单由操作员填写。

本设计保持四条正交边界：

1. **目标与授权**：项目 scope 决定可访问的目标与资源，不因工具来源变化。
2. **执行环境**：Agent 的工具在本地 VM、容器、平台沙箱还是竞赛方 SSH VM 中运行。
3. **工具来源**：内置能力包、外部 MCP、操作员声明的外部 CLI，或这些来源的组合。
4. **交付与判定**：Adapter profile/manifest 决定任务族、官方 Evaluator、提交协议和
   目标生命周期。

四者不得合并成一个“竞赛模式”分支。竞赛方 VM 是环境 profile；竞赛方工具目录是
外部 MCP 或声明式 CLI registry；竞赛题面与官方判分仍通过 Adapter/manifest。

## 2. 执行环境 Profile

### 2.1 配置层级

执行环境从下面顺序读取：

1. 已审核、Git 跟踪的 `configs/runtime-v3/environment-profiles.yaml`；
2. 操作员未跟踪的 `runtime/config/environment-profiles.yaml`，按 profile ID 覆盖前者；
3. 设置 `NETSEC_RUNTIME_V3_ENVIRONMENT_PROFILES` 时只读该显式文件，保持隔离部署和测试边界。

已审核文件与操作员 overlay 都使用 `netsec.runtime_v3_environment_profiles/1`。加载器每次
目录/运行访问重新读取文件，因此保存后无需重启即可在下一次任务 Composer/Run 解析中
生效；无效 schema、未知 kind、非法 profile 或无效 `remote_shell` 会 fail-closed。

### 2.2 远端竞赛 VM

竞赛方提供 VM 时使用 `kind: hybrid` + `limits.remote_shell`：

```yaml
profiles:
  competition-vm:
    title: Organizer Competition VM
    description: Organizer-provided Kali VM.
    kind: hybrid
    environment_id: runtime-v3-competition-vm
    network_policy: operator_trusted
    filesystem_policy: run_workspace
    supports_shell: true
    supports_binary_execution: true
    supports_long_running_process: true
    supports_persistent_workspace: true
    allowed_packs: [exec-whitebox, external-competition]
    available_providers: [internal_service, native_process]
    limits:
      approval_policy: manual
      remote_shell:
        host: 10.20.30.40
        user: competitor
        port: 22
        known_hosts_file: /home/kali/.ssh/organizer_known_hosts
        identity_file: /home/kali/.ssh/organizer_ed25519
        remote_workspace: /home/competitor/netsec
        capability_worker: true
        python_binary: /home/competitor/netsec/.venv/bin/python
```

约束：

- `remote_shell` 只允许 `kind: hybrid`，防止平台沙箱被错误地投影成 SSH 主机；
- 只接受白名单字段：host、user、port、known hosts path、identity path、远端目录、
  timeout、`capability_worker`、`browser_worker`、`browser_executable` 与 `python_binary`；
- 不接收 inline password/token/私钥内容，密钥只引用本机受控文件路径；
- `host`/`user` 拒绝空白与控制字符，端口与 timeout 有边界，`remote_workspace` 必须是
  非根绝对路径；`known_hosts_file` 必填，SSH 使用 `StrictHostKeyChecking=yes`；
- 模型工作区与远端工作区由 `SshProcessRunner` 显式映射，路径不能逃出工作区；
- 工作区 `python_runtime` 能力默认在远端禁用；只有操作员显式开启
  `capability_worker`，并确认远端安装了同版本 NetSec 包与可选依赖后，才通过
  `python -m agent.tools.remote_capability_worker` 在远端 cwd 执行。worker 不可用或失败时
  返回结构化错误，绝不回退控制面本机；
- 浏览器能力只有在 `supports_browser: true` 且
  `remote_shell.browser_worker: true`、`available_providers` 包含 `python_runtime`
  时才可声明；远端 worker 通过同一 SSH 边界保活浏览器会话，作用域、Cookie 隔离、
  会话身份和失败语义与本地 driver 一致，控制面本机浏览器绝不代跑；可通过
  `browser_executable` 指定远端已审核 Chromium，留空则使用 Playwright 对应 revision；
- 操作员只能选择项目资源策略允许的环境 profile；目录投影不暴露密钥文件内容。

平台不把远端 VM 上的二进制是否存在误报为本机 PATH 结果：对带 `remote_shell` 的
`native_process` 能力，运行前预检返回 `unverified`，由远端执行环境承担最终检查；本地
VM 仍使用本机 preflight。配置页可调用安全探测接口，在指定环境中只执行
`command -v -- "$1"` 检查可执行文件，不运行目标探测或写操作。

### 2.3 产品配置面

`GET/PUT/DELETE /runtime-v3/operator/environment-profiles` 提供持久化、原子写入与
读回。系统设置 → 工具页展示环境类型、SSH 接入方式、允许能力包、来源（内置/操作员）
并提供新增、编辑、删除覆盖。执行环境 ID 唯一；修改已审核 profile 会写操作员覆盖，
删除覆盖会恢复内置版本。每个环境可打开 readiness 检测，按进程边界、浏览器运行时、
远端 Python worker 与能力预检分别展示可用、待验证、不可用和未启用状态；只有显式
重新检测时才执行 SSH 连接探测、Chromium 启动回读或远端模块导入。能力预检问题按结构化
状态行展示并分页，已知缺失二进制、Python 模块和 provider 二进制的技术原因转成当前界面语言；
不能把全部 capability ID 与原因拼成单段文本，也不能用无限滚动列表挤压控制面布局。

## 3. 外部 CLI 工具注册表

MCP 型工具继续走既有 `runtime/config/mcp-connectors.yaml`、`initialize + tools/list`
只读探测和服务器级批准。对于竞赛方 VM 中只有可执行文件、没有 MCP 服务的工具，增加
声明式 CLI registry：

```yaml
schema_version: netsec.runtime_v3_external_tools/1
tools:
  - capability_id: external.organizer.scan
    pack_id: external-competition
    title: Organizer scanner
    description: Scan one authorized target with the organizer CLI.
    invocation_mode: typed
    command: [/opt/organizer/scanner, --json]
    arguments:
      - name: target
        flag: --target
        type: string
        mode: value
        required: true
    domains: [recon, external]
    effect_class: read_only
    scope_type: network
    requires_scope: true
    target_argument: target
    risk: medium
    output_mode: json
    enabled: true
```

### 3.1 安全边界

- `capability_id` 必须以 `external.` 开头，不能覆盖内置或原生适配器能力；
- command 至少包含一个固定可执行文件/argv，不允许以 `-` 开头的首元素；参数值只按
  固定 flag 追加为 argv，永不拼接成 shell 命令；
- `invocation_mode=typed` 为默认的参数映射模式：每个参数声明 name、flag、类型与映射模式
  （value/repeat/switch/json/positional）；位置参数不声明 flag，按参数列表顺序追加；
  非位置 flag 与参数名唯一，引用目标参数必须是必填参数；
- `invocation_mode=argv` 只用于操作员显式确认的只读工具：只保留固定 command 前缀，
  模型可传入有界 `argv` 数组；不得同时声明 mapped arguments、Scope 目标或非
  `read_only` 效果，并进入既有 `raw_execution` 受信环境边界；
- 需要精确网络目标 Scope 校验的工具必须使用 typed 模式；argv 模式不解析目标值，
  不能用于绕过 Scope、审批或清理边界；
- ToolRuntime 继续校验 `input_schema`、项目 scope、effect class、审批与证据；外部工具
  不能声明 Kernel/Judge 逻辑或固定 workflow；
- 变更类外部工具不伪造自动 cleanup，仍受既有审批、补偿动作和 same-target readback
  约束；没有清理证明不能以成功终态结算；
- 外部 CLI 属于全局操作员配置，项目默认策略不会自动启用其 capability pack；项目需要
  显式在资源策略中加入该 pack，防止新工具无条件扩张项目能力。

### 3.2 Runtime 接入

`build_external_cli_packs` 将同一 `pack_id` 的已启用工具组装成普通
`CapabilityPackDefinition`，每个工具生成 `CapabilityDescriptor`：

- `provider_chain` 为 `container_process / native_process`，由所选环境决定具体 provider；
- typed 模式从参数声明生成输入 schema；argv 模式只暴露有界 `argv` 字符串数组；目标
  参数元数据仍交给现有 PolicyEngine；
- 输出统一为 `external_cli_result`，保留 stdout/stderr、exit code、JSON parse result；
- 通过既有 ToolRuntime observation → evidence/artifact 捕获链，不增加第二套证据系统；
- `capability.search`/渐进披露和 pack 激活机制自然覆盖外部工具；
- 工具注册表变化在下一次 Run/目录访问时读取，已启动 Run 继续使用已冻结的 Task/Agent
  策略，不需要修改或重启 Kernel。

### 3.3 工具目录与探测

`GET/PUT/DELETE /runtime-v3/operator/external-tools` 管理操作员文件。
`POST /runtime-v3/operator/external-tools:probe` 接收工具声明与环境 profile，只探测
可执行文件而非执行工具。
`GET /runtime-v3/operator/environment-profiles/{profile_id}/executables` 以只读 PATH 扫描
发现所选环境的可执行文件名，不执行发现的程序：

- 本地 VM：解析本机 PATH 可执行文件；Windows 按 PATHEXT 去扩展名；单工具探测仍使用
  `shutil.which`；
- 远端 SSH/容器：通过对应 process runner 扫描其 PATH；单次最多登记 5000 个唯一名字，
  返回 500 个结果并标记截断，避免无界输出；
- 查询词先在完整有界结果集内匹配再分页，不能只在已截断的前 500 条中筛选；
- 结果携带已声明该可执行文件的 `capability_id`，前端可一键生成受管只读 argv 草稿或
  编辑已有声明；草稿必须显式勾选只读确认后才能保存；
- 无流程执行器的平台沙箱/远端 MCP：返回明确不可探测原因。

工具目录投影中新增 `external_cli` 层，显示已注册的外部 CLI 能力，状态由所选执行环境
决定；不再混入“原生适配器”计数。MCP 与外部 CLI 并行存在，操作员按工具实际暴露方式
选择，不要求重写工具。

## 4. 误用与失败路径

- 操作员配置了不存在的 SSH known_hosts/identity 路径：配置可保存但运行/探测时 fail-closed；
- YAML schema 错误、非法 capability ID、重复 flag、无效 scope/target：保存失败或加载失败，
  不能部分生效；
- 远端工具在本机不存在但远端存在：不得因本机 `shutil.which` 判定为不可用；
- 远端已删工具：Run 中执行返回结构化 `external_cli_result` 错误，不伪造成成功；
- 项目未显式启用外部 capability pack：目录可见但 Run 解析拒绝，符合既有资源策略；
- 外部工具输出非 JSON：原始 stdout/stderr 仍保存，JSON 模式下以 `parse_error` 明示；
- 发现接口的本地/远端扫描失败或无 runner：返回空结果与 warning，不执行发现的二进制；
- argv 模式包含非字符串、NUL、超出 argv 数量/字符上限或声明为 side effect：在合同或
  调用边界 fail-closed。

## 5. 验收矩阵

- 合同：外部能力 ID 前缀、typed 参数/flag 唯一、positional 无 flag、argv 只读且无 Scope
  目标、类型/模式一致、scope/target 必填、无 workflow；
- 环境：overlay 合并/覆盖/删除回退、热读、SSH 白名单、无 inline secret、kind 约束；
- 执行：固定 argv 不做 shell 解释、value/repeat/switch/json/positional 映射、受管只读
  argv、真实本机进程、JSON 输出、超时/错误结构化；
- 发现：本地/远端 PATH 扫描、名称白名单过滤、已声明匹配、截断/空 runner warning、
  服务端全量查询后限制结果；
- 目录：外部 CLI 能力以 capability pack 出现，项目默认不自动授权、工具目录标记
  `external_cli`；
- 远端支持：带 `remote_shell` 的进程能力返回 `unverified` 而非本机缺失；
- 浏览器：桌面/窄屏、中英文、配置新增/编辑/探测/删除、无横向页面溢出、console error 0；
- 门禁：Ruff、受影响单测、架构/体量守卫、完整 release gate、Kali clean sync 与 health。
