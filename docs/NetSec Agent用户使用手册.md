# NetSec Agent 用户使用手册

版本：v0.1  
适用状态：当前仓库总体 Agent 设计已经成型；v0.78 已加入 append-only prompt/cache、MCP dynamic 工具面、持久 Kali operator shell、Command Primitive / L4 / L5 分层、通用 proof-loop 证据状态机、JNDI/本地 helper 轻量库存、输入 sink 枚举反馈、自定义 operator impact objective、L4 command objective、LLM evidence judge，以及非最新 checkpoint resume 自动 fork 新 run。盲命令执行可以直接推进 L5 before/after 影响验证，反馈型 L4 仍要求 session、远程输出或目标可读 proof readback。proof-loop 负责告诉模型证据卡在哪一段；成功层级的正式推进由主 planner 或 Result Analyst 返回 `evidence_judgements`，harness 只做最小证据/目标校验，不写死具体靶机或漏洞路径。  
适用范围：仅限用户自有、授权、隔离的本地实验室环境。

## 1. 这个工具是什么

NetSec Agent 是一个 Kali 本地运行的 LLM-first 自动化渗透测试 Agent。它的目标不是把一组命令固定串起来，而是让大模型作为主脑，根据当前目标、工具结果、失败反馈、风险模式和上下文摘要，动态选择下一步工具、调整参数、重试或停止，并生成可恢复、可审计的证据和报告。

当前主力模型是 DeepSeek 官方 API。Ollama / 本地模型接口已经按统一 provider 方向预留，但当前主线仍以 DeepSeek 为准。

系统只应该在自有授权实验室中使用。默认配置面向当前 VMware NAT lab：

- Kali 攻击机：`192.168.78.129`
- Windows 靶机：`192.168.78.130`
- VMnet8 / 宿主机：`192.168.78.1`

这些 IP 不是系统写死的特殊目标，只是当前实验室配置示例。真实运行时必须通过配置、manifest 或启动参数明确授权目标。

## 2. 当前成熟度说明

从设计上看，系统已经具备一个完整 Agent 应有的主要结构：

- LLM-first harness / loop
- MCP 语义的 Kali 工具服务层
- DeepSeek function calling 工具接口
- 工具 registry / executor / parser / policy
- 风险模式和人工 gate
- SessionStore 会话恢复
- EvidenceStore 证据落盘
- run-state / report / transcript / checkpoint
- skill export / search / load
- CLI、wizard、Textual TUI、Workbench 初版
- Metasploit console / RPC / session 状态接入
- append-only prompt/cache 诊断
- 持久 Kali bash/operator shell

但这不等于已经是无 bug 的成熟发行版。当前仍可能存在：

- 某些工具 parser 对真实 Kali 输出覆盖不全
- 某些 TUI / Workbench 交互细节需要实测修复
- 模型在某些 run 中选择不理想工具或重复撞门控
- Metasploit RPC、session、check 需要更多真实模块回归
- Skills 和动态工具注册还需要更多成功案例沉淀

因此推荐使用方式是：先跑 `doctor`、`tools inventory`、单元测试和 dry-run，再进入 `safe_recon` / `standard_verify` 实测。

## 3. 安装与迁移

### 3.1 同步项目到 Kali

把整个项目目录同步到 Kali，例如：

```bash
cd ~/Desktop/netsec
```

建议保留以下目录和文件：

- `agent/`
- `apps/`
- `configs/`
- `deploy/`
- `docs/`
- `knowledge/`
- `packages/`
- `services/`
- `skills/`
- `tests/`
- `requirements.txt`
- `pyproject.toml`
- `README.md`
- `THIRD_PARTY_NOTICES.md`

`artifacts/`、`runtime/` 和 `ref/` 默认不作为源码同步内容。若要恢复历史 run、证据、Skill 草稿或报告，应走运行态备份/恢复流程，而不是把旧实验状态写进仓库。

### 3.2 创建 Python 虚拟环境

项目当前要求 Python 3.13。Kali 上推荐使用项目本地 venv：

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -r requirements.txt
python -m pip install -e .
```

安装 `-e .` 后应能使用：

```bash
netsec-agent --help
python -m agent --help
```

如果 `netsec-agent` 不可用，通常是没有执行 `python -m pip install -e .`，或当前 shell 没有激活 `.venv`。

### 3.3 DeepSeek API Key

当前主力 provider 是 DeepSeek 官方 API：

```bash
export DEEPSEEK_API_KEY='你的 key'
```

配置文件默认读取 `DEEPSEEK_API_KEY`，不要把 key 写入仓库，也不要提交到 git。

### 3.4 终端中文显示

项目文件以 UTF-8 保存。Kali 终端应设置 UTF-8：

```bash
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
```

如果交互向导中文仍然乱码，可以使用 ASCII / 英文文案：

```bash
export NETSEC_AGENT_LANG=ascii
```

也可以强制中文：

```bash
export NETSEC_AGENT_LANG=zh
```

不设置时，`start` 向导会根据 stdout 编码自动选择中文或 ASCII fallback。

## 4. 基础自检

进入项目根目录并激活 venv 后：

```bash
./deploy/scripts/kali/check-tooling.sh
python -m pytest tests/unit -q
python -m agent list-tools --phase service_enumeration
python -m agent doctor
python -m agent tools inventory
python -m agent profiles modes
netsec-agent --help
```

这些命令不会扫描目标。

期望结果：

- 单元测试通过。
- `doctor` 能显示配置、模型、工具可用性。
- `tools inventory` 能显示 Kali 已安装工具和已注册 adapter。
- `profiles modes` 能显示五种风险模式。
- `netsec-agent --help` 能显示所有 CLI 入口。

`doctor` 中 `binary: internal` 的工具应显示为内置能力，例如：

- `skill_search`
- `skill_load`
- `tool_inventory_query`
- `tool_registration_propose`
- `tool_registration_enable`
- `local_shell_command`
- `local_file_read`
- `local_file_list`
- `local_file_write_artifact`
- `kali_bash_exec`
- `kali_bash_status`
- `kali_bash_kill`
- `target_shell_command`

这些不是外部 Kali 二进制，不应被当作缺失工具处理。

## 5. 配置文件

### 5.1 `configs/lab.example.yaml`

这是实验室和运行配置模板，主要包含：

- `lab.name`：实验室名称。
- `lab.manifest`：默认 target manifest 路径。
- `run.mode`：默认风险模式。
- `run.output_dir`：run 输出目录，默认 `artifacts/runs`。
- `run.max_llm_turns`：默认 LLM loop turn 预算。
- `run.context_token_budget`：上下文预算。DeepSeek v4 pro 默认可使用较大窗口，当前示例是 `131072`。
- `run.tool_schema_mode`：模型可见工具 schema 策略。默认 `mcp_dynamic`，即只暴露稳定的 MCP bootstrap 工具，再由模型按需 `tool_search/tool_detail/tool_call`。
- `run.mcp_client_mode`：主 Agent 连接 MCP 工具服务的方式，取值为 `in_process`、`stdio` 或 `remote_http`。默认 `in_process`。
- `run.mcp_remote_url`：当 `mcp_client_mode=remote_http` 时使用的 HTTP JSON-RPC MCP endpoint。
- `run.mcp_stdio_command`：当 `mcp_client_mode=stdio` 时自定义子进程 MCP server 命令；留空使用默认命令。
- `run.interactive_attack_surface_selection`：当高阶模式形成一个或多个高置信漏洞攻击面时，是否暂停并让操作者确认分支。这些候选可以是已验证 L3，也可以是由明确产品/版本/应用证据支撑的 validation-ready 候选，例如 ActiveMQ OpenWire 5.18.x / CVE-2023-46604 或 Log4Shell lab/JNDI 线索 / CVE-2021-44228。选择前会写入 `attack_surface_selection_branch` checkpoint，便于后续 resume 回来换另一条路径。
- `run.attack_surface_focus`：非交互预选攻击面字符串，可填服务、端口、CVE、候选 id 或标题片段，例如 `tcp:8080`、`log4j`、`CVE-2021-44228`。这是自动化/回放入口，不要求操作者在测试前已知漏洞；未匹配到候选时不会阻塞运行。
- `run.interactive_control_strategy_selection`：已有 Command Primitive 或反馈型 L4 后，是否询问 post-primitive direction，例如继续追求 session/远程命令输出，还是直接用已证明 primitive 推进 L5。选择前会写入 `control_strategy_selection_branch` checkpoint。
- `run.control_strategy`：非交互控制策略字符串，例如 `feedback_session_first`、`command_primitive_then_impact`、`parallel_minimal_proof`。
- `run.interactive_l4_command_selection`：操作者选择继续追求/使用反馈型 L4，且已经存在 session、远程输出或等价反馈型 L4 后，是否询问要通过该通道执行的目标侧命令。选择前会写入 `l4_command_selection_branch` checkpoint。
- `run.l4_command`：非交互 L4 命令字符串，例如 `whoami`、`hostname`、`ipconfig` 或其它授权实验室内命令。它用于返回目标侧输出，不等于 L5 影响目标。
- `run.interactive_impact_goal_selection`：已有反馈型 L4，或已有 Command Primitive 且 post-primitive direction 已选择/允许推进 L5 时，是否询问本次要造成哪类影响。选择前会写入 `impact_goal_selection_branch` checkpoint；如果你选择继续追求反馈型 L4，则不会提前询问 L5 影响目标。
- `run.impact_goal`：非交互影响目标字符串，例如 `stop_selected_service`、`write_marker_file`、`restart_or_reboot`、`crash_or_dos`，也可以是自由文本，例如 `custom: open calc.exe on target desktop` 或 `打开计算器`。自由文本会保存为 `custom_operator_objective` 并追加给 LLM。
- `run.tool_output_analysis_enabled`：是否启用 Tool Output Analyst。开启后，目标相关、高价值、存在正向/假设信号或 parser 判定不确定的工具输出会由独立 LLM 角色二次判读，再回灌 Observer。v0.78 起，Tool Output Analyst 也可以输出 `evidence_judgements`，但仍必须引用目标侧证据或 raw artifact；系统不会因为单纯本地输出或某个 parser 关键字就硬判 Command Primitive/L4/L5。
- `run.tool_output_analysis_mode`：默认 `target_facing`，分析目标相关扫描、HTTP 指纹、验证、PoC、proof-loop、持久 shell、session/workspace 和目标命令输出；不会把所有低价值噪音都送入额外 LLM。
- `run.tool_output_analysis_max_chars`：发送给 Tool Output Analyst 的 stdout/stderr 总预览上限。原始完整输出仍保存在 evidence/session 中。
- `run.auto_skill_search`：是否自动推荐 skills。
- `run.max_auto_skills`：自动加载 skill 摘要数量上限。
- `scope.allowed_hosts`：允许目标。
- `scope.denied_hosts`：明确禁止目标，例如网关、Kali 自身、DHCP 等。
- `scope.allow_subnet_targets`：是否允许 CIDR 范围目标。
- `scope.max_hosts_per_run`：单次 run 最大目标数。
- `llm.provider`：模型 provider，当前默认 `deepseek_official`。
- `llm.base_url` / `api_path` / `model` / `auth_env`：模型端点和 key 环境变量。
- `tools.metasploit.enabled`：配置层面是否启用 Metasploit。
- `reporting.*`：报告输出偏好。

如果 Windows 靶机 IP 变化，应更新 `scope.allowed_hosts` 和相关 manifest，而不是在代码里写死。

### 5.2 `configs/tools.example.yaml`

这是 Kali 工具注册表。每个工具能力都包含：

- `id`：模型可见的工具名，也是 function call 名称。
- `binary`：底层命令，或 `internal`。
- `category`：工具类别。
- `phases`：在哪些攻击链阶段可见。
- `risk_level`：`low` / `medium` / `high` / `critical`。
- `min_mode` 或 `direct_execution_from_mode`：最低可运行模式。
- `requires_human_gate` / `requires_policy_decision` / `requires_review`：是否需要人工 gate 或额外审核。
- `input_schema`：模型调用参数提示。
- `output_parser`：输出解析器标识。
- `policy.command_template`：通用模板工具的命令构造方式。
- `notes` / `retry_strategies`：给模型和使用者的说明。

不要把这个文件理解为固定工作流。它是能力清单，LLM 会根据当前上下文选择使用哪些工具。

## 6. 风险模式

系统当前有五种模式。

### 6.1 `safe_recon`

默认模式。只做低风险侦察、指纹和服务枚举。

特点：

- 高风险验证直接 `blocked_by_mode`。
- 人工确认不能越过模式下限。
- 不做 RCE、Crash、目标控制或高风险验证。
- 适合首次跑通环境、确认目标服务、生成初步报告。

### 6.2 `standard_verify`

标准验证模式。用于在授权目标上做非破坏性验证和较高噪声测试。

特点：

- 常规枚举和非破坏性验证可继续。
- 高风险验证工具需要人工 gate。
- 不是 RCE / Crash 模式。
- exploit、目标控制、Crash / DoS 仍需 `rce_confirm`、`crash_confirm` 或 `full_lab`。

如果你选择了 `standard_verify`，系统应推进到 L3 验证层，而不是只停在 L1/L2；但它仍不会自动做真正 RCE 或 Crash。

### 6.3 `rce_confirm`

RCE 确认模式。用于授权实验室中测试可能导致远程代码执行或目标会话的行为。

特点：

- 非 critical 的普通测试默认可继续。
- 真正 RCE / critical 动作需要人工 gate。
- 应在靶机快照已准备好、授权范围已确认时使用。

### 6.4 `crash_confirm`

Crash / DoS 确认模式。用于授权实验室中测试可能导致崩溃、服务不可用或影响验证的行为。

特点：

- 普通测试默认可继续。
- Crash / DoS / critical 动作需要人工 gate。
- 使用前应确认快照和恢复路径。

### 6.5 `full_lab`

自有实验室全权限模式。

特点：

- 在授权 scope 内不做额外风险 gate。
- 仍强制 scope、denylist 和目标选择。
- 不应对公网或第三方目标使用。

`full_lab` 不是“无边界模式”。它只表示在明确授权的实验室 scope 内跳过额外风险门控。

## 7. 入口形态

NetSec Agent 当前有四类主要入口。它们不是四套不同系统，而是同一个后端能力的不同操作方式：`run` 适合复现实验，`start` 适合按问题一步步启动，`tui` 适合查看历史任务，`workbench` 适合在一个终端应用里启动、观察、恢复和处理确认点。

选择入口时可以按下面理解：

| 入口 | 主要用途 | 是否能新建任务 | 是否能恢复任务 | 是否适合自动化脚本 | 当前成熟度 |
| --- | --- | --- | --- | --- | --- |
| `run` | 直接执行一次 Agent loop | 是 | 否 | 最适合 | 稳定度最高 |
| `start` | 交互式启动向导 | 是 | 是 | 不适合 | 可用，适合人工启动 |
| `tui` | 浏览历史 run | 否 | 以查看为主 | 不适合 | 初版查看器 |
| `workbench` | 终端工作台 | 是 | 是 | 不适合 | 初版应用，仍需 Kali 实测打磨 |

### 7.1 非交互入口：`run`

`run` 是最直接、最可复现的入口。你把模型、模式、目标、是否执行、是否实时显示这些信息一次性写在命令里，Agent 就开始运行。它适合做 Kali 实测、记录日志、复现 bug，也适合之后写成脚本。

最常用的 safe recon：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode safe_recon \
  --execute \
  --live \
  --rich \
  --max-steps 16
```

标准验证模式：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode standard_verify \
  --execute \
  --live \
  --rich \
  --interactive-gates \
  --max-steps 18
```

这个命令里每个参数的含义是：

| 参数 | 你需要填什么 | 作用 |
| --- | --- | --- |
| `--target` | 一个明确授权的 IP 或 host | 直接指定本次测试目标 |
| `--manifest` | manifest YAML 路径 | 从目标清单读取目标 |
| `--authorized-scope` | 授权 CIDR | 让 Agent 先发现候选目标，再选择一个目标 |
| `--selected-target` | 候选中的某个 IP | 在 discovery 后指定最终目标 |
| `--mode` | 五种风险模式之一 | 决定最高允许测试层级和 gate 规则 |
| `--execute` | 无参数开关 | 真正执行工具；不加时主要是 dry-run |
| `--interactive-target` | 无参数开关 | discovery 后在终端里让你选择候选目标 |
| `--interactive-gates` | 无参数开关 | 遇到当前模式允许确认的高风险动作时询问你 |
| `--interactive-attack-surface` | 无参数开关 | 高置信漏洞候选形成后暂停；即使只有一个候选也让你确认，再继续通道确认、L4/L5 分支 |
| `--attack-surface-focus` | 服务、端口、CVE、候选 id 或标题片段 | 非交互预选已出现的候选攻击面，例如 `tcp:8080` 或 `CVE-2021-44228` |
| `--interactive-control-strategy` | 无参数开关 | 已有 Command Primitive 或反馈型 L4 后暂停，让你选择 post-primitive direction |
| `--control-strategy` | 策略 id | 非交互预选控制策略，例如 `feedback_session_first` 或 `command_primitive_then_impact` |
| `--interactive-l4-command` | 无参数开关 | 选择反馈型 L4 且通道已建立后暂停，让你输入要在目标侧执行并返回结果的命令 |
| `--l4-command` | 命令字符串 | 非交互预选 L4 命令，例如 `whoami`、`hostname` 或 `ipconfig` |
| `--interactive-impact-goal` | 无参数开关 | 已有反馈型 L4，或已有 Command Primitive 且 post-primitive direction 已允许推进 L5 后暂停，让你选择本次 L5 影响目标 |
| `--impact-goal` | 影响目标 id 或自由文本 | 非交互预选影响目标，例如 `stop_selected_service`、`write_marker_file` 或 `custom: open calc.exe on target desktop` |
| `--live` | 无参数开关 | 实时打印 Agent loop 事件 |
| `--rich` | 无参数开关 | 使用 Rich 彩色输出 |
| `--max-steps` | 整数 | 限制模型最大 loop turn |
| `--provider` / `--model` | provider 和模型名 | 临时覆盖配置文件里的模型 |
| `--base-url` / `--api-path` / `--auth-env` | API 连接信息 | 临时覆盖模型 endpoint 和 key 环境变量名 |
| `--mcp-client` | `in_process`、`stdio` 或 `remote_http` | 临时选择主 Agent 使用哪种 MCP client 连接工具服务 |
| `--mcp-remote-url` | 例如 `http://127.0.0.1:8765` | `--mcp-client remote_http` 时指定远程 MCP HTTP endpoint |
| `--mcp-stdio-command` | 例如 `python -m agent mcp serve` | `--mcp-client stdio` 时覆盖默认 MCP 子进程命令 |
| `--msf-*` | Metasploit RPC 参数 | 临时覆盖 RPC host、port、user、pass、workspace |

运行时你会看到三类信息：模型所在阶段、模型选择的工具、工具执行后的反馈。运行结束后，终端会打印 run 目录和报告路径。后续你用 `runs status`、`runs replay`、`runs context` 查看细节。

如果你发现 `standard_verify` 到 L3 后停止，这是设计边界，不是失败。它会在报告里提示你 resume 到 `rce_confirm` 或 `full_lab`。

### 7.2 引导入口：`start`

`start` 是给人用的启动向导。它适合第一次使用，或者你不想记住长命令时使用：

```bash
python -m agent start
netsec-agent start
```

进入后，它会按顺序问你一组问题。通常你只需要一路看提示输入，回车会接受默认值。

第一步是选择任务入口：

| 选项 | 含义 |
| --- | --- |
| `Create a new run` | 新建一次 Agent 任务 |
| `Resume from an existing checkpoint` | 从已有 run 的 checkpoint 恢复 |

如果选择新建 run，后面会问模型配置。默认是配置文件里的 DeepSeek：

| 字段 | 典型填写 |
| --- | --- |
| Provider | `deepseek_official` 或保持默认 |
| Model | `deepseek-v4-pro` 或保持默认 |
| Base URL | `https://api.deepseek.com` |
| API path | `/chat/completions` |
| API key environment variable | `DEEPSEEK_API_KEY` |

然后它会让你选风险模式。这里要注意：模式不是“跑得多不多”的简单档位，而是决定最高能推进到哪一层。`standard_verify` 通常到 L3，L4 需要 `rce_confirm` 或 `full_lab`。

模型配置后，向导还会询问 MCP 工具服务连接方式：

| 选项 | 含义 | 什么时候选 |
| --- | --- | --- |
| `in_process` | 默认进程内 MCP client | 普通 Kali 单机测试、开发、最快运行 |
| `stdio` | 启动独立 MCP 子进程，通过 stdin/stdout JSON-RPC 调用 | 验证主 loop 是否真正按 MCP server 协议工作 |
| `remote_http` | 连接独立 HTTP JSON-RPC MCP 服务 | 先单独启动 Kali tool service，再让 Agent 作为客户端连接 |

这三个选项不会改变工具能力、风险策略或 parser，只改变主 Agent 怎么连接 MCP 工具服务。工具最终仍然走 `tools/call -> PolicyEngine -> Executor -> Parser -> EvidenceStore/SessionStore`。

接着选择目标模式：

| 选项 | 你需要输入什么 | 适用情况 |
| --- | --- | --- |
| Direct target IP/host | 例如 `192.168.78.130` | 已经知道测试哪个目标 |
| Read manifest | 本地自建且未提交的 manifest | 兼容旧式目标清单输入；V2 推荐通过 Web Scope/资产审批产生 handoff |
| Scan authorized scope and choose target | 例如 `192.168.78.0/24` | 先发现候选目标，再由你确认 |

之后向导会显示当前 allowed hosts、denied hosts 和 mode policy，让你确认 scope 与风险模式。这个确认只是确认“本次任务配置正确”，不会绕过 policy。

接下来它会问：

- 是否实际执行 approved tools。选 `no` 就是 dry-run。
- 是否在 gate 时交互询问。`safe_recon` 下高风险动作本来就不能确认；`standard_verify` 下高风险验证可以询问；`rce_confirm` / `crash_confirm` 下 critical 动作可以询问。
- 是否填写 Metasploit RPC 覆盖项。没有使用 RPC 时留空。
- LLM turn budget。留空则使用配置。
- 是否显示 live 事件。
- 是否使用 Rich 彩色输出。

`start` 不会在启动前询问“预选攻击面”“预选控制策略”或“预选 L5 影响目标”。这些都是运行时 operator decision：在 `rce_confirm`、`crash_confirm`、`full_lab` 等高阶模式下，向导会默认启用对应分支选择器；等 Agent 真实跑到一个或多个强 L3 攻击面时先暂停让你确认聚焦攻击面，随后由 LLM 在该攻击面上完成通道确认；只有已有 Command Primitive 或反馈型 L4 后，系统才暂停询问 post-primitive direction。L5 影响目标是更后面的选择：只有已有反馈型 L4，或你在 post-primitive direction 中选择/允许用 blind primitive 推进 L5 时，才会询问具体影响目标。命令行参数 `--attack-surface-focus`、`--control-strategy`、`--impact-goal` 仍保留给非交互自动化和回放，不是 `start` 的常规提问。

如果选择 resume，向导会列出最近 run，显示 phase、target、checkpoint 数量和是否可恢复。你选择 run 和 checkpoint 后，它会用同一套参数继续运行。若选择的是最新 checkpoint，系统会在原 run 中续跑；若显式选择旧 checkpoint，系统会自动 fork 一个新 run，并记录来源 run/checkpoint，避免覆盖原分支的 latest、transcript、report 和后续 checkpoint。

### 7.3 Textual run browser：`tui`

`tui` 是历史 run 浏览器，不是启动向导。它适合你已经跑过一些任务，现在想用终端界面查看状态：

```bash
python -m agent tui
python -m agent tui --run-id 20260626T120000Z
```

进入后，你主要关注这些信息：

| 区域 / 视图 | 可以看到什么 |
| --- | --- |
| Run 列表 | 历史 run id、是否有 state、是否有 report |
| Dashboard / Status | 当前 mode、phase、target、L1-L5、checkpoint 状态 |
| Context | 最近一次给模型的 decision context |
| Replay / Trace | 模型 turn、工具调用、反馈、gate 事件的压缩回放 |
| Report | `report.md` 的内容 |

常见操作方式是：先用方向键或快捷键选择 run，再切换不同视图查看。不同终端对 Textual 快捷键显示可能略有差异，底部 Footer 会展示当前可用快捷键。如果界面打开失败，先确认 `textual` 已安装在当前 venv 中。

### 7.4 Workbench：`workbench`

`workbench` 是更接近“Agent 应用”的入口：

```bash
python -m agent workbench
python -m agent workbench --run-id 20260626T120000Z
```

它的目标是让你在一个界面里完成新建任务、恢复任务、处理 gate、查看实时事件、加载 skill 和导出报告。当前它是初版，但已经按完整工作台方向设计。

Workbench 通常包含左侧 run / 表单区域和右侧详情 / 实时日志区域。你可以按下面的流程使用：

1. 打开 `python -m agent workbench`。
2. 在任务表单里选择 `new` 或 `resume`。
3. 填写 provider、model、base URL、API path、auth env。保持默认通常就是 DeepSeek。
4. 选择 mode，例如 `safe_recon` 或 `standard_verify`。
5. 选择 target mode。直接目标就填 target；范围发现就填 authorized scope。
6. 勾选是否 `execute`、是否 `interactive_gates`、是否 live / rich。
7. 如果使用 Metasploit RPC，填写 adapter、host、port、user、pass、workspace。
8. 启动 run 后，右侧 live log 会显示模型阶段、工具调用、policy 决策、tool feedback、gate 事件。
9. 如果出现目标候选选择，Workbench 会等待你选择具体 host。
10. 如果出现 human gate，Workbench 应显示工具、风险、目标和理由，你确认后同一次 run 应继续执行。
11. 运行结束后，可以在详情区查看 dashboard、replay、recap、context、metasploit 状态和 report。
12. 如果这次 run 有复用价值，可以导出 skill，后续让模型通过 `skill_search` / `skill_load` 使用。

Workbench 与 `run` 的底层是同一套 `RunOrchestrator`、MCP client、SessionStore 和 EvidenceStore。区别只是交互方式更集中。若 Workbench 行为和非交互 `run` 不一致，应优先认为 Workbench UI 层有 bug，而不是后端设计不同。

## 8. 目标模式

### 8.1 直接目标

```bash
python -m agent run --target 192.168.78.130 --mode safe_recon --execute --live --rich
```

适合已经知道要测试哪个目标。

### 8.2 Manifest 目标

```bash
python -m agent run --manifest configs/my-authorized-targets.local.yaml --mode safe_recon --execute --live --rich
```

适合把靶机和服务信息记录在结构化文件中。

### 8.3 授权范围发现

```bash
python -m agent run \
  --authorized-scope 192.168.78.0/24 \
  --interactive-target \
  --mode safe_recon \
  --execute \
  --live \
  --rich
```

系统会先做受限发现，列出候选目标和评分，用户确认目标后才进入深入测试。

即使是 `full_lab`，也不应跳过目标选择。

## 9. 一次推荐的首轮流程

### 9.1 环境自检

```bash
python -m pytest tests/unit -q
python -m agent doctor
python -m agent tools inventory
python -m agent profiles modes
```

### 9.2 safe recon

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode safe_recon \
  --execute \
  --live \
  --rich \
  --max-steps 16
```

期望：

- 识别开放端口和服务。
- 生成 L1 discovery。
- 可能生成 L2 hypothesis。
- 高风险验证应被阻断或被模型主动避开。
- 不应执行 RCE / Crash。

### 9.3 standard verify

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode standard_verify \
  --execute \
  --live \
  --rich \
  --interactive-gates \
  --max-steps 18
```

期望：

- 模型基于真实服务结果继续枚举和验证。
- 高风险但非 RCE/Crash 的验证工具触发 gate。
- 用户确认后对应工具应继续执行，而不是直接跳过或中断。
- RCE / Crash / critical exploit 仍不会在本模式下执行。

### 9.4 RCE 或 Crash 模式

只在授权实验室、快照确认后使用：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode rce_confirm \
  --execute \
  --live \
  --rich \
  --interactive-gates \
  --max-steps 24
```

如果目标行为可能造成 Crash / DoS，应使用 `crash_confirm` 并先确认快照恢复。

### 9.5 full lab

仅限隔离实验室：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode full_lab \
  --execute \
  --live \
  --rich \
  --max-steps 24
```

它仍受 `scope.allowed_hosts` 和 `scope.denied_hosts` 限制。

如果同一靶机同时存在 ActiveMQ、Log4j2、IIS、WinRM 等多个可验证对象，你通常并不知道测试前会出现哪些 CVE。高阶模式默认启用运行时攻击面选择：Agent 先正常完成 L1/L2 指纹与假设，在出现高置信漏洞候选时暂停并列出攻击面，让你选择接下来聚焦哪一个。这里的候选不是“通道已经打通”，而是“有足够证据值得进入通道确认”。即使只有一个候选，也会让你确认，以便你清楚当前系统认为哪个服务值得继续：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode full_lab \
  --execute \
  --live \
  --rich \
  --max-steps 48
```

`--interactive-attack-surface`、`--interactive-control-strategy`、`--interactive-l4-command`、`--interactive-impact-goal` 仍可显式传入以兼容旧脚本；默认配置已经开启这些运行时分支。start 向导不会要求你提前预设未来攻击面、控制策略、L4 命令或影响目标。

选择发生时会先写入一个不会被覆盖的分支 checkpoint，event 为 `attack_surface_selection_branch`；你输入的选择会作为 `operator_attack_surface_selected` 事件追加进 LLM transcript，让模型明确知道后续要聚焦哪个服务/CVE/路径。之后模型仍要自己完成通道确认：查工具/源码/模块、写 helper、启动 listener、触发候选路径、观察日志/readback/callback/最小影响证据，直到证明 Command Primitive 或反馈型 L4，或说明该攻击面被真实外部事实阻塞。之后如果想测试另一个漏洞，可以列出 checkpoint 并 resume 回这个分支点重新选择：

这个菜单不是“扫到的所有服务列表”。它只展示高置信漏洞候选：正向 CVE/漏洞检查、`validated` / `confirmed` / `vulnerable`、proof-pending exploit delivery、有效凭据或控制邻近证据，以及由明确产品/版本/应用 marker 支撑的 validation-ready 候选。普通开放端口、banner、IIS/SMB/RDP/WinRM 服务发现、`surface_seen`、`path_active`、`attempted`、本地工具路径和本地依赖缺失不会出现在这里；像 445/1883/5672 这类只有普通协议标签且没有漏洞证据的服务，不应为了“凑 L3”继续烧预算。如果还没完成可靠发现，系统会先让模型补 full TCP 或 rustscan/masscan + nmap service_version，并对每个 HTTP/HTTPS/非标准 Web 端口做 `httpx_probe` / `whatweb_fingerprint` / `curl_http_probe`。批量 HTTP 探测如果请求了某个端口但没有输出，系统会给出单目标 fallback，例如对 `:8080` 补 `curl_http_probe`。

后续还有三个 operator decision 点，但它们不会在 L3 后立刻出现。已有 Command Primitive 或反馈型 L4 后，系统可写入 `control_strategy_selection_branch`，让你选择 post-primitive direction：只走反馈型 L4、直接用已证明 primitive 推进 L5，或先完成 L4 再推进 L5。如果你选择 `feedback_session_first`，系统会继续把预算导向 session/远程输出/目标可读 proof；一旦已经取得反馈型 L4，系统再写入 `l4_command_selection_branch`，让你输入要通过该通道执行的命令，并把 `operator_l4_command_selected` 追加给 LLM，要求它返回目标侧 stdout/stderr/session output。如果你选择 `command_primitive_then_impact`，系统跳过 L4 命令输入，直接写入 `impact_goal_selection_branch` 让你选择关停服务、写 marker、重启、崩溃/DoS、弹计算器或其它自由文本影响目标。如果你选择 `parallel_minimal_proof`，系统按 L4 then L5 处理：已有 L4 时先出现 L4 命令输入，完成后才出现 L5 影响目标；若 L4-first 尝试不可用，需要 Flow Judge/模型明确推进到 impact_validation 后才询问 L5。选择结果分别以 `operator_control_strategy_selected`、`operator_l4_command_selected`、`operator_impact_goal_selected` 追加给 LLM，不是 hidden state。

`impact_goal` 不限于固定枚举。你可以输入 `custom: open calc.exe on target desktop`、`打开计算器`、`停止指定实验服务` 或其它授权实验室内的目标。系统会把它保存为 `custom_operator_objective`，并明确告诉 LLM：如果这是视觉证明，应尽量收集机器证据，例如 LDAP/HTTP/class fetch 日志、目标源地址 callback、before/after 扫描、进程/服务状态或目标可读 marker；只有纯视觉结果时，需要记录 operator visual confirmation，不能伪装成机器观测到的 L5。

Workbench 也使用同一套机制：Launch/Target 表单里可以预填 `Attack Surface Focus`、`Post-Primitive Direction`、`L4 Command`、`Impact Goal` 做非交互回放，也可以勾选对应 `Interactive ...`，运行时在候选出现后填写对应 `Choice` 并点击 `Confirm Operator Choice`。Workbench 只是收集选择，真正的 checkpoint、event delta、context/report 仍由 `RunOrchestrator` 写入。

```bash
python -m agent runs checkpoints <run_id>
python -m agent runs resume <run_id> \
  --checkpoint checkpoint-00xx \
  --mode full_lab \
  --execute \
  --live \
  --rich \
  --interactive-attack-surface \
  --interactive-control-strategy \
  --interactive-l4-command \
  --interactive-impact-goal \
  --max-steps 48
```

如果 `checkpoint-00xx` 不是该 run 的最新 checkpoint，这条 resume 会生成新的 run 目录；原 run 保持不变，新 run 的 session index 会记录 `source_run_id`、`source_checkpoint_id` 和 `resume_fork` 事件，方便你从同一个分支点分别测试 Log4j、ActiveMQ 或不同 L4/L5 方向。

非交互脚本可在候选出现后自动匹配并预选，例如优先测试新部署的 Log4j2 靶标；这适合回放和自动化，不是要求你在首次测试前已知漏洞：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode full_lab \
  --execute \
  --live \
  --rich \
  --attack-surface-focus CVE-2021-44228 \
  --control-strategy command_primitive_then_impact \
  --impact-goal "custom: open calc.exe on target desktop" \
  --max-steps 48
```

聚焦不是写死漏洞流程。LLM 仍需自己根据扫描、版本、header/log 行为、工具源码和 proof-loop 反馈决定怎么验证；系统会把疑似偏离所选服务/CVE 的控制类工具调用整理成 candidate defer，再交给 Flow Judge 结合 focus、工具参数和近期证据判断是否真的 off-focus、重复无进展或跳过必要分支。只有 Flow Judge 确认为应延期时，才会产生结构化 `attack_surface_focus_deferred` / `flow_judge_deferred` 反馈，避免预算在多个攻击面之间分散，同时不误伤同一攻击面的替代验证/利用路径。`tool_search`、`tool_detail`、`resource_read`、Metasploit options/source 查询、session/workspace 状态查询、`kali_bash_status` 等上下文/状态动作不会被聚焦机制误拦。

## 10. Run 管理

所有 run 默认写入：

```text
artifacts/runs/<run_id>/
```

常用命令：

```bash
python -m agent runs list
python -m agent runs status <run_id>
python -m agent runs overview <run_id>
python -m agent runs show <run_id>
python -m agent runs context <run_id>
python -m agent runs recap <run_id>
python -m agent runs session <run_id>
python -m agent runs checkpoints <run_id>
python -m agent runs transcript <run_id> --limit 30
python -m agent runs replay <run_id>
python -m agent runs trace <run_id>
python -m agent runs watch <run_id>
python -m agent runs verify <run_id>
python -m agent runs metasploit <run_id>
python -m agent runs bundle <run_id>
```

查看模型用量和缓存情况：

```bash
python -m agent runs replay <run_id> | grep -A20 'LLM Usage'
python -m agent runs transcript <run_id> --limit 500 | grep -E 'prompt_profile_v2_append_only|tool_schema_strategy|prompt_cache'
```

`LLM Usage` 以 DeepSeek 返回的真实 usage 为准。`prompt_profile_v2_append_only` 是 Agent 自己写入的成本诊断：正常长 run 中，`stable_prefix_total` 和 `tool_schema` 的 hash 应基本稳定，`tool_schema_strategy` 默认应为 `mcp_dynamic`。动态状态不应每轮重写到前缀，而应以 `agent_turn_delta_v1` / `append_only_runtime_delta_v1` 的形式追加在消息尾部。如果 `prompt_cache_miss_tokens` 仍明显高于 hit，请把这些输出和报告一起反馈，用来判断是稳定前缀仍在变化、provider 没有缓存 tools schema、动态 delta 过大，还是消息在发送前被重组。

v0.56/v0.57 起还要看 `cache_diagnostics.cost_risk_flags`：`append_only_history_large` 表示 cache hit 可能很高但总 token 仍因后缀过长而昂贵；`latest_delta_large` 通常表示某轮工具反馈、parsed finding 或 observation 把长文本带进了 prompt；`compaction_threshold_exceeded` 或 `append_only_history_exceeds_compaction_token_threshold` 表示应检查是否发生了 `transcript_compaction`。v0.57 后，`resource_read(netsec://current-context)`、`tool_detail` 和大 `metasploit_module_info` 结果应只在模型反馈中出现 compact 摘要、字符数、关键字段和 artifact 路径，不应把完整 current-context/schema/raw text 塞回 transcript。

v0.58 起，`local_file_write_artifact` 的写入路径始终归一化到当前 run 的 `artifacts/runs/<run_id>/artifacts/` 沙箱。即使模型传入 `artifacts/foo.py` 或项目父级 `artifacts/foo.py` 的绝对路径，也不会再写到全局 `artifacts/` 目录；反馈中的 `artifact_relative_path` / `script_ref` 才是后续 `python_probe_runner` 或 HTTP server 应使用的路径。同一轮还加入通用 `proof_loop_observation`，用于把 proof 实验阶段和失败原因反馈给模型。

v0.60 起，`tool_inventory_query` 会在轻量库存里暴露本地可用的 Java/Maven/JNDI helper 能力，例如 `java`、`javac`、`mvn`、常见路径下的 `marshalsec`、`Rogue-JNDI`、`JNDIExploit` jar。它们不是新的漏洞专用 adapter，也不会绕过 policy；模型仍需通过 `kali_bash_exec` / `local_shell_command` / `python_probe_runner` 等已注册执行面去启动 LDAP/RMI reference server、HTTP/class server、trigger 和 observer。这样可以减少模型“明明本地有 marshalsec 却不知道”的无效搜索，同时保持通用 proof-loop 设计。

一次成本健康的长 run 应满足这些现象：

- 报告里的 `prompt_cache_hit_tokens` 会在多轮后逐渐占主要部分。
- `prompt_cache_miss_tokens` 不应每轮都接近整段 prompt 大小。
- `prompt_profile_v2_append_only.hashes.stable_prefix_total`、`hashes.tool_schema` 在同一个 run 内应基本不变。
- `latest_runtime_delta` 可以变化，`append_only_history` 会随 run 增长，但 provider 应逐步把旧前缀算作 cache hit。
- 如果某次运行总 token 仍非常高，优先导出报告和 transcript 中的 `prompt_profile_v2_append_only`、`transcript_compaction` 和最近几条 `tool_feedback`，而不是先降低 `context_token_budget`。预算太小会削弱模型全局判断能力；更优先的修复方向是减少无效回合、确认 `resource_read/tool_detail/tool_feedback` 已被 prompt-safe slimming、按阶段或 suffix-token compaction、把原文 evidence 留在 artifact。

v0.50 以后还应关注“效率健康”：当报告或 live log 已经显示 L3 attack-surface evidence 时，Agent 应更早把注意力切到 L4/L5 主路径，而不是继续大量旁路枚举。可以用下面的命令检查：

```bash
python -m agent runs context <run_id> | grep -E 'primary_control_path|budget_guard|control_budget_guard'
python -m agent runs trace <run_id> | grep -E 'primary_control_path|control_budget_guard_deferred|impact_budget_guard_deferred'
```

如果 `primary_control_path.active=true`，说明系统已经识别到“验证已正向但控制未完成”的主路径。若剩余预算紧张，`budget_guard.active=true` 或 trace 中出现 `control_budget_guard_deferred`，表示系统把低优先级动作延期，要求模型优先做 exploit/session/workspace、payload/listener retry、远程命令输出、目标可读 proof file、credential candidate 或 `kali_bash_exec` PoC 迭代。这不是失败，而是预算保护。

如果 `attack_surface_queue` 出现一个或多个高价值 L3 / validation-ready 候选，例如 `tcp:61616` ActiveMQ OpenWire 5.18.x / CVE-2023-46604 或 `tcp:8080` Log4j2 / CVE-2021-44228，并且本轮开启了 `--interactive-attack-surface`，live log 应出现 `attack_surface_selection_branch`、`attack_surface_selection_required` 和 `attack_surface_focus_selected`。报告中的 `Attack Surface Focus` 区块会记录本轮聚焦对象；trace 中的 `attack_surface_focus_deferred` / `flow_judge_tool_deferred` 表示 Flow Judge 认为该控制类动作确实偏离聚焦对象、重复无进展或跳过必要分支，系统已把它反馈回模型重新规划。非交互 run 可用 `--attack-surface-focus CVE-2021-44228` 在候选出现时自动匹配。注意 Log4j 是 Java 应用内的 logging/input-sink 漏洞，不是 8080 端口本身；菜单中出现 `CVE-2021-44228` 可以来自明确的 Log4j/JNDI/lab marker、scanner/nuclei 阳性或 JNDI/OOB canary 证据。选择菜单项后，LLM 才在该攻击面上继续做 input-sink、listener、payload fetch、command primitive、L4/L5 的通道确认。

如果同时开启了 `--interactive-control-strategy`、`--interactive-l4-command` 和 `--interactive-impact-goal`，应关注三条事件链：`control_strategy_selection_branch -> control_strategy_selection_required -> control_strategy_selected`、选择反馈型 L4 且 L4 已建立后的 `l4_command_selection_branch -> l4_command_selection_required -> l4_command_selected`，以及在方向允许 L5 后才出现的 `impact_goal_selection_branch -> impact_goal_selection_required -> impact_goal_selected`。它们分别对应“先追 L4 session/反馈还是先拿 Command Primitive/L5”、“通过已建立 L4 执行什么命令并返回目标侧结果”和“已有执行能力后造成什么影响”。下一轮 transcript 应分别包含 `operator_control_strategy_selected`、`operator_l4_command_selected` 或 `operator_impact_goal_selected`；如果你选择了 `feedback_session_first` 且尚未取得反馈型 L4，则不应出现 L4 command 或 impact goal 分支。

L4 的优先证据顺序是：真实 session 或 Kali 发起的远程命令输出，其次是从 Kali 可读取的目标侧 proof file。blind RCE 场景下的 OOB callback/listener 不再点亮 L4，而是点亮 `Command Primitive`：它证明目标执行过命令，但没有反馈型控制通道。v0.54 之后，Metasploit `cmd/windows/generic` / `cmd/unix/generic` 这类 payload 如果显示 “no session was created”，不会被直接当成失败，也不会点亮 L4；系统会记录为 `metasploit_command_proof_pending`，要求下一步继续验证 proof file、远程命令输出或 callback。只有 `curl_http_probe` / `kali_bash_exec` 从选中目标地址读回了 `whoami`、`hostname`、marker 等目标侧 proof，或其它工具给出远程命令输出 / session，才会点亮 L4。单纯在 Kali 本地打印 `PWNED` 不算 L4。如果已有 Command Primitive，`full_lab` 可以不等待 session，直接尝试可恢复的 L5 影响动作并用 Kali 侧 before/after 复测证明。
如果 L3 后仍停住，优先检查 trace / transcript 里是否出现 `proof_loop_observation` 或 `primary_proof_loop_required`：

```bash
python -m agent runs trace <run_id> | grep -E 'proof_loop|primary_proof_loop|python_probe_runner|kali_bash'
python -m agent runs transcript <run_id> --limit 300 | grep -E 'proof_loop_observation|failure_reasons|required_next_steps'
```

常见字段含义：

- `listener_ready=true`：监听器已启动，下一步应触发目标或读日志。
- `trigger_sent=true` 但 `no_payload_fetch_or_callback`：触发或 payload URL 构造可能错，模型应检查脚本、协议包、模块源码或可靠 PoC，而不是立刻转向无关枚举。
- `input_sink_not_found`：触发请求没有到达 lookup/listener。对 Log4j/JNDI 或其它 logged-input bug，模型应保持 listener 存活，枚举真实被记录/插值的输入点，例如 path、query、`User-Agent`、`X-Forwarded-For`、应用自定义 header、form/body/json 字段和日志中出现的字段，而不是只因为 `?q=` 没触发就放弃。
- `jndi_lookup_seen=true` 但 `jndi_lookup_without_payload_fetch`：LDAP/RMI/JNDI listener 已被命中，但类文件或后续 payload 没被拉取。模型应检查 codebase URL、class server、class name/path、Java 版本/trust 设置和 helper 输出。
- `payload_fetch_seen=true` 但 `payload_fetch_without_command_callback`：目标取到了 payload，问题更可能在命令、quoting、环境、权限或 proof 方式，模型应简化命令 marker 或换 proof 方法。
- `listener_port_busy`：端口冲突，应 `kali_bash_status/kill` 或换端口。
- `local_artifact_path_error` / `helper_script_error`：本地 helper 路径或代码错，应修 artifact 再跑，不能判目标不可利用。
- `proof_callback_seen=true`：已获得 Command Primitive；如果没有远程输出/session，L4 仍可能是 false，但 `full_lab` 下应考虑可恢复的 L5 before/after 影响验证。
- `impact_observed=true`：已有 L5 候选证据，应查看报告是否包含 before/after 状态和 `impact_without_session` 说明。

这部分是通用 Agent 设计，不依赖 ActiveMQ。隐藏的 `activemq_openwire_command_probe` 只保留给人工基线排障；正常 Agent run 应由模型自己根据 evidence 写 helper、跑 `python_probe_runner` / `kali_bash_exec`、观察 proof-loop 反馈并修正。

发现覆盖和工具失败也有专门的修复闭环。`rustscan_fast_ports` / `masscan_fast_ports` 可以加速发现开放端口，但它们只是 fast finder；如果后续只对已发现端口做一次定向 `nmap_service_scan`，系统不会把它当成完整服务发现，也不会据此提前进入攻击面选择。高阶模式下，分支选择前应看到 full TCP 或等价全端口服务发现，并且每个 HTTP/HTTPS/非标准 Web host:port 都要有 `curl_http_probe`、`whatweb_fingerprint`、`httpx_probe` 或等价深度 `nmap --version-all`/raw banner 的明确指纹。若缺少这些发现层证据，trace/transcript 会出现 `service_discovery_coverage_required` 或 `attack_surface_selection_deferred_for_discovery`，下一步应补发现覆盖；但 `hypothesis_synthesis` / `hypothesis_validation` 本身不是选择前硬门控，不应让普通服务无限 pending。

v0.65 后，报告和 context 会出现 `Attack Work Orders` / `attack_chain.work_orders`。其中 `broad_port_discovery` 表示选中目标还需要 full TCP/service discovery 或等价广扫证据；`service_fingerprint` 表示某个开放端口还需要 `nmap_service_scan` / `nmap_scan` 做 service/version follow-up；`http_fingerprint` 表示某个 HTTP-like host:port 还需要 `curl_http_probe` / `whatweb_fingerprint` / `httpx_probe`。这三类是硬约束：如果模型在 work order 未完成时请求没有明确风险假设支撑的 exploit、凭据测试、影响动作或报告，执行层会返回 `mandatory_work_order_required`，并给出建议参数。发现/指纹工具本身不会因为其它端口仍 pending 被全局拦死，因此模型仍可对已经发现的 Java/JBoss/Jetty/Spring 等 HTTP 服务追加 `curl_http_probe` 取 body、headers 或 input-sink 线索；如果已有明确 CVE/高风险服务假设，匹配该假设的 Metasploit search/info/check、searchsploit、nuclei safe/fingerprint 等 L3 验证也可以继续执行。看到这个反馈时，正确行为是让模型按 pending work order 补 broad discovery 或具体端口，或沿已有风险假设做 L3 验证，而不是手动选择攻击面或继续加预算。

`service_lifecycle_ledger` 用来解释每个服务当前卡在哪个阶段：`open`、`service_fingerprinted`、`http_fingerprinted`、`hypothesis_generated`、`validation_attempted`、`l3_validated`。如果你发现某个服务没有出现在攻击面选择菜单里，先检查它是否有高置信漏洞证据，而不是只看端口是否开放。普通开放端口不会进入菜单；验证为 vulnerable/confirmed/validated、proof-pending，或由明确产品/版本/应用 marker 支撑的 validation-ready 攻击面才会让你选择。

`attack_chain.agent_role_workflow` 会把单个 LLM 的内部职责拆成 Recon Cartographer、Vulnerability Analyst、Exploit Engineer、Proof Engineer、Evidence Judge、Operator Liaison。它不是多开 agent，也不是写死漏洞打法，而是提醒模型当前到底应补发现、补假设、修 proof-loop、判证据来源，还是在 L3 focus / post-primitive direction / L5 impact objective 这些稳定分支点询问你。

如果模型写错动态 `tool_call` JSON，反馈会出现 `tool_call_argument_repair_needed`，里面会包含 JSON parser 的字符位置、附近片段和常见原因，例如 shell command 里未转义双引号、JSON 字符串里直接塞多行代码、截断 JSON、或把真实工具参数包在错误外层对象中。修复方式通常是：用 `local_file_write_artifact` 写脚本或 payload 文件，再把 artifact 路径交给 `python_probe_runner` / `kali_bash_exec`；如果必须内联命令，则正确 JSON escape 双引号和反斜杠。

如果 `kali_bash_exec`、`local_shell_command`、`python_probe_runner` 等执行失败，反馈会出现 `tool_exec_failure_feedback`。重点看 `failure_class`、`returncode`、`cwd`、`command_preview`、`stdout_preview`、`stderr_preview` 和 `artifact_paths`。常见分类包括 `dependency_missing`、`file_not_found`、`script_traceback`、`shell_syntax_error`、`timeout_interactive`、`path_mismatch`。这些都属于本地/模型可修复错误，不算 L3，不应消耗攻击路径 retry，也不应把当前攻击面标记 exhausted。模型应先按 guidance 修依赖、修 quoting、修脚本、确认 run-scoped artifact 路径或把前台监听改成 background job，再在同一 focus/proof-loop 里重试。

恢复任务：

```bash
python -m agent runs resume <run_id> \
  --execute \
  --live \
  --rich \
  --interactive-gates
```

指定 checkpoint：

```bash
python -m agent runs resume <run_id> \
  --checkpoint checkpoint-0004 \
  --mode standard_verify \
  --execute \
  --live \
  --rich \
  --interactive-gates
```

## 11. 输出目录结构

典型 run 目录：

```text
artifacts/runs/<run_id>/
  run-state.json
  report.md
  findings-report.md
  findings-report-input.json
  findings-report-prompt.md
  timeline.jsonl
  evidence/
    <tool>.stdout.txt
    <tool>.stderr.txt
  session/
    session.json
    transcript.jsonl
    recap.json
    context.json
    metasploit.json
    checkpoints/
      checkpoint-0001.json
      checkpoint-0002.json
      latest.json
    snapshots/
      config.json
      intent.json
      scope.json
      tools.json
      prompt.json
      metadata.json
      manifest.json
```

关键文件：

- `run-state.json`：结构化运行状态。
- `report.md`：面向 Agent 运行过程的人类可读总结，重点解释阶段、工具、gate、work order、L1-L5 达成情况、失败原因和 resume 建议。
- `findings-report.md`：面向被测目标的安全发现报告，按常见渗透测试报告风格展示漏洞、CVE、风险评级、PoC/证据、影响和修复建议。运行结束时系统先写 deterministic fallback，再把 `findings-report-input.json` 和模板交给 LLM 生成最终版；若 LLM 失败则保留 fallback。
- `findings-report-input.json`：供 LLM 撰写目标发现报告的结构化材料，只包含证据、服务、发现、operator 决策和 artifact 索引。
- `findings-report-prompt.md`：目标发现报告的写作规则和模板。
- `timeline.jsonl`：证据和策略事件时间线。
- `evidence/`：工具原始 stdout / stderr。
- `session/transcript.jsonl`：LLM turn、tool call、feedback、gate、resume 事件。
- `session/context.json`：最近一次模型决策上下文。
- `session/checkpoints/`：可恢复检查点。
- `session/metasploit.json`：Metasploit RPC / session / check 状态。

## 12. MCP 工具服务

主 Agent loop 当前通过 MCP client 调用工具。MCP 在这里不是额外旁路，而是工具服务边界：

```text
LLM function call
  -> MCP Tool Client(in_process / stdio / remote_http)
  -> MCP tools/call
  -> ToolRegistry / Policy / Executor / Parser
  -> EvidenceStore / SessionStore
```

三种 MCP client 的区别如下：

| 模式 | 含义 | 推荐用途 |
| --- | --- | --- |
| `in_process` | 默认模式，Agent 在同一 Python 进程内调用 MCP service | 普通本机使用、最快、最稳定 |
| `stdio` | Agent 启动一个 MCP server 子进程，通过 stdin/stdout JSON-RPC 通信 | 验证真实 MCP server 协议边界 |
| `remote_http` | Agent 连接一个独立 HTTP JSON-RPC MCP service | 把 Kali 工具面作为独立服务复用 |

默认无需手动选择：

```bash
python -m agent run --target 192.168.78.130 --mode safe_recon --execute --live --rich
```

使用 stdio MCP 子进程：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode safe_recon \
  --execute \
  --live \
  --rich \
  --mcp-client stdio
```

使用独立 HTTP MCP 服务时，先启动服务：

```bash
python -m agent mcp serve --transport http --host 127.0.0.1 --port 8765
```

再让 Agent 连接：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --mode safe_recon \
  --execute \
  --live \
  --rich \
  --mcp-client remote_http \
  --mcp-remote-url http://127.0.0.1:8765
```

`start` 向导会询问同样的 MCP client 选项；`runs resume` 也可以用 `--mcp-client` 覆盖。Workbench 的目标设计是使用同一套配置项和同一个 `RunOrchestrator` 后端，若实测发现 Workbench 没有正确传递 MCP client 参数，应按 UI 层 bug 处理。

用户也可以查看 MCP 暴露的工具、资源和 prompts：

```bash
python -m agent mcp tools
python -m agent mcp tools --phase web_enumeration
python -m agent mcp resources
python -m agent mcp resource netsec://tool-inventory
python -m agent mcp resource netsec://tool-registration-templates
python -m agent mcp resource netsec://current-session
python -m agent mcp resource netsec://current-context
python -m agent mcp prompts
python -m agent mcp prompt netsec-tool-service-brief
```

启动 stdio MCP server：

```bash
python -m agent mcp serve --transport stdio
```

注意：切换 MCP client 不会改变工具权限。无论是哪种连接方式，工具调用都必须经过 scope、mode、human gate、policy、executor、parser、evidence 和 session 审计。

## 13. Skills

Skills 用于把一次成功 run 的经验压缩成可复用记忆，而不是硬编码成固定工作流。

导出：

```bash
python -m agent skills export <run_id> --name activemq-safe-recon
```

列出：

```bash
python -m agent skills list
python -m agent tools skills
```

搜索：

```bash
python -m agent skills search --query activemq --run-id <run_id>
```

加载：

```bash
python -m agent skills load activemq-safe-recon --run-id <run_id>
```

模型在运行中也能看到 `skill_search` 和 `skill_load` 工具。它可以根据当前证据显式搜索和加载 skill。加载后的 skill 是上下文记忆，不应无条件重放历史目标或高风险动作。

## 14. 工具库存与动态注册

查看 Kali 工具库存：

```bash
python -m agent tools inventory
```

模型可见的工具：

```bash
python -m agent list-tools
python -m agent list-tools --phase validation
```

模型可通过以下内部工具查询或启用已审核模板：

- `tool_inventory_query`
- `tool_registration_propose`
- `tool_registration_enable`

设计原则：

- 模型可以发现 Kali 上装了什么。
- 已审核模板可由模型启用并在下一轮出现在工具列表中。
- 未审核工具只能提出 proposal，不能直接变成新的注册 adapter。
- 如果只是需要临时组合 Kali 侧命令、安装 Python/Ruby 依赖、写 helper script、跑 pipeline，或从 Kali 发起一个目标相关的一次性检查，模型可以在当前 mode/policy 允许时使用 `local_shell_command`。它仍是 MCP function call，不是绕过 Agent 的裸 shell；命令会经过 scope、mode、gate、timeout、脱敏和 evidence/session 审计。

## 15. 当前注册工具概览

工具使用频率由靶机服务面和模型推理决定，不是由代码固定排序决定。当前 ActiveMQ 5.18.2 类靶场最短路径通常会大量使用 `nmap` 做发现/复测、`searchsploit` / Metasploit 做知识和模块验证、`kali_bash_exec` / `target_shell_command` 做自定义 PoC、listener 和 before/after 观察；如果后续靶机部署 Jenkins、Tomcat、SQL、WordPress、SMB/WinRM/RDP、弱口令或文件泄露等服务，`ffuf/gobuster/feroxbuster`、`nikto/nuclei/sqlmap/wpscan`、`netexec/evil-winrm/xfreerdp`、`hydra/john/hashcat`、自定义脚本和 skills 会自然进入决策。判断工具面是否生效，应看模型是否能按证据 `tool_search/tool_detail/tool_call` 加载所需能力，而不是看某一次 run 是否平均使用所有工具。

发现与端口：

- `nmap_host_discovery`
- `nmap_service_scan`
- `nmap_scan`
- `nmap_ping_sweep`
- `arp_scan_discovery`
- `fping_sweep`
- `rustscan_fast_ports`
- `masscan_fast_ports`

Web：

- `curl_http_probe`
- `whatweb_fingerprint`
- `httpx_probe`
- `nikto_web_scan`
- `ffuf_content_discovery`
- `gobuster_content_discovery`
- `feroxbuster_content_discovery`
- `nuclei_fingerprint`
- `nuclei_safe_templates`
- `sqlmap_safe_probe`
- `wpscan_fingerprint`

Windows / SMB / 远程访问：

- `smbclient_enum`
- `enum4linux_ng`
- `netexec_protocol_enum`
- `xfreerdp_connect_check`
- `evil_winrm_connect_check`

知识与验证：

- `searchsploit_lookup`
- `python_probe_runner`

凭据与离线审计：

- `hydra_configured_credential_check`
- `john_offline_audit`
- `hashcat_offline_audit`

Metasploit：

- `msfrpcd_status_check`
- `metasploit_module_search`
- `metasploit_module_info`
- `metasploit_module_options`
- `metasploit_check`
- `metasploit_module_run`
- `metasploit_console_rpc`
- `metasploit_workspace_state`
- `metasploit_session_list`
- `metasploit_session_action`
- `metasploit_exploit`

内部能力：

- `skill_search`
- `skill_load`
- `tool_inventory_query`
- `tool_registration_propose`
- `tool_registration_enable`
- `local_shell_command`
- `kali_bash_exec`
- `kali_bash_status`
- `kali_bash_kill`
- `local_file_read`
- `local_file_list`
- `local_file_write_artifact`
- `target_shell_command`

`local_shell_command`、`kali_bash_exec` 和 `target_shell_command` 是给模型使用的三类通用命令入口：

- `local_shell_command`：Kali 侧执行面。适合安装缺失依赖，例如 `pip install pywinrm`，生成或运行 helper script，组合 `curl`/`python3`/`netexec`/管道命令，或从 Kali 发起目标相关的一次性测试。它不需要显式 `target` 字段，但命令里涉及目标 IP、远程执行、服务停止、重启、删除等语义时，仍会被 policy 动态识别并按当前模式处理。
- `kali_bash_exec/status/kill`：持久 Kali operator shell。适合需要保持 cwd/env/session 的多步测试，例如写 PoC 脚本、安装依赖后继续运行、启动监听器、后台等待回连、检查 job log、做服务状态前后对比。通常用户不用手动调用它，模型会在需要复杂 shell 状态时通过 `tool_call` 使用；你可以在 transcript、trace、evidence 和 report 中查看它的命令、输出、job 和证据。
- `target_shell_command`：显式目标证据入口。当专用 adapter 不够时，模型可以通过它在授权目标上执行 Kali 命令、Python helper 或 shell 风格组合命令来拿硬证据，例如远程 `whoami`、`hostname`、服务状态前后对比、或 L5 影响验证。它要求声明 `target`，更适合需要明确绑定目标和证据语义的 L4/L5 动作。

三者都不是普通本地 shell 绕过口：命令仍走 MCP、Policy、EvidenceStore 和 SessionStore，并受当前模式、人工确认、scope、timeout 和脱敏控制。区别在于：简单一次性 Kali 命令用 `local_shell_command`；需要长期 shell 状态或后台任务用 `kali_bash_exec`；需要显式把结果绑定到某个目标证据语义时用 `target_shell_command`。

`activemq_openwire_command_probe` 现在是隐藏的 operator-only 人工基线 helper，不属于模型默认可见工具面。它保留给你在排障时手动 `dry-run-tool/run-tool` 复现当前靶场基线，不能作为 Agent 主链路捷径；模型通过 `tool_search/tool_detail/tool_call` 不应看到或调用它，即使猜到 id 也会收到 `hidden_tool_call` 反馈。主 Agent 的预期能力仍是通用流程：根据真实 evidence 判断服务和漏洞假设，写 helper artifact，使用 `kali_bash_exec/status/kill` 管理监听器和后台 job，用 `python_probe_runner` 或框架/目标命令工具触发，再用日志、目标可读 proof、远程命令输出或 before/after 状态完成 Command Primitive / L4 / L5 判定。

如果模型启动 HTTP server、listener、callback logger 这类长任务，推荐使用 `kali_bash_exec` 的 `background=true`，随后用 `kali_bash_status` 查看 `job_id` 的日志。v0.53 起，常见的 `python3 -m http.server ... &`、`nc ... &` 这类尾部 `&` 监听器会被规范成受管理后台 job，避免被后续前台命令或 timeout 打断。仍建议在报告问题时贴出 `kali_bash_exec` 的 `job_id/log_path` 和 `kali_bash_status` 输出。

需要注意模式边界：

- 在 `standard_verify` 中，若命令语义已经是远程命令执行、控制或影响验证，系统会提示需要切换到 `rce_confirm`、`crash_confirm` 或 `full_lab`，而不是靠一次确认越过模式。
- 在 `rce_confirm` 中，L4 远程命令执行或控制路径会请求人工确认。
- 在 `crash_confirm` 中，L5 影响路径，如关机、重启、服务停止、删除、格式化、Crash / DoS，会请求人工确认。
- 在 `full_lab` 中，只要目标在授权 scope 内，L4/L5 强动作不再额外 gate，但会完整记录命令、输出、证据和报告。

因此，如果你希望模型真正尝试“打通控制或命令 primitive -> 展示影响”，应使用 `full_lab`，或先用 `rce_confirm` 尝试 L4/Command Primitive，再用 `crash_confirm` 进入 L5。注意 L5 不再被设计成必须等 L4 session；如果只有 blind command primitive，系统也可以在授权范围内用它做服务停止、重启、文件/进程/网络状态变化等 before/after 影响验证。

如果 run 中看到“缺少 Python 模块”“某个 adapter 太窄”“需要 one-shot 命令证明”，这不一定是失败。新的预期行为是模型可以继续选择 `kali_bash_exec` 或 `local_shell_command` 安装依赖、写脚本、启动监听器、修正 PoC，或者选择 `netexec_protocol_enum` 的 `command` 参数做一次性 WinRM/SMB 命令验证。只有所有合理工具/命令路径都失败且没有新的外部事实可补时，才应该报告阻塞。

## 16. Metasploit 使用

Metasploit 在系统中用于：

- 查询模块。
- 查看模块信息和 options。
- 执行 check 类验证。
- 在对应高风险模式和 gate 下执行 exploit / session 操作。
- 记录 workspace、module、target、rport、check 结果、session 状态。

默认可以通过 `msfconsole -q -x ...` 运行。若要启用 RPC：

先在 Kali 上启动 Metasploit RPC 服务：

```
msfrpcd -P netsec-pass -U msf -a 127.0.0.1 -p 55552 -S
```
然后配置环境变量：

```bash
export NETSEC_MSF_ADAPTER=rpc
export MSF_RPC_HOST=127.0.0.1
export MSF_RPC_PORT=55552
export MSF_RPC_USER=msf
export MSF_RPC_PASS=netsec-pass
export MSF_WORKSPACE=netsec-agent
```

启动 RPC daemon 的方式按 Kali / Metasploit 版本可能不同。确认 RPC 可用后，可以让 Agent 使用 `metasploit_*` 工具。RPC 输出会在 adapter 层清洗 banner，模型上下文只拿关键结构化结果；原始证据仍写入 evidence。`metasploit_workspace_state` 已改为直接调用 RPC API 获取 sessions/jobs/hosts/services/vulns，不再依赖 console 表格输出。因此如果 RPC 已连通但 workspace state 仍失败，应优先反馈 adapter bug，并附上 `runs metasploit <run_id>` 与 `runs trace <run_id>`。

风险边界：

- `metasploit_module_search` / `info` / `options` 是低风险知识查询。
- `metasploit_check` 是高风险验证，`standard_verify` 下需要 gate。
- `metasploit_exploit` 和 session impact 是 critical，必须进入专门模式或 `full_lab`。
- 当使用 `cmd/windows/generic`、`cmd/unix/generic` 或其它“一次性命令”payload 时，`Exploit completed, but no session was created` 是预期可能结果，不等于 L4，也不等于路径已失败。系统会把它作为 proof-pending，引导模型继续用目标可读文件、远程命令输出或 callback 验证。OOB callback 只能证明 Command Primitive；如果随后同一 primitive 造成服务停止或其它 before/after 影响，则可以点亮 L5，即使 L4 session 仍为 false。此类 payload 的 `CMD` 参数会保留 Windows 反斜杠、空格和重定向，例如 `C:\inetpub\wwwroot\pwn.txt` 不应再被破坏成 `C:inetpubwwwrootpwn.txt`。

当前人工基线说明，某些模块可以成功让目标加载配置或执行 blind command，但仍不产生 Metasploit session。这通常不是“漏洞不存在”，而是 session 链条额外依赖 payload 形态、目标到 Kali 的反连路径、Windows Defender/EDR、PowerShell/certutil 行为、监听器端口、handler 生命周期、模块 target 设置和目标进程上下文。Agent 因此不应把 session 当成唯一成功路径：多次 session payload 无果后，应保留已证明的命令 primitive，切到自定义 PoC / OOB proof / before-after impact，而不是继续重复同类 meterpreter/reverse payload。

## 17. 报告与成功层级

运行结束会生成两类报告：`report.md` 是 Agent 运行/测试过程总结，`findings-report.md` 是目标安全发现报告。前者用于排查模型为何停在某个阶段、哪些工具失败、resume 到哪里继续；后者用于向目标系统所有者呈现风险结论、证据、影响和修复建议。

`findings-report.md` 由最终报告阶段一次性生成：系统整理 `findings-report-input.json`，其中包含服务指纹、L3/Command Primitive/L4/L5 状态、结构化漏洞假设、验证结果、弱凭据/管理面发现和 raw artifact 路径，再让 LLM 按 `findings-report-prompt.md` 写成正式报告。这个报告必须区分“高置信 L3 候选”“已打通 command primitive”“反馈型 L4”“L5 影响”，不能把未确认的 exploitation 写成成功。像 ActiveMQ 8161 Web Console 默认凭据/管理面暴露这类非 RCE、非 CVE 的薄弱点，如果有证据支持，不进入 RCE 攻击面选择菜单，但会作为安全发现进入 `findings-report.md`。

报告使用 L1-L5 层级：

- L1 Discovery：发现目标或开放服务。
- L2 Hypothesis：模型基于证据提出漏洞假设。
- L3 Attack Surface：获得足以聚焦继续测试的高置信漏洞攻击面证据；它不等于命令执行、通道已打通、L4 或 L5。
- Command Primitive：目标执行了一条命令并留下硬证据，例如目标源地址 OOB callback、目标侧 marker 或等价命令执行迹象；它证明 blind command execution，但不是反馈型 L4。
- L4 Control：获得控制或 session 证据，例如真实 session、远程命令输出、目标身份输出、从选中目标 HTTP 服务读回的目标侧 proof file、可控 WinRM/RDP/SMB/session 证据。
- L5 Impact：获得影响验证证据，例如 Crash / DoS / 服务停止、关机、重启、删除/格式化类效果、文件/数据影响，或前后状态变化。L5 可以由 L4 控制通道推进，也可以由已证明的 blind Command Primitive 直接推进。

不是每种模式都应该达到所有层级：

- `safe_recon` 通常只应到 L1 / L2。
- `standard_verify` 目标是推进到 L3。
- `rce_confirm` 可在 gate 后推进到 L4。
- `crash_confirm` 可在 gate 后推进到 L5。建议你在运行前准备好靶机快照或恢复方式。
- `full_lab` 可完整推进到 L4/L5，授权 scope 内不额外请求高风险 gate，但仍仅限授权 scope，并会记录审计证据。

报告里如果出现 `validation_evidence_seen`，它表示“已有支持验证证据”，不等于漏洞已经完全确认；`validated` 或 `confirmed` 才表示 check/proof 正向确认。报告里如果出现 `metasploit_command_proof_pending`，表示命令 payload 已尝试投递但还缺目标侧 proof，不应把它当成 L4。报告里如果 `Command Primitive` 为 True，应能找到目标源地址 callback、目标侧 marker 或等价命令执行证据；如果 L4 为 True，应能找到 session、目标命令输出、目标可读 proof file 或等价反馈型控制证据；如果 L5 为 True，应能找到影响命令和可观测前后状态或影响输出。`L5=True` 且 `L4=False` 是允许的，前提是报告同时说明它来自 command primitive，并给出 before/after 影响证据。

对下一轮完整 Kali 测试，建议在 `full_lab` 中给足预算，例如在 `start` 向导的 `LLM turn budget` 输入 `64` 或 `80`。理想过程不是“每个服务都扫完才 exploit”，而是：L1/L2/L3 达成后，context 中出现 `primary_control_path`；模型优先尝试控制路径；如果 exploit triggered 但没有 session，应继续查 `metasploit_session_list`、`metasploit_workspace_state`，或改 payload/listener/credential/脚本路径；如果 helper/PoC 失败，应根据 `proof_loop_observation.failure_reasons` 修 listener、artifact、script、trigger 或 payload command，而不是泛化漂移；如果拿到 Command Primitive，应立刻考虑可恢复的 L5 before/after 影响验证，不应继续只追求同一种 session payload；如果拿到 L4，则用同一控制通道做 L5 before/after。若仍然停在 L3，请反馈 report、live log、`runs trace`、`runs context` 和最近几条 `proof_loop_observation` / `primary_proof_loop_required`。

WinRM/SMB/RDP 路径中要区分三种结果：认证失败只算 L3 validation evidence；认证成功但没有命令输出是 L4-adjacent，不一定点亮 L4；只有 one-shot 命令输出，例如 `whoami`、`hostname`、`ipconfig`、`Executed command:` 或真实 session opened，才应点亮 L4。`evil_winrm_connect_check` 现在即使底层使用 `netexec winrm -x`，也会按这个规则解析。

## 18. 常见问题

### 18.1 选了 standard_verify 但看起来还像 safe_recon

检查：

```bash
python -m agent runs show <run_id> | jq '.intent.mode'
```

应为 `standard_verify`。如果仍是 `safe_recon`，说明入口参数没有正确传到 run state，属于需要修复的实现 bug。

### 18.2 模型重复请求被阻断工具

这通常说明上下文中 mode policy feedback 不够强，或模型没有遵守 `blocked_by_mode`。应反馈以下内容：

- run id
- `runs trace <run_id>`
- `runs context <run_id>`
- 相关 `transcript.jsonl`
- 被重复请求的工具 id

### 18.3 `doctor` 显示缺工具

先看缺的是外部二进制还是 internal：

- 外部二进制：按 `docs/Kali环境问题修复清单.md` 安装。
- internal：正常应显示 `OK built-in`，若显示缺失就是 bug。

### 18.4 中文乱码

先尝试：

```bash
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export NETSEC_AGENT_LANG=ascii
```

### 18.5 Metasploit RPC 不可用

检查：

- `MSF_RPC_PASS` 是否设置。
- `NETSEC_MSF_ADAPTER=rpc` 是否设置。
- RPC daemon 是否真的在监听 `MSF_RPC_HOST:MSF_RPC_PORT`。
- `msgpack` 是否安装在 venv 中。

### 18.6 工具输出很长导致上下文膨胀

系统会把 raw evidence 落盘，把结构化摘要和解析结果送入上下文。若某工具仍把大量 banner 或无关输出送给模型，这是 adapter / parser 需要修复的问题。

## 19. 给使用者的安全提醒

- 不要扫描公网、第三方目标或未授权网段。
- 不要把 `full_lab` 用在任何非隔离实验室环境。
- RCE / Crash 前先确认快照、授权范围和恢复方案。
- 不要把 API key、目标凭据、RPC 密码写入仓库。
- 工具运行结果可能包含敏感信息，导出 bundle 前先确认分享范围。

