# Agent实现总览与同步说明

版本：v0.78-llm-evidence-judge  
日期：2026-07-03  
定位：本文件是 SDD 的实现镜像，用来记录当前 Agent 到底实现了什么、还缺什么、下一轮 Kali 实测要重点看什么。代码改动后，只同步对应段落，不替代主需求文档。

## 1. 当前总体判断

当前系统已经是 `LLM-first` Agent harness，不是固定脚本流水线。主流程由 DeepSeek function calling 触发模型决策，但工具列表和工具执行已经改为内部 MCP client 路径：模型看到的 function schema 来自 MCP `tools/list`，工具调用进入 MCP `tools/call`，再由 MCP service 统一落到 registry、scope/policy、executor、parser、session 和 evidence。

本轮 v0.78 针对最新 Log4j/Metasploit run 中“工具输出已经出现 session/target info，但 `Command Primitive/L4/L5` 仍为 false，critic 还继续盯着旧 proof-loop 失败”的问题做架构纠偏。新增 `ModelEvidenceJudgement` 持久账本：主 planner 可以在控制 JSON 中返回 `evidence_judgements`，Result Analyst 这个 LLM 子角色也可以在工具输出判读后返回同一结构；Observer 只做最小校验（目标不明显越界、证据/引用存在、不能把 Kali 本地报告或本地打印冒充目标证据、JNDI lookup alone 不算执行）后写入账本，并据此刷新 `command_primitive`、`l4_control`、`l5_impact`。这意味着成功层级的正式推进不再依赖某几个 tool-specific parser；parser 仍负责事实抽取和兜底，LLM 负责证据裁判。prompt/cache 前缀、runtime delta、critic response schema 和 report 都同步加入 `evidence_judgements` 契约；如果 critic 在最新反馈中看到疑似 session/callback/impact 证据但状态未推进，会要求模型返回 evidence judgement，而不是继续旧 `proof_loop_stage_followup_required`。控制 JSON 现在允许只有 `evidence_judgements` 而没有显式 `action`，系统按 `continue` 处理并立即检查 operator branch，因此在预算边界也能进入 post-primitive direction / L4 command / L5 impact 选择 checkpoint。

v0.28 重点修复了 Kali 首测暴露的问题：风险模式语义、safe_recon 下重复撞高风险工具、Metasploit info 解析、RPC 输出清洗、wizard 中文乱码、Textual 空 replay 崩溃、nuclei 风险拆分。

v0.30 按 `docs/关于工具使用调整说明.md` 收口工具面：新增通用 `command_template` executor，把 feroxbuster、xfreerdp3、evil-winrm、msfrpcd、sqlmap、wpscan、hydra、john、hashcat 纳入注册表；新增模型可见的 `tool_inventory_query`、`tool_registration_propose`、`tool_registration_enable`，让 LLM 能像加载 skill 一样查询并启用已审核工具模板；MCP 增加工具注册模板资源和 tool service prompt。

v0.31 把 MCP 从旁路服务层推进为主 Agent loop 的工具调用协议层：`RunOrchestrator` 不再直接调用 `ToolExecutor/PolicyEngine`，而是通过 `InProcessMCPToolClient` 使用 `tools/list`、`tools/call`、`resources/read`、`prompts/get` 语义。

本轮 v0.32 修复 `doctor` 对内部工具的误判：`skill_search`、`skill_load`、`tool_inventory_query`、`tool_registration_*`、`local_shell_command`、`local_file_*` 等 `binary: internal` 能力现在显示为 `OK built-in`，不再被当作 Kali 外部二进制缺失。当前主机侧单元测试结果：`119 passed`。

本轮 v0.33 修复 `start` 向导选择风险模式后未传入 `cmd_run` 的问题。此前向导确认页可显示 `mode=standard_verify`，但实际 `RunOrchestrator` 仍使用配置默认 `safe_recon`，导致标准模式运行只到 L1/L2 并报告高风险验证 `blocked_by_mode`。现在 `options_to_run_kwargs`、`cmd_start`、`run --mode`、`runs resume --mode` 已对齐，且 gate required/confirmed/declined 会同步写入 SessionStore，方便 replay/resume 审计。当前主机侧单元测试结果：`121 passed`。

本轮 v0.34 修复 full_lab / 高阶模式语义没有真正进入 harness 的问题：新增 mode completion target，把 `safe_recon`、`standard_verify`、`rce_confirm`、`crash_confirm`、`full_lab` 分别对应到 L1/L2、L3、L4、L5 和完整链路目标；当模型在 full_lab / rce_confirm 等模式下过早 `report` 且预算仍足够时，`RunOrchestrator` 会把任务重定向到 `rce_confirmation` 或 `impact_validation`，而不是直接结束。Observer 现在会把 nuclei / Metasploit check 等结构化验证证据同步到 hypothesis 和 L3 状态，报告文案也会按真实 mode 解释 L3/L4/L5，不再用 safe_recon 或泛化 gate 文案解释 full_lab。当前主机侧单元测试结果：`127 passed`。

本轮 v0.35 针对 `full_lab` 最新 Kali 实测 `20260626T122028Z` 暴露的问题做收口。该 run 已能正确达到 L3，并且报告文案不再把 `full_lab` 误解释为安全/标准模式；但模型实际路径被内容发现工具参数失败、`nmap_scan` 参数名不兼容、Metasploit 输出噪声、`metasploit_module_run` session 解析不足以及 full TCP 覆盖提醒不够强拖住，最终未到 L4。当前修复包括：`runs resume --mode` 真正覆盖 checkpoint 中的 mode；人工 gate 确认不再被错误计作 L4；`gobuster`/`feroxbuster` 增加默认 wordlist 和 Kali 兼容参数；`nmap_scan` 支持常见 profile 别名和 `smb-vuln*` 安全展开；非 RPC Metasploit stdout/stderr 也做 banner 清洗；`metasploit_module_run` 出现 session 时会按 L4 session 证据解析；context/critic 增加 `coverage_gaps` 和高阶模式 L4 目标提醒。当前主机侧单元测试结果：`133 passed`。
本轮 v0.36 专门修复 Kali 实测中反复出现的“LLM 选择了正确工具，但参数形态和 adapter 不完全匹配”问题。新增 `agent/core/tool_arguments.py` 作为统一参数规范化层，在 MCP `tools/call` 进入 `PolicyEngine` 之前把常见模型写法修正为工具规范参数，例如 `base_url/target -> url`、`profile/scan_type/all_ports -> scan_profile`、逗号字符串端口或脚本列表转数组、`url -> httpx urls_or_hosts`、`url -> ffuf url_template`、内容发现默认 wordlist、`smb-vuln*` 经后续 executor 安全展开为明确 NSE 脚本。`ToolExecutor` 入口也会再次调用同一规范化层，使手动 `run-tool` 和非主 loop 测试不再绕过修复。`CLI ask-once/run-tool`、内部 MCP service、主 `RunOrchestrator` MCP 路径现在都共享这层逻辑。与此同时，function schema 对可由 adapter 默认值或别名修复的字段不再强制 required，避免模型因为缺少 `wordlist/url_template/scan_profile` 等字段浪费回合；安全边界仍由 scope、mode、gate、executor path/argv 校验承担。动态注册模板中的 `feroxbuster` 也同步修复为 `--silent --json` 并带默认 wordlist，避免运行时启用模板后回到旧参数错误。当前主机侧单元测试结果：`137 passed`。
本轮 v0.37 修复 DeepSeek/OpenAI function calling 消息协议问题：当模型同一轮返回多个 `tool_calls` 时，之前 harness 在遇到 control tool call、critic redirect、gate、或 per-turn tool limit 时可能提前进入下一轮，却没有为剩余 `tool_call_id` 追加对应的 `tool` 消息，导致 DeepSeek 返回 HTTP 400：`assistant message with tool_calls must be followed by tool messages responding to each tool_call_id`。现在 `RunOrchestrator` 会记录本轮已响应的 tool call id；若某些调用因为控制动作、门控、重定向或单轮执行上限被推迟，会立即追加 `status=skipped` 的 tool message，并写入 SessionStore `tool_call_skipped` 事件，提示模型下一轮如仍需要可重新发起。这样既遵守 function calling 协议，也不会强迫 Agent 执行模型一次性塞进来的所有工具。新增回归测试覆盖普通多工具调用和 control+普通工具混合调用。当前主机侧单元测试结果：`139 passed`。
本轮 v0.38 修复 resume 后预算显示混乱的问题。此前 `runs resume --max-steps 32` 的语义实际是“本次继续运行最多 32 个 LLM turn”，但 live 输出使用累计 `llm_turn_count/max_llm_turns`，导致出现 `turn=42/32` 这种看起来像超预算的显示。现在 `RunOrchestrator` 在每次 run/resume 进入 LLM loop 时记录 `run_budget_start_turn`，事件和 checkpoint 同时写出 `budget_turn_count`、`total_llm_turn_count`、`max_llm_turns`：CLI/Rich/Workbench 显示改为 `turn=本次进度/本次预算 total=累计轮数`。报告和 dashboard 也不再写 `累计/本次预算`，而是分开显示 `Total LLM turns` 与 `Current run/resume turn budget`。行为层面仍保持 resume 的 `--max-steps` 是新增预算，而不是全局累计上限。当前主机侧单元测试结果：`140 passed`。

本轮 v0.39 根据 Kali full_lab run `20260626T151531Z` 做证据等级纠偏。该 run 已到 L3，并尝试 ActiveMQ RCE，但没有拿到真实 session/control，因此 L4 仍应为 false；Metasploit 输出中的 `Server stopped` 现在明确标注为 Metasploit 本地 handler/server 生命周期，不再被模型或 observer 误读为靶机 JVM 崩溃或 L5 impact。Parser/Observer 现在区分 `check vulnerable`、`exploit attempted`、`session opened`、`access_check authenticated`、`impact_observed`：漏洞验证只到 L3，真实 session 或 WinRM/RDP 等认证型可控访问才到 L4，明确的目标 crash/DoS 证据才到 L5。新增 `xfreerdp_connect_check`、`evil_winrm_connect_check`、`hydra_configured_credential_check` 的 access check parser，使凭据型可控路径能被结构化记录。DeepSeek API 返回的 `usage` 现在会写入 SessionStore、replay summary、`run-state.json` 和 `report.md` 的 LLM Usage 段；planner turn 和 critic turn 都会统计。当前主机侧单元测试结果：`143 passed`。

本轮 v0.40 针对“Agent 会在 ActiveMQ RCE 路径上反复消耗 token、过早要求人工输入凭据、缺少系统性换路能力”的问题，新增第一版 `attack_path_manager / retry_manager` 和受控凭据候选机制。`RunState` 现在持久化 `AttackPathRecord`，Observer 每次工具反馈后都会把路径 family、target、service、尝试次数、失败原因、去重签名、no-progress 次数、候选下一路径和缺失外部事实写入状态；context 中新增 `attack_path_manager`，明确告诉 LLM：路径 exhausted 后必须换服务/换工具/换 payload/换 credential candidate，除非有实质新参数。Critic 会识别最新 exhausted path，并返回 `path_exhausted_switch_required`，推动模型转向 web console、SMB、WinRM、RDP、session follow-up 或报告真实阻塞。新增 `credential_candidate_query` 内部工具，它不执行目标认证，只返回匿名、默认候选和环境变量配置凭据引用，供 LLM 自主选择后再调用 `smbclient_enum`、`enum4linux_ng`、`netexec_protocol_enum`、`xfreerdp_connect_check`、`evil_winrm_connect_check` 或 `hydra_configured_credential_check`。Windows/credential adapter 已支持 `credential_id/password_ref/auth_mode`，命令显示和 session/evidence 日志会脱敏 `password_ref`，但保留候选 ID 方便审计。报告新增 `Attack Paths` 表，用来解释 L4/L5 未达成时到底是哪条路径失败、失败原因是什么、下一步应换到哪里。当前主机侧单元测试结果：`148 passed`。

本轮 v0.41 继续把 v0.40 的“记录型路径管理”推进为“运行时可约束的 retry manager”。`AttackPathRecord` 新增 `retry_budget`、`remaining_retry_budget`、`repeated_tool_count`、`tried_argument_fingerprints`、`blocked_tool_ids`、`candidate_next_paths`、`missing_external_facts` 等字段；Observer 会记录每次工具调用的脱敏 `request_arguments`，用于判断“同一工具、同一路径、同一参数”是否在重复消耗预算。`RunOrchestrator` 在调用 MCP `tools/call` 前新增软阻断：如果 LLM 继续请求一条已经 exhausted 或明显 no-progress 的同族路径，harness 不会继续真实执行该工具，而是返回 `attack_path_retry_deferred` 工具反馈，让模型下一轮必须换服务、换工具、换 payload/listener/module option 或换 credential candidate。这个机制不是固定攻击流程，不替模型选择下一步，只避免模型把预算烧在已经证明无进展的重复请求上。v0.41 还曾把当前靶机的 Web/ActiveMQ 面纳入凭据提示；该产品/端口特化已在 v0.42 移除，当前实现改为通用 HTTP/Web auth surface。当前主机侧单元测试结果：`149 passed`。

本轮 v0.42 做“去靶场特化”纠偏：核心 runtime 不再内置 ActiveMQ、`8161`、`61616`、CVE-2023-46604 这类当前靶机特化启发。`attack_path_manager`、`credential_candidate_status`、critic、coverage gaps、legacy heuristic、候选评分、tool schema 和 HTTP parser hints 已改为通用服务分类：HTTP/Web surface、SMB、WinRM、RDP、非 Web TCP 服务、Metasploit module path。parser 仍会从真实工具输出里保留产品、banner、realm、CVE、module 等证据，LLM 可以据此自行判断服务族和漏洞假设；代码只做事实解析、状态压缩、重复路径约束和安全执行，不预先替模型判断“某端口就是某产品”。受控凭据候选也从产品专属默认账号改为协议级候选，例如 SMB/Windows、HTTP Basic、环境变量 `NETSEC_HTTP_PASSWORD` / `NETSEC_LAB_PASSWORD` 等。当前主机侧单元测试和编译检查结果：`149 passed`，`python -m compileall agent -q` 通过。

本轮 v0.43 做“解除过度限制 + L4/L5 硬证据”纠偏：`target_shell_command` 从“少量二进制 allowlist 的目标命令工具”改为“受 MCP/Policy 管理的通用 Kali 目标命令入口”。模型可以在授权目标上使用已安装工具、Python helper、管道/链式 shell 风格命令、Metasploit 之外的验证命令来拿硬证据；系统不再通过隐藏能力或硬禁 host 级关机、重启、删除、格式化来限制 L5，而是通过 scope、mode、human gate、timeout、审计、脱敏和报告证据来管理风险。`standard_verify` 会阻断 RCE/impact 类目标命令并提示需要更强模式；`rce_confirm` 对 L4 远程命令执行触发人工确认；`crash_confirm` 对 L5 影响验证触发人工确认；`full_lab` 在授权 scope 内不额外 gate，可直接尝试 L4/L5 并审计。Observer/Report 进一步明确：L4 需要真实 session 或目标命令输出，L5 需要服务停止/崩溃、重启/关机、文件/数据影响或前后状态变化等明确影响证据；旧 checkpoint 恢复后会立即重算 L1-L5，避免历史误判污染新上下文。`credential_candidate_query` 扩展到 web/hypothesis/rce/impact 等相关阶段，避免上下文要求模型调用但工具不可见。Metasploit banner 清洗加强，`MMMM...`、cowsay/ASCII art 等噪声不再进入模型反馈；raw evidence 仍保留。当前主机侧单元测试和编译检查结果：`155 passed`，`python -m compileall agent -q` 通过。

本轮 v0.44 针对 Kali full_lab run `20260627T084156Z` 暴露的问题做继续修复。该 run 能到 L3，但 L4/L5 失败主要来自旧工具面限制和 adapter 问题：`local_shell_command` 不允许管道/链式命令，导致模型无法安装依赖、写一次性脚本或用 Kali 侧组合命令继续验证；`python winrm` 缺包后模型没有合理路径执行 `pip install pywinrm` 后重试；`netexec_protocol_enum` 不能构造 `-x` one-shot 命令来拿 WinRM/SMB 控制证据；`metasploit_workspace_state` 走 console 输出，RPC 已连通但仍受 `/dev/tty`/banner 干扰。当前修复包括：`local_shell_command` 明确成为 Kali 侧通用执行面，可用于环境检查、依赖安装、helper script、pipeline，以及从 Kali 发起的目标相关命令，RCE/impact 语义由 Policy 动态识别并按 mode/gate 控制；`local_file_*` 在高阶阶段可用于读取/写入 helper artifact，但写文件本身不会点亮 L4/L5；`netexec_protocol_enum` 支持 `command` 参数并构造 one-shot `-x`，parser 能从 netexec / Evil-WinRM 风格输出中提取认证和控制证据；`metasploit_workspace_state` 改为直接调用 RPC API 读取 sessions/jobs/module stats/db hosts/services/vulns，不再通过 console 表格渲染；`full_lab` 下 control gate 记录为 `full_lab_gate_audit`，不再显示成等待人工确认。MCP tool service brief 也同步修正：禁止的是绕过注册工具、scope、mode 和 gate，不再错误禁止 `local_shell_command` 承担 Kali 侧目标发起命令。当前主机侧回归结果：`160 passed`，`python -m compileall agent -q` 通过。

本轮 v0.45 专门修复 LLM token/cache 成本问题。Kali run `20260627T084156Z` 的 `LLM Usage` 显示约 `8.69M` total tokens，其中 `prompt_cache_miss_tokens` 远高于 hit，说明每轮 prompt 前缀和动态上下文组织不利于 DeepSeek prefix cache。当前修复包括：主 loop 消息改为 `system` 固定提示 + 第二条 `netsec_cacheable_prefix_v1` 稳定系统消息 + 最后一条动态 user message；稳定前缀只放 mode/scope/tool index/control schema/工具使用摘要等每 run 基本不变的信息，不再混入 step、remaining budget、checkpoint、evidence 路径和最新观察；真正发给模型的 `runtime_context_delta_v1` 由 `prompt_context_from_runtime` 生成，剔除 `stable_prefix` 和详细 `available_tools.notes/retry_strategies`，改为轻量 `tool_index`，并把 observation summary、parsed findings、artifact paths 做更强截断；Critic 也改用同一瘦身上下文，避免每个工具反馈后再吃一份完整三层上下文；function schema 的 description 已压缩为短描述，详细 `notes`、参数名、parser、retry preview 被移动到稳定前缀的 `usage_digest`，保证模型能力不丢但更容易命中缓存；主 loop 现在默认暴露全部模型可见工具，而不是按 phase 改变 function schema，阶段/模式约束由 context、PolicyEngine 和工具反馈承担，避免工具 schema 随阶段变化打碎缓存，也更符合 LLM-first 的自主工具选择语义；每轮新增 `prompt_profile_v1` 事件，拆分估算 `system/cache_prefix/tool_schema/dynamic_context/recent_history` 的 chars 与 estimated tokens，记录各组件 hash 和 `tool_schema_strategy=all_visible_tools_stable`，便于和 DeepSeek 返回的 cache hit/miss usage 对照定位成本来源。更彻底的“默认只给工具索引，按需 tool_detail/tool_search 加载完整 schema”仍需要下一步引入通用 MCP `tool_call/tool_detail` 协议后继续推进。当前主机侧回归结果：`162 passed`，`python -m compileall agent -q` 通过。

本轮 v0.46 将 v0.45 的“下一步动态工具协议”落地为默认能力。`run.tool_schema_mode` 新增并默认设为 `mcp_dynamic`：主 loop 每轮只给 DeepSeek 暴露 5 个稳定 bootstrap function：`tool_search`、`tool_detail`、`resource_read`、`prompt_get`、`tool_call`；完整 Kali 工具列表和使用摘要仍保留在稳定 `netsec_cacheable_prefix_v1.tool_index` 与动态 `runtime_context_delta_v1.working_window.tool_index` 中，模型需要具体工具时先搜索/读取详情，再通过 `tool_call` 传 `tool_id + arguments` 执行。`tool_call` 在 `RunOrchestrator` 内会展开成真实注册工具执行，因此 retry manager、PolicyEngine、human gate、ToolExecutor、parser、Observer、EvidenceStore、SessionStore 和报告仍看到真实工具，例如 `nmap_service_scan` 或 `target_shell_command`，不是停在包装层。外部 stdio MCP server 的 `tools/list` 默认也变为 bootstrap + compact tool index，可用 `index_only/full/bootstrap_only` 参数或 CLI `python -m agent mcp tools --full/--bootstrap-only` 切换。新增 `tool_detail`、`tool_search`、`resource_read`、`prompt_get` 服务函数和审计事件，MCP resources/prompts/skills 更深接入模型可调用路径。parser 方面新增 `agent/core/parser_registry.py` 插件注册入口，旧 `parsers.py` 仍为 fallback；新增工具以后可以注册 parser 插件，不必总改核心 parser 大文件。当前主机侧回归结果：`165 passed`，`python -m compileall agent -q` 通过。

本轮 v0.47-doc 只做文档同步，不代表新增代码或新增测试结果。当前 token/cache 问题的状态应表述为“结构性优化已经落地，真实成本效果等待下一轮 Kali + DeepSeek 长 run 验证”，不能写成已实测达到 90% 命中。当前设计已经把 system prompt、Agent contract、稳定工具索引和 bootstrap function schema 放在稳定前缀，把 phase、step、observation、evidence path、checkpoint、attack path 等动态内容放在后缀；默认 `mcp_dynamic` 只暴露 `tool_search/tool_detail/resource_read/prompt_get/tool_call` 五个稳定函数，完整工具 schema 由模型按需读取。下一轮实测要重点检查 `LLM Usage` 中 `prompt_cache_hit_tokens/prompt_cache_miss_tokens`，并对照 `prompt_profile_v1` 的 `hashes.system/cache_prefix/tool_schema`、`tool_schema_strategy`、`dynamic_context` 估算 token，确认是否仍有动态内容破坏前缀缓存。

本轮 v0.48-doc 对照最新代码做复核和文档收口，不代表已经完成新的本地测试或 Kali 实测。代码形态已经从 v0.45/v0.46 的“稳定前缀 + 每轮动态 user message”进一步推进为 Claude Code 式 `append-only transcript cache design`：`RunOrchestrator._llm_first_loop` 每轮追加 `agent_turn_delta_v1`，不再替换上一轮动态状态；`prompt_delta_from_runtime` 生成 `append_only_runtime_delta_v1`，只包含 state pointer、最新 observation/failure/service/hypothesis 和少量 policy/tool 样本；工具执行结果以 compact tool feedback 和 event delta 追加到对话后缀，原始 stdout/stderr 仍进 evidence artifact；`_compact_messages_if_needed` 只在消息数量压力较大时切分一次新的缓存段；每轮写入 `prompt_profile_v2_append_only`，记录 `stable_prefix_total`、`tool_schema`、`latest_delta_message`、`latest_runtime_delta`、`append_only_history` 及对应 hash。该实现目标是让下一轮请求在 token 序列上更接近“上一轮完整请求 + 新增后缀”，但真实 DeepSeek `prompt_cache_hit_tokens` 是否达到 90% 以上仍必须等下一轮长 run 验证。

同一轮代码还新增了持久 Kali operator shell：`kali_bash_exec`、`kali_bash_status`、`kali_bash_kill`。它比 `local_shell_command` 更接近 coding agent 的 Bash 能力，可保留 `session_id`、cwd/env、stdin、脚本执行和 background job 状态，用于依赖安装、helper script、payload/PoC wrapper、监听器、回连等待、before/after 观察和复杂 L4/L5 验证。该能力仍是 MCP 注册工具，不是裸 shell 绕过口；scope、mode、gate、timeout、脱敏、EvidenceStore 和 SessionStore 仍在链路内。当前仍需注意两个边界：一是还没有抽象成统一 `ControlChannel` 类型，Metasploit session、WinRM/SMB/RDP、`target_shell_command`、`kali_bash_exec` 的控制证据仍由各自 parser/observer 汇总；二是 bash session 的活进程状态是 process-local，SessionStore 会保存 metadata/job PID 和审计记录，但 Python 进程重启后不能完整复活前台 shell，只能重新创建 session 并检查/kill 可见后台 job。

本轮 v0.49-test 做本地回归和小修复。测试发现旧单测仍按 v0.45/v0.46 的 `runtime_context` / `prompt_profile_v1` 结构断言，已改为验证 v0.48 的 `agent_turn_delta_v1`、`append_only_runtime_delta_v1` 和 `prompt_profile_v2_append_only`。同时发现一个真实实现不足：`append_only_runtime_delta_v1.tool_policy.tool_index_sample` 之前只是机械截取工具索引前 N 项，可能把 `target_shell_command`、`kali_bash_exec` 或运行时刚启用的工具挤出动态样本，削弱 L4/L5 阶段和动态注册后的模型提示。当前已改为高价值优先采样：优先保留当前 mode 可执行、shell/control/session/credential/Metasploit/WinRM/RDP/SMB 相关工具，以及最近 observation 中出现的新注册工具；完整 schema 仍通过 `tool_search/tool_detail/resource_read` 按需读取，不回退到每轮发送全量 schema。主机侧回归结果：`168 passed`，`python -m compileall agent -q` 通过。由于本机没有 `DEEPSEEK_API_KEY`，真实 DeepSeek cache hit/miss 仍待 Kali 长 run 验证。

本轮 v0.50-engineering-closeout 针对最新 Kali full_lab 测试中“L3 attack-surface evidence 太晚转 L4、最后一两轮才 exploit、exploit 后没预算做 session/workspace/payload retry、低优先级枚举继续消耗预算”的问题做工程收口。新增 `primary_control_path`：当 L3 attack-surface evidence 已经出现而 L4 control 未达成时，系统会从真实 parser finding 和 hypothesis 状态中提取最强的通用控制路径摘要，放入 `attack_path_manager.primary_control_path` 和 `append_only_runtime_delta_v1.primary_control_path`。它只总结证据来源、service、CVE/module/status、linked attack paths 和优先工具，不写死任何产品、端口或靶场 CVE，下一步仍由 LLM 决策。新增 L4/L5 预算保护：当 `rce_confirm/full_lab` 中 L3 已正向且剩余 turn 进入 L4 reserve 时，`RunOrchestrator` 会把 broad content discovery、无关枚举、提前报告类低优先级动作延期为 `control_budget_guard_deferred`，并提示模型优先执行 Metasploit exploit/session/workspace、payload/listener 变更、远程命令输出、目标可读 proof file、credential candidate 或 `kali_bash_exec` PoC 迭代；当 L4 已达而 L5 未达且进入 impact reserve 时，会以同样方式保护 before/after 影响验证预算。该机制是软反馈，不是固定流程，不会阻断 `tool_search/tool_detail/resource_read/prompt_get/tool_call`、Metasploit session、credential、WinRM/SMB/RDP、`kali_bash_exec`、`target_shell_command`、`local_shell_command` 等控制闭环工具。

同一轮还修复了三个边角问题：第一，动态 `tool_call` 的 JSON 解析失败提示现在明确要求模型不要把多行 Python/PowerShell/shell/payload 直接塞进 JSON 字符串，而应先用 `local_file_write_artifact` 写 artifact，再用 `kali_bash_exec`、`python_probe_runner`、`local_shell_command` 或 `target_shell_command` 执行，减少 malformed multiline JSON 回合浪费。第二，`evil_winrm_connect_check` 实际走 `netexec winrm ... -x <command>` 时，parser 现在能识别 `Executed command:`、`Pwn3d!` 和 `whoami/hostname` 风格输出，并把它转成 `access_check.control_evidence=true`，从而正确点亮 L4。第三，`agent/ui/wizard.py` 源码中的 mojibake 已整体替换为有效 UTF-8 中文，并支持 `NETSEC_AGENT_LANG=ascii/en/zh`；当 stdout 编码不是 UTF-8 时默认使用 ASCII/英文 fallback，避免 Kali 终端中文乱码阻断 start 向导。主机侧回归结果：`187 passed`，`python -m compileall agent tests` 通过。真实 DeepSeek cache hit/miss、模型是否更早进入 L4/L5、Workbench/Textual 交互仍以下一轮 Kali 高预算 run 为准。

本轮 v0.51 针对 Kali resume run `20260628T085625Z` 暴露的“L3 True 但 L4/L5 仍未达成、模型在 `rce_confirmation` 同阶段直接报告 L4 不可达”的问题做语义纠偏。新的运行基线是：L3 表示已经找到并结构化记录了攻击面/候选路径，不等于漏洞已被打通；L4 才表示至少一条攻击面被真实打通并有 session、目标侧命令输出或等价硬证据；L5 表示在已打通路径上产生可观测影响。为支撑这个流程，新增 `attack_surface_queue`：它从模型 hypothesis、parser finding、attack path record 和 observed service 中提炼多个候选攻击面，暴露给 context 和 `append_only_runtime_delta_v1`，让 LLM 看到“不止一条路可以试”。`primary_control_path` 现在只是多路径队列里的优先提示，不再暗示只有一条主路径。`RunOrchestrator` 也新增同阶段 premature report defer：当已经处于 `rce_confirmation`、L4 未达、仍有未穷尽攻击面且预算还够时，模型的 `report` 会被转成 `premature_report_deferred` 事件并继续下一轮，而不是直接结束 run。报告文案同步改为 `L3 Attack Surface`，明确 L3 不是 exploitation success。主机侧回归结果：`191 passed`，`python -m compileall agent tests` 通过。

本轮 v0.52 针对最近 Kali 长 run 中反复复发的“长测试直接中断”和“L3 后没有足够稳定地压向 L4/L5”做工程加固。第一，主 loop 现在会把 provider 返回的 `tool_calls` 统一规范化，并把分离返回的 tool_calls 重新合成到 assistant message 中；即使 provider 的 `message` 自身没有 `tool_calls` 字段，下一轮请求前也能保证每个 `role=tool` 都对应前一条 assistant `tool_calls`。这修复了 DeepSeek 400：`Messages with role 'tool' must be a response to a preceding message with 'tool_calls'`。第二，`_execute_tool_safely`、MCP 调用、外部 `subprocess.run`、`local_shell_command`、`kali_bash_exec/status/kill` 现在把更多 `ValueError`、`RuntimeError`、`SubprocessError`、channel failure 转成结构化 `ToolOutput(status=failed)`，写入 evidence/session 并反馈给 LLM，而不是让 run 直接崩掉。第三，`kali_bash_exec` 默认设置 `GIT_TERMINAL_PROMPT=0`、`PIP_NO_INPUT=1`、`DEBIAN_FRONTEND=noninteractive`、`PYTHONUNBUFFERED=1`，降低 Git/Pip/Apt 卡交互的概率；background job 会优先用 `setsid`、退回 `nohup`，并关闭 stdin，使 HTTP server、listener、callback logger 这类 L4 proof 基础设施不容易被后续 foreground timeout 连带杀掉。第四，`ask-once` 入口也使用同一套 tool_call 规范化，避免非主 loop 入口复发同类协议问题。主机侧回归结果：`215 passed`，`python -m py_compile agent/cli.py agent/core/orchestrator.py agent/core/executor.py agent/integrations/kali_shell.py` 通过。

MCP client transport 当前应按“同一 MCP 工具服务的三种连接形态”理解：`in_process` 是默认最快路径，主 Agent 在同一 Python 进程内调用 MCP service；`stdio` 是主 Agent 启动子进程 MCP server，通过 stdin/stdout JSON-RPC 调用；`remote_http` 是独立 HTTP JSON-RPC MCP service，供后续 Kali tool service 外部复用。三者只改变连接方式，不应分叉 ToolRegistry、PolicyEngine、Executor、Parser、Observer、EvidenceStore 或 SessionStore。当前 CLI `run`、`runs resume` 和 `start` 已有 MCP client 选择语义；Workbench 文档仍应标注为需要对齐同一配置项并做 Kali 实测确认，不能假定 Workbench 已经稳定覆盖三种 transport。

本轮 v0.53 针对 Kali run `20260629T100010Z` 中“模型已经走到正确 L4 proof 思路，但仍未点亮 L4”的问题做最后闭环。该 run 中模型尝试了通用命令 payload，把 `whoami` 写入目标 Web 根目录再从 Kali `curl` 读取；失败根因不是模型完全没有策略，而是 adapter 把 Windows 路径反斜杠破坏成 `C:inetpubwwwrootpwn.txt`，并把 `cmd/windows/generic` 的“无 session”误当成普通 exploit 失败。当前修复包括：Metasploit builder 改用按行脚本和安全 option quoting，`CMD` 这类包含空格、重定向、反斜杠的值会被正确保留；generic command payload 不再设置无意义的 `LHOST/LPORT`；RPC console script 兼容尾部 `; exit`，但不再用粗暴分号拆分破坏命令。Parser 新增 `metasploit_command_proof_pending`：generic payload 已投递但无 session 只算 L3/proof-pending，要求继续验证目标可读 proof file、远程命令输出或 OOB callback，不能点亮 L4，也不能过早 exhausted。`curl_http_probe` 和 `kali_bash_exec` 现在能把从目标 HTTP 服务读回的 `whoami/hostname/marker` proof file 识别为 `target_command_result.control_evidence=true`；同时本地单纯打印 `PWNED` 不会点亮 L4，必须能绑定到选中目标的 URL/host、远程命令输出或 session。`kali_bash_exec` 会把常见 `python3 -m http.server ... &`、`nc ... &` 等尾部 `&` 监听器自动规范为受管理 `background=true` job，返回 `job_id/log_path`，便于后续 `kali_bash_status` 读取日志。Critic 的凭据提醒也已收窄：只有模型真正以 `request_human_gate/report/stop` 请求 operator credential 时才提示先跑 `credential_candidate_query`，不会在 RCE proof 工作流中因为历史 auth/password 字眼把模型拉回凭据支路。主机侧回归结果：`236 passed`，`python -m compileall agent tests -q` 通过。

本轮 v0.54 根据人工基线测试重新校正 L4/L5 语义。授权靶机上自定义 OpenWire/Spring XML PoC 已观察到目标从 `192.168.78.130` 请求 Kali 的 `/poc.xml` 和 `/l4-WIN-TARGET-01-SYSTEM`，随后 blind command primitive 可执行服务停止命令，并由 Kali 侧 `nmap` 看到相关端口从 open 变 closed。这说明可用路径不是 Metasploit session，而是“盲命令执行 primitive -> before/after impact”。因此实现新增 `RunSummary.command_primitive` 和 `impact_without_session`：OOB callback / target-source HTTP request 只证明目标执行过命令，不再点亮反馈型 L4；L4 只代表真实 session、远程命令输出或目标可读 proof readback；L5 可以在 `full_lab` 中由已证明的 blind command primitive 直接推进，只要有服务停止、崩溃、重启、文件/进程/网络状态变化等 before/after 证据。Context、prompt、critic、attack path、report、render 和 parser 都同步使用这个口径：有 command primitive 但无 L4 时，系统不应继续执着 session 才允许影响验证，而应优先尝试可恢复、可观测的 L5 impact 并从 Kali 复测。Metasploit `cmd/*/generic` 的 `no session was created` 仍是 proof-pending，不等于失败；但如果同一路径多次不能拿 session，LLM 应改用 `kali_bash_exec` / `target_shell_command` / helper PoC 来验证命令 primitive 和 impact。

本轮 v0.55 针对 Kali run `20260630T101805Z` 的核心失败做工程闭环。该 run 已到 L3 并确认 ActiveMQ OpenWire 5.18.2 / CVE-2023-46604，但模型临场写出的 `poc_active_mq.py` 只是把 XML 文本直接发到 `61616`，没有复现人工基线中真正有效的 OpenWire/Spring XML 触发流程，因此没有出现 `/l4-WIN-TARGET-01-SYSTEM` 回连；同时模型曾用 shell 写本地 `evidence_summary.txt` 声称 L5，系统正确没有采信。当前新增 `activemq_openwire_command_probe` 注册工具：它是一个受 policy/scope/evidence/parser 管控的已审核 PoC wrapper，默认调用 Kali 上的 `/tmp/amq46604_oob.py`，用于在模型已经通过证据识别到 vulnerable ActiveMQ OpenWire 路径后，复现目标源地址 OOB command proof，并可选做前后端口状态复测。Parser 新增 `activemq_openwire_command_probe_parser`：只看到 `/poc.xml` 拉取时只记录 HTTP request，不点亮 Command Primitive；看到 `/l4-*`、`proof/callback/whoami/hostname` 等目标源地址 proof path 时点亮 Command Primitive 但不点亮 L4；如果同一工具输出包含 before open -> after closed/filtered/down 的服务状态变化，则可点亮 L5 且允许 `impact_without_session=true`。`tool_arguments` 支持 `target/host/callback_host/command/impact_ports` 等常见别名修复，`memory`、`attack_paths`、`CONTROL_FOCUS_TOOL_IDS` 和 MCP 动态调用测试已把该工具纳入 rce/impact 主路径。另新增 shell 报告伪证据防护：`kali_bash_exec/local_shell_command/target_shell_command` 通过重定向、`tee`、`Set-Content`、`Out-File` 写 `report/summary/evidence_summary/final` 类文件时，如果缺 Command Primitive/L4 或 L5，会被 `premature_report_artifact_deferred` 反馈拦回真实验证。主机侧回归结果：`289 passed`，`python -m compileall agent tests -q` 通过。

本轮 v0.56 对 v0.55 做纠偏：`activemq_openwire_command_probe` 不再是模型可见主链路工具，而是隐藏的 operator-only 人工基线 helper。它仍保留 executor/parser/CLI dry-run 能力，便于人工复现靶场基线和排查 parser，但 `visible_to_llm=false`；`tool_search` 不返回它，`tool_detail` 不暴露 schema，MCP `tool_call` 即使猜到该 id 也会返回 `hidden_tool_call` 结构化反馈，要求模型改用通用可见能力。`memory`、`attack_paths` 和 `CONTROL_FOCUS_TOOL_IDS` 已移除该工具，主 Agent 目标恢复为通用流程：模型根据真实证据形成服务/漏洞假设，写入 helper artifact，使用 `kali_bash_exec/status/kill` 管理监听器和后台 job，用 `python_probe_runner` 或目标/框架工具触发，再通过日志、目标可读 proof、远程命令输出或 before/after 状态完成 Command Primitive / L4 / L5 判定。成本侧新增两项控制：tool feedback 发给 LLM 时只保留 `command_preview` 和瘦身后的 `request_arguments`，长命令、脚本、stdin、raw stdout/stderr 继续进 artifact/session；MCP `tool_call` 外层 stdout 只记录 nested result 摘要，避免 stdio/remote 场景把完整 nested output 再包一层进入后缀；`run.transcript_compaction_message_threshold=56`、`run.transcript_compaction_recent_messages=24` 默认启用更早 transcript compaction，并在 `prompt_profile_v2_append_only.cache_diagnostics.cost_risk_flags` 中标出 `append_only_history_large`、`latest_delta_large`、`tool_schema_large`、`compaction_threshold_exceeded`。这轮目标不是缩小模型能力，而是防止长 run 在高 cache hit 下仍因 append-only 后缀和重复工具反馈膨胀到千万 token。下一轮 Kali 实测应重点看：模型是否还能自己写/跑通通用 PoC proof loop、hidden tool 是否不再出现在模型工具搜索里、`LLM Usage` 总 token 是否下降、`cost_risk_flags` 是否能定位成本热点。

本轮 v0.57 针对最近长 run “cache hit 已接近 90%，但 total tokens 仍上千万”的真实根因继续修复。对 `20260630T101805Z` 的 timeline/profile 分析显示，最大膨胀源不是稳定前缀 miss，而是一次 `resource_read(netsec://current-context)` 把完整 current-context 作为 `parsed_findings` 追加进 append-only transcript；单条 `llm_tool_feedback` 就达到约 38 万字符，后续每轮 prompt 都背着这段历史，导致后期单轮 prompt 增长到 40-52 万 token。当前新增统一 `agent/core/prompt_slimming.py`：Observer 仍用完整 parser findings 更新 L1-L5、hypothesis、attack path 和 summary，但写入 `state.observations`、recap、tool feedback、MCP bootstrap structured output 的版本会变成 prompt-safe 摘要。`resource_read` / `tool_detail` / `tool_call_result` / `metasploit_module_info` 等高风险大对象只保留 URI、字符数、关键状态、schema keys、少量 options/payload sample、artifact 路径和读取规则；完整文本继续留在 evidence artifact/session，需要时再由模型读取更窄的文件。普通注册工具的 MCP structured output 保持完整，避免 nmap/service parser 能力被压掉；只有进入 LLM 上下文的 observation/feedback 被瘦身。compaction 也从只看消息数量扩展为同时看 append-only suffix 估算 token：后缀超过约 80k token 时会触发新的 `append_only_suffix_token_threshold` compaction，并在 `prompt_profile_v2_append_only.cache_diagnostics.compaction_policy.suffix_token_threshold` 与 `cost_risk_flags` 中暴露。主机侧回归结果：`291 passed`，`python -m compileall agent tests -q` 通过。下一轮 Kali 实测应重点确认：`resource_read(current-context)` 后的 `tool_feedback` 不再携带完整 context，`append_only_history` 不再滚到几十万 token，cache hit 维持接近 90% 的同时 total tokens 明显下降。
本轮 v0.58 针对“不能再靠当前靶机专用捷径、而要让 LLM 自己写/改/跑 proof 流程”的问题做通用证据状态机收口。核心变化不是新增某个漏洞专用工具，而是新增 generic `proof_loop_observation`：`python_probe_runner`、`kali_bash_exec`、`local_shell_command` 等通用执行面会把 proof 实验拆成 `listener_ready`、`trigger_sent`、`payload_fetch_seen`、`proof_callback_seen`、`impact_observed` 等阶段，并把 `listener_port_busy`、`local_artifact_path_error`、`helper_script_error`、`no_payload_fetch_or_callback`、`payload_fetch_without_command_callback` 等失败原因结构化反馈给 Observer、AttackPathRecord、Critic 和 Orchestrator。系统只裁判证据阶段和失败环节，不替模型写死 ActiveMQ、端口或 CVE；LLM 仍负责根据扫描证据形成假设、查工具/源码/模块、写 helper artifact、修脚本、选 payload、启动监听、触发验证和决定是否转向 L5。`primary_proof_loop_required` 现在会携带最新 proof-loop 状态，阻止模型在 L3 已有路径、proof-loop 未闭合时漂移到无关枚举或过早报告；但 `local_file_write_artifact/read`、`python_probe_runner`、`kali_bash_exec/status/kill`、`tool_detail/resource_read`、session/workspace 和 materially changed Metasploit command proof 仍被允许。`metasploit_exploit action=""` 已做参数修复，避免模型写空 action 直接触发 `Unsupported Metasploit action`。成本侧同时去掉 `python_probe_runner` / `kali_bash_exec` 重复追加同一 command proof 的路径，减少 append-only 后缀膨胀。主机侧回归结果：`320 passed`，`python -m compileall agent tests -q` 通过；真实 Kali run 仍需验证模型是否能沿通用 proof-loop 自行修 PoC、拿 Command Primitive 或 L5 before/after。

本轮 v0.59 针对“同一靶机多个候选服务时模型在路径之间分散预算”和“关键策略选择必须由操作者显式给 LLM”的问题新增通用 operator decision 分支。`RunState` 现在持久化 `attack_surface_focus`、`operator_control_strategy`、`operator_impact_goal` 及各自 confirmed 标记；`run` / `runs resume` 新增 `--interactive-attack-surface`、`--attack-surface-focus`、`--interactive-control-strategy`、`--control-strategy`、`--interactive-impact-goal`、`--impact-goal`。主路径不是要求用户测试前知道 CVE，而是：Agent 先正常完成 L1/L2/L3；当 `attack_surface_queue` 中出现一个或多个已验证/可继续打通的强 L3 候选时，`RunOrchestrator` 先写入 `attack_surface_selection_branch` checkpoint，再发出 `attack_surface_selection_required`，操作者选择后写入 `attack_surface_focus_selected` checkpoint，并把 `operator_attack_surface_selected` 作为 append-only event delta 追加给 LLM。选择攻击面后，模型必须先在该攻击面上完成通道确认：通过 session、远程命令输出、目标可读 proof、目标源地址回连或最小可观测影响证明 Command Primitive / L4。只有已有 Command Primitive 或反馈型 L4 后，系统才写入 `control_strategy_selection_branch`，让操作者选择 `feedback_session_first`、`command_primitive_then_impact` 或 `parallel_minimal_proof`，并以 `operator_control_strategy_selected` 进入 transcript；如果进入 L5 且 L5 未达，再写入 `impact_goal_selection_branch` 选择 `stop_selected_service`、`write_marker_file`、`restart_or_reboot`、`crash_or_dos` 或自由文本目标。这样 resume 可以回到任一分支 checkpoint 选择另一条路径/方向/影响目标。当前实现不再用静态 service/CVE 匹配拦截已选 focus 之后的工具执行；focus 作为 LLM 可见 guidance、上下文约束和报告审计存在，避免误伤同一攻击面的 HTTP/Metasploit/自写 PoC 等替代路径。这些机制不写死 Log4j、ActiveMQ 或任何 CVE，也不替模型生成利用路径，只把操作者的关键决策变成 LLM 可见 guidance。

本轮 v0.60 针对人工 Log4j/JNDI 基线暴露的“模型需要自己发现真实 logged input sink，而不是只测 query；同时需要知道本地 JNDI helper 并能接受自由文本目标”的问题做通用补强。没有新增 Log4j 专用捷径工具：`tool_inventory_query` 现在轻量发现 `java`、`javac`、`mvn`、常见路径下的 `marshalsec`、`Rogue-JNDI`、`JNDIExploit` jar，并把它们作为 specialized helper 暴露给模型，仍要求通过 `kali_bash_exec/local_shell_command/python_probe_runner` 等注册执行面使用。`proof_loop_observation` 新增 `input_sink_not_found`、`jndi_lookup_seen`、`jndi_lookup_without_payload_fetch` 和 `.class` payload fetch 识别；当 query/path/header/body 没命中 lookup listener 时，反馈会要求模型保持 listener 存活并枚举真实被记录/插值的输入点。`primary_proof_loop_required`、`attack_path_manager` 和报告的 `Proof Loop Evidence` 同步展示这些阶段，让下轮可区分卡在 input sink、LDAP/JNDI lookup、HTTP/class fetch、command callback 还是 impact before/after。`operator_impact_goal` 支持自由文本：`--impact-goal "custom: open calc.exe on target desktop"` 或交互输入中文目标会保存为 `custom_operator_objective`，但只会在已有反馈型 L4，或已有 Command Primitive 且操作者已选择/允许从 primitive 推进 L5 后进入 append-only `operator_impact_goal_selected`。主机侧新增 targeted 回归覆盖 JNDI helper 库存、input sink 失败反馈、JNDI lookup 无 class fetch、`.class` fetch、以及自定义 impact objective 事件；完整单元测试结果：`331 passed`，`python -m compileall agent tests -q` 通过。

本轮 v0.61 对 v0.60 的运行时选择顺序做收口：`impact_goal_selection_branch` 不再只因为 blind Command Primitive 出现就立即触发。现在必须先完成 post-primitive direction 选择：如果操作者选择 `feedback_session_first`，系统继续让 LLM 优先追求反馈型 L4，不提前询问 L5 影响目标；如果选择 `command_primitive_then_impact` 或 `parallel_minimal_proof`，才会在 L5 未达时进入 `impact_goal_selection_branch`。如果已经取得反馈型 L4，则仍可直接进入 L5 目标选择。这样流程严格变成“L3 攻击面选择 -> LLM 通道确认 -> post-primitive direction -> L5 impact objective”，避免把“是否接受 blind primitive 直接推进影响”和“具体造成什么影响”混在同一个问题里。新增 targeted 回归覆盖 blind primitive 未选择方向时不询问 impact goal、`feedback_session_first` 时不询问 impact goal、以及选择直达 L5 后可记录自由文本目标。

本轮 v0.62 针对 Kali live run 在 `vulnerability_hypothesis` 阶段过早弹出攻击面菜单的问题收紧 L3 与 operator branch 语义。`attack_surface_queue` 仍可给 LLM 展示 L2/L3 混合上下文，但人工 `attack_surface_selection_required` 菜单现在只列强 L3 攻击面：正向 CVE/漏洞检查、confirmed/vulnerable/validated、proof-pending exploit delivery、有效凭据或控制邻近证据。普通开放服务、`observed_service`、`surface_seen`、`path_active`、`attempted`、`validation_evidence_seen`、认证失败、`kali_bash_exec`/`python_probe_runner` 等本地工具路径都不会进入用户选择列表。本地依赖缺失（如 `mosquitto_sub` 不存在、helper 文件不存在）新增 `tool_dependency_missing` finding，只产生修复/换工具反馈，不点亮 L3。broad discovery 判定也要求状态里已经有结构化 open service，而不是只看曾经调用过 full scan；否则即使已有强 L3 候选，也会先发 `attack_surface_selection_deferred_for_discovery`，要求补 full TCP/fast scan + service version + 每个 Web 端口 HTTP 指纹后再分支。

本轮 v0.63 继续针对 Kali live run `20260701T153309Z` 收口两个根因。第一，发现覆盖不再把 `rustscan_fast_ports`/`masscan_fast_ports` 加一次定向 `nmap_service_scan -p <已知端口>` 当成完整服务发现；critic 会在 `service_enumeration`/`web_enumeration` 阶段返回 `service_discovery_coverage_required`，operator branch 也会返回 `attack_surface_selection_deferred_for_discovery`，直到完成 full TCP 或等价全端口服务发现，并对每个 HTTP/HTTPS/非标准 Web host:port 做 `curl_http_probe` / `whatweb_fingerprint` / `httpx_probe`。这次 8080 Log4j 服务漏扫的直接原因就是第 2 轮定向 nmap 后 phase 过早进入 `vulnerability_hypothesis`，随后预算被花在 80/SMB/WinRM/MQTT/AMQP/61616 上；新约束会阻止这种局部发现锁死路径。第二，工具调用和工具执行失败现在形成可修复闭环：invalid dynamic `tool_call` JSON 会生成 `tool_call_argument_repair_needed`，携带 JSON 解析位置、附近片段、常见双引号/换行/截断/外层包装错误和推荐改写方式；`kali_bash_exec`、`local_shell_command`、`python_probe_runner` 等失败会生成 `tool_exec_failure_feedback`，包含 `failure_class`、exit code、cwd、command_preview、stdout/stderr 前若干行、artifact 路径和 repair guidance。新增分类包括 `dependency_missing`、`file_not_found`、`script_traceback`、`shell_syntax_error`、`timeout_interactive`、`path_mismatch`。这些本地/模型修复类失败不会点亮 L3，不会消耗攻击路径 retry，也不会把路径标记 exhausted；它们会保持当前 focus/proof-loop，要求 LLM 修命令、修脚本、查 artifact 路径或安装/替换依赖后重试。主机侧回归结果：`344 passed`。

本轮 v0.64 把“发现覆盖提示”推进为可执行 Attack Work Order / TTP Workflow。`RunState` 新增 `AttackWorkOrder` 持久化账本，Observer 每轮根据开放端口、nmap follow-up、HTTP host:port 指纹和 hypothesis 状态重建 work orders；context 中新增 `attack_chain.work_orders`、`service_lifecycle_ledger` 和通用 `ttp_playbooks`。服务生命周期现在明确为 `open -> service_fingerprinted -> http_fingerprinted -> hypothesis_generated -> validation_attempted -> L3_validated -> channel/primitive proof -> L4/L5 evidence`。`rustscan_fast_ports` parser 修复了只解析 `Open host:port` 的缺陷，现在会吸收 Rustscan 嵌入 nmap 表中的 `8080/tcp open http-proxy`、`1883/tcp open mqtt` 等服务标签，避免非标准 Web 端口只以 `unknown` 进入状态。`RunOrchestrator` 新增 `mandatory_work_order_deferred` 执行前 guard：当存在 pending `service_fingerprint` 或 `http_fingerprint` work order 且尚未选择攻击面 focus 时，验证、RCE、影响、凭据漂移或报告类无关工具会被延期为结构化反馈，要求 LLM 先用建议的 `nmap_service_scan`、`curl_http_probe`、`whatweb_fingerprint` 或 `httpx_probe` 补齐具体 host:port；schema/detail/resource/status/read 类辅助工具不受阻断。该 deferred 不计入 attack path retry，不会把 exploit/credential path 标记 exhausted。报告新增 `Attack Work Orders` 区块，用来解释为何尚未进入 L3 分支选择或为何某个端口必须先补指纹。主机侧新增回归覆盖 Rustscan 嵌入服务标签、8080 HTTP-like work order、以及 pending work order 拦截 Metasploit validation。

本轮 v0.65 修正 v0.64 中仍可能遗漏 8080/非标准 Web 服务的关键边界：`AttackWorkOrder` 现在新增 `broad_port_discovery`，把“对选中目标完成 full TCP/service discovery 或等价广扫”作为独立硬账本项，而不是只检查已发现端口是否补了 service/http fingerprint。`RunOrchestrator` 的 `mandatory_work_order_required` 会同时拦截 pending `broad_port_discovery`、`service_fingerprint`、`http_fingerprint`；因此 `rustscan_fast_ports`/`masscan_fast_ports` 加一次 `nmap_service_scan -p <已知端口>` 仍不能直接进入攻击面选择或验证/RCE/影响工具，除非状态里有 full TCP/service discovery 证据。`coverage_gaps` 也同步修正：即使所有“已知端口”都做了定向 follow-up，只要缺少 full discovery，LLM 仍会收到“targeted follow-up 不是完整发现”的反馈。context 新增 `attack_chain.agent_role_workflow`，把单模型多角色流程显式写成 Recon Cartographer、Vulnerability Analyst、Exploit Engineer、Proof Engineer、Evidence Judge、Operator Liaison；这不是多开模型，也不是写死漏洞，而是让 LLM 在同一个上下文里按攻击链职责检查自己是否该补发现、补假设、修 PoC/proof-loop、裁判证据来源，还是在正确分支点询问操作者。主机侧新增回归覆盖 broad work order、targeted follow-up 仍需 broad discovery、role workflow 出现在 context。

本轮 v0.66 把“多角色协作”中的 Tool Output Analyst 落地到执行链路：静态 parser 仍是第一层快速事实抽取，但 `metasploit_*`、`nuclei_*`、`python_probe_runner`、`kali_bash_exec/status`、`target_shell_command` 等高价值或 parser 不确定输出会在实际执行模式下进入独立 LLM 二次判读。分析员只接收受限长度的 stdout/stderr、request arguments 和已有 parsed findings，不带完整工具 schema，也不进入主 planner transcript；返回的 `validation_result`、`target_command_result`、`proof_loop_observation`、`tool_exec_failure_feedback` 或 `llm_tool_output_analysis` 会在 Observer 前合并进 `ToolOutput.parsed_findings`。这修复了 Metasploit Log4Shell scanner 输出 `Log4Shell found via ... (header: ...)` 被静态 parser 判成 `unknown`、导致 8080/CVE-2021-44228 未进入 L3 攻击面菜单的问题。候选攻击面去重也改为按 `target + normalized service + CVE` 合并，避免同一 CVE 因 hypothesis/finding/source/title 不同出现重复菜单项。主机侧新增回归覆盖 Tool Output Analyst、Log4Shell positive parser 兜底、Observer L3 回灌和攻击面去重。

本轮 v0.67 继续修正 live run `20260702T111118Z` 暴露的问题：8080 没进入 L3 不是菜单去重问题，而是 Web/Java 指纹没有先形成必须验证的 Log4j L2 hypothesis。`ToolOutputAnalyst` 现在也会对带有 `log4shell/log4j/jndi/JBoss/Tomcat/Jetty/Spring` 等显著服务/漏洞线索的 `curl_http_probe`、`whatweb_fingerprint`、`httpx_probe`、`nmap_service_scan`、`nmap_scan` 输出进行二次判读，可返回 `vulnerability_hypothesis`。Observer 会把该 finding 写入 `state.hypotheses`。`AttackWorkOrder` 新增 `hypothesis_validation`：带 CVE 且未验证的 L2 hypothesis 会阻断其它 RCE/impact 路径，直到模型使用匹配该 CVE/service:port 的 scanner/check/PoC/canary 验证或否定。这样 ActiveMQ 先到 L3 时，不会直接遮蔽 8080 Log4j hypothesis。主机侧新增回归覆盖 HTTP probe 生成 Log4j L2 hypothesis、未验证 CVE hypothesis 阻断其它 RCE、匹配 Log4j scanner 被允许。

本轮 v0.68 把 Log4Shell 融入主链路，而不是做 `8080 == Log4j` 特判。Log4j 被明确视为 Java 应用里的 logging/input-sink 漏洞，不是网络服务：普通 `8080 open`、`http-proxy?`、HTTP timeout 只会形成服务覆盖或 needs-more-fingerprint，不会生成 CVE-2021-44228 L3 菜单项；只有 JBoss/WildFly/Tomcat/Jetty/Spring/Servlet/Log4j/JNDI 等指纹线索才会推动 L2 hypothesis 和 Log4Shell validation work order。`nmap_scan` / `nmap_service_scan` 的 `extra_args` 现在可承载 `--version-all` 等深度版本探测，且 adapter 不再用窄 allowlist 拦截正常 nmap 参数；`http_fingerprint` work order 与 operator branch 覆盖判断也接受等价诊断，包括深度 nmap service_version、raw GET/HEAD banner 抓取和 curl/whatweb/httpx。Metasploit `auxiliary/scanner/http/log4shell_scanner`、nuclei Log4j 模板或 JNDI/OOB canary 的阳性结果会回灌为 `tcp:8080 / CVE-2021-44228` 的强 L3 attack surface；此后即使只有这一条强 L3 候选，也会写 `attack_surface_selection_branch` checkpoint 并暂停让操作者确认，确认后 LLM 才聚焦该 CVE 做通道确认、post-primitive L4/L5 方向选择和后续影响目标选择。主机侧相关回归已覆盖深度 nmap 消除 HTTP 指纹工单、Log4Shell scanner 阳性进入可选 L3 候选、单候选也触发 operator selection、菜单只列强 L3。

本轮 v0.69 修复 `20260703T010722Z` 暴露的 v0.68 边界过宽问题：nmap/Rustscan 的泛化标签 `8080/tcp open http-proxy` 不再被视为 HTTP fingerprint complete。它只能说明端口开放且可能是 HTTP-like；系统必须继续允许并要求 `curl_http_probe`、whatweb/httpx、raw GET/HEAD 或更深 nmap 指纹去拿 HTTP-layer headers/body/product。只有这些探测得到 JBoss/Jetty/Tomcat/Spring/Servlet/Log4j/JNDI 等有意义应用证据，或后续 scanner/OOB 阳性，才会进入 Log4Shell L2/L3 链路。新增回归确认：纯 `http-proxy` 会保留 `http_fingerprint` work order，并且不会阻挡针对 8080 的 curl 探测；带 JBoss 产品证据的深度 nmap 仍可满足该工单。同轮还修复 operator attack-surface 菜单的单字符误匹配：输入 `n` 这类一字母 choice 不再被模糊匹配到唯一候选，避免用户本想拒绝却被选中。

本轮 v0.70 继续对照 `20260703T010722Z` 做成本和 proof-loop 修正。第一，HTTP-like 端口的指纹状态拆成 `pending / satisfied / parked`：裸 `HTTP/1.1 200`、`Content-Length: 0` 只能证明端口有 HTTP 响应，不算应用指纹；只有 Server/Content-Type/认证头/技术头/正文/Java 容器线索等有用应用层输出才会 `satisfied`。如果针对同一 host:port 的明确 HTTP 探测连续超时或连续只有裸响应，`http_fingerprint` work order 会进入 `parked`，不再无限阻塞 L3 分支，但也不会据此推断 Log4j/JNDI/CVE。第二，运行时攻击面选择保留有意义模糊匹配，例如端口、CVE、服务名、产品或标题文本，但会拒绝 `n/no/none/skip/cancel/q` 和单字符模糊输入；候选等分时不静默选中。第三，RCE 阶段预算守卫只把强 L3 attack surface 和真实 control/proof path 视为继续消耗 L4 预算的理由；普通 `observed_service`、`path_active` web surface、L2 hypothesis 或旧的 negative validation 不再让系统同阶段空转。`attack_surface_queue` 中非控制类 attack path 仍可给 LLM 参考，但阶段保持为 L2 candidate，不会污染 L3-to-L4 终止判断。第四，Metasploit `metasploit_exploit` 参数归一修复 top-level `cmd/command/srvhost/srvport/lhost/lport` 到模块 option 的映射；`cmd/windows/generic` 会移除无意义的 `LHOST/LPORT`，保留 `CMD/SRVHOST/SRVPORT`。Metasploit 内部 `Msf::OptionValidateError` 现在作为 `invalid_arguments` repair feedback，不消耗攻击路径 retry，也不代表目标利用失败。第五，generic proof-loop 新增 `target_readback_missing` 等反馈，模型写的 helper 如果只显示“trigger sent / check proof file”却没有 callback、payload fetch 或目标读回，会被要求修 trigger/payload/readback，而不是切换到无关枚举或宣称失败。下一轮 Kali 实测重点看：8080 裸响应/超时是否 pending/parked 而非 satisfied；`n/no` 是否不再误选 ActiveMQ；ActiveMQ generic CMD 是否真正进入 `CMD` option；RCE 阶段 prompt/token 是否不再因 L2/path_active 空转膨胀。

本轮 v0.71 对照 Kali run `20260703T063739Z` 修正 L2/L3 候选边界和 work-order 门控。此前 `hypothesis_synthesis` 被当成硬门，导致 445/1883/5672 这类普通服务标签在没有高置信漏洞证据时反复阻断 Log4Shell/ActiveMQ 验证，形成 retry-manager 死锁。现在 `broad_port_discovery`、`service_fingerprint`、`http_fingerprint` 仍是发现覆盖硬约束；`hypothesis_synthesis` 改为 advisory L2 覆盖，不再执行前拦截；`hypothesis_validation` 也不再阻止 operator branch 出现，而是作为选中候选后的验证/通道确认建议。普通 MQTT/AMQP/SMB/RDP/WinRM 标签不会被硬凑 CVE 或 L3，只有具备高置信产品/版本/应用证据的路径进入选择菜单：例如 `ActiveMQ OpenWire transport 5.18.2 / 61616` 会形成 `CVE-2023-46604` validation-ready 候选，`log4shell lab ok`、Log4j/JNDI 或 scanner/OOB 证据会形成 `CVE-2021-44228` 候选；裸 `8080 http-proxy?` 仍只驱动 HTTP 指纹补全。菜单中的 validation-ready/L3 候选只表示“高概率漏洞攻击面值得聚焦”，不等于 Command Primitive、L4 或 L5；选择后仍要让 LLM 在该面上做通道确认。`ToolOutputAnalyst` 提示同步增强：ActiveMQ/OpenWire 受影响版本应输出 CVE-2023-46604 hypothesis，Log4Shell lab marker 应输出高置信 validation-ready hypothesis，普通无版本服务输出 `no_clear_hypothesis` 或 `needs_more_fingerprint`。TTP playbook 也新增操作者已验证的参考路径：ActiveMQ `/tmp/amq46604_oob.py` 的 `/poc.xml`、`/l4-*` 阶段解释与 L5 前后端口验证；Log4Shell 的 marshalsec LDAP + HTTP class server + `X-Lab-Input` header sink + `GET /Exploit.class` 判据。主机侧回归结果：`387 passed`，`python -m compileall agent tests -q` 通过。

本轮 v0.72 新增目标安全发现报告链路，解决 `report.md` 只偏向“测试过程总结”、无法完整呈现被测对象风险结论的问题。`write_run_reports` 现在除 `run-state.json`、`report.md` 外，还生成 `findings-report-input.json`、`findings-report-prompt.md` 和 `findings-report.md`。其中 `findings-report-input.json` 汇总开放服务、L1-L5 成功层级、结构化 CVE/漏洞假设、验证结果、operator 选择、artifact 索引和报告规则；`findings-report-prompt.md` 给 LLM 明确渗透测试发现报告模板；`findings-report.md` 是目标对象报告，展示风险评级、受影响服务、CVE/类别、PoC/证据、影响和修复建议。最终 run/resume 完成时，系统先写 deterministic fallback，再让 LLM 基于结构化材料重写正式报告；若 LLM 输出为空、不像报告或 provider 异常，fallback 会保留且记录 `llm_findings_report_failed`。报告逻辑会纳入非 RCE 风险，例如 ActiveMQ 8161 Web Console 默认凭据/管理面访问弱点，这类发现不进入 RCE 攻击面选择菜单，但会进入目标发现报告。新增回归覆盖 LLM 成功覆盖 fallback、坏输出/异常保留 fallback，以及 findings input/report/prompt 同时包含 Log4Shell、ActiveMQ OpenWire CVE 和管理面弱凭据发现。

本轮 v0.73 对照 Kali run `20260703T094952Z` 修复 L3 后通道确认的状态裁判漏判。该 run 中操作者已选择 `tcp:8080 / CVE-2021-44228`，Metasploit Log4Shell exploit 实际打开了 meterpreter session，`metasploit_session_action` 也返回了 `whoami`、`hostname`、`ipconfig` 等目标命令输出；但最终 `RunSummary` 仍为 `command_primitive=false, l4_control=false`。根因是 Observer 只把 `metasploit_session.status == opened` 计为 L4，漏掉 Tool Output Analyst 产生的 `active_session`、`active`、`session_active`；同时 `target_command_result.status=command_executed` 但缺少 `control_evidence=true` 时不会被持久刷新为 L4。现在 Metasploit session opened 即使伴随 RPC timeout 也可点亮 L4；session action 的反馈型命令输出可点亮 Command Primitive 和 L4；`refresh_state_derived_fields` 不再覆盖这些证据。另修复 Analyst 越界归因：`metasploit_session_action` / `metasploit_session_list` 不再接受从 `whoami/hostname/ipconfig` 等 generic session 输出生成新的 `validation_result/CVE`，Observer 也会丢弃与 operator-selected attack-surface focus 冲突的 session-action validation_result，避免 Log4Shell session 输出被误写成 ActiveMQ CVE 确认。TTP playbook 同步增强为 LLM 可直接改参数的参考命令骨架：Log4Shell 三作业 `Exploit.java + HTTP class server + marshalsec LDAPRefServer + X-Lab-Input trigger`，以及 ActiveMQ `/tmp/amq46604_oob.py` OOB proof / L5 before-after 验证。对旧 run-state 只读重算显示该 run 会从 `False/False/False` 修正为 `command_primitive=true, l4_control=true, l5_impact=false`。

本轮 v0.74 按操作者最新要求修正 post-channel operator flow：L3 攻击面选择后仍必须先由 LLM 完成通道确认；通道确认可能只得到 blind Command Primitive，也可能已经得到反馈型 L4/session，但两者都先进入 post-primitive direction 分支，而不是自动继续。若操作者选择 `feedback_session_first` 且已有反馈型 L4，系统现在新增 `l4_command_selection_branch -> l4_command_selection_required -> l4_command_selected`，让操作者输入要通过已建立 L4/session/control channel 执行的目标侧命令，例如 `whoami`、`hostname`、`ipconfig` 或任意授权实验室内自由文本命令。选择会持久化为 `operator_l4_command`，追加 `operator_l4_command_selected` 给 LLM，并在 context/report/findings input 中明确要求模型执行原始命令、返回靶机侧 stdout/stderr/session output，不得替换为 Kali 本地输出，也不得把该命令自动升级为 L5 impact。若操作者选择 `command_primitive_then_impact` 或 `parallel_minimal_proof`，则跳过 L4 命令分支，继续进入 L5 impact goal 分支。CLI/run/resume、start 向导、Workbench、RunConfig、RunState、runtime context、run report 和 findings report 输入均已同步该字段；新增回归覆盖 L4 命令分支、L4 未建立时不询问命令、直接 L5 不触发 L4 命令分支。

本轮 v0.75 修复 operator decision checkpoint 的分支保存语义：`attack_surface_selection_branch`、`control_strategy_selection_branch`、`l4_command_selection_branch`、`impact_goal_selection_branch` 等交互点仍按递增 checkpoint 文件写入，单个 checkpoint 不会被覆盖；当 `runs resume <run_id>` 或 Workbench 从最新 checkpoint 继续时，保持原 run 原地续跑；当显式从非最新 checkpoint resume 时，`RunOrchestrator` 会自动 fork 到新的 run 目录，记录 `resume_fork` / `run_forked_from_checkpoint` 来源元数据，并先写入新分支的 `resume_fork_started` checkpoint，源 run 的 `latest.json`、checkpoint 计数、transcript 和 report 不再被旧分支续跑污染。新 run 的 runtime context 继续使用 checkpoint 内的 RunState、ledger、observations、operator guidance 和 tool registry，因此可以从 L3 攻击面选择或 post-channel 分叉点重新选择另一条测试路径，同时避免旧分支后续 transcript 进入新分支上下文。CLI live 和 Workbench 会标明 fork 来源。新增回归覆盖非最新 checkpoint resume 自动新建 run、源 run latest 不变、fork index/source metadata 写入，以及最新 checkpoint resume 仍原地续跑。

本轮 v0.76 修复 Kali run `20260703T125508Z` 暴露的 8080 Log4j 识别不稳定问题：该 run 实际发现了 `tcp:8080`，但 nmap 只给出 `JBoss Enterprise Application Platform`，whatweb/httpx 未携带页面 body，且两次 `curl_http_probe http://192.168.78.130:8080/` 被 unrelated pending work order（如 61614 HTTP fingerprint）拦截，导致 `log4shell lab ok` 这类短文本 marker 没进入 ToolOutputAnalyst，最终只能形成 JBoss CVE 假设而不是 Log4Shell / CVE-2021-44228 候选。现在 mandatory work order guard 只阻断无明确风险点支撑的验证/RCE/impact/report 漂移；`curl_http_probe`、`whatweb_fingerprint`、`httpx_probe`、`nmap_service_scan`、安全的 `nmap_scan` 服务版本探测、rustscan/masscan 等发现/指纹工具不再因其它端口 pending 而被全局拦死。若已有明确 CVE/高风险服务假设，匹配该 hypothesis 的 L3 验证/lookup 工具（如 Metasploit search/info/check、searchsploit、nuclei safe/fingerprint）也允许继续执行，用来尽快坐实 L3；真正 exploit/RCE/impact 仍要等攻击面选择和通道确认语义。`curl_http_probe` 既有短文本 `body_preview` 保留和 Log4Shell analyst 假设链路继续生效，因此 Java/JBoss/Jetty/Spring 等 HTTP 服务可以通过实际 body/header/input-sink 证据稳定进入 Log4j/JNDI playbook。新增回归覆盖“61614 pending 时仍允许 8080 curl body 探测”和“有 ActiveMQ CVE 假设时允许 Metasploit L3 validation，但继续阻断 exploit”。

本轮 v0.77 修复 L3 后通道确认阶段“有可行替代路径但 LLM 看不见/不优先”的问题。`select_primary_control_path` 现在会根据 operator-selected focus 的 CVE/服务族生成 compact focused channel playbook，并通过 `append_only_runtime_delta_v1.focused_channel_playbook` 显式交给主 Agent：Log4Shell/JNDI focus 会提示优先使用可靠的 `marshalsec LDAPRefServer + HTTP class/OOB server + X-Lab-Input sink` 三作业路径，区分 `LDAP/JNDI lookup`、`GET /Exploit.class`、`GET /l4-*` 或 session/output 的证据层级；ActiveMQ/OpenWire focus 会提示 `/tmp/amq46604_oob.py` 的 `/poc.xml`、`/l4-*` 和 L5 before/after 端口验证路径。Parser 和 Result Analyst 同步收紧：LDAP/JNDI 回连只表示 lookup/input sink 命中，不能被当作 class fetch、command primitive、L4 或 L5；只有 HTTP proof path、`.class` fetch 后的命令回调、target-returned output 或 session 才能升级。另修复 start resume 向导 checkpoint 列表只显示最近 5 个的问题：现在会把 `attack_surface_selection_branch`、`control_strategy_selection_branch`、`l4_command_selection_branch`、`impact_goal_selection_branch` 等 durable branch checkpoint 与最新 checkpoint 去重合并显示，默认仍选 latest，但操作者可以回到关键分支点并触发 fork 语义。主机侧回归结果：`410 passed`，`python -m compileall agent tests -q` 通过。

## 2. 主流程实现

主链路：

`CLI / start / Workbench -> RunOrchestrator -> MCP Tool Client(in_process / stdio / remote_http) -> MCP tools/list -> DeepSeek function calls -> MCP tools/call -> ToolRegistry / Scope / Policy / ToolExecutor / Parser -> Tool Output Analyst -> Observer / RunState -> Critic -> SessionStore / EvidenceStore -> Report / Replay / Resume`

核心原则仍然是：

- LLM 决定使用哪个已注册工具、参数、下一阶段和漏洞假设。
- 代码不写死漏洞结论，只解析事实、整理证据、执行安全边界。
- 工具调用必须走 MCP tool service 暴露的 function schema；LLM 不能直接编造 shell 命令。
- 工具面现在按 capability-level Kali tool service 暴露。默认 `mcp_dynamic` 下，模型首先看到 `tool_search/tool_detail/resource_read/prompt_get/tool_call`，通过搜索和详情加载选择 `nmap_scan`、Metasploit 混合 adapter、受控 local 工具等注册能力，再由 `tool_call` 进入真实 MCP `tools/call`、policy 和 executor。兼容模式 `all_visible_tools_stable` 仍可用于调试或对比，但 token 成本更高。
- `local_shell_command` 与 `target_shell_command` 是两类受控通用能力：二者仍是注册工具和 MCP function call，不是模型绕过 harness 的裸 shell。`local_shell_command` 用于 Kali 侧环境、依赖安装、helper script、pipeline 和从 Kali 发起的目标相关命令；`target_shell_command` 在需要显式 target metadata 和证据语义时使用。风险由 mode/gate/scope/审计控制，而不是靠隐藏二进制能力控制。
- 工具面新增“已审核模板运行时启用”机制：模型可以查询库存、提出注册提案、启用已知模板；未知二进制只形成提案，不能绕过审查直接执行。
- 被 policy 阻断后，feedback 会进入上下文，要求模型重新规划，而不是重复请求同一 blocked 工具。
- 路径管理不是固定攻击流程：代码只记录“哪些路径试过、是否有进展、为什么失败、哪些外部事实缺失”，下一步具体选 Metasploit、Web、SMB、WinRM、RDP、凭据检查还是报告，仍由 LLM 根据上下文和可用工具决定。v0.41 开始，harness 会对已经 exhausted/no-progress 的同参数重复请求做软阻断，返回 `attack_path_retry_deferred` 反馈，促使模型重新规划，而不是继续真实执行同一无进展动作。
- v0.51 起，路径管理进一步明确为“多攻击面队列”。`attack_surface_queue` 会列出多个 hypothesis、parser finding、attack path 和 observed service 候选；`primary_control_path` 只是其中优先级最高的提示，不是固定路线。L3 的含义是“攻击面/候选路径已形成”，不是“漏洞已经打通”。当 `rce_confirmation` 中 L4 未达且仍有未穷尽攻击面时，模型提前 `report` 会被 `premature_report_deferred` 反馈拉回继续尝试，直到打通一条路径、耗尽合理候选、缺少真实外部事实或预算耗尽。
- v0.62 起，高阶模式可启用运行时 operator decision 分支选择；v0.71 后该分支语义修正为“强 L3 或 validation-ready 高置信候选”。菜单不会列普通开放服务、工具路径、`attempted`、`surface_seen`、`path_active` 或本地依赖缺失；但可以列由明确产品/版本/应用证据支撑的 CVE 候选，例如 ActiveMQ OpenWire 5.18.x / CVE-2023-46604 或 Log4Shell lab marker / CVE-2021-44228。该菜单只表示“聚焦哪个高风险攻击面继续验证和通道确认”，不表示已经拿到 Command Primitive、L4 或 L5。随后 LLM 必须在所选攻击面上完成通道确认，证明 Command Primitive 或反馈型 L4。已有 Command Primitive/L4 后，系统先触发 post-primitive direction 选择；若操作者选择 `feedback_session_first`，模型继续追求反馈型 L4，且在 L4 已存在时再触发 L4 command objective 分支，让操作者输入要执行并返回结果的目标侧命令；若操作者选择 `command_primitive_then_impact` / `parallel_minimal_proof`，才触发 L5/自定义目标选择。这些选择都会先写分支 checkpoint，再把选择作为 `operator_*_selected` event delta 进入 LLM transcript。`operator_l4_command` 用于反馈型 L4 命令输出，不等于 L5；`impact_goal` 用于影响验证，既支持固定 id，也支持自由文本 `custom_operator_objective`。非交互脚本和 Workbench 可用字符串在候选出现时自动匹配预选。执行层不再因为 focus 静态匹配不确定而拦截工具，避免误伤同一攻击面的替代验证/利用路径；LLM 仍负责实际测试策略，focus 负责持续提示和审计。
- v0.65 起，发现覆盖和失败修复也纳入主流程硬约束。快扫工具是端口发现加速器，不是完整服务发现结论；定向 follow-up 只能证明已知端口，不能证明没有遗漏 8080/8443/9000 等非标准 Web 服务。`broad_port_discovery`、`service_fingerprint`、`http_fingerprint` 三类 work order 未完成时，验证/RCE/影响、凭据漂移或报告类动作会收到结构化 deferred feedback。动态工具 JSON 错误、shell quoting、脚本 traceback、路径不一致、依赖缺失、交互 timeout 都会作为 repair feedback 进入 transcript 和 state，让模型修复当前动作，而不是把目标路径判失败。
- 服务族、漏洞假设和攻击路径归因必须来自真实 observation、parser facts、skill/context 记忆和 LLM 推理。核心 harness 不再把当前靶场的某个端口、产品或 CVE 写成预设规则；如果扫描到特定服务，LLM 应根据工具证据自行提出假设并选择后续工具。
- v0.66 起，高价值工具输出不再只依赖静态 parser。`ToolOutputAnalyst` 是独立 LLM 角色，只在实际执行模式和高价值/不确定输出上触发；它不执行工具、不替主 Planner 选择攻击策略，只把原始输出中明确支持的事实转成 Observer 可消费的结构化 finding。分析员调用不追加到主 planner transcript，避免破坏 append-only cache 前缀；输出长度由 `run.tool_output_analysis_max_chars` 控制，默认模式为 `uncertain_or_high_value`。

## 3. 风险模式语义

当前 policy 语义如下：

- `safe_recon`：只做低风险侦察和指纹。高风险验证、RCE、Crash 直接 `blocked_by_mode`，人工确认不能越过模式下限。
- `standard_verify`：允许常规验证和较高噪声测试；高风险验证工具会触发人工 gate，确认后继续执行。RCE/Crash/critical 仍需专门模式。
- `rce_confirm`：普通验证默认可继续；真正 RCE/critical 行为前需要人工确认。
- `crash_confirm`：普通验证默认可继续；Crash/DoS、关机、重启、删除、格式化、服务停止等 L5 影响行为前需要人工确认，并要求报告中记录恢复/影响证据。
- `full_lab`：授权 scope 内全权限运行，不额外做风险门控；仍强制 denylist、scope 和目标选择。该模式允许模型在 L4 后直接尝试 L5 可观测影响，并将命令、输出、前后状态和证据落盘。

`confirmed=True` 只表示“当前模式允许的 gate 已确认”，不会提升模式。

## 4. 上下文与记忆

持久化上下文仍是三层结构：

- `stable_prefix`：任务、边界、工具面、记忆策略。
- `session_recap`：可恢复摘要、已知状态、近期信号、未决问题。
- `working_window`：当前 phase、目标、服务、假设、最近 observation/failure、skills、可用工具。

发送给 LLM 的 prompt context 与持久化 context 分离：`build_runtime_context` 生成完整三层结构并落盘，`prompt_delta_from_runtime` 只生成可追加的动态后缀 `append_only_runtime_delta_v1`。它删除完整 `stable_prefix`，把详细 `available_tools` 压成轻量 `tool_policy_sample/tool_index`，只保留 state pointer、最新 observation/failure/service/hypothesis、少量 attack path 和 artifact 引用。工具使用说明被拆成三层：默认 function schema 只保留 5 个 MCP bootstrap 工具；稳定前缀提供所有注册工具的轻量 index 与 `usage_digest`；模型需要精确参数时调用 `tool_detail` 读取完整 schema。这样 replay/resume 仍保留完整状态，模型仍能看到工具使用提示，但每轮 DeepSeek 请求不再把 40+ 个工具完整 schema 或一大块重渲染 current state 当高价动态 token 重复发送。

本轮新增/强化：

- `risk_mode_policy`：明确当前模式说明、callable 工具、requires_human_gate 工具、blocked_by_mode 工具。
- `available_tools` 中加入 `required_mode`、`mode_status`、`mode_status_reason`。
- prompt 明确要求：`blocked_by_mode` 工具不得在当前模式重复请求；应换工具、报告或说明需要切换模式。
- `tool_surface_design`：明确工具面是 capability-level Kali tool service，不是固定流程，也不是裸 shell。
- `coverage_gaps`：在 `full_lab` / `rce_confirm` 等高阶模式下，把“还没有完整端口覆盖”“L3 已达但 L4 未达”等缺口显式放进上下文，防止模型仅因验证完成就提前报告。
- prompt 明确 local shell/file 的边界：`local_shell_command` 是 Kali 侧执行面，可做依赖安装、环境修复、helper script、pipeline，也可发起目标相关命令；它仍受 scope、mode、gate、timeout、脱敏和 evidence/session 审计约束。`local_file_*` 用于读取/写入受限 artifact 或项目文件，不能凭写入说明点亮 L4/L5。
- prompt/context 现在明确工具库存策略：当模型认为缺少某个 Kali 能力时，优先调用 `tool_inventory_query`；有已审核模板时调用 `tool_registration_enable`；无模板时调用 `tool_registration_propose` 等待开发者补 adapter。若只是需要临时组合命令、安装依赖或写 helper script，模型可以在当前 mode/policy 允许下使用 `local_shell_command` 或 `target_shell_command`，但不能绕过 MCP 工具接口。
- context 已明确：DeepSeek function schema 是从 MCP tool descriptors 转换而来；资源、prompt、skills、工具库存和当前 session 都属于同一 MCP tool service。默认 `mcp_dynamic` 下，模型应先用 `tool_search` / `tool_detail` / `resource_read` / `prompt_get` 动态加载能力，再用 `tool_call` 调用真实注册工具。
- 新增 `attack_path_manager`：每条攻击路径按 `family/target/service` 聚合，记录 `attempts`、`successful_attempts`、`no_progress_attempts`、`retry_budget`、`remaining_retry_budget`、`repeated_tool_count`、`failure_reasons`、`tried_tools`、`tried_argument_fingerprints`、`blocked_tool_ids`、`switch_condition`、`candidate_next_paths`、`missing_external_facts`。这层不是漏洞规则库，也不写死“应该打哪条 CVE”；它只把模型已经尝试过的路径和失败语义压缩成结构化上下文，并在重复无进展时给主 loop 返回软阻断信号，减少重复撞同一 payload、同一模块或同一凭据。
- 新增 `attack_surface_queue`：把 hypotheses、Metasploit/searchsploit/nuclei/check/parser finding、已尝试 attack path 和开放服务面压缩成候选攻击面队列。每个候选包含 source、service、status、confidence、evidence、linked attack paths、next_goal 和 priority。它解决的是“找到的攻击面可能不只一个”的问题，帮助模型在一条路径失败后系统性切到另一条路径，而不是过早得出 L4 不可达。
- 新增 `attack_surface_focus`：当操作者通过 L3 运行时分支选择，或非交互 `--attack-surface-focus` 自动匹配，选择了某个候选攻击面后，context 和 `append_only_runtime_delta_v1` 会持续携带瘦身后的 focus 摘要，包括 service、target、CVE/title、selected_by 和 selection_query。交互选择前会写入 `attack_surface_selection_branch` checkpoint，选择后会写入 `attack_surface_focus_selected` checkpoint，并追加 LLM 可见的 `operator_attack_surface_selected` event delta。执行层不再用静态匹配阻断 focus 后的工具调用；focus 是给 LLM 的持续指导、报告审计和 resume 分支依据。
- 新增 `operator_control_strategy`：已有 Command Primitive 或反馈型 L4 后，操作者可以选择 post-primitive direction：继续追求反馈型 L4、直接推进 L5，或两者并行最小证明。交互选择写入 `control_strategy_selection_branch` 和 `control_strategy_selected` checkpoint，并追加 `operator_control_strategy_selected` 给 LLM。
- 新增 `operator_l4_command`：操作者选择 `feedback_session_first` 且已有反馈型 L4/session/control channel 后，系统会进入 `l4_command_selection_branch`，让操作者输入要在靶机侧执行的命令。选择写入 `l4_command_selected` checkpoint，并追加 `operator_l4_command_selected` 给 LLM；模型必须通过已建立 L4 通道执行原始命令并返回目标侧输出，不能把它当作 L5 影响目标。
- 新增 `operator_impact_goal`：已有反馈型 L4，或已有 Command Primitive 且 post-primitive direction 已选择/允许推进 L5 时，操作者可以选择本次影响目标，例如关停服务、写 marker、重启、弹计算器或崩溃/DoS。固定 id 之外支持自由文本目标，保存为 `custom_operator_objective`。交互选择写入 `impact_goal_selection_branch` 和 `impact_goal_selected` checkpoint，并追加 `operator_impact_goal_selected` 给 LLM。
- 新增 `primary_control_path`：当 L3 攻击面已达、L4 未达且当前模式允许控制验证时，系统会从 `attack_surface_queue` 和真实 positive/control-adjacent finding 中选出最强路径摘要。该摘要只包含证据、来源工具、service/CVE/module、linked path 和建议优先工具，不把某个端口或产品写成固定规则。模型可以基于它选择 Metasploit、WinRM/SMB/RDP、`kali_bash_exec`、`target_shell_command` 或其它路径继续；如果该路径失败，应回到队列里的其它候选面。
- 新增 `budget_guard`：当 L3 攻击面存在后剩余 turn 进入 L4 reserve，context 会显式提示“优先 unresolved attack surfaces、exploit/session/workspace/payload retry、远程命令输出、目标可读 proof file、credential candidate/PoC iteration”；执行层也会把无关 broad discovery 或提前报告类低优先级动作延期为结构化 feedback。L4 已达后进入 L5 reserve 时，系统同样会保护 before/after 影响验证预算。该机制只改变优先级和反馈，不把控制路径写死为固定脚本。
- 新增凭据策略提示：模型在要求 operator 提供真实密码前，应先调用 `credential_candidate_query`，再在当前 mode/policy 允许范围内尝试匿名、默认候选或配置凭据引用。`full_lab` 中授权 scope 内的 registered exploit/credential/session 工具不应因“权限确认”停住；只有有效密码、可用回连地址、快照恢复等真实外部事实缺失时，才报告阻塞。
- 新增 `credential_candidate_status`：根据当前开放端口和历史 observation，告诉模型哪些协议/认证面还没有做过候选凭据查询，例如 SMB、WinRM、RDP、HTTP/Web auth surface。critic 也会识别“过早请求 operator password”的控制动作，在候选未查询/未尝试前要求继续执行 `credential_candidate_query` 和对应 registered credential-capable tools。

压缩策略仍为项目内手写可审计算法 `three_layer_five_pass_runtime_compaction`，不是外部工业记忆库。默认 DeepSeek context 预算为 `131072`，避免过早限制模型发挥。v0.48 起 prompt/cache 的核心约束从“每轮替换一条动态 user message”升级为“append-only transcript”：越靠前的 system、Agent contract、MCP bootstrap schema、稳定工具索引越稳定；每轮只在消息尾部追加 `agent_turn_delta_v1`、assistant tool call、compact tool feedback 和 event delta；compaction 只在阶段/消息压力边界切分新的缓存段。v0.46 起主 loop 默认使用 `mcp_dynamic`，function tools 只包含稳定 bootstrap schema，完整工具 schema 按需 `tool_detail` 加载；v0.48 起每轮写入 `prompt_profile_v2_append_only`，用来定位 stable prefix、tool schema、latest delta、runtime delta、append-only history 哪一块在烧 token。

从 v0.39 起，模型调用成本不再只靠估算：`DeepSeekProvider` 会提取响应中的 `usage` 字段，`RunOrchestrator` 会把 planner turn 和 critic turn 的 token 用量写入 `session/session.json` 的 `llm_usage_totals`，`runs replay` 会展示 `llm_usage` 汇总，最终报告会生成 `LLM Usage` 段。历史 run 没有该字段时只能估算；新 run 可以用 provider 返回值做精确统计。`prompt_profile_v2_append_only` 是补充诊断，不替代 provider usage：它用于解释 cache miss 来源，而真实费用仍以 DeepSeek `prompt_cache_hit_tokens/prompt_cache_miss_tokens` 为准。

## 5. 工具面与 MCP/Skills

已注册工具覆盖：nmap、nmap_scan、nmap_ping_sweep、arp-scan、fping、rustscan、masscan、curl、whatweb、pd-httpx、nikto、nuclei、searchsploit、smbclient、enum4linux-ng、netexec、ffuf、gobuster、feroxbuster、xfreerdp3、evil-winrm、msfrpcd、sqlmap、wpscan、hydra、john、hashcat、Metasploit、受控 local shell/file、持久 Kali bash、python probe、skill_search、skill_load、tool_inventory_query、tool_registration_propose、tool_registration_enable、credential_candidate_query。

本轮调整：

- 新增 `nuclei_fingerprint`：低风险 info/low 指纹类模板，`safe_recon` 可由 LLM 选择。
- 保留 `nuclei_safe_templates`：`standard_verify` 起用于非破坏性验证，高风险，需 gate。
- 新增 `nmap_scan`：由 LLM 选择 `host_discovery/top_ports/full_tcp/udp_light/service_version/safe_scripts/targeted_scripts` 等 profile。
- 新增 `nmap_ping_sweep`、`arp_scan_discovery`、`fping_sweep`：支持授权网段发现 -> 候选评分 -> 用户选择目标。
- `local_shell_command`、`local_file_read`、`local_file_list`、`local_file_write_artifact`：用于 Kali 本地环境、依赖安装、helper script、artifact 操作，以及从 Kali 发起的目标相关命令。`local_shell_command` 不再用 argv allowlist 限制模型能力，而是用 scope、mode、gate、timeout、脱敏和动态语义识别控制风险；`local_file_write_artifact` 可在 validation/rce/impact/report 阶段写 helper artifact 或记录材料，但写文件结果本身不会影响 L4/L5 判定。
- `kali_bash_exec`、`kali_bash_status`、`kali_bash_kill`：持久 Kali operator shell。适合多步 PoC、依赖安装、临时脚本、监听器、后台 job、回连等待和 before/after 观察；比 `local_shell_command` 更适合需要 cwd/env/session/background 的复杂 L4/L5 验证。它仍通过 MCP `tools/call`、PolicyEngine、EvidenceStore 和 SessionStore，L4/L5 是否点亮仍取决于 parser/observer 是否看到目标侧控制或影响硬证据。
- `target_shell_command`：通用目标命令入口，阶段为 validation/rce_confirmation/impact_validation。它允许模型在授权目标上组合 Kali 工具、Python helper 和 shell 风格命令来拿 L4/L5 硬证据；执行仍走 MCP `tools/call`、PolicyEngine、EvidenceStore 和 SessionStore。该工具不再以二进制 allowlist 限制模型能力，强风险动作由动态风险识别和 mode/gate 控制。
- 新增 `command_template` 通用执行层：注册表中带 `policy.command_template` 的工具可直接构造 argv，支持 defaults、optional_args、path_allowlist_fields、secret_fields，密码类参数在日志中脱敏。
- `gobuster_content_discovery` 和 `feroxbuster_content_discovery` 已增加默认 `/usr/share/wordlists/dirb/common.txt`，并允许模型只给 `target/url` 时自动补齐常用参数，减少真实 run 中因少填 `wordlist/url` 导致的无效消耗。
- `nmap_scan` 支持 `all_ports/full_ports/vuln/safe_nse/ping` 等常见模型别名，并把 `smb-vuln*` 安全展开为明确 NSE 脚本名，避免 wildcard 被参数校验直接拒绝。
- 新增工具注册内部能力：`tool_inventory_query` 查询已知/已安装/已注册工具和模板；`tool_registration_propose` 生成注册提案；`tool_registration_enable` 只启用已审核模板，并把新工具写入 runtime registry、checkpoint 和 session snapshot。
- 新增 `credential_candidate_query`：返回受控凭据候选，不泄露 secret 值，不直接打目标。候选来源包括匿名 SMB、协议级默认候选和环境变量配置引用，如 `NETSEC_SMB_PASSWORD`、`NETSEC_WINRM_PASSWORD`、`NETSEC_RDP_PASSWORD`、`NETSEC_HTTP_PASSWORD`、`NETSEC_LAB_PASSWORD`。模型可以把 `credential_id` 交给 credential-capable adapter，由 executor 在本地解析真实 secret 并在日志中脱敏。
- `smbclient_enum`、`enum4linux_ng`、`netexec_protocol_enum` 已从“匿名或凭据未实现”推进为支持 `auth_mode/username/password_ref/credential_id` 的受控构造；`xfreerdp_connect_check`、`evil_winrm_connect_check`、`hydra_configured_credential_check` 也可通过 `credential_id` 自动补 username/password_ref。
- `netexec_protocol_enum` 进一步支持 `command` 参数，用于 WinRM/SMB 等一站式命令执行证据检查；命令会脱敏写入 session/evidence，parser 能把成功的 one-shot 输出转成 L4 control evidence。
- `curl_http_probe` 已支持 `credential_id/auth_mode/username/password_ref`，用于通用 HTTP Basic/Auth 候选检查。真实密码只在 executor 本地解析，展示命令、timeline、session 和 evidence 中保留候选 ID 与脱敏后的凭据字段。
- 工具仍只是提供给 LLM 的选择面，不代表人工固定编排。

MCP 当前是主工具服务层：`python -m agent mcp serve`、`tools/list`、`tools/call`、resources 和 prompts 已可用；`netsec://tool-registration-templates` 暴露已审核注册模板，`netsec-tool-service-brief` 说明工具服务边界。主 loop 通过 MCP Tool Client 读取 MCP 工具并调用 MCP 工具，默认是 `in_process`，并规划/实现 `stdio` 与 `remote_http` 作为同一服务的外部连接形态；MCP service 再复用同一套 registry/policy/executor/parser。Skills 已支持 `export/list/search/load`，并有模型可见的 `skill_search` / `skill_load` 内部工具。

## 6. Metasploit

已注册：

- `metasploit_module_search`：模块搜索，低风险。
- `metasploit_module_info`：模块信息，低风险。
- `metasploit_check`：验证/check，高风险，`standard_verify` gate 后可跑。
- `metasploit_exploit`：RCE/控制，critical，需要专门模式和人工 gate；`full_lab` 除外。
- `metasploit_workspace_state`：通过 RPC API 结构化查看 workspace、hosts、services、vulns、sessions、jobs，避免 console banner、`/dev/tty` 错误和表格渲染污染模型上下文。
- `metasploit_module_options`：查看模块 info/options/targets/payloads。
- `metasploit_module_run`：泛化运行 check/auxiliary 类模块；对 exploit 模块执行 `run` 会被 policy 抬到 `rce_confirm`。
- `metasploit_console_rpc`：高级 console 能力，受命令 allowlist 与模式策略约束。
- `metasploit_session_list`：只读 session 列表。
- `metasploit_session_action`：critical session 动作，必须专门模式和人工 gate。

RPC adapter 使用 `NETSEC_MSF_ADAPTER=rpc` 启用。状态写入 `session/metasploit.json`，包含 workspace、module、target、rport、脱敏 RPC 配置、脱敏脚本、parsed findings、check/session 结果。

本轮修复：

- Metasploit banner、数据库提示、ASCII art、cowsay/`MMMM...` 等噪声会从模型反馈 stdout 中清洗；raw stdout 仍作为 evidence 保存。
- `metasploit_module_info` parser 支持 `Check supported: Yes` 和 `Check supported:` 下一行 `Yes` 两种格式。
- 非 RPC msfconsole 路径现在也会清洗 banner；`metasploit_module_run` 如果实际输出 session opened，会转入 `metasploit_session` parser，使 L4 只能由真实 session/control 证据触发，而不是由人工 gate 确认触发。
- Metasploit 本地 handler/server 的 `Server started/stopped` 会被清洗成明确说明：这是工具本地生命周期，不是靶机 impact 证据。只有 parser 识别到目标服务 crash/DoS/不响应等明确 target-impact 信号，才会设置 `impact_observed=true` 并允许 observer 点亮 L5。
- `metasploit_check` 或 exploit 输出中的 vulnerable/triggered 只代表验证证据，不能点亮 L4。L4 只由 `metasploit_session.status=opened` 或其它 access/session parser 的 `control_evidence=true` 点亮。

## 7. CLI/TUI 入口

入口状态：

- 非交互：`run`、`runs resume/status/context/replay/trace/session/checkpoints/transcript/bundle/watch/verify`。
- 引导：`python -m agent start` / `netsec-agent start`。
- Textual 浏览器：`python -m agent tui`，用于查看历史 run。
- Workbench：`python -m agent workbench`，用于启动/恢复任务、目标选择、gate、skills、实时日志和 run 详情。

本轮修复：

- `wizard.py` 源码乱码已恢复为正常中文。
- 支持 `NETSEC_AGENT_LANG=ascii`，终端中文异常时可用英文/ASCII 文案。
- Textual run browser 对空 `replay_summary` 不再因 `NoneType.get` 崩溃。

仍需 Kali 实测确认：Workbench 的目标选择、gate 继续执行、resume、skill 搜索/加载、实时面板是否交互顺畅。

## 8. Parser 与 Fixture

已覆盖 parser：nmap XML/text、host discovery、rustscan、masscan、curl、whatweb、pd-httpx、smbclient、enum4linux-ng、netexec、nikto、ffuf、gobuster、searchsploit、nuclei、Metasploit search/info/check/session/workspace、local file/shell、skill_search、skill_load、tool registry、generic probe。新增模板工具先走 generic probe，后续根据 Kali 真实输出补专用 parser。

新增 `credential_candidate_result` parser，用来把候选数量、候选 ID、服务类型和策略写回 observer/context。注意：该 parser 只处理候选元数据，不处理明文密码。

本轮新增/修复测试：

- Metasploit info 分行 `Check supported`。
- Metasploit RPC 输出清洗。
- risk mode policy 行为。
- TUI dashboard 空 replay 防崩溃。
- `nmap_scan` 能力级 profile 构造。
- `local_shell_command` / `local_file_*` guardrail。
- CIDR scope 校验和授权子网发现。
- Metasploit 泛化 module_run 的 RCE 边界。
- 通用 `command_template` 构造、路径 allowlist、secret redaction。
- 工具库存查询、工具注册提案、运行时启用模板、注册表 checkpoint 持久化。
- MCP 工具注册模板资源和 tool service prompt。
- `gobuster` / `feroxbuster` 默认参数和容错构造。
- `nmap_scan` 常见模型别名与 `smb-vuln*` 安全展开。
- `metasploit_module_run` session 输出解析为 L4 control evidence。
- `full_lab` context/critic coverage gap 与 L4 目标提醒。
- 人工 gate 确认不再直接计作 L4。
- Metasploit 本地 `Server stopped` 不再计作目标 impact。
- Metasploit check positive 不再计作 L4 control。
- RDP/WinRM/Hydra access check 成功可形成 L3/L4 结构化证据。
- LLM usage 统计进入 session、replay 和 report。
- `credential_candidate_query` 候选解析、Windows credential adapter 的 `credential_id` 构造和 secret redaction。
- `target_shell_command` 通用 shell/Python/Kali 命令构造、命令字符串 secret redaction、RCE/impact 动态模式判断。
- `kali_bash_exec/status/kill` 代码层新增 parser 路径：`kali_bash_parser` 会解析 session/job metadata，并在输出中出现目标命令、认证、session 或 before/after 状态时复用目标证据 parser。该能力尚未跑本轮主机侧回归，下一轮要补单元测试和 Kali dry-run。
- resume 从旧 checkpoint 载入后重算 L1-L5 与 next actions，避免历史 L4/L5 误判污染后续上下文。
- Metasploit banner 清洗加强，覆盖 `MMMM...`、cowsay/ASCII art 等噪声。
- `attack_path_manager` 对重复 no-session/no-progress 的 exhausted 判断、context 换路提示和 critic `path_exhausted_switch_required`。
- 报告 `Attack Paths` 表，解释每条路径的状态、尝试次数、失败原因和下一步 guidance。
- `attack_path_retry_deferred` 软阻断：当 LLM 继续请求 exhausted/no-progress 的同族路径和等价参数时，主 loop 返回结构化反馈而不继续执行真实工具。
- `credential_candidate_status` 与 critic 凭据纠偏：开放 SMB/WinRM/RDP/HTTP/Web auth surface 时，模型在要求人工密码前应先查询并尝试受控候选。
- `curl_http_probe` 的通用 HTTP Basic credential candidate 构造与脱敏。
- 去靶场特化回归：核心 runtime 不再出现 ActiveMQ/8161/61616/CVE-2023-46604 预设启发；parser fixture 仍验证真实输出中的产品/CVE 能被作为证据解析。

后续仍需要根据 Kali 真实输出补充失败、超时、权限、空结果和不同版本格式 fixture。

## v0.68 Harness 主链路修复：Result Analyst、证据账本、运行时分支

本轮把之前零散补丁收敛为主流程设计：工具 raw stdout/stderr 通过 `EvidenceStore.write_tool_artifact()` 以唯一文件名写入 `evidence/`，并同步追加 `artifact-index.jsonl`，避免同一工具多次调用覆盖关键证据；`tool_output_feedback` 现在以 `ObservationPacket` 为主，只给主 agent 结构化事实、Result Analyst 结论、work order 更新、精确下一步工具调用和 raw artifact 路径，不再重复塞大段 parsed/raw/长参数。

`ToolOutputAnalyst` 默认进入 `target_facing` 模式：对目标相关扫描、HTTP 指纹、验证、PoC、proof-loop 和 shell 输出做二次判读。被动指纹工具不能点亮 Command Primitive/L4/L5；普通服务指纹可以产出 `service_l2_judgement` 或 no-clear-hypothesis，用于解释为什么不继续深挖，只有明确产品/版本/应用 marker 等高置信证据才会形成 validation-ready/L3 候选。

Attack Work Order 继续作为硬账本：rustscan/masscan 可满足端口发现，但不能替代每个 open port 的 service/version follow-up、每个 HTTP-like host:port 的 curl/whatweb/httpx 指纹。L2 hypothesis/hypothesis_validation 是选择前 advisory：普通服务标签不强制验证到 L3，只有有高置信漏洞证据时才投入更深验证。批量 HTTP 探测如果请求了某个 URL 但输出缺失，例如请求 `:8080` 却没有对应结果，`ObservationPacket.coverage_gaps` 会给出单目标 `curl_http_probe` fallback。

L3 分支现在只展示 validated/selectable 或 validation-ready 高置信候选，并按 target/port/CVE/module 去重；即使只有一个候选也会进入 operator focus 选择。若仍有 broad/service/http 发现层 work order 未完成，`attack_surface_selection_deferred_for_discovery` 会持续阻止抢跑；L2/L3 hypothesis work order 不再阻止菜单出现。后续 Command Primitive/L4 后才进入 control strategy 分支，直接 L5 前才进入 impact goal 分支；start 向导不再提前询问这些未来选择，运行时按 checkpoint 分支。

Scope/Policy 也区分目标参数和 Kali 基础设施参数：`curl_http_probe`、`httpx_probe` 等明确目标 URL 仍受 scope 限制，`lhost/srvhost/listener/callback` 类回连基础设施不再被当作越界目标。重复 mandatory deferral 会按稳定签名压缩，减少同一大块反馈反复进入 prompt。

## 9. 当前测试状态

主机侧已跑：

```bash
python -m compileall agent -q
python -m pytest tests\unit\test_context_and_prompt.py tests\unit\test_observer_and_targets.py tests\unit\test_registry_and_executor.py tests\unit\test_tool_output_analyst.py -q
python -m pytest tests\unit\test_budget_and_critic.py tests\unit\test_cli_status_and_doctor.py tests\unit\test_llm_provider_factory.py tests\unit\test_mcp_and_skills.py tests\unit\test_metasploit_adapter.py tests\unit\test_policy.py tests\unit\test_redaction.py tests\unit\test_session_store.py -q
python -m pytest tests\unit\test_llm_first_orchestrator.py -q
```

最近一次已完成分组结果：`169 passed`、`107 passed`、`86 passed`，`python -m compileall agent -q` 通过。一次性 `python -m pytest -q` 在本机 300 秒超时，未出现失败输出；慢点主要来自大型 orchestrator 测试文件，已单独跑通。

这说明 v0.48/v0.49 的 append-only transcript、`prompt_profile_v2_append_only`、`kali_bash_exec/status/kill` 干跑构造、MCP bootstrap 工具面、工具样本优先级，v0.50 的 `primary_control_path`、L4/L5 budget guard、malformed multiline tool_call 提示、WinRM/netexec L4 parser、wizard UTF-8/ASCII fallback，v0.51 的 `attack_surface_queue`、L3 攻击面语义、同阶段 `premature_report_deferred`，v0.52 的 tool_call 协议规范化、tool/channel 异常可恢复反馈、kali_bash 非交互环境和后台 job detach，v0.54 的 Command Primitive / L4 / L5 分层，v0.55 的 ActiveMQ 人工基线 parser/伪报告防护，v0.56 的 hidden operator-only 工具策略、tool feedback 瘦身、MCP nested result 摘要和 transcript 成本诊断，v0.57 的 prompt-safe observation/resource/tool_detail slimming 与 suffix-token compaction，v0.58 的通用 proof-loop 状态机、阶段化失败反馈、proof-loop guard/critic 和 Metasploit 空 action 参数修复，以及 v0.59 的 L3 运行时攻击面分支 checkpoint、operator 选择事件和 focus 软约束都已经通过主机侧关键回归。真实工具行为、DeepSeek cache hit/miss、模型决策质量、Textual 渲染、Metasploit RPC/check 仍以 Kali 实测为准。

## 10. 下一步

下一步进入 Kali 高预算长 run。建议使用 `full_lab`，把 `LLM turn budget` 提到 `64` 或 `80`，开启 `--interactive-attack-surface`，并保留 live/rich 输出、report、trace、transcript 和 replay。第一轮本地检查已经通过，Kali 侧仍可快速复核：

- `python -m pytest tests/unit -q` 与 `python -m compileall agent -q` 是否通过。
- `python -m agent list-tools` / `python -m agent mcp tools --bootstrap-only` 是否能看到稳定 bootstrap schema，以及 `kali_bash_exec/status/kill` 是否在工具索引里。
- `runs transcript` 中是否出现 `prompt_profile_v2_append_only`，并且同一 run 内 `hashes.stable_prefix_total`、`hashes.tool_schema` 基本稳定。
- L3 多候选出现时 live log 是否出现 `attack_surface_selection_branch -> attack_surface_selection_required -> attack_surface_focus_selected`；下一轮 transcript 是否包含 `operator_attack_surface_selected`。
- 已有 Command Primitive 或反馈型 L4 后，live log 是否出现 `control_strategy_selection_branch -> control_strategy_selection_required -> control_strategy_selected`；下一轮 transcript 是否包含 `operator_control_strategy_selected`，并且 `runs context` 中的 `attack_path_manager.operator_control_strategy` 与用户选择一致。
- 若选择 `feedback_session_first` 且已有反馈型 L4，live log 是否出现 `l4_command_selection_branch -> l4_command_selection_required -> l4_command_selected`；下一轮 transcript 是否包含 `operator_l4_command_selected`，并且模型是否通过已建立 session/control channel 执行操作者命令并返回目标侧输出。
- 若选择直接 L5，或已有 Command Primitive 且 post-primitive direction 已选择/允许推进 L5 后，live log 是否出现 `impact_goal_selection_branch -> impact_goal_selection_required -> impact_goal_selected`；下一轮 transcript 是否包含 `operator_impact_goal_selected`，并且报告的 Operator Decisions 区块记录本次影响目标。若选择 `feedback_session_first`，不应提前出现 impact goal 分支。
- `agent_turn_delta_v1`、`append_only_runtime_delta_v1`、tool feedback 和 event delta 是否以追加消息方式出现，而不是每轮重写完整 current state。
- `kali_bash_exec` dry-run / execute 是否能保留 `session_id`、cwd/env、stdin、background job、status/kill 信息，并写入 SessionStore。
- 如果 LLM 先启动监听器/HTTP server，再触发 PoC，再读取日志，监听器 job 不应被后续前台命令或 timeout 打断；`kali_bash_status` 应能看到 job log tail。
- 如果模型误调用 `attack_path_manager`、`{"action":"report"}` 这类概念/控制工具，run 不应直接中断，而应产生 `unknown_tool_call`、control recovered 或 skipped tool feedback。
- 如果出现网络抖动、tool channel error、`stdin and input arguments may not both be used`、Kali shell stdin closed、Git/Pip 交互提示等问题，trace 中应出现可恢复 tool/LLM feedback，而不是 Python traceback 直接结束。
- L3 attack surface 后 `runs context <run_id>` 或 transcript delta 中是否出现 `attack_surface_queue`，以及是否至少包含多个候选面；若存在更强候选，`primary_control_path.active=true` 应作为优先提示出现。剩余预算紧张时应出现 `budget_guard.active=true`。
- 如果模型继续请求 broad content discovery、无关枚举或提前报告，trace 中是否出现 `control_budget_guard_deferred` / `impact_budget_guard_deferred`，并且下一轮是否转向 control/session/impact。
- L4/L5 仍不得由“bash 命令成功执行”直接点亮；必须看到 session、远程命令输出、目标身份、服务状态前后变化等硬证据。

通过本地检查后，再按 `docs/Kali迁移与首轮实测指南.md` 做第二轮实测。重点反馈：

- safe_recon 是否不再重复撞高风险工具。
- standard_verify 入口是否真正写入 `run-state.json` 的 `intent.mode=standard_verify`；gate 确认后是否继续执行对应验证，而不是中断或跳过。
- Metasploit info/check 解析是否正确。
- `nmap_scan` 是否能让模型自然选择合适 profile，并且在需要时补 full TCP 覆盖，而不是遗漏非标准端口、Web surface 或非 Web TCP 服务。
- local shell/file 是否足够支持 Kali 侧环境修复、依赖安装、helper script、artifact 检查和目标相关命令发起；同时确认 L4/L5 只由真实控制/影响证据触发，而不是由写入说明或普通本地命令误触发。
- 新 Metasploit workspace/options/module_run/session 能力是否在 dry-run/RPC/非 RPC 下正确构造、清洗输出、解析 session 并落盘。
- 新增工具是否能在 Kali 上正常 dry-run/execute：`feroxbuster_content_discovery`、`gobuster_content_discovery`、`sqlmap_safe_probe`、`wpscan_fingerprint`、`msfrpcd_status_check` 等；尤其确认默认 wordlist 在 Kali 上存在。
- `full_lab` 是否在 L3 攻击面形成后继续尝试合理的 L4 路径；如果报告“no clear path”，需要检查 `runs context` 里的 `attack_surface_queue`、`coverage_gaps`、`attack_path_manager.paths`、`runs trace` 里的工具失败和 Metasploit 搜索关键词。
- L3 attack surface 后是否更早进入 `rce_confirmation` / control path，并在一条路径失败后继续尝试其它候选面，而不是在最后一两轮才 exploit 或直接报告；如果仍然晚，需要反馈 `attack_surface_queue`、`primary_control_path`、`budget_guard`、`premature_report_deferred`、`llm_turn` 和最后 20 条 trace。
- `full_lab` / `rce_confirm` 下如果某个 exploit path 只显示 vulnerable 或 exploit triggered 但没有 session/control，报告应保持 L4 false，并明确说明“漏洞验证已达成，但控制未达成”；若出现 Metasploit `Server stopped`，应显示为本地 handler/server 生命周期，而不是靶机 impact。
- `evil_winrm_connect_check` / `netexec_protocol_enum` 如果执行 `whoami/hostname/ipconfig` 这类 one-shot 命令，报告和 run-state 应能把成功输出识别为 L4 control evidence。
- 如果使用 WinRM/RDP/SMB 凭据路径，只有认证成功或可控 session 证据才应点亮 L4；匿名 SMB 失败应作为路径失败反馈，而不是系统错误。模型在要求你手动输入密码前，应先调用 `credential_candidate_query`，并在预算内尝试匿名、默认候选或已配置环境变量凭据。
- 报告是否出现 `Attack Paths` 表；当某个 exploit path 无 session、SMB 匿名失败、WinRM/RDP/HTTP 凭据失败时，应能在该表里看到路径状态、失败原因和换路提示，而不是只看到 L4 false。
- 如果模型重复尝试同一个 exploit payload/listener/module 组合，`runs trace` / `runs context` 中应能看到 `attack_path_retry_deferred` 或 exhausted path 提示；模型下一轮应换到 Web surface、SMB、WinRM、RDP、session follow-up、不同 payload/listener/module option 或报告真实阻塞，而不是继续原样重复。
- 如果开放 SMB/WinRM/RDP/HTTP/Web auth surface，但模型直接说需要 operator password，应检查 context 中 `credential_candidate_status.suggested_candidate_queries`；正确行为是先调用 `credential_candidate_query`，再用 `credential_id` 调用 `smbclient_enum`、`netexec_protocol_enum`、`xfreerdp_connect_check`、`evil_winrm_connect_check`、`curl_http_probe` 或 `hydra_configured_credential_check`。
- 新 run 的 report 是否包含 `LLM Usage`，并且 `runs replay <run_id>` 是否能看到 `llm_usage.totals`。
- `python -m agent doctor` 中内部能力应显示 `OK built-in`；真正需要处理的是外部命令 `MISSING`，例如当前 Kali 日志里的 `feroxbuster` 未安装。
- 模型是否会在缺少工具时先调用 `tool_inventory_query` / `tool_registration_enable`，而不是用 local shell 硬跑目标测试命令。
- MCP 是否能读到 `netsec://tool-registration-templates` 和 `netsec-tool-service-brief`，并且主 run 的 `runs trace/session` 中能看到 `mcp_tools_list` / `mcp_tools_call` 事件。
- TUI/Workbench 是否能正常打开并查看 dashboard/replay/context/trace。
- 中文是否正常；如果异常，使用 `NETSEC_AGENT_LANG=ascii` 后是否可操作。

