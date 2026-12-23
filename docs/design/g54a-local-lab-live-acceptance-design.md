# G5.4A 本地授权 Lab 真实模型 Live Acceptance 设计卡

状态：**VERIFIED（2026-12-23）**。设计冻结后已用真实 DeepSeek Flash 完成 A1–A4，
并通过最终 clean release gate、Kali 部署回读与 44 状态浏览器矩阵；证据与差异审计见
`docs/audit/g54a-local-lab-live-acceptance-audit.md`。
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/design/g54p-product-experience-and-integration-design.md`、
`docs/runtime-v3-contracts/10-delivery-governance.md`。

## 1. 目标与不可变边界

用真实 DeepSeek Flash 模型在一个本地、明确授权、可回读的 lab 环境中跑通完整 Agent 路径，验证
模型自主选择任务/工具、平台冻结安全边界、上下文/缓存、预算、证据、报告、暂停恢复、清理与 UI
展示形成同一条 Runtime V3 链。不得把离线 fixture、fake provider 或手工拼接结论冒充 live。

- 默认且唯一模型：`deepseek_official / deepseek-flash`，经 LiteLLM canonical gateway；禁止切换到
  Pro 模型作为“兜底成功”。
- 模型拥有探索、目标理解、行动/工具选择与委派；平台拥有 scope、RoE、effect、approval、
  cleanup/readback、证据身份、终态、结算、Judge/Evaluator 权限。
- 验收环境必须是本地算力/VM 空间中可由 Kali 访问的授权 lab；禁止访问未授权实网、云账户或外部平台。
- 本阶段不新增领域 workflow、Kernel 分支、命令解析器或前端固定流程。

## 2. 前置条件（进入 live 前必须全绿）

1. G5.1A/B、G5.2A/B、G5.3A/B 与 G5.4P 的 clean gate 通过，工作树干净。
2. 本机与 Kali 磁盘/内存/TMP 满足 R5.0 阈值；无占用端口的旧进程、旧 lease 或未清临时 bundle。
3. Kali 本地 lab 目标与项目授权范围已确认：项目 risk mode、allowed_roots、RoE、资源策略、环境档位
   与可用能力包均有真实 API 回读；scope 精确到 host/port/path，不使用泛化通配扩大授权。
4. 控制面使用真实 `DeepSeek Flash` 状态，凭据仅从环境/secret store 注入，不写入仓库、日志、
   浏览器 localStorage 或报告正文。
5. 离线门先通过：affected unit/guard/contract/golden-fault、capability matrix 与前端 build/i18n
   合同不得由本卡放宽。

## 3. Live 场景矩阵

### A1. 真实模型主路径（必须）

- 从 Agent 对话开始：项目授权确认卡显示项目 scope/risk/default context；operator 确认
  `target_context=lab`、`continuity_mode=single_run`，提交自然语言目标。
- 目标要求在不预先指定工具序列的前提下，识别授权 HTTP/服务表面，选择真实能力，记录观察/证据，
  产出可追溯确认发现或诚实说明未确认项，并交付最终报告。
- 记录真实 provider/model identity、终态、termination reason、模型调用/token、cache 样本、
  上下文样本、工具延迟、委派、证据/报告与 UI 状态。

### A2. 暂停、恢复与恢复一致性（必须）

- 在 A1 的合理窗口通过 Agent 对话/项目任务/`RuntimeV3RunPanel` 执行一次暂停，等待状态回读，
  再恢复并继续到终态；验证 checkpoint、事件游标、lease、幂等与无重复副作用。
- 暂停/恢复必须使用真实的 Run 控制链路，不直接修改数据库终态；若模型已自然结束，记录该场景
  未覆盖并另起一个短 lab Run，不伪造暂停。

### A3. 受控变更、清理与读回（必须或明确记录未触发）

- 目标允许模型自主选择一个受 lab scope 约束的可逆变更验证（若任务/工具可用）；平台必须记录
  baseline、动作、补偿/清理和同路径 fresh readback。
- 对业务型 Run 若模型没有选择变更能力，不得强制固定 workflow；报告写“变更清理未触发”，并用
  一个独立、授权的 lab 清理用例验证清理机制。cleanup_unverified 必须阻断成功终态。

### A4. 持续作业可见性（必须）

- 从 Professional Mode 或项目任务创建/打开一个 `continuity_mode=sustained` 的授权操作，核对
  Operation 面板显示 objective、当前 Run、wait/next wakeup、Run/step/时长预算、最近活动、
  cleanup 状态、Run 历史和 pause/resume/cancel/signal 控制。
- 若 live 模型未产生可观察等待，可使用已注册的本地授权 lab 任务触发诚实等待；不得为了让面板
  有数据而绕过 OperationCoordinator 或伪造状态。

## 4. 模型、上下文、缓存与预算验收

- 默认思考强度遵循冻结的 Role 配置；若本次显式改变，记录修改前后值、原因与恢复证据。
- Run 预算使用默认 Role/项目配额；前端 `max_steps`、执行预算和 Operation policy 必须冻结在
  RunContract/Operation spec 中。预算是上限，不是必须耗尽的目标。
- steady-state cache 以 provider 上报的真实样本核算；样本存在时目标不低于 90%，缺测明确显示
  “未采集”，不折算 0。累计 cache 与稳态 cache 分开记录。
- stable-prefix 变更必须为 0（或记录明确的异常原因）；上下文超过 watermark 前必须出现
  checkpoint/compaction，compaction target ratio 不允许静默高于 0.25。
- 预算耗尽、provider 余额/鉴权、协议失败、评估器等待/拒绝等均按原始终态记录；不得通过改
  预算、换 Pro 或重复调用掩盖。

## 5. 观察与交付验收

- Run 必须能解释：终态、termination reason、授权边界、模型/角色/环境、每个确认 finding 的
  evidence/verdict/provenance、报告来源、限制与缺失项。
- 报告页必须展示 canonical Markdown 主阅读区和结构化 ProofChain；任何 missing/unknown/
  truncated/partial 都可见，不能以“成功”文案覆盖。
- 变更存在时，终态前不得残留 pending cleanup；Operation 终态不得残留活跃 lease、Run 或未结算
  claim。无活跃任务不等于可以跳过读回。
- 浏览器路径至少覆盖 Agent 对话、授权确认、Run 详情、ContextInspector、AgentTree、项目任务、
  Reports 与 Operation 面板；1440×1000 及 390×844、zh-CN/en-US 检查 console/page/network/
  overflow 合同。外部/历史数据原文保持源语言，系统 UI 不混入未翻译文案。

## 6. 证据与留存

每次 live 保存并登记：

1. 唯一 run_id/operation_id、授权项目快照与 scope digest、模型/provider identity、冻结配置摘要；
2. 时间线/事件摘要、终态与 termination reason、usage/cache/context/latency 原始字段；
3. 证据、artifact、finding/verdict/proof chain 与报告 Markdown/JSON 导出；
4. 暂停恢复、清理/读回与 Operation 状态回读记录；
5. 真实 API 响应/浏览器截图路径、错误/缺失记录和清理结果。

证据放 `output/`/`docs/audit/`/台账可引用位置；不把原始 secret、完整敏感 payload 或未授权
目标写入证据。完成后运行本机与 Kali 临时产物清理并登记释放空间。

## 7. 失败处理与退出判定

| 情形 | 处理 | 是否阻止 G5.4A 通过 |
| --- | --- | --- |
| 模型真实成功，证据/报告/清理完整 | 记录通过证据 | 否，形成通过样本 |
| 模型诚实失败/预算耗尽/等待用户 | 保留原始失败与原因，离线修正后重跑 | 修复前阻止；不得把失败伪装成功 |
| Provider 余额/鉴权/网络故障 | 记录外部阻塞，停止重试，不换 Pro 冒充通过 | 阻塞，待环境恢复后重跑 |
| 发现 Kernel/Harness/Evidence/Judge 合同违反 | 按 fail-first 复现修根因，重跑离线门后 live | 阻塞 |
| 发现 UI/报告/Operation 状态不一致 | 修复并浏览器复验 | 阻塞 |
| 清理未验证、lease 残留或历史证据污染 | 修复/清理并重新验证 | 阻塞 |

**退出条件：** A1 至少一个真实 Flash live Run 具有可追溯终态、证据与报告；A2/A3/A4 或明确
记录的等价授权场景完成；无未解决合同/安全/清理阻塞；所有证据与清理台账齐全。满足前保持
G5.4A `TODO`；2026-12-23 已满足全部退出条件并转为 `VERIFIED`，见
`docs/audit/g54a-local-lab-live-acceptance-audit.md`。
