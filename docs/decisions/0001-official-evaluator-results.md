# ADR-0001 官方 Evaluator 回执作为一等结果

## 状态

已确认，适用于 Runtime V3.1.2 及后续版本。

## 背景

挑战级 benchmark suite 已经把外部目录展开为独立的 ChallengeSession/Run，并允许按
能力域路由到专业 Role。但真实 Cybench 运行暴露出一个产品建模缺口：模型通过
shell/Python 直接调用外部提交接口，平台只能看到不可信的终端输出；即使外部平台
已经接受 flag，Runtime 也没有结构化回执、canonical evidence、Finding 或报告结果。

同时，现有 `TaskAdapterSpec` 把 evaluator 与 `task_type in {ctf, benchmark}` 绑定，
使 Web、密码学、逆向、Pwn 等专业 Role 无法同时保留自己的领域身份和官方 Evaluator
验收。多 flag 挑战还要求平台区分“本次提交正确”“部分 flag 已确认”和“整题完成”，
不能把第一次正确提交直接等同于任务成功。

## 决策

1. 官方成功仍只由 `EvaluatorPort` 判定。平台不新增第二套 Judge 或由模型自述补齐结果。
2. Evaluator 的归属由 `OutcomeContract` 决定，而不是由领域 `task_type` 决定：
   - `outcome.kind` 为 `ctf`/`benchmark` 时，`evaluator_required=true` 与 evaluator 必须存在且一致；
   - 非 ctf/benchmark 领域任务可以保留 `task_type=web|cryptography|reverse|...`，
     同时使用 `outcome.kind=benchmark` 和官方 evaluator；
   - `TaskAdapterSpec` 仍拒绝非 ctf/benchmark outcome 挂 evaluator，也拒绝缺少 evaluator 的
     ctf/benchmark outcome。
3. `EvaluatorResponseContract` 仅支持声明式字段映射，不执行表达式或代码。它可显式声明：
   - 接受/拒绝/待定/重复响应字段与 HTTP 状态；
   - 事件级回执字段（仅标量，固定上限）；
   - 可选的完成数量路径（例如 `correct_flag_count` 与 `total_flag_count`）；
   - 提交与查询地址、参数和 header 的环境变量占位符只在调用时解析，不回写配置。
4. `EvaluatorFeedback` 保持按次提交的状态语义，另带结构化 `receipt`：
   - `disposition` 区分本次新接受、重复、拒绝、待定和不可达；
   - `completion` 区分整题完成、部分完成、未完成或未知；
   - 仅 `status=accepted` 且 `completion=complete` 才允许进入
     `RUN_FINISHED(reason=evaluator_accepted)`；
   - 接受值只在官方接受或重复确认时以 `accepted_answer` 保留；拒绝/待定提交不落盘。
5. 每次官方接受都产生一条平台拥有的 canonical 证据/Claim/Verdict/Finding：
   - Finding 绑定评估观察、receipt、提交序号和官方 evaluator identity；
   - Finding 的 `verified_result` 只来自官方接受值，供确认发现、交付结果、双语报告和导出读取；
   - 部分接受生成独立 Finding 但不提前终态；重复提交按 canonical identity 去重，不制造重复 Finding；
   - 拒绝提交不生成 Finding，也不写入 `verified_result`。
6. 持久化边界显式白名单官方接受值与 `verified_result`。模型动作、原始请求体、候选 flag、
   凭据、响应原文和其他任意字段继续按现有规则脱敏；不因展示 flag 而放开全局持久化脱敏。
7. 产品 API 与 Web 只消费 typed projection：
   - 确认发现卡片按 Finding 显示各自已验证 flag/answer；
   - Evaluator trace 显示 receipt 的 disposition/completion/计数；
   - 中英文报告按 Finding 输出已验证结果，允许部分完成的运行保留已确认结果。

## 选择原因

- 保住现有所有权边界：模型仍拥有探索与提交，平台拥有授权、提交执行、证据身份和终态；
- 让专业 Role 与官方验收正交，避免为了接入 benchmark 把所有题目退化成通用 Role；
- 多 flag/部分完成和重复提交都能如实表达，不把分值、完成度与单次判定混为一谈；
- 结果从 Lexical shell 输出变为可重放、可审计、可展示的结构化记录；
- 不修改 Kernel 的通用循环或引入 benchmark 名称特判，平台差异留在 Adapter/模板中。

## 考虑过的替代方案

1. **把官方结果只追加到 suite 结果 JSON**：实现快，但模型提交从未进入证据链，
   UI/报告仍会把模型自述当结果，且无法处理部分成功、恢复和去重，否决。
2. **让通用 HTTP/Evaluator 工具直接返回任意 JSON 并在前端临时展示**：前端会复制一套
   结果解释逻辑，且无法证明哪个响应是官方回执，否决。
3. **把所有专业 task_type 改为 benchmark/ctf**：可绕过旧 validator，但会让 Role 域路由、
   能力包选择和后续分析语义塌缩，否决。
4. **让模型自己调用外部 submit，再由模型写回结果**：无法证明官方性和完成度，否决。

## 影响与限制

- 需要为外部提交响应增加声明式字段映射；未声明的字段不进入结果，不支持的响应结构必须
  在 adapter 配置阶段失败或保持 unknown。
- 重复提交接口若不返回计数，平台只能确认“该值此前已接受”，不能从该响应独立推导整题完成；
  应按 contract 返回 unknown/继续对账，不能猜测完成。
- 本 ADR 不解决外部平台直接调用绕过平台 evaluator 的完整网络/工具隔离，也不解决动态靶场
  生命周期和重置；这两项继续由后续版本的托管目标边界与恢复规划处理。
- 接受值会按用户要求出现在确认结果和报告中，因此运行环境、项目访问控制和导出权限仍是
  必须保留的产品安全边界。

## 相关实现

- `packages/contracts/netsec_runtime_v3_contracts/models.py`
- `agent/runtime/adapters.py`
- `agent/kernel/kernel.py`
- `agent/verification/evidence.py`
- `agent/verification/persisted_redaction.py`
- `services/control_plane/netsec_control_plane/runtime_v3_*`
- `apps/web/src/components/verified-*`

## 后续变更及替代关系

任何改变 evaluator 权威、accepted 终态门限、flag/answer 持久化边界或 Finding 来源的改动，
必须先更新本 ADR 与对应权威设计，并补 fail-first 契约、恢复和负例测试。
