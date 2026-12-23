# G5.4P 补口设计卡：Agent 对话执行语境与项目默认

状态：**设计冻结并已接入实现**。本卡补口 G5.4P 5.1 Agent 对话与 5.3 项目管理之间的执行语境
边界，不改变统一 Kernel/Harness/Role/Preset 架构。

## 1. 问题

此前 Agent 对话只传 `preset_id=main`，后端缺省落到 `target_context=lab`、
`continuity_mode=single_run`。这使主对话缺少对一个事实的明确设计：项目作为长期授权容器，
如何声明默认目标语境/连续性，以及 operator 如何在一次免费主对话 Run 前覆盖它们。若直接靠模型
推断 `target_context`，模型会获得它不应拥有的 scope/approval/cleanup 边界；若完全忽略真实
project 场景，主对话又无法正确支持实网、竞赛或持续作业。

## 2. 明确设计

### 2.1 两层值

1. **项目默认值**：`ProjectScopeSnapshot.default_target_context`（`lab/live/competition`，默认
   `lab`）与 `default_continuity_mode`（`single_run/sustained`，默认 `single_run`），随项目
   授权/配置快照冻结并产生版本历史。
2. **本次运行值**：Agent 对话在授权确认卡和输入区显示本次 `TargetContext/ContinuityMode`，初始
   取当前项目默认值，operator 可在提交前覆盖；Run 创建时写入 `WorkSessionRunCreateRequest`，
   再由 Runtime 冻结进 `RuntimeV3RunRequest/TaskSpec`。历史 Run 不回写。

### 2.2 操作逻辑

- **Agent 对话**：自然语言 free-form 入口仍从 `preset_id=main` 开始。提交目标或确认运行前展示
  “本次运行语境”；不是长表单，无需选择具体工具序列或 workflow。
- **无项目**：保留创建/选择项目前置，不把 TargetContext 选择当作绕过项目授权的替代品。
- **Professional Mode**：继续显式选择 Preset/Role/TargetContext/Continuity/Delivery/Adapter；
  项目默认值只作为便利默认，不替代专业任务的独立版本化合同。
- **竞赛语境**：`target_context=competition` 必须由 operator 选定一个已注册 Competition/
  Evaluator Adapter；Agent 对话在缺少 Adapter 时显示明确阻塞并禁止无 Adapter 的作用域提交。
  flag/官方 Evaluator 的正式交付仍走明确 Adapter/DeliveryContract；主对话默认交付是证据报告。
- **实网语境**：显示 RoE/审批/cleanup/readback 警告；live policy 由平台冻结，模型不得放宽。
- **持续作业**：选中 `sustained` 后由 Runtime 创建 Sustained Operation；页面显示 Operation 状态
  卡（见 `g54p-sustained-operation-visibility-design.md`），Run 仍是有界可恢复执行。

## 3. 归属与防线

| 责任 | 归属 |
| --- | --- |
| Model decides | 任务理解、探索机制、工具/能力选择、是否委派及子 Role/Preset；输出语言跟随 RunContract |
| Platform enforces | 项目 scope/RoE、TargetContext/Continuity 冻结、competition adapter 要求、live policy、effect/approval/cleanup/readback、预算与终态 |
| Business owns | ProjectScopeSnapshot 默认值、配置版本、WorkSession/Run 关联、Operation 读取与 Product API 授权 |
| UI reads | 项目默认、真实原子 catalog adapters、Run/Operation ViewModel、错误/阻塞原因；不自行判定成功 |
| Forbidden | 让模型设置/改写 TargetContext/Continuity；前端按领域拼固定 workflow；无 Adapter 时伪造 competition 成功；把 UI 默认值当作已冻结合同 |

## 4. 数据与 API 合同

- `ProjectScopeSnapshot` 增字段：`default_target_context`、`default_continuity_mode`；
  `ProjectCreateRequest` / `ProjectUpdateRequest` 可设置并写入新授权/配置快照。
- `WorkSessionRunCreateRequest` 已有 `target_context`、`continuity_mode`、`adapter_id`；Agent Chat
  必须发送 operator 确认值，competition 同时发送 Adapter 的 `adapter_id` 与 `task_type`。
- `RuntimeV3RunRequest` / `TaskSpec` / `ModelVisibleContext` 继续冻结实际运行值；子 Agent 继承
  父 Run 的 `target_context` 与 `continuity_mode`，不能自行切换。
- 项目更新、Agent 提交、Run launch 失败原因统一走 typed error/user-facing 文案；禁止回退到
  字符串猜分支。

## 5. 页面位置与状态

| 页面/组件 | 展示/操作 | 状态 |
| --- | --- | --- |
| ProjectManagement / ProjectFormDrawer | 项目编辑/创建中的“默认目标环境/连续性”，项目详情显示默认运行语境 | loading / 保存失败 / 旧快照缺字段时回落安全默认 |
| Agent Chat Authorization Card | 目标语境、连续性、competition Adapter 选择；无项目时不启动 | 无项目 / 缺 Adapter 阻塞 / live 警告 / 后端拒绝 |
| Agent Chat 输入区 / MissionDeck | 本次运行语境 compact 控制，默认来自项目 | 项目切换重置 / 可覆盖 / 直接会话仍可见 |
| Professional Mode | 独立完整合同字段，不受 Agent Chat 临时覆盖污染 | 既有状态保持 |

## 6. 测试与验收

- Unit/contract：项目默认 create/update/readback；Agent Run launch 将确认值与 Adapter 选择冻结
  进 RunContract；旧 scope snapshot 缺字段安全回落；competition 无 Adapter 前端阻塞且后端
  fail-closed。
- 浏览器：切换项目后默认值更新、operator 修改后确认卡保留、直接会话使用当前值、live 警告和
  competition Adapter 阻塞可见；zh-CN/en-US 与 390px 无溢出/无裸 key/无 console error。
- 回归：不改变 `skills/`、历史 Run、Professional Mode 独立版本化合同、Kernel/Judge/Evaluator。
