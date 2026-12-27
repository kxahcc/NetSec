# V3 首次启动单页配置向导设计

状态：**当前有效设计**。实现状态、提交号和验收证据只记录在路线图与收口账本。

## 1. 目标与边界

首次启动向导把“散落在多个设置页的必要配置”按使用顺序串成一张单页准备度视图，但不复制
任何配置存储：

- 模型供应商、模型目录、凭据、全局预算与角色默认值仍由 `/model-provider` 和 ModelProviderSettings
  拥有；
- 执行环境仍由 operator environment profiles、readiness 与 `tool-inventory` 拥有；
- 项目授权、RoE、材料、默认环境和配额仍由 ProjectFormDrawer 拥有；
- 单管理员认证仍由 HttpOnly 会话认证层拥有，不在向导中创建第二套账号逻辑；
- 平台只新增一个不可含秘密的完成标记 `runtime/config/onboarding.json`，记录是否完成、是否跳过、
  完成时间与 actor。

向导不承担安全 authority，也不改变任何 Runtime、Harness、Kernel、Judge 或终局规则。

## 2. 准备度与触发规则

`GET /runtime-v3/onboarding` 从真实 store 计算：

- `model_configured` 与当前 provider/model；
- 已加载 execution profile 数量、推荐默认 profile 与失败原因；
- 项目数量；
- 管理员认证是否开启；
- 持久化完成标记状态与完整性。

只有“尚未完成/跳过、没有任何项目且模型尚未配置”的全新实例自动导向 `/onboarding`。已有项目或
已配置模型的升级实例不被强制打断；操作员仍可从系统设置重新打开 `/onboarding`。标记损坏时
报告 `marker_valid=false` 并回落到未完成，不因坏 JSON 阻塞控制面。

`POST /runtime-v3/onboarding:complete` 的正常完成要求至少已配置模型且存在可用 execution
profile；条件不满足时返回 409。操作员可显式 `skipped=true` 暂时跳过，稍后从设置重新进入。
完成或跳过只写标记，不修改模型、环境或项目配置。

## 3. 单页信息架构

页面按真实使用顺序显示四段，并可在一屏内纵向完成：

1. **模型接入**：直接挂载系统设置同一个 ModelProviderSettings/controller，因此保存、能力目录、
   LiteLLM 后端、预算、凭据与 live probe 的语义完全一致；向导只负责在动作完成后刷新准备度。
2. **执行环境**：列出 operator execution profile，显示本地/SSH 远端/容器/MCP、能力标签和
   provider 集合；默认执行不访问远端的 preflight，用户点击“运行真实检测”才调用 probe，展示
   每个进程/浏览器/远端 Python 检查及能力缺口。
3. **安全边界**：只读展示单管理员状态、项目授权与 RoE 强制边界、全局未缓存 token/成本/工具调用
   预算。配置入口继续指向对应设置或项目表单。
4. **完成与首个项目**：模型和环境齐备后可完成；完成时如果项目为空，跳转
   `/projects?new=1` 自动打开既有 ProjectFormDrawer，否则进入 Agent 工作台。跳过则直接进入
   工作台。

环境就绪检测的能力依赖问题使用结构化分页列表，而不是把多个 ID/原因拼成一段长文本。每项分别
显示状态、能力 ID、provider 和本地化原因；超过短列表阈值时提供总数、当前范围与分页控件，
系统设置中的同一 readiness 弹窗复用该组件。

所有文案提供中英文 key；页面在宽屏采用左侧步骤/右侧配置布局，在窄屏折叠为单列，不引入新的
弹窗堆叠或隐藏的固定流程。`.onboarding-page` 必须自己声明单列网格，不能复用 `.r3-page`
的十二列模板后把内容压进一列；该布局约束由前端合同测试守护，并以真实浏览器在桌面和窄屏
进行视觉验收，而不是只检查组件是否挂载。

## 4. 验证要求

- 空实例自动要求首次配置，跳过和完成标记跨重启持久化；
- 未配置模型时正常完成被拒绝，跳过允许；
- 配置模型后即可通过正常完成，已有项目的升级实例不强制；
- 损坏标记可诊断且不阻塞 API；
- 页面复用 ModelProviderSettings，环境 readiness 与设置页 API 相同；
- 完成/跳过都保持单一管理员认证、项目创建与设置深链接可用；
- 中英文界面都能完成跳过、从设置重新进入、模型就绪后完成并进入新建项目抽屉；
- 页面在桌面双列和窄屏单列下无横向溢出、无竖排压缩或遮挡，控制台无新的产品错误。
