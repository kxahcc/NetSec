# NetSec Agent V2 用户使用手册

本手册以 Web 控制台为操作主线，说明每个页面的功能、含义与操作方式。系统默认地址为 `http://127.0.0.1:8000/app/`（部署见 Kali 部署指南）。

## 1. 全局界面

- 右上角：显示当前默认模型（只显示模型名）、控制面连接状态、当前任务标识。
- 左侧导航：Agent Chat、Task Center、Assets & Web Surface、Host Pentest、Deep Test Dashboard、Reports & Evidence、Knowledge、Skills、Settings。
- 语言切换：右上角可在中文/英文间切换。

## 2. Agent Chat（会话）

会话是发起任务与观察 Agent 执行的主入口。

### 发起任务
1. 点击"New conversation"或"新建授权测试"。
2. 选择起始点类型：
   - Domain entry：输入根域名，系统执行资产发现与 Web 攻击面评估。
   - URL / admin path：直接指定 URL，系统探测技术栈、入口与候选。
   - IP / 端口：直连服务目标，进入 Host 深测。
3. 输入授权目标并确认 Scope（允许范围、拒绝规则、风险模式）。
4. 任务创建后自动进入 Stage 1 流程。

### 会话操作
- 实时执行流：会话窗口展示 Agent 的模型调用、工具执行与关键观察；可折叠查看证据与资源提示。
- 发送补充指令：在输入框发送消息（如"优先测试登录接口""把风险模式切到 manual_review"），Agent 会纳入后续决策。
- 暂停/恢复：可在任务中心或会话头部暂停 Worker 池；暂停后任务保留，恢复后继续。
- 查看 Host 交接摘要：Stage 1 完成后，在会话中可预览交接包（资产、候选、Scope 快照）。

## 3. Task Center（任务中心）

- 任务状态：planned / ready / running / deferred / waiting_user / completed / failed 等状态卡片。
- 运行统计：合计任务数、LLM 调用数、Token、工具调用、缓存命中率、失败数；Worker 维度表格（tasks / done / fail / tools / tokens / 耗时）。
- LLM 用量与工具统计：可筛选模型与指标（调用数/Token/成本/耗时），按日/小时趋势、缓存命中率、工具成功率。
- 操作：对 deferred/failed 任务可"重试"；等待人工确认的任务在此处理（批准/拒绝）。

## 4. Assets & Web Surface（资产与 Web 攻击面）

- 资产图：知识图谱式动态图，节点可拖动、滚轮缩放；展示域名/子域/IP/URL/服务及其关系。
- 资产列表：每个资产的类型、来源、状态（候选/已批准/拒绝）、所有权与边界标记。
- 审核操作：对候选资产批准或拒绝；批准后进入 Web 探测或直接 Host 交接。
- Web 攻击面：已探测 URL、技术栈、WAF/CDN、入口点（登录/API/上传）、安全头、候选发现（SQLi/XSS/上传等通道）。

## 5. Host Pentest（Host 深测）

- Host run 列表：每个 run 的状态（prepared/running/succeeded/failed）、目标、LLM 用量。
- 节点推进：bootstrap → L1 服务复检 → L2 假设/工单 → L3 安全验证 → PoC 策略 → 高风险门 → Command Primitive → L4/L5 → Evidence Judge → 报告，逐节点显示状态。
- 恢复与分支：run 失败或暂停后，可查看 checkpoint、准备恢复或创建分支。
- 高风险门：需要人工确认的动作（模式切换、命令原语、L4/L5）会暂停等待批准。

## 6. Deep Test Dashboard（探测看板）

- 通道状态：Stage 2 中每个攻击通道（登录/SQLi/上传/XSS 等）的 verdict、尝试次数、主导失败模式、难度。
- Canary：验证锚点的状态与命中情况。
- Web 流量工具：模板创建、Replay、Intruder（差分请求）、Exchanges（HTTP 请求/响应记录）。
- 关系图：通道/攻击链/Agent 的动态图，可缩放拖动。
- 运行分析：模型调用/Token/成本/缓存命中率/工具统计（见任务中心说明）。
- 学习推荐：基于通道失败模式生成的技能推荐。

## 7. Reports & Evidence（报告与证据）

### 报告流程
1. 统一输出（实时摘要）：显示当前任务实时生成的报告预览，随任务变化。这是动态摘要，不是已审核报告。
2. 创建草稿：点击"创建草稿"把当前实时摘要固化为可审核草稿（进入审核与发布流程）。
3. 审核与发布：
   - 草稿列表：可提交审核（in_review）、定稿（final）、重开、删除。
   - 已发布：final 报告在此列出。
4. 报告查看：Markdown 渲染，含执行摘要、授权范围、资产、Web 攻击面、候选发现、Host 验证发现、证据引用、修复建议。

### 证据与审计
- 证据资源：目标绑定证据引用（artifact、session、readback 指针）。
- 审计事件：Agent 决策、工具执行、模型调用的完整轨迹（可筛选）。

## 8. Knowledge（知识库）

- 文档与来源：上传/导入文档，查看索引状态与来源列表。
- 检索测试：输入查询验证 RAG 命中与引用。
- 知识图谱：实体/关系图（可缩放拖动），候选实体审核（批准/拒绝）。
- 索引运行：文档索引、向量化、图谱抽取的最近运行状态。

## 9. Skills（技能）

- 技能目录：内置技能 + CyberStrike 技能（有索引的按需加载），支持搜索筛选。
- 按需加载：Agent 在任务中通过 skill_search 发现、skill_load 加载正文；本页可查看已加载技能与状态。
- 草稿与审核：经验蒸馏出的技能草稿可在此审核发布。
- 手动加载：对明确需要的技能可强制加载到会话上下文。

## 10. Settings（设置）

- 模型：默认模型、角色模型（supervisor/host_pentest 等）、Provider/Base URL/API Key、上下文窗口与 Token 预算。
- 工具：工具注册表（原生适配器/Kali 环境依赖/MCP），可用性探测、依赖缺失提示、策略门槛。
- MCP 连接器：外部 MCP server 配置与探测。
- 运行时：Worker 池（启停/暂停）、并行度、轮询间隔、日志级别。
- 身份/密钥：模型密钥、测试身份（测试账号），密钥加密存储。

## 11. 常见操作问答

- Q：为什么缓存命中率显示 N/A？ 该任务运行于缓存统计启用前，无测量数据；近期任务显示真实命中率。
- Q：Agent 停在 waiting_user？ 有动作等待人工确认（模式切换/高风险门/报告审批），在对应位置处理。
- Q：如何清理测试数据？ 删除旧任务（任务中心）可释放存储；知识库索引运行可在 Knowledge 页管理。