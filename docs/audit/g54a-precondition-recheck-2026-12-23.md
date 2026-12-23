# G5.4A 前置设计、页面/功能支持与设计遗漏复核

状态：**历史前置复核记录（当日前置设计与实现 VERIFIED；当时 live probe 因旧凭据返回 401）。
后续有效凭据恢复、真实 Flash A1–A4 完成并通过最终门禁，当前 G5.4A 为 VERIFIED，以
`docs/audit/g54a-local-lab-live-acceptance-audit.md` 为准。**
代码提交：`48b157b13`、`df2628cdb`，独立二次复核补修 `c44b0368f`，全页面深查补修 `858e5a930`，文案收口 `704fe384f`，Kali 发布绑定提交 `704fe384f`。完整 clean gate 在 `858e5a930` 上通过：unit `1384 passed, 2 skipped`、guard `42 passed`、Runtime V3 R1 `322 passed`、frontend typecheck/build/i18n/bundle 全通过，`dirty=false`、`failures=[]`；其后的 `704fe384f` 仅统一未配置模型状态文案并移除废弃 i18n 键，定向前端合同 `32 passed`、完整前端构建/i18n 与真实浏览器中英文复核通过。

## 1. 复核问题

按“进入 G5.4A 前，整体页面相关和功能支持是否已收口设计、无遗漏、无未补设计”检查
G5.4P、R5.0、V4.0–V4.7 设计、运行时/产品 API、实际前端与隔离浏览器。

## 2. 已确认收口

- 11 个工作区、项目/WorkSession/Run、资产/覆盖/发现/关系、分析/Harness、报告/证据/交付、
  资源/知识/技能/设置均有真实 API/read-model 与浏览器路径，无缺页、无空壳页面。
- G5.4P 展示/i18n/交互补正与 G5.4A 前置补口已实现；当前前端构建为 4689 个双语 key，
  英文 UI 中只有外部 Skills 的厂商原名“瑞数”（数据，不是系统文案）。
- 真实 API 隔离实例 44 状态矩阵（11 页面 × zh-CN/en-US × 1440/390）0 溢出、0 裸 key、
  0 console/page error、0 失败请求；390×844 Agent Run context 显示后 composer 仍完整可见
  （top=619、bottom=802）。
- Operation 真实 fixture 在 Project Tasks/Professional Tracking 展示等待、预算、cleanup、
  Run 历史和控制；browser pause 可触发 resume 视图；无实际活跃执行线程时 resume 诚实落到
  `run_resume_failed` 并显示本地化“Run 恢复失败”，未伪造成功。

## 3. 本轮关闭的设计/功能缺口

| 缺口 | 关闭方式 | 归属 |
| --- | --- | --- |
| G5.4A 没有模块小设计卡 | `docs/design/g54a-local-lab-live-acceptance-design.md`：模型/边界/场景/指标/证据/失败退出 | 5.4A 前置门 |
| Agent 对话缺 TargetContext/Continuity 的项目默认与 per-Run 确认 | 项目默认字段版本化；MissionDeck/AuthorizationCard/直接会话 Run context；competition Adapter 阻塞；live 警告 | G5.4P Agent/Project 设计 |
| Sustained Operation 只有 operation_id，缺预算/等待/清理/控制 | typed Operation view + project-scoped API + 共享 panel；Run/Operation state 读回 | G5.4P 5.4/5.6 补口 |
| G5.4C 领域展示设计只有总蓝图 | 冻结共享层、10 设计组/14 域矩阵、逐域 card 模板、真实样本 DoR；高工艺域卡留待 5.4A 样本后 | G5.4C 前置框架 |
| Skills 页面“项目映射”与资源策略矩阵重复 | Skills 页负责全局 corpus/detail/新建；项目归属统一在 Project Resource Matrix 与 Resource Catalog | 设计归属统一 |

## 4. 证据与测试

- Contract/unit：Project create/update/readback defaults；Run context/response language
  freeze；competition adapter fail-closed；Operation view projection（wait/budget/cleanup/
  pending mutation）、API auth/filter/control；frontend contract guards。
- Clean gate 在 `df2628cdb` 上通过（`tests/gates/runtime_v3_fast_gate.py --full`）。
- Browser：`output/playwright/g54a-prep-agent-run-context-390.png`、
  `output/playwright/g54a-prep-operation-panel-1440.png`；44-state matrix 输出 0 failures。
- Kali 远端部署与回读：从 clean `65a527100` 重新构建 Web 并生成正式发布包；SHA256、55 项
  必需路径、嵌入 manifest、SBOM 与 shell 入口校验通过。升级前将运行期 `runtime/config`、
  `runtime/secrets`、`runtime/state` 备份到
  `/home/kali/backups/netsec-runtime-pre-65a527100-20261223T093517Z.tar.gz`；升级时保留
  `runtime/`、`artifacts/`、`.venv/`、`apps/web/node_modules/`、`skills/` 与 `knowledge/`，
  仅切换代码、配置和前端产物。重启后 `/health` 返回 `status=ok`、
  `build_revision=65a527100411`，单一控制面进程运行；OpenAPI 已注册 6 条 Operation 路由，
  `/runtime-v3/projects` 与 `/app/` 返回 200，缺失项目的 Operation 查询返回 404，未出现 500。
- 阶段清理：本机清理已知临时产物释放 `8,869,244` bytes（约 8.46 MiB，剩余约 62.6 GiB；
  13 个既有 0-byte ACL 目录按策略保留）；Kali 已知临时产物为 0 项，剩余约 16.2 GiB，
  `errors=[]`。审计截图、远端运行备份和发布包未作为临时产物删除。

### 4.1 独立二次复核与补修（`c44b0368f`）

- 二次复核在 `ccc863ab3` 上重新执行 clean gate、隔离真实 API 浏览器流程和 11 路由 ×
  zh-CN/en-US × 1440/390 共 44 状态矩阵。重新发现并关闭了一个前端前置缺口：
  `AgentAuthorizationCard` 在竞赛语境缺少 Adapter 时虽会拦截提交处理函数，但主确认按钮仍可点击。
  已在 `c44b0368f` 用 `runContextBlocked` 直接禁用该按钮，并把合同测试改为验证更强的阻塞条件；
  同一真实浏览器中确认按钮由可点击变为 `disabled=true`，显示缺少 Adapter 警告，且无新增 `/runs`
  请求；切回 Live 后按钮恢复可点击，未把阻塞状态做成永久锁死。
- 隔离实例通过真实产品 API 创建了 `live + sustained` 与 `competition + single_run` 项目、Agent 会话
  和 Sustained Operation。项目创建/编辑回读默认运行语境；Agent 对话显示 Live 提醒；Operation
  面板显示真实 Run、预算、等待与清理状态；浏览器 pause → resume 成功走真实控制 API，缺少执行线程
  时如实显示本地化 `Run resume failed` 与原始原因 tooltip，未伪造成功。该实例未配置模型凭据，Run
  以 `platform_failed` 诚实失败，未冒充 G5.4A live acceptance。
- 独立复核后的 clean gate 在 `c44b0368f` 上通过：unit `1383 passed, 2 skipped`、guard
  `42 passed`、Runtime V3 R1 `322 passed`，frontend typecheck/build/i18n/bundle 全通过，
  `dirty=false`、`failures=[]`。44 状态矩阵 `overflowStates=[]`、`bareKeyStates=[]`、
  `failures=[]`；英文界面仅有外部仓储语料中的厂商原名“瑞数”。新增截图证据：
  `output/playwright/g54a-ready-confirm-blocked-1440.png`。
- Kali 独立二次部署以 clean `c44b0368f` 重新打包，SHA256、55 项必需路径、嵌入 manifest、SBOM
  与入口校验通过；升级前备份运行配置、密钥和状态至
  `/home/kali/backups/netsec-runtime-pre-c44b0368f-20261223T105138Z.tar.gz`。升级保留
  `runtime/`、`artifacts/`、`.venv/`、`apps/web/node_modules/`、`skills/` 与 `knowledge/`，重启后
  `/health` 为 `status=ok`、`build_revision=c44b0368f1de`；新构建 chunk
  `AgentChatPage-BnTmDVtl.js`、`/app/`、`/runtime-v3/projects` 均返回 200，缺失项目的 Operation
  查询返回 404，控制面单一进程运行。
- 二次复核阶段清理：本机释放 `8,424,341` bytes（约 8.03 MiB，剩余约 61.7 GiB，13 个既有
  0-byte ACL 目录按策略保留）；Kali 暂存目录已删除，已知临时产物 0 项，剩余约 16.4 GiB，
  两端 `errors=[]`。当时的结论是前置 ready、G5.4A/B/C 真实 live 保持 TODO。

### 4.2 全页面与展开操作面板深查（`858e5a930`）

- 在隔离实例中通过真实产品 API 创建了 `surface-live` 项目、Agent 会话、Sustained Operation，以及
  一份 canonical 归档 Run 样本（6 个规范资产、4 条覆盖、1 个确认发现、5 条关系、2 个报告条目），
  并实际上传了项目材料和知识库 Markdown 文档；这些数据只存在隔离临时库，不触碰生产数据，也没有调用
  真实模型。一次完整页面与操作深查覆盖了 11 个工作区：
  - 项目管理：项目编辑、评估重点、工程总览、资源策略、触发规则、评估方案抽屉、Git 导入 Modal、
    文件上传、材料归档 Popconfirm 和运行报告 handoff 全部可打开且内容来自真实 API。
  - 专业模式：评估模板选择、任务表单、高级执行配置折叠、任务会话入口均渲染；项目默认语境应作用于
    新建任务表单的便利默认，而不是全局默认。
  - 项目任务：技术标识/冻结快照、运行来源与边界折叠；8 个详情标签（确认发现、时间线、证据链、执行
    过程、审批、外部判定、产物、最终报告）均能切换；Sustained Operation 的预算、等待、清理、Run 历史
    与 pause/resume/cancel/signal 控制可实际操作。
  - 资产与测绘：资产/覆盖/确认发现/真实关系四标签、关系图与关系表、资产来源抽屉与技术字段展开、
    关系来源抽屉、证明链到报告的跳转均通过。
  - 运行分析、报告与证据：项目累计/单 Run 详情、卷宗/运行报告切换、失败 Run 切换不残留上一份报告、
    报告技术哈希折叠与证据抽屉均可打开。
  - 知识库、技能与资源目录：知识库三主标签/文档抽屉四标签/检索评测折叠/图谱候选筛选，文档创建与
    摄取回读；技能详情抽屉与新建技能 Modal；资源目录筛选、工具目录探测。
  - 系统设置：8 个配置域全部可切换；默认模型高级连接参数折叠、MCP 三标签与工具 Schema 行展开、数据
    README 7 个后端标签、工具三类目录、角色模型选择、凭据服务状态；移动端主导航抽屉也可打开。
- 本轮深查发现并关闭两条真实缺口，先用 fail-first 测试复现，再修复：
  1. 项目级 `/runtime-v3/projects/{id}/catalog` 未合并项目 scope 的 `default_target_context` /
     `default_continuity_mode`，导致专业模式预填全局 `lab + single_run`。修复后返回项目当前默认值；
     回归验证项目创建/更新后的 live/sustained 与 competition/single_run 均正确。
  2. 攻击面已有部分覆盖（4/10）且仍缺必需维度时，总览仍显示“尚无攻击面覆盖”。修复后按是否有覆盖
     区分首次基线文案与“补齐攻击面覆盖缺口”文案；新增 `attackSurfaceGaps.*` 中英文键。浏览器实测
     总览显示“补齐攻击面覆盖缺口 / 已有部分攻击面观察，但仍有必需维度尚未观察”，专业模式显示
     “实网环境 + 持续作业”。
- 深查后的 clean gate 在 `858e5a930` 上通过：unit `1384 passed, 2 skipped`、guard `42 passed`、
  Runtime V3 R1 `322 passed`，frontend typecheck/build/i18n/bundle 全通过，`dirty=false`、
  `failures=[]`；44 状态矩阵 `overflowStates=[]`、`bareKeyStates=[]`、`cjkEnglishStates=[]`、
  `failures=[]`。证据截图：`output/playwright/g54a-deep-projects-gap-suggestion-1440.png`、
  `output/playwright/g54a-deep-professional-project-defaults-1440.png`。
- Kali 以 clean `858e5a930` 重新打包部署，SHA256、55 项必需路径、嵌入 manifest、SBOM 与入口校验
  通过；升级前备份到 `/home/kali/backups/netsec-runtime-pre-858e5a930-20261223T121428Z.tar.gz`。
  重启后 `/health` 为 `status=ok`、`build_revision=858e5a930d85`；`ProfessionalModePage-D3wyN-Q_.js`、
  `/app/`、`/runtime-v3/projects` 返回 200，缺失 Operation 返回 404，控制面单一进程运行。
- 本轮清理：本机释放 `22,825,464` bytes（约 21.77 MiB，剩余约 61.2 GiB，13 个既有 0-byte ACL
  目录按策略保留）；Kali 暂存目录删除，已知临时产物 0 项，剩余约 16.4 GiB，两端 `errors=[]`。
  本地 Conda 隔离预览缺少可选 `markitdown` 包，元数据页出现可选转换告警；原生 Markdown 摄取成功，
  Kali `.venv` 已确认安装 `markitdown`，该差异属于预览解释器环境而非产品缺口。
- 文案口径收口（`704fe384f`）：设置首页未配置模型时改用既有 `settings.model.notConfigured` 键，
  中文显示“待配置”、英文显示“Not configured”，并移除不再使用的 `generated.notSaved` 条目。受影响
  frontend 合同 `32 passed`，完整前端 typecheck/build/i18n/bundle 通过（4690 个 key）；真实浏览器
  zh-CN/en-US 均确认新文案存在且旧“未保存/Not saved”消失。Kali 从该提交重新打包部署至 `704fe384f5ed`，
  SHA256/55 路径/SBOM/入口校验通过，备份为
  `/home/kali/backups/netsec-runtime-pre-704fe384f-20261223T125258Z.tar.gz`；本轮清理本机释放
  `475,136` bytes，Kali 暂存删除，两端 `errors=[]`。该提交不改变后端与运行语义。
- 当次结论：G5.4A 前置实现、页面展示面、展开操作面板与 Kali 发布都已完成深查并关闭发现项；当时
  live acceptance 已启动 DVWA preflight，但 DeepSeek Flash API 鉴权返回 HTTP 401，因此该时点保持
  BLOCKED，A1–A4 尚未执行。后续真实 live 收口见 `g54a-local-lab-live-acceptance-audit.md`。

## 5. 仍未做（按路线，不是遗漏）

- **G5.4A**：DVWA lab preflight 已通过，真实 DeepSeek Flash live probe 返回 HTTP 401；有效凭据恢复后
  重新执行 live probe 与 A1–A4，当前不通过。
- **G5.4B**：官方平台/云/OSINT 外部 live；依赖 operator 授权、真实凭据/外部可达性。
- **G5.4C**：10 设计组逐域高工艺设计卡与实现，须基于 G5.4A/B 真实结果补完；DoR 与模板已冻结。
- **G5.5A/B**：能力矩阵最终无遗留审计、发布打包/SBOM/运维回读；不在 5.4A 前置范围。

结论：G5.4A 的前置设计与页面/功能支持已收口，但真实模型 live 因 DeepSeek Flash API 401 暂时阻塞；
不能把本审计、DVWA preflight 或 fixture 当作 live 通过。
