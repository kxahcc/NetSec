# G5.4A 前置设计、页面/功能支持与设计遗漏复核

状态：**独立二次复核后前置设计与实现 VERIFIED；G5.4A live acceptance 尚未执行，保持 TODO**。
代码提交：`48b157b13`、`df2628cdb`，独立二次复核补修 `c44b0368f`，Kali 发布绑定提交 `c44b0368f`。clean gate：unit `1383 passed, 2 skipped`、
guard `42 passed`、Runtime V3 R1 `322 passed`、frontend typecheck/build/i18n/bundle 全通过，
`dirty=false`、`failures=[]`。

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
  两端 `errors=[]`。结论仍是前置 ready、G5.4A/B/C 真实 live 保持 TODO。

## 5. 仍未做（按路线，不是遗漏）

- **G5.4A**：真实 DeepSeek Flash lab live acceptance 未执行；本审计只完成其 DoR/设计/UI 支持。
- **G5.4B**：官方平台/云/OSINT 外部 live；依赖 operator 授权、真实凭据/外部可达性。
- **G5.4C**：10 设计组逐域高工艺设计卡与实现，须基于 G5.4A/B 真实结果补完；DoR 与模板已冻结。
- **G5.5A/B**：能力矩阵最终无遗留审计、发布打包/SBOM/运维回读；不在 5.4A 前置范围。

结论：G5.4A 的前置设计与页面/功能支持已收口，当前没有无归属的 5.4A 设计阻塞；真实模型 live
尚未开始，不能把本审计或 fixture 当作 live 通过。
