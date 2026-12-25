# Steady-State Task Onboarding Audit

状态：**实现与定向验收通过；clean full release gate 结果在本轮门禁完成后写入台账**。

## 1. 审计结论

本轮关闭的是“换一个 benchmark/靶场仍要改 Agent 核心或仓库配置”的稳态缺口，不是
新增某个 benchmark 的专用逻辑。Agent Kernel、Harness、Judge、settlement 和前端页面
均未加入题目名、任务名、固定 URL 或工具序列分支。

已关闭的四类缺口：

1. 可复用 Adapter profile 与单任务 objective 混存；
2. Web 不能上传带声明式任务清单的惰性包并在目录中选用；
3. 操作员配置覆盖必须写在已跟踪文件并重启，且无原子热加载；
4. 启动前没有按项目策略校验环境、能力包、目标范围、Evaluator 与托管目标清理。

## 2. 实现边界

- `TaskAdapterSpec.binding_mode` 区分 `self_contained` 与 `task_manifest`；
  后者只能经 `TaskManifestSpec` 绑定后编译，不能在缺题面时直接运行。
- 任务清单只有 objective、可选 target/managed target、能力包请求与无 workflow
  控制字段的 metadata；Evaluator endpoint、凭据占位符、生命周期与环境仍由经过审核
  的 profile 持有。
- `netsec-task-manifest.json` 由任务包根目录读取；安装失败回滚，清单唯一性按稳定
  manifest ID 检查，归一化记录存于 package root 外置元数据目录且不进入模型工作区。
- 有效清单在通用目录中显示为 `task-package:<name>`。Composer 自动带入但保留操作员
  可编辑覆盖；Run 创建时冻结 `adapter_snapshot`、profile、manifest/instance 与 package
  provenance，后续配置变更不改变已开始 Run 的 evaluator。
- 操作员未跟踪 `runtime/config/adapters.yaml` 原子覆盖已审核配置，下一次目录/启动/
  预检访问时刷新；无效文件 fail-closed，不部分更新旧注册表。
- `adapters:preflight` 在项目边界内检查 Adapter、环境、能力包、目标授权范围、Evaluator
  模板与 ephemeral managed target/cleanup。任何前置失败都不 provision 目标；未要求项
  返回 `skipped`，不能用绿色成功伪装。
- 专业任务和 Agent Chat 复用同一目录/标题投影；新增文案全部中英文一致，原浅色视觉
  风格不变，没有新增领域 workflow 页面。
- 高级执行配置从主表单抽到 400 行边界内的
  `ProfessionalAdvancedTaskFields.tsx`；原有环境标签与无 workflow 守卫改指实际渲染组件，
  并增加主表单与该组件的连接断言，未放宽原守卫。
- 真实浏览器检查发现滚动时项目上下文条上方 8px 空隙会透出底层文字；将 sticky 边界改为
  紧贴顶栏，后续真实视口截图不再出现文字穿透。该调整保持原浅色视觉，不改变功能布局。

## 3. 自动化证据

- Ruff：所有本轮改动 Python 文件通过。
- 定向回归：任务清单/Adapter 配置/Scope API/任务 Adapter/架构体量合同 `62 passed`；
  加入项目策略拒绝预检和“不 provision 目标”断言后相关 API 与清单测试 `4 passed`。
- 合同覆盖：未绑定 profile 拒绝编译；manifest workflow 字段拒绝；objective 覆盖；
  `{{task_instance_id}}`；清单安装/重复 ID/失败回滚；overlay 合并/热加载/坏 YAML
  fail-closed；冻结 evaluator 在 Registry 缺失时仍可恢复；项目策略拒绝时目标不 provision。
- 前端构建：`npm --prefix apps/web run build` 通过；i18n `4797` locale keys、Runtime V3
  label contract `494` bilingual keys、typecheck、Vite 与 bundle budget 全部通过。
- 真实浏览器（隔离控制面 `127.0.0.1:18091`、隔离项目/数据库/package root）：
  上传含清单 zip 后目录自动刷新，Adapter 自动选中并带入 objective/package/能力包；
  预检返回 `Task manifest / adapter Ready`、`Execution environment Ready`、
  `Capability packs Ready`，未要求的 Evaluator 与 Managed target 为中性 `Not required`；
  英文界面逐项为英文，console error/page error/failed request 均为 0，preflight POST
  为 200。最终真实视口证据为 `output/playwright/steady-state-preflight-cn-final.png` 与
  `output/playwright/steady-state-preflight-en-final.png`。之前滚动后整页拼接把 fixed
  top bar 拼到页面中段，已判定为截图方式问题并停止作为 UI 证据；同时借该检查修掉了
  sticky 条上方透字的小空隙。

## 4. 诚实边界

- 本轮浏览器使用隔离 fixture profile 和惰性任务包验证 onboarding/preflight，不冒充
  真实外部模型 live acceptance，也不改变 G5.4B 的外部授权/凭据状态。
- 本设计保证既有 HTTP/TCP evaluator、Docker managed-target 和执行环境合同下的声明式
  新增任务无需改 Agent 核心。新的执行协议、判定协议或能力 provider 仍需版本化合同与
  实现，不属于“任意平台零代码接入”。
- 规则仍是单一本地部署的 owner/admin 模型；没有为多用户共享引入第二套权限系统。

## 5. 后续门禁

完成本轮设计/实现后，以干净提交运行
`python tests/gates/release_regression_gate.py --output output/acceptance/release-gate-steady-state.json`。
门禁计数、Kali 同步 revision 与临时产物清理结果在
`docs/audit/runtime-v3-closure-ledger.md` 对应小节登记；未通过的项不得改写为通过。
