# 无专用适配器的环境 CLI 接入审计

状态：**VERIFIED**。

实现提交：

- `c20947f39`：位置参数、受管只读 argv 模式、环境工具发现 API 与前端接入；
- `4d60acd05`：服务端在全量有界结果内按关键词筛选；
- `69c9a2399`：发现后生成声明的本地化描述；
- `bde4d8fce`：发现弹窗模块拆分、CTF 本地测试服务器就绪同步与最终 clean gate。

## 1. 本阶段结论

本轮按“比赛环境提供什么工具，系统无需为每个工具写专用适配器”的标准收口。操作员可以：

1. 通过通用 `shell.exec` / `exec.process.run` 直接运行环境内工具；
2. 在“系统设置 → 工具 → 环境与外部 CLI”中发现所选执行环境的可执行文件；
3. 不需要代码即可生成 `netsec.runtime_v3_external_tools/1` 声明；
4. 使用参数映射模式承接需要逐参数校验与精确 Scope 校验的工具；
5. 使用受管只读 argv 模式承接参数形式灵活、经操作员确认只读的竞赛 CLI；
6. 通过能力包在环境/项目中显式启用，并由 `capability.search` 渐进披露给模型。

整个过程不修改 Kernel、Judge、结算或新增固定 workflow。

## 2. 接入合同

### 2.1 参数映射（typed）

- 支持 `value`、`repeat`、`switch`、`json` 与新增 `positional`；
- 位置参数的 `flag` 必须为空，不参与 flag 唯一性比较，按参数列表顺序追加到 argv；
- `target_argument` 可以指向位置参数，仍由现有 PolicyEngine 执行 Scope 校验；
- 参数值只作为独立 argv 元素，不进入 shell。

### 2.2 受管只读 argv

- 通过 `invocation_mode=argv` 声明固定 command 前缀，模型只可追加有界字符串数组 `argv`；
- 该模式强制 `effect_class=read_only`、`scope_type=none`、`requires_scope=false`，且不允许同时声明 mapped arguments 或 `target_argument`；
- 声明编译为现有外部 CLI capability pack，并带 `raw_execution=true`，仍受执行环境信任边界、项目能力包 allowlist、风险与审批策略约束；
- 只读确认由操作员显式完成；网络目标型工具如需精确 Scope 校验，必须改用 typed 模式；
- 所有 argv 元素限制总数 160、总字符 32000，拒绝非字符串与 NUL；仍不经过 shell。

### 2.3 环境工具发现

新增 `GET /runtime-v3/operator/environment-profiles/{profile_id}/executables`：

- 本地环境扫描 PATH；Windows 按 PATHEXT 归一化可执行名；
- SSH/容器环境通过所选 process runner 扫描其 PATH；
- 最多登记 5000 个唯一名称，接口最多返回 500 项并明确 `truncated`；
- 查询词先对完整有界名称集匹配，再应用返回上限，修复“只搜前 500 条”的缺口；
- 只读取 PATH/文件元数据，不执行发现的程序；
- 返回已匹配的外部 CLI `capability_id`，前端可以直接编辑已有声明；
- 无可用 runner 或扫描失败时返回 warning 和空结果，不伪造候选。

## 3. 前端操作流

- 工具注册表工具栏新增“发现环境工具”；
- 发现弹窗可切换执行环境、输入关键词、查看发现总数/当前显示数/截断与 warning；
- 未登记工具可“生成声明”，自动填入能力 ID、按环境隔离的 pack ID、程序名、typed/argv 模式和本地化说明；
- 生成草稿默认进入受管只读 argv 模式，并强制显示只读确认；未确认不能保存；
- 切回参数映射后恢复 Scope、效果、risk 与参数列表；位置参数模式自动清空并禁用 flag；
- 列表与表格分页、移动端内部滚动、模块体量均继续受现有 frontend contract/guard 约束。

## 4. 真机与浏览器证据

### 4.1 Kali 真机

- `/health`：`build_revision=bde4d8fce`、`status=ok`；
- `kali-full` 环境发现 4556 个可执行文件，无 warning；`query=python&limit=20` 从全量结果中匹配到 20 个候选；
- `competition-isolated` 容器环境发现 493 个可执行文件；
- 真机执行验证（同一 Kali Python/ProcessRunner）：
  - argv 模式返回 `status=ok`、`invocation_mode=argv`，包含 `a;b`、`--json`、`space value` 的参数原样传递且未经过 shell；
  - typed 位置参数返回 `['scan', 'https://target.test', 'json']`。

### 4.2 浏览器

- 中文环境：打开发现弹窗、切换 `kali-full`、搜索 `python`、点击“生成声明”；
- 草稿正确带出 `external.kali-full.python`、`external-kali-full`、中文只读说明、受管只读 argv、禁用的只读效果选择与只读确认；
- 英文环境重复同一发现与生成草稿流程，发现弹窗、状态、提示、说明和表单标签均保持英文，不混入中文；
- 切到参数映射后恢复 Scope/参数区；位置参数模式下 flag 输入自动禁用并变为非必填；
- 1440×980 与 390×844 无页面级横向溢出；稳定后 console error 0、warning 0；
- 证据截图：
  - `output/playwright/operator-cli-discovery-cn-390.png`
  - `output/playwright/operator-cli-discover-draft-cn-1440.png`
  - `output/playwright/operator-cli-discover-draft-en-1440.png`

## 5. 回归与门禁

- 定向合并回归：`test_runtime_v3_operator_tool_sources.py`、`test_runtime_v3_frontend_contract.py`、`test_runtime_v3_v46_host_ad_adapters.py` 等通过；
- 完整发布门在干净提交 `bde4d8fce` 上通过：
  - unit：`1514 passed, 2 skipped`；
  - guard：`42 passed`；
  - Runtime V3 R1 gate：`353 passed`；
  - frontend typecheck/build、i18n、runtime labels、user copy、table paging、observed values、page glossary、time/number、runtime analytics、bundle budget 全通过；
  - 报告：`output/acceptance/adapterless-cli-onboarding-final-release.json`。
- 首次完整回归发现 CTF 本地 HTTP 测试服务器存在线程就绪竞争；已增加显式 readiness event，不修改任何业务断言；复跑完整门禁通过。

## 6. 保持的真实边界

- argv 模式只承接操作员确认的只读工具；带网络目标、需要精确 Scope 解析的工具必须使用 typed 模式；
- 任意文本输出仍作为原始 artifact/evidence 供模型分析；只有声明 JSON 路径投影时才自动进入资产、覆盖、信号或关系；
- 外部官方 Evaluator、云账户、外部 OSINT 凭据与 G5.4B live 仍未执行；
- G5.5B 发布冻结继续等待 G5.4B；本轮不改变该状态。
