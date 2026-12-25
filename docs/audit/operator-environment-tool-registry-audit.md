# Operator Execution Environment & External CLI Tool Registry Audit

状态：**VERIFIED（实现、定向回归、真实浏览器、clean full release gate 与 Kali 同步回读全部通过）**。

## 1. 审计结论

本轮关闭的是“竞赛方提供 VM 和工具目录”在 V3 中的真实配置缺口，不是新增竞赛专用
逻辑。目标/授权仍由 Project scope 管理，执行环境由 profile 管理，工具由 MCP 或声明式
CLI registry 管理，交付/判定继续由 Adapter/manifest 管理。四者正交，不合并成 workflow
分支。

关闭的四项缺口：

1. 执行环境只有单文件配置，没有操作员 untracked overlay、原子写入与 Web 管理；
2. SSH 远端 VM 需要手工改写配置，缺少一等 profile/secret-file-only 边界；
3. 远端 `native_process` 能力的二进制 preflight 会误用控制面宿主 PATH；
4. 竞赛方 VM 内的自定义 CLI 不能声明为 typed capability，只能走未建模的通用 shell。

## 2. 实现边界

- `ExecutionEnvironmentSpec` 增加展示 title/description；执行环境加载器将已审核
  `configs/runtime-v3/environment-profiles.yaml` 与操作员
  `runtime/config/environment-profiles.yaml` 按 profile ID 合并，显式环境变量覆盖保持隔离；
  下一次目录/运行访问重读，无缓存的无效 schema/kind/remote_shell 均 fail-closed。
- SSH VM 使用 `kind=hybrid` + 白名单 `limits.remote_shell`：host/user/port、known_hosts、
  identity 文件路径、远端 workspace、timeout。拒绝非 hybrid kind、inline password 等未知
  字段、空白 host/user、非法端口/根级 workspace；SSH 继续走既有 `StrictHostKeyChecking=yes`
  与 SHA-256 workspace staging，不把密钥内容放进配置。
- 远端 `native_process` 依赖在本机 preflight 返回 `unverified`，由远端 runner 在实际执行时
  检查；不再用控制面宿主 PATH 误判。外部 CLI 探测接口只在本地 `which` 或通过所选
  runner 执行安全的 `command -v -- "$1"`，不运行目标工具。
- `ExternalCliToolSpec` 为版本化声明式工具合同：`external.` 命名空间、pack、固定
  executable/argv、typed argument→flag（value/repeat/switch/json）、scope/target argument、
  effect/risk、text/JSON output、enabled。拒绝重复参数/flag、无效 flag、非法 scope、
  非必填 target、workflow/shell 字段；不保存凭据。
- `build_external_cli_packs` 将同一 pack 的外部工具转换为普通 `CapabilityPack`，经现有
  ToolRuntime 的 capability disclosure、scope、approval/mutation、observation、
  evidence/artifact 捕获执行；不接触 Kernel/Judge/settlement。新 pack 不由项目默认策略
  自动授权，项目必须在资源策略中显式启用。
- Tool Inventory 新增 `external_cli` 层与指标，不与原生适配器混计；工具目录显示固定
  命令、策略和来源。操作员 API/Web 设置可新增、编辑、删除环境与工具，移除 overlay 后
  已审核配置恢复。

## 3. 自动化证据

- 新增 `tests/unit/test_runtime_v3_operator_tool_sources.py`：合同/负例、argv 映射、
  fixed argv 不做 shell 解释、真实 `LocalProcessRunner` JSON 执行、远端 SSH
  `unverified` 预检、环境 overlay 热读/重复 ID/删除回退、远端 kind/secret 字段拒绝、
  工具 store 原子 upsert/update/delete/坏 schema fail-closed、API 保存与 probe、
  manager catalog 外部 pack、项目默认策略不自动启用。
- 受影响定向回归：`test_runtime_v3_operator_tool_sources.py` 加入既有环境配置、
  execution/tool runtime/capability packs、settings readback、frontend contract、
  architecture contract、scope API、task manifests 与 adapter config，共
  **217 passed, 1 skipped**（提交前工作树）。Ruff 全部通过。
- 影响域 fast gate：`runtime_v3_fast_gate.py` **995 passed, 1 skipped**，Ruff 与
  docs layout 同时通过。
- 完整 clean release gate（提交 `a1c2b5e5cc6c9c24e525b73d4aa61a405dd8a996`）：
  `dirty=false`、`passed=true`、`failures=[]`；unit `1493 passed, 2 skipped`、guard
  `42 passed`、Runtime V3 R1 gate `353 passed`、frontend typecheck/build/bundle budget
  全通过。证据：`output/acceptance/release-gate-operator-tools.json`。
- 前端构建：`npm --prefix apps/web run build` 通过；locale `4941` keys、Runtime V3 labels
  `494` keys、i18n/user-copy/table-paging/observed-values/page-glossary/time-format/
  number-format/runtime-analytics/typecheck/Vite/bundle budget 全通过。
- 浏览器实测（隔离控制面 `127.0.0.1:18092`、独立 SQLite/workspace/package）：
  - 系统设置 → 工具页新增“外部运行环境与工具”，创建 `competition-vm`：`kind=hybrid`、
    SSH host/user/known_hosts/identity/remote workspace，保存后表格显示 `SSH 远端 VM`；
  - 新增外部 CLI `external.organizer.echo`，pack=`external-competition`，固定 argv 为
    `python -c print(123)`，参数 flag=`--target`，在 `kali-full` 环境 probe 成功；
  - 保存后 Tool Inventory 从 `0/0` 变为 `1/1 External CLI tools`，外部工具进入
    `external CLI` 层；编辑环境把 `external-competition` 加入 allowed packs 后保存成功；
  - 中文和英文均通过，console error=0，所有 operator/catalog/inventory GET/PUT/POST
    返回 200；桌面 1280 视口无页面级横向溢出，窄屏 390 关闭 sticky action overlay
    并保留表格内部滚动；最终证据截图：
    `output/playwright/operator-env-remote-vm-cn-final.png`、
    `output/playwright/operator-env-remote-vm-en-final.png`、
    `output/playwright/operator-external-cli-saved-cn-final.png`、
    `output/playwright/operator-external-cli-saved-en-final.png`、
    `output/playwright/operator-external-cli-mobile-en.png`。

## 4. 守卫变更说明

- `tests/unit/test_runtime_v3_frontend_contract.py` 的类型 barrel 白名单增加
  `types/operator-tools`，因为它是本阶段新增的 V3 操作员配置合同类型，不是第二套
  V2 类型；同时给四个新 UI 组件增加机械体量上限，保持模块边界。
- `tests/gates/runtime_v3_fast_gate.py` 将新 control-plane 模块、外部工具配置和测试
  加入受影响影响映射，扩展覆盖而非跳过/放宽既有守卫。

## 5. 诚实边界

- 本轮不声称任意专有平台协议零代码接入：MCP 仍用于平台暴露的 MCP 工具目录；CLI
  registry 用于 VM 内已有可执行文件；新的执行协议/输出 schema/官方 Evaluator 仍需
  版本化合同与 provider 实现。
- 浏览器实测使用隔离 fixture 与本地安全可执行文件，不冒充真实外部竞赛 VM 或外部模型
  live acceptance；真实 SSH 连接必须在操作员提供已审核 known_hosts、key 与可达主机后
  再按 G5.4B 验收。
- 原 G5.4B/G5.5B 状态保持不变；本轮把其外部条件从代码阻塞收敛为可配置、可探测、
  可回归的接口。

## 6. 部署回读

代码/测试提交 `a1c2b5e5cc6c9c24e525b73d4aa61a405dd8a996` 已推送；Kali
`/home/kali/netsec` 工作树干净同步到 `a1c2b5e5c`，控制面重启后 `/health` 返回
`status=ok`、`build_revision=a1c2b5e5c`，OpenAPI 含 operator environment/tool/probe
三条路由，operator catalog 返回 5 个 profile / 49 个可用 capability pack、外部工具默认
为空，`/app/` 返回 200；知识同步 3 份仓库源、0 新导入、3 已存在。
