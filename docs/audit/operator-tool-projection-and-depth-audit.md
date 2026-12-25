# 外部 CLI 投影、操作配置与领域深度补强审计

状态：**VERIFIED（实现提交 `0695c360668098141958f3d7c97353dda24d8b59`；clean full release gate 通过）**。

权威上游：`docs/design/operator-environment-and-external-tool-registry-design.md`、
`docs/design/capability-result-test-matrix.md`、
`docs/runtime-v3-contracts/28-unified-capability-matrix.md`、
`docs/design/operator-tools-projection-and-domain-depth-design.md`。

## 1. 关闭范围

本轮关闭用户确认的 2–7 项：

1. 外部 CLI 结构化输出投影到真实项目资产、覆盖、信号、关系和 Capability Results；
2. 外部工具包在执行环境与项目上的一键、安全启用与回读；
3. SSH 远端 VM 的高级连接能力；
4. 外部工具清单的 YAML/JSON 文件导入、校验、冲突计数与失败语义；
5. 四个 partial 安全域的可验证能力深度补强；
6. Tool Inventory 的环境维度与结构化依赖诊断；
7. 工具设置页、依赖诊断、导入/启用弹窗、资产与结果展示的交互和 i18n 收口。

## 2. 实现结论

### 2.1 外部 CLI 投影

- `ExternalCliResultProjection` 以有界 JSON path 把 stdout 中解析出的 JSON 映射到既有
  `CapabilityAsset / CapabilityCoverage / CapabilitySignal / CapabilityRelation`，不新增第二套结果系统；
- 映射只消费声明字段，限制每类 256 项、字符串和嵌套深度；越界和无效行进入
  `external_cli_projection_error` 信号，原始 stdout/stderr 仍进入既有 artifact/evidence 链；
- `working_directory` 只能是对任务工作区内的相对路径，不能绝对路径或越界；
- `external_cli_result` 进入项目 read-model 的资产、覆盖和关系投影；`external_finding_candidate`
  仅为候选信号，不伪造 confirmed finding 或 Judge verdict；
- Capability Results、Assets / Mapping 与关系投影均显示外部结果。未登记到任何 Perspective 的
  result kind/surface 不再被 Perspective 静默隐藏，而作为未归属数据保留可审阅；
- 外部能力 ID 和未登记技术字段使用原始可读标识回退，不误显示为“未注册能力”。

### 2.2 一键启用与配置一致

- 启用弹窗先校验所选环境、项目与当前资源策略，再写入项目 allowlist 与环境 `allowed_packs`；
- 项目更新成功后若环境更新失败，执行补偿回写恢复原项目策略；重复启用不产生无效写入；
- 弹窗自动带入首个可选环境/项目，仍允许显式选择并给出将更新的 environment 和 project；
- `EnvironmentProfileStore(path)` 与 `ExternalCliToolStore(path)` 的读写都使用实例路径，
  不再出现写入隔离文件却从全局路径读回的假成功。

### 2.3 工具清单导入

- 支持版本化 `netsec.runtime_v3_external_tools/1` YAML/JSON 文档、`tools` 数组或单个工具对象；
- 拒绝 OpenAPI/Swagger 文档冒充 CLI、未知 schema、空清单和重复 `capability_id`；
- 导入返回 `imported_count / created_count / replaced_count / removed_count`；
- Web 弹窗支持粘贴和本地 `.yaml/.yml/.json` 文件读取，文件读取不落盘，确认后才写入配置。

### 2.4 SSH 高级选项

- `remote_shell` 在白名单内新增 `certificate_file`、`proxy_jump`、`identities_only`；
- `SshProcessRunner` 的命令执行、SCP staging、持久 shell 与交互进程统一经过同一
  `_connection_args()`，保持 `BatchMode=yes`、`StrictHostKeyChecking=yes` 与 known_hosts 校验；
- 仍不接受内联密码、ProxyCommand、未知字段或含空白/控制字符的 host/user/ProxyJump；
- 表单提供远端主机/端口/用户、known_hosts、私钥、workspace、ProxyJump、证书文件和
  IdentitiesOnly 的高级配置。

### 2.5 四个 partial 域补强

- **Reverse / Pwn**：`binary.disassemble` 新增有界 `mode=decompile`，经既有执行环境调用
  `r2 pdc` 获取函数伪代码，默认 objdump 行为不变；`pwn.process.run` 新增受控 `repeat` 与
  `success_marker`，返回成功率与逐次 attempt，不伪造利用成功或清理证明；
- **Whitebox / Vulnerability**：`vuln.sarif.inspect` 支持 Semgrep JSON 自动识别并归一化为既有
  SARIF 风格漏洞资产，保留错误和截断；主动跨语言 taint/fuzz 仍为已声明的后续能力边界；
- **Adversarial**：`adversarial.telemetry.jsonl` 识别 Suricata EVE 和 Zeek 日志，投影 connector、
  detection alerts、网络端点与 notable events；active C2/tunnel 模拟仍保持边界；
- **Integrated E2E**：同一 task 内 HTTP cookie jar 与 browser session 按 `session_identity`
  隔离，多个身份可并行保持独立 cookie/session 命名空间；跨主机 live pivot 仍归 G5.4B。

### 2.6 依赖诊断与 UI

- `CapabilityPreflightItem` 增加结构化 `dependencies`：provider、kind、name、status、optional、detail；
- `/tool-inventory?environment_profile=...` 按所选执行环境重新 preflight，Settings 工具页可切换
  环境并展示当前探测环境、能力包来源、缺失依赖、可选依赖与运行时校验状态；
- 工具表列宽收窄且保持内部横向滚动，桌面 1280 宽度下不再裁掉右列；移动 390px 下
  `document.scrollWidth=375 <= viewport 390`；
- 中英文 locale 覆盖新增状态、依赖提示、导入与启用文案。

### 2.7 门禁中发现并修复的根因

- MCP Connector Store 写入后未清理文件 stat 缓存；快速连续写入在同一时间戳刻度下会返回旧快照。
  现在 `_write_document` 明确失效缓存，并新增固定 stat 的确定性回归测试。

## 3. 验证证据

### 3.1 本地 clean full gate

提交 `0695c360668098141958f3d7c97353dda24d8b59`，结果文件
`output/acceptance/operator-tools-projection-release.json`：

- `dirty=false`、`passed=true`、`failures=[]`；
- unit：`1507 passed, 2 skipped`；
- guard：`42 passed`；
- Runtime V3 R1 gate：`353 passed`；
- frontend typecheck、完整 Vite build、bundle budget 全部通过。

定向回归覆盖外部投影归一化、项目 read-model 资产/覆盖/关系、工具 Store 路径、
环境与项目启用、清单导入、SSH 参数、r2 反编译、Pwn 重复试验、Semgrep JSON、
Suricata/Zeek 检测日志、多身份会话隔离、依赖诊断和前端英文/中文契约。

### 3.2 Kali 实际验证

远端 `/home/kali/netsec` 已同步到 `0695c3606`，工作树 clean，控制面已重建并运行：

- `/health`：`status=ok`、`build_revision=0695c3606`；`/app/` 返回 HTTP 200；
- `/tool-inventory?environment_profile=kali-full`：返回 `environment_profile=kali-full`，
  `binary.disassemble` 依赖列表包含 `r2` 可选依赖，且 Kali 上状态为 `available`；
- 真实使用仓库内 `build_domain_pack_registry` + 本机 `/bin/ls` 副本执行
  `binary.disassemble(mode=decompile, function=main)`：`status=ok`，
  `backend=r2-pdc`，返回 `main` 函数伪代码（12000 字符有界截断）。

### 3.3 隔离实例浏览器验证

使用独立 SQLite/artifact/workspace/package/external-tools/environment-profiles 的隔离
控制面（不写生产状态）完成 Playwright/Edge 验收：

- 系统设置 → 工具：显示执行环境选择器、当前依赖探测环境、结构化依赖提示；
  `binary.disassemble` 显示“可选增强依赖 r2 未安装（本机 Windows 环境）”和缺失 objdump；
- 外部 CLI 文件导入成功回读 1 个工具；启用弹窗自动带入项目与环境，确认后回读
  `kali-full.allowed_packs` 包含 `external-organizer`，项目 resource policy 同时包含
  `external-organizer` 与 `kali-full`；
- 真实执行该外部 CLI 生成投影，API read-model 返回 `host target.test`、`service target.test:443`、
  `coverage web/observed`、关系 `exposes`，Capability Results 返回 3 条
  `external_cli_result`（1 条成功、2 条 fixture 错误）及候选信号；Assets 标签显示 2 个资产，
  Real relations 显示 1 条；
- 独立移动视口验收 `390x844`：文档宽度 375、无页面横向溢出；表内滚动保留；
- 浏览器 console 在稳定加载后 `Errors: 0, Warnings: 0`；
- 证据截图：
  - `output/playwright/operator-tools-dependencies-cn.png`
  - `output/playwright/operator-external-cli-activated-cn.png`
  - `output/playwright/operator-tools-mobile-cn.png`
  - `output/playwright/operator-ssh-advanced-en.png`
  - `output/playwright/external-cli-capability-results-en.png`
  - `output/playwright/external-cli-capability-results-detail-en.png`

## 4. 诚实边界

- 本轮没有执行真实外部模型/官方竞赛平台的 T5 live acceptance；浏览器中的外部 CLI 执行是
  操作员工具链的本地 fixture 验证，不冒充模型端到端竞赛结果；
- active 跨语言 taint/fuzz、高保真 Ghidra/JADX、自动 heap exploitation、active C2/tunnel
  模拟、跨主机 live pivot 仍是矩阵中明确归属的 `post_R5_extension` / `G5.4B` 边界；
- `skills/` 与 `knowledge/` 语料未改动；
- 临时隔离数据、bundle 和旧中间截图已清理，保留的仅是 `output/acceptance/` 与
  `output/playwright/` 收口证据。
