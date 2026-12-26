# 工具凭据真值与设置页操作流审计

状态：**VERIFIED**。  
实现提交：`1c56022dd624c7715a037e6337797b8a2ebccd5c`；  
MCP 页面文案与可调用指标收口：`4a17e9aa96f694d18f70f66e8e7df4c495ed6b5e`。

## 1. 本阶段结论

本轮关闭了完整审计发现的三个实际缺口：

1. 外部 MCP 工具只按“服务器已批准/启用”判定可用，未接入工具级凭据判定，导致目录总数被误当成可调用数，缺密钥工具仍进入 Runtime 与模型工具目录；
2. 系统设置 → 工具把库存、配置入口、外部 CLI 与环境拆成重复层级，用户难以判断先看哪里、去哪里补配置；
3. G55A closure/baseline 与 G5.4B 文档保留了旧环境/能力口径，且 Kali 上仍有旧实例、旧 SSH 隧道、旧 live 目录和未匹配清理规则的临时文件。

上述问题均已修复。G5.4B 外部授权/凭据和 G5.5B 最终发布冻结仍按原路线保持 TODO。

## 2. 工具级凭据真值

### 2.1 后端合同

`MCPToolSchemaStatus` 现在同时输出：

- `availability`：`available_with_server` / `blocked_by_server` / `blocked_by_credentials`；
- `callable`：最终是否可被 Agent 调用；
- `credential_mode`：`ready` / `degraded` / `blocked` / `unverified`；
- `credential_source`：declared / auto_detected / public / unclassified；
- `credential_providers`、required/optional/missing credentials；
- 在既有服务器、Schema、批准检查后追加 `credential_verdict` 检查。

规则：

- 缺少必需凭据（`blocked`）或依赖未确认（`unverified`）时 fail-closed，不进入 `McpToolAdapter` 和模型工具目录；
- 只缺可选凭据（`degraded`）时仍可调用，但恢复为真实的“可用（降级）”而不是伪装成全量就绪；
- 公开来源保持可用，并明确来源为 public；
- `/mcp-connectors`、`/tool-inventory`、`/system/status`、设置页和 Runtime 共用这一真值。

### 2.2 Kali 真实回读

`build_revision=4a17e9aa9`，`status=ok`：

- 外部 MCP 工具目录：117；
- 真正可调用：53；
- ready：41；
- degraded：12；
- blocked（缺必需凭据）：64；
- unverified：0；
- 内置能力：17/17；
- 原生适配器：97/98，唯一缺依赖仍为 `crypto.sage.factor`（Kali 无 SageMath 候选包）。

三个连接器的真实工具状态：

- `cve`：30/41 可调用，11 项待配置、12 项降级；
- `github-security`：0/39 可调用，39 项待配置；
- `osint`：23/37 可调用，14 项待配置。

## 3. 设置 → 工具操作流

- 顶部先给出四类健康度卡：内置、原生适配器、外部 MCP、外部 CLI；
- 配置顺序明确为“选执行环境 → 看不可用原因 → 到对应入口补依赖/MCP/凭据”；
- “配置 MCP 服务器”“配置凭据”“管理运行环境与 CLI”可直接切换对应设置域；
- 外部 MCP 不再把服务器行与 117 个工具混在一张平表：先显示服务器卡片及真实可调用/待配置/降级数量，再查看所选服务器的工具；
- 工具表按不可用项优先排序，缺凭据项直接显示缺失 key 与配置动作；
- 执行环境与外部 CLI 合并为一个管理层，不再和库存表重复嵌套；
- MCP 配置页顶部显示 `53/117 工具可调用`，原有“批准后全部工具都可用”的文案已统一为“批准只开放工具目录，单工具仍按凭据判定”；
- 中英文、页面文案、分页、时间和观察值检查全部通过。

## 4. 自动化与真实浏览器证据

### 4.1 自动化

- 定向回归：工具凭据/MCP/工具库存/设置 readback/策略/清理脚本 `41 passed`；
- 另有前端合同、设置与 MCP 页面收口 `43 passed`；
- 完整发布门在干净提交 `4a17e9aa96f694d18f70f66e8e7df4c495ed6b5e` 通过：
  - unit：`1509 passed, 2 skipped`；
  - guard：`42 passed`；
  - Runtime V3 R1 gate：`353 passed`；
  - frontend typecheck、Vite build、i18n/runtime-label/user-copy/table/paging/observed-values/page-glossary/time/number/analytics/bundle-budget 全通过；
  - 报告：`output/acceptance/tool-credential-ux-final-release.json`。

### 4.2 Kali 浏览器

通过 Playwright CLI（Edge）连接 `http://127.0.0.1:18000/app/settings` 验证：

- 中文 1440×980 / 390×844，英文 1440×980；中英文文案与响应式检查均通过；
- 工具总览显示 `53/117`、`41 就绪 · 12 降级 · 64 待配置` 与 `65 项需要补齐配置或依赖`；
- 外部 MCP 服务器卡片、`cve`/`github-security`/`osint` 切换与工具表正常；
- MCP 配置快捷入口、凭据快捷入口、环境与 CLI 管理页签均能到达正确目标；
- MCP 配置页显示 `53/117 工具可调用` 且凭据门禁文案一致；
- 390px 与 1440px 文档宽度分别等于视口宽度，无页面级横向溢出；
- 稳定加载后 console：`Errors: 0, Warnings: 0`。

截图保留于：

- `output/playwright/tools-overview-cn-1440-final.png`
- `output/playwright/tools-integration-cn-1440-final.png`
- `output/playwright/tools-mcp-truth-cn-390.png`
- `output/playwright/tools-mcp-truth-en-1440.png`

## 5. 环境与文档清理

- 停止 Kali 旧实例 PID `4078594`（端口 `18124`）与本机旧 SSH 隧道 PID `346096`（含 `19390/19391` 反向端口）；端口和进程已消失；
- 删除旧 `/home/kali/netsec-live`（约 219 MB）；
- 清理脚本补充 `netsec-ffuf-wordlist-*`、旧 `netsec-v4*-browser*`、`netsec-r3-pytest` 等实际残留模式并有回归测试；
- Kali 清理 14 个历史临时项、释放 `14,050,689` bytes；随后清掉剩余 3 个历史测试临时项；当前只保留 `/tmp/netsec-control.log`、`/tmp/netsec-control.pid`；
- 本机清理 165 项临时产物、释放 `13,947,534` bytes，`errors=[]`；13 个既有 0-byte ACL 锁定目录按策略保留，剩余可用约 57.1 GB；
- G55A closure/baseline 的 `whitebox_vuln_repair`、`reverse_pwn`、`adversarial`、`integrated_pentest_e2e` 边界描述已同步到 Semgrep/SARIF/OSV、r2 pdc、Suricata/Zeek、多身份隔离的当前事实；
- G5.4B 审计与路线已更新：云 CLI 实际已安装，阻塞项是官方 Adapter、外部授权与凭据，不是 CLI 缺失。

## 6. 仍保持的真实边界

- G5.4B：`adapters.yaml` 仍为空，真实官方 Evaluator/云/OSINT 凭据与授权未提供，未执行外部 live；
- G5.5B：依赖 G5.4B，仍为 TODO；
- Kali 仍缺 `semgrep`、`osv-scanner`、`afl-fuzz`、`gdb`、`ghidra`、`jadx`、`volatility3`；这些属于能力矩阵已登记的环境/深度边界，不因本轮工具凭据与 UI 收口而伪装为可用；
- 本轮没有执行真实外部模型/官方平台 live，也未把浏览器检查与离线 fixture 冒充外部验收。
