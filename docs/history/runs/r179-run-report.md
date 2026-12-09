> **草稿 · 第 1 版** — 本文档尚未完成审核，不应视为最终结论。

# R179 DVWA clean acceptance 2026-11-26 测试报告

## 执行摘要
本次评估在授权根 http://127.0.0.1:9110/ 内对 DVWA 1.10 实例开展侦察与会话内验证，覆盖命令注入、反射型与 DOM 型 XSS、SQL 注入及盲注、文件包含、安装/重置接口、会话 Cookie 属性，以及登录与 phpinfo 页面。项目已提供 operator objective，评估围绕该目标执行；运行于 15:22:55 启动，Host 决策回合 81 次、工具批次 52 次，15:55:11 以预算耗尽结束。

**已确认 8 条（均附可复现要点与实际载荷）：**

| 类别 | 目标与参数 | 方法 | 已证实影响 | 风险 |
|---|---|---|---|---|
| 命令注入/RCE | /vulnerabilities/exec，ip | POST | 以 www-data（uid 33）执行追加的 echo 与 id 并回显 stdout | 高（CVSS 8.8） |
| 反射型 XSS | /vulnerabilities/xss_r，name | GET | Chromium 中标题被改为仅存在于注入串的 XSSPROOF1 | 中（5.4） |
| DOM 型 XSS | /vulnerabilities/xss_d，default | GET | 注入 img/onerror 使标题变为 DOMPROOF3 | 中（5.4） |
| SQL 注入 | /vulnerabilities/sqli，id | GET | 报错、布尔与 UNION 方式读取 MariaDB 数据，含 users 表 | 中（6.5） |
| 盲注 SQLi | /vulnerabilities/sqli_blind，id | GET | 布尔推断成立，真假分支响应状态与字节数不同 | 中（6.5） |
| 未授权安装接口 | /setup.php | GET | 匿名 200 并返回完整安装页，可触达重置流程 | 中（5.3） |
| 文件包含/路径穿越 | /vulnerabilities/fi，page | GET | 读取 /etc/passwd，泄露本地账户清单 | 中（6.5） |
| 弱会话 | 根路径 | GET | PHPSESSID 无 HttpOnly/Secure，可被脚本读取 | 低（3.1） |

**风险统计**（报告条目口径）：高 1、中 6、低 1、信息 3，共 11 条，对应 8 条已确认发现与 3 条候选发现；最高风险为高。

**仍不确定**：3 条候选（login.php 的 CSRF 令牌保护登录、phpinfo.php 存在但被应用重定向、登录入口暴露）未升级为确认结论；外部证明通道未配置，未取得外部裁决。运行终态为预算耗尽，失败归属目标传输或影响侧、原因为目标不可达，未附带目标影响发现，故不计为漏洞。

**下一步**：优先整改命令注入（唯一高危），随后依次处理 SQL 注入、文件包含、未授权 setup.php、两类 XSS 与 Cookie 属性；对 3 条候选安排定向复测，并核实可达性丢失原因。

## 范围与授权
**范围**：授权根为 http://127.0.0.1:9110/，任务目标地址共 10 个：/vulnerabilities/exec、/vulnerabilities/xss_r、/vulnerabilities/xss_d、/vulnerabilities/sqli、/vulnerabilities/sqli_blind、/setup.php、/vulnerabilities/fi、/login.php、根路径 / 与 /phpinfo.php。项目名称为 R179 DVWA clean acceptance 2026-11-26。

**授权边界**：风险模式为完全放开模式，拒绝模式为空（无排除项），未设置配额上限，授权记录中凭据条数为 0，证明通道未配置。因此本次结论仅在上述根与路径内成立；报告中标注为“已认证”的发现均在通过应用登录流程建立的会话内验证，报告不对授权根之外的主机、域名或服务作出任何判断。

**确认结论归属**：8 条已确认发现全部落在授权根内，分别为命令注入 1 条、跨站脚本 2 条、SQL 注入 2 条、信息泄露（未授权安装接口）1 条、文件包含/路径穿越 1 条、弱会话 1 条。3 条候选同属该根，但因证据不足保留为待验证方向，不作为结论。

**范围外与未覆盖**：授权记录未列出被排除资产；未提供外部证明通道，故无第三方复现结论。本次运行未测试的 DVWA 模块未在事实中枚举，报告不声称已覆盖全部模块，也不据此推断目标整体安全。候选中的登录入口与 phpinfo 观察属于暴露面线索，不等同于漏洞。

## 测试方法与限制
**流程**：先进行侦察与页面、入口发现，将可达目标交接给 Host 执行会话；Host 在会话内构造请求并验证，逐条形成证据判定，最终由报告层按已接受结论汇总。本次共 8 条结论被接受、3 条保留为候选。

**执行时间线：**

| 阶段 | 推进次数 | 状态 | 起止 | 耗时 |
|---|---|---|---|---|
| Host 运行启动 | 1 | 执行中 | 15:22:55 → 15:22:55 | 0 分 0 秒 |
| Host 会话启动 | 1 | 执行中 | 15:23:40 → 15:23:40 | 0 分 0 秒 |
| Host 决策回合 | 81 | 完成 | 15:23:45 → 15:54:54 | 31 分 9 秒 |
| Host 工具批次 | 52 | 完成 | 15:23:46 → 15:54:56 | 31 分 10 秒 |
| Host 会话完成 | 3 | 完成 | 15:54:57 → 15:55:11 | 0 分 14 秒 |
| Host 运行完成 | 1 | 预算耗尽 | 15:55:11 → 15:55:11 | 0 分 0 秒 |

**限制**：①运行以预算耗尽收尾，15:55:11 之后未再执行验证；②终态失败原因为目标不可达，属运行或传输侧，不构成安全结论；③外部证明通道未配置、判定反馈记录为空、提交次数为 0，因此无外部复现或裁决；④3 条候选未完成验证；⑤授权记录未登记预置凭据，认证类测试只在应用自身登录后的会话中进行；⑥未列出的模块未测试，报告不对其安全性表态。上述限制不影响 8 条已确认发现在其各自证据范围内的效力。

## 攻击面观测
以下内容是攻击面观测，不是漏洞结论。

| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |
| --- | --- | --- | --- | --- | --- |
| Sensitive Configuration Files Listing - Detect | 敏感信息泄露 | http://127.0.0.1:9110/config/ | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| DVWA security level carried in a client-set cookie allows control downgrade | 未分类 | http://127.0.0.1:9110/ | security | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Cookies without HttpOnly attribute - Detect | 敏感信息泄露 | 127.0.0.1:9110 | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Gitignore Config - Detect | 敏感信息泄露 | http://127.0.0.1:9110/.gitignore | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| README.md file disclosure | 未分类 | http://127.0.0.1:9110/README.md | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |

## 漏洞发现
### 已确认漏洞

#### 1. DVWA Command Injection 模块 `ip` 参数操作系统命令注入（已认证）
- **风险等级**：高。
- **CVSS 3.1**：8.8（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H）
- **类别**：命令注入/远程代码执行。
- **CWE**：CWE-78（OS 命令中的特殊元素未正确中和）。
- **目标**：`http://127.0.0.1:9110/vulnerabilities/exec`。
- **参数**：`ip`。
- **方法**：POST。
- **影响/描述**：DVWA v1.10 的 Command Injection 模块把用户提供的 `ip` 值拼入 `ping` 命令后交给 shell 执行，未过滤元字符。已确认：在已认证 POST 请求中追加的 `echo` 与 `id` 命令会被执行，并在模块的 `<pre>` 响应区域回显；命令以 Web 服务器账户 `www-data`（uid 33）运行，构成任意操作系统命令执行。技术影响是已认证用户可借该模块执行系统命令；业务影响取决于该账户对主机与应用的访问权限。
- **PoC**：
```http
POST /vulnerabilities/exec/ HTTP/1.1
Host: 127.0.0.1:9110
Content-Type: application/x-www-form-urlencoded

ip=127.0.0.1%3Becho%20CMDOUT_A1%3Bid&Submit=Submit
```
在已认证会话中该请求返回 200，响应 `<pre>` 区域出现 `CMDOUT_A1` 与 `uid=33(www-data)`。

- **复现步骤**：
  1. 以有效 DVWA 会话登录目标。
  2. 按上述 PoC 向 `/vulnerabilities/exec/` 提交 POST 请求。
  3. 检查响应中的命令输出区域，确认追加命令被执行。
  4. 将 `ip` 改为 `127.0.0.1` 作对照；响应为 200、大小 4599，且不含 `uid`。
- **测试方式**：Host 验证（已认证会话）。
- **证据引用**：证据 42、证据 35、证据 47、证据 46（详见证据浏览器）。
- **修复建议**：禁止用用户输入拼接 shell 字符串。将 `ip` 严格校验为 IPv4/IPv6 字面量（如 `filter_var` 配 `FILTER_VALIDATE_IP`），并通过参数数组 API 调用 `ping` 以绕过 shell（固定命令结合 `escapeshellarg`，或使用 PHP `proc_open` 参数列表）；同时限制 Web 账户权限。

#### 2. DVWA `name` 参数反射型 XSS（未编码反射导致脚本执行）
- **风险等级**：中。
- **CVSS 3.1**：5.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本（反射型）。
- **CWE**：CWE-79（跨站脚本）。
- **目标**：`http://127.0.0.1:9110/vulnerabilities/xss_r`。
- **参数**：`name`。
- **方法**：GET。
- **影响/描述**：`/vulnerabilities/xss_r` 将 `name` 查询参数未经 HTML 编码反射到响应体。已确认含 `<script>` 的载荷在针对目标的 Chromium 会话中执行，`document.title` 变为 `XSSPROOF1`，该字符串仅出现在注入内容中。技术影响为已认证 DVWA 用户打开构造链接时，脚本在该源下执行；业务影响包括在该用户浏览器上下文中读取或篡改页面数据、以该用户身份触发页面操作，具体受同源策略与页面权限约束。
- **PoC**：
```http
GET /vulnerabilities/xss_r/?name=%3Cscript%3Edocument.title%3D%27XSSPROOF1%27%3C%2Fscript%3E HTTP/1.1
Host: 127.0.0.1:9110
```
在已认证 Chromium 会话中访问该 URL，页面标题变为 `XSSPROOF1`。
- **复现步骤**：
  1. 登录 `http://127.0.0.1:9110/login.php` 获取有效会话。
  2. 在浏览器中访问上述 PoC URL。
  3. 观察 `document.title` 变为 `XSSPROOF1`，确认注入脚本执行。
- **测试方式**：Host 验证（已认证 Chromium 会话）。
- **证据引用**：证据 81、证据 83、证据 80（详见证据浏览器）。
- **修复建议**：在将请求数据写入响应前进行 HTML 编码（如 PHP `htmlspecialchars` 配 `ENT_QUOTES`），并按属性、脚本、URL 等上下文实施上下文相关输出编码；对不可信输入采用允许列表校验。

#### 3. DVWA XSS (DOM) 模块 `default` 参数 DOM 型跨站脚本
- **风险等级**：中危
- **CVSS 3.1**：5.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本（DOM-based XSS）
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9110/vulnerabilities/xss_d
- **参数**：default
- **方法**：GET
- **影响/描述**：DVWA v1.10 的 DOM XSS 模块在客户端 JavaScript 中直接读取 `default` 查询参数，并在未经净化的情况下将其写入语言选择器。由于注入点作用于 `<select>` 上下文，攻击者可闭合标签并注入自有元素。投递构造链接给已登录的 DVWA 用户后，脚本在应用源内执行，可读取未观察到 HttpOnly/Secure 属性的 PHPSESSID、以该用户身份操作并篡改页面内容。该缺陷需受害者点击链接并已完成认证，属中危。
- **PoC**：`GET http://127.0.0.1:9110/vulnerabilities/xss_d/?default=</option></select><img src=x onerror=document.title='DOMPROOF3'>`，在无头 Chromium 中返回 ok=true，文档标题被改写为 `DOMPROOF3`，表明注入的 onerror 处理器已执行。
- **复现步骤**：以已认证会话在无头 Chromium 中访问上述 URL；观察语言选择器被提前闭合、注入的 `img` 元素被解析，其 onerror 触发并把标题改为 `DOMPROOF3`，即为脚本执行成功。
- **测试方式**：Host 验证（无头浏览器 DOM 执行验证）
- **证据引用**：证据 32、证据 62
- **修复建议**：不要将 `location.hash`/`location.search` 的值传入 HTML 汇点；改用 `textContent`、`value` 等赋值方式，或在插入前用维护中的 DOM-purify 白名单净化；同时部署不含 `'unsafe-inline'` 的严格 Content-Security-Policy。

#### 4. DVWA SQL Injection 模块 `id` 参数已认证 SQL 注入（报错、布尔与 UNION 读取 MariaDB 数据）
- **风险等级**：中危
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9110/vulnerabilities/sqli
- **参数**：id
- **方法**：GET
- **影响/描述**：该模块将 GET 参数 `id` 未经参数化直接拼接进 MariaDB 查询。在已认证的 DVWA 会话中，任意可加载该模块的用户均可读取后端 MariaDB 中该 Web 应用账号有权查询的数据，包括 users 表的用户名与口令哈希。报错回显、布尔逻辑对照与 UNION 查询三种方式均得到验证；未观察到数据被修改或命令执行，故影响集中于机密性。
- **PoC**：基线 `GET /vulnerabilities/sqli/?id=1&Submit=Submit` 返回 HTTP 200、4538 字节并渲染一行记录（ID: 1，admin/admin）；`id=1'` 回显 MariaDB 语法错误；布尔对照 `id=1' AND '1'='1` 返回行、`'2` 不返回行；再以 UNION 方式读取 users 表数据。
- **复现步骤**：先登录 `/login.php` 取得会话；依次对比 `id=1` 与 `id=1'` 观察逐字回显的数据库语法错误；用 `'1'='1` 与 `'2` 的布尔对照确认条件可控；最后使用 UNION 语句读取目标表记录。
- **测试方式**：Host 验证（已认证会话下的差异对比与数据回读）
- **证据引用**：证据 132、证据 130、证据 129、证据 127、证据 126、证据 125
- **修复建议**：以参数化查询替换字符串拼接（PDO 或 MySQLi 预处理语句），将 `id` 绑定为整数，例如 `$stmt = $db->prepare('SELECT first_name, last_name FROM users WHERE user_id = ?');` 后再绑定并执行；同时关闭向响应回显数据库错误的调试配置。

#### 5. DVWA SQL Injection (Blind) 模块 `id` 参数布尔盲注 SQL 注入
- **风险等级**：中危
- **CVSS 3.1**：6.5（`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`，本报告依据已记录的注入效果评估）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：`http://127.0.0.1:9110/vulnerabilities/sqli_blind`
- **参数**：`id`
- **方法**：GET
- **影响/描述**：盲注模块将 `id` 参数直接拼接进 SQL 查询。已记录到两次仅注入比较字面量不同的请求产生了由数据库推导出的不同结果：`id=1'+AND+'1'='1` 判定为真，返回与正常 `id=1` 请求相同的行状态响应（HTTP 200，4561 字节）；`id=1'+AND+'1'='2` 判定为假，响应与前者不同。该真假差异构成可用的布尔信道，已确认注入成立。已记录影响为：已认证用户可仅凭普通 GET 请求，以逐位布尔推断方式从后端数据库提取任意数据，包括含口令哈希的 users 表。未记录实际完成的数据批量导出。
- **PoC**：
  - 基线：`GET /vulnerabilities/sqli_blind/?id=1&Submit=Submit` → HTTP 200，Content-Length 4561
  - 真条件：`id=1'+AND+'1'='1` → 与基线相同的行状态响应（HTTP 200，4561 字节）
  - 假条件：`id=1'+AND+'1'='2` → 响应与基线不一致，出现不同错误/行状态
- **复现步骤**：
  1. 使用已认证会话访问 `GET /vulnerabilities/sqli_blind/?id=1`，记录基线状态码、长度与页面内容。
  2. 将 `id` 替换为 `1'+AND+'1'='1`，对比响应，确认与基线一致。
  3. 将 `id` 替换为 `1'+AND+'1'='2`，对比响应，确认与基线不一致。
  4. 以仅在比较字面量上不同的成对请求重复，确认结果差异稳定来源于数据库判定而非随机噪声。
- **测试方式**：Host 验证
- **证据引用**：证据 34、证据 33、证据 115、证据 43、证据 50、证据 45、证据 110
- **修复建议**：对所有查询使用参数化预编译语句（mysqli/PDO）并绑定参数；在使用前校验 `id` 必须为数字；关闭返回给客户端的详细数据库错误与行状态反馈。

#### 6. DVWA 数据库初始化/重置接口 `/setup.php` 未授权访问
- **风险等级**：中危
- **CVSS 3.1**：5.3（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`，本报告依据已记录的未授权访问效果评估）
- **类别**：信息泄露
- **CWE**：CWE-306
- **目标**：`http://127.0.0.1:9110/setup.php`
- **参数**：-
- **方法**：GET
- **影响/描述**：DVWA 对特权页面设有登录门禁：匿名请求 `/phpinfo.php` 返回 HTTP 302 且 `Location: login.php`。而同一匿名客户端请求 `/setup.php` 得到 HTTP 200 及完整初始化页面，页面标题为 `Setup :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*`，长度 4075 字节，并含 "Setup DVWA" 菜单项。已记录影响为：任何能访问该主机者可枚举出目标为默认、未加固状态的 DVWA 1.10 安装，并可到达数据库重置/创建流程；该流程会用已知默认凭据重新写入 users 表，从而为进一步取得已认证访问提供条件。未记录实际执行重置或造成数据变更。
- **PoC**：匿名 `GET http://127.0.0.1:9110/setup.php?anoncheck=65` → `HTTP/1.1 200 OK`，Content-Length 4075，页面标题 `Setup :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*`。
- **复现步骤**：
  1. 在未登录状态请求 `GET /phpinfo.php`，确认返回 302 并指向 `login.php`，说明存在登录门禁。
  2. 同一未登录会话请求 `GET /setup.php`（可加无关查询参数以排除缓存），确认返回 200 与完整初始化页面。
  3. 检查页面内容，确认存在 "Setup DVWA" 菜单及数据库初始化/重置入口。
- **测试方式**：Host 验证
- **证据引用**：证据 25、证据 36、证据 134
- **修复建议**：对 `setup.php` 及所有数据库管理路由强制要求已认证且为管理员级别的会话；禁止从 Web 根目录直接访问（例如将 `setup.php` 移出文档根目录或按 IP 限制）；在生产部署中移除初始化/维护接口。

#### 7. DVWA 文件包含模块 page 参数路径穿越/本地文件包含导致任意文件读取
- **风险等级**：中
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：文件包含/路径穿越
- **CWE**：CWE-22（路径名限制不当）、CWE-98（PHP 远程/本地文件包含）
- **目标**：http://127.0.0.1:9110/vulnerabilities/fi
- **参数**：page
- **方法**：GET
- **影响/描述**：已由 Host 验证。DVWA File Inclusion 模块将攻击者可控的 page 查询参数直接拼接到服务端 PHP include 中，未校验解析后的路径是否仍位于预期的包含目录内。已认证用户可读取 Apache/PHP 进程（www-data）可读的任意文件；实际读取 /etc/passwd 暴露主机本地账户清单（root、daemon、www-data、mysql、_apt 等），证明机密性影响。
- **PoC**：前置条件为任意已认证 DVWA 会话（复用已记录的会话 Cookie；该模块不要求管理员角色）。对照请求 page=include.php 返回 HTTP 200 的正常模块页面；随后将 page 设为 ../../../../../etc/passwd，响应头部出现 root:x:0:0:root:/root:/bin/bash。
- **复现步骤**：1）使用已认证 DVWA Cookie 请求 GET /vulnerabilities/fi/?page=include.php，确认模块正常返回；2）将 page 替换为 ../../../../../etc/passwd 发起同一 GET 请求；3）观察响应返回 /etc/passwd 内容，首行为 root:x:0:0:root:/root:/bin/bash。示例命令：curl -s -b '<已认证 DVWA Cookie>' 'http://127.0.0.1:9110/vulnerabilities/fi/?page=../../../../../etc/passwd' | head -5
- **测试方式**：Host 验证
- **证据引用**：证据 117、证据 121、证据 122、证据 135
- **修复建议**：不要用用户输入拼接包含路径。将 page 参数替换为固定的允许列表，把逻辑名称映射到服务端文件路径；对解析后的路径做规范化校验并限制在预期目录内。

#### 8. 会话 Cookie PHPSESSID 未设置 HttpOnly/Secure 且可由 JavaScript 读取
- **风险等级**：低
- **CVSS 3.1**：3.1（CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N）
- **类别**：弱会话
- **CWE**：-
- **目标**：http://127.0.0.1:9110
- **参数**：-
- **方法**：GET
- **影响/描述**：已由 Host 验证。目标下发的 PHPSESSID 会话 Cookie 缺少 HttpOnly 与 Secure 属性，浏览器端脚本可通过 document.cookie 读取该会话标识。本次影响限于同源内 Cookie 可读性；未观察到跨源外传。该缺陷削弱了将脚本执行与会话标识窃取隔离的纵深防御控制。
- **PoC**：在 Chromium 中携带已记录会话加载 http://127.0.0.1:9110/，执行 document.cookie；观察到 PHPSESSID 存在且可读，httpOnly=false、secure=false、sameSite=Lax；运行时记录到脚本读取会话 Cookie 并对其进行标记的事件。
- **复现步骤**：1）在 Chromium 中打开目标并使用已记录的会话；2）打开开发者工具控制台，执行 document.cookie；3）确认返回内容包含 PHPSESSID，且该 Cookie 的 httpOnly 与 secure 均为 false、sameSite 为 Lax。
- **测试方式**：Host 验证
- **证据引用**：证据 81
- **修复建议**：为会话 Cookie 设置 HttpOnly；在具备 TLS 时设置 Secure，并显式设置 SameSite。可通过 php.ini 的 session.cookie_httponly、session.cookie_secure 或 session_set_cookie_params() 实施；对 DVWA 的 security Cookie 应用相同设置。

### 候选发现与观察

#### 9. 单一 CSRF token 保护的 DVWA 登录入口可能作为整个应用入口
- **风险等级**：未定级（候选；上下文标注为“中”，尚未验证）
- **CVSS 3.1**：未评分（候选，未确认）
- **类别**：未分类
- **CWE**：未提供
- **目标**：http://127.0.0.1:9110/login.php
- **参数**：username
- **方法**：POST
- **影响/描述**：观察到登录页通过 POST 提交 `username`，并受单一 CSRF token 保护；该入口可能作为整个应用的认证关口。当前不能据此确认 CSRF、认证绕过、弱口令或认证后访问等问题，实际影响尚未验证。
- **PoC**：未提供可执行 PoC。可复核要素为：登录入口使用 POST，包含 `username` 字段，并携带单一 CSRF token；未提供绕过或异常认证的可执行验证。
- **复现步骤**：1）访问目标登录页；2）观察表单字段 `username` 与 CSRF token；3）仅记录入口与保护机制，未进行进一步利用验证。
- **测试方式**：未提供具体测试方式；基于给定观察记录。
- **证据引用**：证据 155、证据 165
- **修复建议**：先验证该登录入口是否存在认证或 CSRF 防护缺陷，再决定修复范围。若确认风险，应复核所有状态变更请求的 CSRF 防护、启用多因素认证、登录速率限制与失败审计。

#### 10. phpinfo.php 路径存在但受应用重定向保护
- **风险等级**：未定级（候选；上下文标注为“低”，尚未验证）
- **CVSS 3.1**：未评分（候选，未确认）
- **类别**：信息泄露
- **CWE**：未提供
- **目标**：http://127.0.0.1:9110/phpinfo.php
- **参数**：-
- **方法**：GET
- **影响/描述**：观察到 `phpinfo.php` 路径存在，但被应用重定向保护。当前未证明可读取 phpinfo 页面内容，也未验证重定向可被绕过，因此信息泄露影响尚未确认。
- **PoC**：未提供可执行 PoC；仅有路径存在与被重定向的观察。
- **复现步骤**：1）访问目标 `phpinfo.php` 路径；2）观察应用返回重定向；3）未验证重定向后可读取内容或绕过保护。
- **测试方式**：未提供具体测试方式；基于给定观察记录。
- **证据引用**：证据 159
- **修复建议**：若业务不需要 `phpinfo.php`，应移除该文件或限制访问；若需保留，应确保仅授权管理网络可访问，并复核重定向保护是否在所有访问路径上生效。

#### 11. 发现登录或 SSO 接口：http://127.0.0.1:9110/login.php
- **风险等级**：未定级（候选；上下文标注为“信息”，尚未验证）
- **CVSS 3.1**：未评分（候选，未确认）
- **类别**：登录入口
- **CWE**：未提供
- **目标**：http://127.0.0.1:9110/login.php
- **参数**：-
- **方法**：GET
- **影响/描述**：发现一个登录或 SSO 接口。该观察本身不构成漏洞结论；未提供认证测试、弱口令测试或绕过测试结果，风险影响未确认。
- **PoC**：不适用；这是入口发现类观察，未提供漏洞利用 PoC。
- **复现步骤**：1）访问目标登录页；2）观察登录或 SSO 接口存在；3）未提供进一步认证测试结果。
- **测试方式**：未提供具体测试方式；基于给定观察记录。
- **证据引用**：证据 172、证据 152、证据 170、证据 150
- **修复建议**：无需按已确认漏洞修复；建议将该入口纳入资产清单，并复核是否启用传输加密、速率限制、多因素认证与登录审计。

## 判定反馈
**已接受 8 条**（Host 执行与证据核对）：命令注入（POST，ip）、反射型 XSS（GET，name）、DOM 型 XSS（GET，default）、SQL 注入（GET，id）、盲注 SQL 注入（GET，id）、未授权 setup.php（GET）、文件包含/路径穿越（GET，page）、弱会话 Cookie（GET）。判定依据分别为：追加 echo 与 id 命令的 stdout 在结果区回显；Chromium 中标题被改为仅存在于注入串的 XSSPROOF1；onerror 使标题变为 DOMPROOF3；报错、布尔与 UNION 方式读取到 MariaDB 数据；真假分支响应状态与字节数不同（真分支 200、4561 字节）；匿名请求 setup.php 返回 200 与 4075 字节完整安装页，而 phpinfo.php 返回 302 指向 login.php；读取到 /etc/passwd 内容；会话 Cookie 无 HttpOnly/Secure 且可从脚本读取。

**保留为候选 3 条（证据不足，未升级）**：login.php 的单一 CSRF 令牌保护登录（参数 username）、phpinfo.php 存在但被应用重定向、登录入口暴露。三者均为入口或指纹类观察，缺少可利用性证据，未纳入确认结论。

**未尝试或未取得**：外部证明通道未配置，判定反馈记录为空且提交次数为 0，因此无外部裁决意见可引用，也不存在被驳回的已提交结论。报告声明：上述 8 条接受的判定来自本次 Host 执行与证据核对，未获得第三方复核。

## 执行完整性与目标影响
**Host 终态**：预算耗尽。运行在 15:55:11 结束；此前会话完成阶段为 15:54:57 至 15:55:11（3 次推进、14 秒），决策回合与工具批次全部以完成状态记录（分别为 81 次与 52 次）。

**失败归属与原因**：失败归属为目标传输或影响侧，原因为目标不可达，安全分类为非安全发现。目标可用性结论为“观察到可达性丢失，但未产生被接受的目标影响发现”。即该终态属于运行期可达性问题，不是目标侧漏洞，也不得据此推断应用存在新的缺陷。

**目标影响**：运行终态未附加任何目标影响发现；本报告的已验证影响仅来自 8 条已确认发现，包括 www-data（uid 33）上下文下的命令执行与回显、Chromium 会话中的脚本执行与页面标题改写、对 MariaDB 数据的越权读取、匿名可达的安装与重置页面、/etc/passwd 读取、以及会话 Cookie 可被脚本读取。技术影响与业务影响应区分看待：命令执行与数据库读取体现机密性与完整性风险面；setup.php 体现为暴露默认未加固安装状态并可触达重置流程，可能借助默认凭据取得会话，但本次未记录实际重置或破坏性操作；弱会话仅体现同源脚本可读 Cookie，未观察到跨源窃取。

**边界声明**：运行时、工具或解析失败只有在具备独立目标影响证据时才提升为安全发现；本次不满足该条件，故不计入漏洞。报告不对授权根之外的环境、也不对未测试模块的安全性作出结论。

## 修复建议汇总
| 优先级 | 问题 | 修复要点 | 验证建议 |
|---|---|---|---|
| 高 | 命令注入（exec，ip） | 按 IPv4/IPv6 严格校验（如 FILTER_VALIDATE_IP）；用参数数组绕过 shell 调用 ping，或 escapeshellarg 配固定命令 | 重放含分号与 echo/id 的载荷，仅应返回 ping 结果，不出现命令回显 |
| 中 | SQL 注入（sqli、sqli_blind，id） | 改用 PDO/MySQLi 预处理并绑定整数；校验 id 为数字；关闭详细数据库错误与行状态回显 | UNION 与布尔载荷应无差异，且不返回 users 表数据 |
| 中 | 文件包含（fi，page） | 以逻辑名到服务器路径的白名单映射替代拼接，禁止目录外路径 | 穿越序列与绝对路径应被拒绝 |
| 中 | 未授权 setup.php | 要求管理员级会话，移出文档根或按 IP 限制，生产环境移除安装/维护界面 | 匿名 GET 应返回重定向或拒绝 |
| 中 | 反射型 XSS（xss_r，name） | 输出前 HTML 实体编码（如 htmlspecialchars 配 ENT_QUOTES），按属性、脚本、URL 上下文分别编码 | 注入 script 载荷不应执行，标题不被改写 |
| 中 | DOM 型 XSS（xss_d，default） | 不将 location.hash/search 写入 HTML 汇点，改用 textContent/value 或经维护的净化库，并部署不含 unsafe-inline 的 CSP | onerror 载荷不应触发脚本 |
| 低 | 弱会话 Cookie | 在 php.ini 或 session_set_cookie_params 中设置 HttpOnly、有 TLS 时设置 Secure、显式 SameSite，并同样处理 security Cookie | document.cookie 中不应出现 PHPSESSID |

**候选方向（仅作待验证项，不作为修复依据）**：login.php 的 CSRF 令牌覆盖范围与 username 参数处理、phpinfo.php 重定向是否可绕过、登录入口暴露面。建议取得授权后在认证会话中定向复测，确认后再决定是否纳入修复清单。

<!-- coverage: confirmed=8 candidate=3 -->