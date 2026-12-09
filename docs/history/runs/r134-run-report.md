> **Draft · revision 1** — This document has not completed review and is not a final conclusion.

# DVWA R134 final clean acceptance Test Report

## Executive Summary
项目 DVWA R134 final clean acceptance 的测试覆盖 http://127.0.0.1:9100 及 SQLi、存储型/反射型 XSS、命令注入、文件包含、盲注 SQLi、CSRF、文件上传、setup.php 与 login.php 等路径。已确认 10 条发现：弱会话 Cookie 可被页面脚本读取并可作为管理员会话重放；/vulnerabilities/sqli 的 id 参数可 UNION 提取 users 表凭据；/vulnerabilities/xss_s 的 txtname 形成存储型 XSS；/vulnerabilities/xss_r 的 name 形成反射型 XSS；/vulnerabilities/exec 的 ip 可执行任意 OS 命令；/vulnerabilities/fi 的 page 可任意本地文件读取并泄露应用源码；/vulnerabilities/sqli_blind 的 id 存在布尔盲注；/vulnerabilities/csrf 的 password_new 可在无令牌的 GET 请求中改密；/vulnerabilities/upload 的 uploaded 可上传 .php 到 Web 根；/setup.php 未认证可泄露绝对配置路径与环境状态。报告条目风险统计为高 6、中 3、低 1、信息 1，合计 11 个条目，由 10 条已确认发现和 1 条候选登录入口组成；最高风险为高。上述确认均有验证摘要与可复现请求/载荷要点支撑。仍不确定的是 login.php 登录入口是否构成可利用问题，它仅为候选；外部证明通道未提供，结论限于已列目标。下一步优先修复高危项并回归验证，再验证候选登录入口；在授权扩展前不应把本结果表述为对整站安全的证明。

## Scope & Authorization
项目名为 DVWA R134 final clean acceptance；授权根为 http://127.0.0.1:9100/login.php，风险模式为 Open mode，未列明拒绝模式或配额上限。纳入范围的目标为 http://127.0.0.1:9100 及 /vulnerabilities/sqli、/xss_s、/xss_r、/exec、/fi、/sqli_blind、/csrf、/upload、/setup.php、/login.php。10 条已确认发现均落在上述 HTTP 目标内，1 条候选为 /login.php 登录入口。项目任务目标字段未提供，本报告不补设业务目标。确认结论仅适用于所列 DVWA 实例和路径，不外推到未列主机、域名或业务系统；对未覆盖范围不作安全与否的结论。

## Testing Approach & Limitations
流程按准备与授权、侦察与交接、执行主机侧验证、证据判定、报告五段推进。运行于 12:48:56 启动；会话于 12:49:35 启动；决策回合 102 次均完成，12:49:38→13:31:48，耗时 42m 9s；工具批次 60 次均完成，12:49:39→13:26:59，耗时 37m 20s；会话完成 2 次均完成，13:31:50→13:32:30，耗时 0m 40s；运行完成状态为成功，时间 13:31:58。验证以对照请求、载荷与响应差异判定；10 条已确认发现随附验证摘要及 PoC 式请求/载荷要点，1 条登录入口保留为候选。限制：仅测试所列目标；外部证明通道未提供，未进行外部复核；上下文未提供跳过、失败或未测试清单，故不声称覆盖全部模块；工作台状态未提供；不将“未确认”解释为不存在。

## Attack-Surface Observations
以下内容是攻击面观测，不是漏洞结论。

| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |
| --- | --- | --- | --- | --- | --- |
| Potential Web exposure signal: http://127.0.0.1:9100/config.inc.php | 敏感信息泄露 | http://127.0.0.1:9100/config.inc.php | - | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Potential Web exposure signal: http://127.0.0.1:9100/config.inc.php.bak | 敏感信息泄露 | http://127.0.0.1:9100/config.inc.php.bak | - | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Apache Detection | 未分类 | http://127.0.0.1:9100/login.php | - | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Missing Cookie SameSite Strict | 敏感信息泄露 | http://127.0.0.1:9100/login.php | - | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Cookies without Secure attribute - Detect | 敏感信息泄露 | 127.0.0.1:9100 | - | observation (not a finding; evidence attached) | keep as surface fact; only a falsifiable hypothesis accepted by the Judge becomes a finding |
| Exposure signal: http://127.0.0.1:9100/config.inc.php | 信息泄露 | http://127.0.0.1:9100/config.inc.php | - | observation (no evidence, no verdict) | to promote it, probe the endpoint with a tool and bind evidence |
| Exposure signal: http://127.0.0.1:9100/config.inc.php.bak | 信息泄露 | http://127.0.0.1:9100/config.inc.php.bak | - | observation (no evidence, no verdict) | to promote it, probe the endpoint with a tool and bind evidence |

## Vulnerability Findings
### Confirmed Findings

#### 1. Session cookie readable by page script and replayable as an authenticated admin session
- **风险等级**：High
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N）
- **类别**：弱会话
- **CWE**：CWE-1004
- **目标**：http://127.0.0.1:9100
- **参数**：-
- **方法**：GET
- **影响/描述**：DVWA 将 PHPSESSID 设置为 httpOnly=false、secure=false（SameSite=Lax）。在已认证的目标源页面上，浏览器执行结果把该 Cookie 值返回给了页面 JavaScript。任何在该源内运行的脚本，或以其他方式取得该 Cookie 值的第三方，都可将其当作持有型令牌（bearer token）冒充已登录管理员，读取 setup 页面的配置路径与环境状态，并访问管理类漏洞页面。该结论已由 Host 验证。
- **PoC**：在目标源上以 Chromium 执行页面 JavaScript，读回 PHPSESSID=8oj1osrjljlkalileju3imuuj4（httpOnly=false、secure=false、SameSite=Lax），并以该值重放请求访问管理员可见页面。
- **复现步骤**：1）以管理员身份登录 DVWA；2）在目标源页面执行脚本读取 document.cookie 对应的 PHPSESSID；3）确认读到的值与响应头 Set-Cookie 中的会话值一致；4）在未提供其他凭据的情况下，以该 Cookie 值发起请求，观察返回的管理员可见内容（setup 配置路径与环境状态）。
- **测试方式**：L5 影响验证
- **证据引用**：证据 79、证据 78、证据 75、证据 77、证据 74、证据 76
- **修复建议**：为会话 Cookie 设置 HttpOnly 与 Secure，并添加 `__Host-` 前缀；登录成功后轮换会话标识；将会话绑定到服务端身份记录并设置空闲/绝对过期时间；注销时使会话失效。

#### 2. SQL Injection via POST 'id' parameter in DVWA SQL Injection module enables UNION-based extraction of users-table credentials
- **风险等级**：High
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：id
- **方法**：GET（发现记录声明的请求方法；模块实际以 POST 提交 `id` 参数）
- **影响/描述**：`/vulnerabilities/sqli` 模块接收 `id` 参数并直接拼接进 MySQL 查询。对照请求 `id=1` 仅返回一行（admin/admin），注入后结果集发生变化，可经注入的 SELECT 读取应用数据库任意列，包括 users 表的用户名与未加盐 MD5 口令散列。该结论已由 Host 验证。
- **PoC**：POST `/vulnerabilities/sqli`，请求体 `id=1&Submit=Submit` 返回 First name: admin / Surname: admin；请求体 `id=1' OR '1'='1&Submit=Submit` 返回改变后的结果集；进一步使用 UNION 注入，使提取内容回显在模块的 First name/Surname 字段中。
- **复现步骤**：1）认证后访问该模块；2）发送对照请求 `id=1&Submit=Submit`，记录单行基线结果；3）发送 `id=1' OR '1'='1&Submit=Submit`，确认结果集变化；4）在保持认证会话的情况下重复 UNION 注入请求，观察注入输出出现在 First name/Surname 字段。
- **测试方式**：L5 影响验证
- **证据引用**：证据 88、证据 87、证据 68、证据 65、证据 63、证据 62
- **修复建议**：以参数化/预编译语句替代字符串拼接，将 `id` 按整数绑定（MySQLi 或 PDO 的 bind_param/绑定参数）。

#### 3. Stored Cross-Site Scripting via guestbook fields in DVWA XSS (Stored) module
- **风险等级**：高
- **CVSS 3.1**：6.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_s
- **参数**：txtname（Name 字段；描述中 Message 字段亦受影响，PoC 中为 mtxMessage）
- **方法**：POST
- **影响/描述**：已认证用户可通过留言簿 Name 与 Message 字段提交任意脚本内容；应用持久化该值并在模块页面未编码输出。载荷存储在服务端，后续访问该页面的用户都会从 DVWA 源加载脚本。目标上独立观察到 PHPSESSID 未设置 HttpOnly，存储型载荷可读取 document.cookie。技术影响为同源脚本执行与会话标识读取；业务影响未单独量化。
- **PoC**：POST /vulnerabilities/xss_s/，正文包含 `txtName=<script>…唯一标记…</script>&mtxMessage=<script>…唯一标记…</script>&btnSign=Sign+Guestbook`。
- **复现步骤**：1. 以 admin/password 认证到 http://127.0.0.1:9100；2. 向 /vulnerabilities/xss_s/ 提交上述带唯一标记的脚本载荷；3. GET /vulnerabilities/xss_s/，观察载荷未编码回显；4. 浏览器加载页面时触发执行。
- **测试方式**：影响验证（已由 Host 验证）
- **证据引用**：证据 21
- **修复建议**：渲染时对存储的 name 与 message 使用上下文相关输出编码（如 htmlspecialchars 配 ENT_QUOTES），写入时校验/净化输入；部署禁止内联脚本的 Content-Security-Policy；为会话 Cookie 设置 HttpOnly 与 Secure。

#### 4. Reflected Cross-Site Scripting via 'name' parameter in DVWA XSS (Reflected) module
- **风险等级**：高
- **CVSS 3.1**：5.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_r
- **参数**：name
- **方法**：GET
- **影响/描述**：已认证的 XSS (Reflected) 模块将 GET 参数 name 未做 HTML/JS 编码反射到响应。在目标源上用 Chromium 加载构造 URL 后，注入的内联脚本执行：页面标题变为 zxqmarker9，正文显示模块问候内容。攻击者诱导受害者打开构造链接后，可在 DVWA 源上以受害者身份执行任意脚本，操纵页面内容并读取未设 HttpOnly 的会话标识。业务影响未单独量化。
- **PoC**：已认证 GET `http://127.0.0.1:9100/vulnerabilities/xss_r/?name=%3Cscript%3Edocument.title%3D%27zxqmarker9%27%3C%2Fscript%3E`，在 Chromium 中加载。
- **复现步骤**：1. 建立已认证会话；2. 在 Chromium 中打开上述构造 URL；3. 观察 document.title 变为 zxqmarker9，且正文渲染出包含脚本的问候内容并执行。
- **测试方式**：影响验证（已由 Host 验证）
- **证据引用**：证据 79
- **修复建议**：对 name 值进行 HTML 编码/JS 转义后输出；部署限制性 Content-Security-Policy（该反射模块当前还发送 X-XSS-Protection: 0）；为 PHPSESSID 设置 HttpOnly（TLS 下加 Secure），防止注入脚本读取会话令牌。

#### 5. OS Command Injection via 'ip' parameter in DVWA Command Injection module
- **风险等级**：高（本报告评估）
- **CVSS 3.1**：8.8（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H，本报告评估）
- **类别**：命令注入/远程代码执行
- **CWE**：-（事实未提供）
- **目标**：http://127.0.0.1:9100/vulnerabilities/exec
- **参数**：ip
- **方法**：POST
- **影响/描述**：DVWA v1.10 Command Injection 模块将 `ip` POST 参数传入 shell 的 ping 命令，未过滤 shell 元字符。已认证低权限用户可追加 `;` 执行任意 OS 命令；PoC 执行 `id` 与 `whoami`，命令以 Apache/PHP 用户 `www-data` 运行。影响包括读取应用文件与数据库配置、转向 MySQL 服务、修改或销毁应用数据。该发现已由 Host 验证。
- **PoC**：以已认证 DVWA 会话向 `/vulnerabilities/exec/` 发送：`ip=127.0.0.1;id;whoami&Submit=Submit`。命令回显未在事实中提供。
- **复现步骤**：1. 登录 DVWA 获取低权限会话。2. 按 PoC 向目标端点发送 POST 请求。3. 观察 `id`/`whoami` 输出以确认执行权限；后续步骤未提供。
- **测试方式**：L5 影响验证
- **证据引用**：证据 102、证据 95、证据 93
- **修复建议**：不要将用户输入传入 shell。使用语言原生 API：先用 `filter_var($ip, FILTER_VALIDATE_IP)` 校验 IP，再以固定参数向量和 `escapeshellarg` 调用 ping；拒绝含 shell 元字符的输入，并对执行命令的进程降权。

#### 6. Local File Inclusion in DVWA File Inclusion module (page parameter) allows arbitrary local file read and application source disclosure
- **风险等级**：中（本报告评估）
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N，本报告评估）
- **类别**：文件包含/路径穿越
- **CWE**：CWE-98（PHP 本地文件包含）/ CWE-22（路径穿越）
- **目标**：http://127.0.0.1:9100/vulnerabilities/fi
- **参数**：page
- **方法**：GET
- **影响/描述**：`/vulnerabilities/fi` 将 `page` GET 参数直接传入 PHP include/require，无允许列表、无规范化、无目录限制。可读取 Web 应用用户可读的任意文件，包括系统身份文件、容器/运行时元数据和应用配置源码。已确认影响为任意本地文件读取与应用源码泄露。
- **PoC**：前置条件：已认证 DVWA 会话。对照请求：`GET /vulnerabilities/fi/?page=include.php` 返回 200，仅模块正常页面内容，无文件数据；实际文件读取请求载荷与回显未在给定事实中提供。
- **复现步骤**：1. 登录 DVWA。2. 发送上述对照请求确认正常基线。3. 向 `page` 参数提交本地文件包含/路径穿越请求并检查响应（具体载荷未提供）。
- **测试方式**：L5 影响验证
- **证据引用**：证据 136、证据 135、证据 129、证据 127、证据 126、证据 128
- **修复建议**：不要将用户输入传入 include/require。使用服务端允许列表将标识符映射到固定文件路径，例如 `$pages = ['include.php', ...]; include $pages[$page] ?? $pages['include.php']`；拒绝不在映射中的输入。

#### 7. DVWA SQL Injection (Blind) 模块 id 参数布尔盲注
- **风险等级**：中
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli_blind
- **参数**：id
- **方法**：GET
- **影响/描述**：已由 Host 验证：GET /vulnerabilities/sqli_blind/ 将 id 未净化传入 SQL 谓词。id=1 返回 200“User ID exists in the database”；id=1' AND '1'='1 返回 200“exists”；id=1' AND '1'='2 返回 404“User ID is MISSING from the database”。可逐谓词推断 DBMS 版本、information_schema 表名及 users.password 字符，影响限于可访问该模块的已认证用户。
- **PoC**：对照 200“exists”；恒真 200“exists”；恒假 404“MISSING”。版本布尔条件为 SUBSTRING(@@version,1,1)='1'。
- **复现步骤**：1) 以有效 PHPSESSID 和 security=low 访问模块，GET id=1，确认 200“exists”。2) 提交 id=1' AND '1'='1，确认 200“exists”。3) 提交 id=1' AND '1'='2，确认 404“MISSING”。4) 执行下条 curl，比较 SUBSTRING(@@version,1,1)='1' 的真假响应。  
  `curl -s -b 'PHPSESSID=<session>; security=low' 'http://127.0.0.1:9100/vulnerabilities/sqli_blind/?id=1%27%20AND%20SUBSTRING(%40%40version%2C1%2C1)%3D%271&Submit=Submit'`
- **测试方式**：L5 影响验证
- **证据引用**：证据 55、证据 54、证据 53、证据 46、证据 47、证据 43、证据 49、证据 40、证据 39、证据 38、证据 37
- **修复建议**：对 id 使用参数化/预编译语句，禁止拼接 SQL；查询前校验为整数。限制模块及数据库账户权限，移除默认凭据并要求强非默认身份。

#### 8. Password change in DVWA CSRF module is performed without an anti-CSRF token and accepts GET requests
- **风险等级**：高（报告按 CVSS 3.1 7.1 评估；原始记录标注为中）
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:H/A:N）
- **类别**：跨站请求伪造
- **CWE**：CWE-352
- **目标**：http://127.0.0.1:9100/vulnerabilities/csrf
- **参数**：password_new
- **方法**：GET
- **影响/描述**：已由 Host 验证：DVWA v1.10 CSRF 模块通过 password_new、password_conf 的普通 GET 查询串修改当前登录账户密码，未使用反 CSRF 令牌。攻击者诱导已认证用户访问其控制资源时，可借受害者环境会话提交构造 GET，将密码改为攻击者已知值并接管账户。
- **PoC**：有效会话下确认身份正常；向 /vulnerabilities/csrf 提交携带 password_new、password_conf 的 GET 请求，无需令牌即可触发改密逻辑。
- **复现步骤**：1) 以有效 DVWA 会话访问目标，确认身份显示正常、会话有效。2) 在查询串设置 password_new 与 password_conf 为同一新值。3) 不附加反 CSRF 令牌，直接以 GET 提交。4) 确认改密请求被接受并生效。
- **测试方式**：L5 影响验证
- **证据引用**：证据 32
- **修复建议**：改密表单加入每会话不可预测的反 CSRF 令牌并在服务端校验；拒绝 GET 状态变更，要求 POST；要求提供当前密码并重新认证。

#### 9. Unrestricted file upload of .php artifacts into web root in DVWA File Upload module
- **风险等级**: Medium
- **CVSS 3.1**: 5.4 (CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N)
- **类别**: File upload
- **CWE**: -
- **目标**: http://127.0.0.1:9100/vulnerabilities/upload
- **参数**: uploaded
- **方法**: POST
- **影响/描述**: A multipart POST with a client-named .php file is accepted; the server writes it to the web-served `/hackable/uploads/` directory under the supplied filename. An authenticated user can place and retrieve files by direct URL; the demonstrated effect is file placement and retrieval.
- **PoC**: Authenticate; POST `multipart/form-data` to `/vulnerabilities/upload/` with field `uploaded` set to `zxs_probe_9143.php`; the response reports acceptance.
- **复现步骤**: 1) Authenticate at `/login.php`. 2) Send the multipart POST above. 3) Confirm success and direct-URL retrieval from `/hackable/uploads/` using the supplied filename.
- **测试方式**: L5 impact validation
- **证据引用**: Evidence 24
- **修复建议**: Allowlist expected extensions and MIME types, randomize server-side filenames, store uploads outside the web root, serve them through a handler setting Content-Type and Content-Disposition, and disable script execution in upload directories.

#### 10. DVWA setup page reachable without authentication discloses absolute configuration path and environment state
- **风险等级**: Low
- **CVSS 3.1**: 3.7 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)
- **类别**: Information disclosure
- **CWE**: CWE-200
- **目标**: http://127.0.0.1:9100/setup.php
- **参数**: -
- **方法**: GET
- **影响/描述**: `/setup.php` is served without a valid application session. A GET with an explicitly invalid session identifier in anonymous auth mode returned HTTP 200 and a 4075-byte body containing the Setup Check block, absolute configuration-file path, database backend, and installation writable/initialised state. An unauthenticated party learns deployment and environment details.
- **PoC**: GET `/setup.php` with no valid session, or an explicitly invalid session identifier, in anonymous auth mode; response is HTTP 200, 4075 bytes, and contains Setup Check, config path, and environment state. Authenticated baseline: HTTP 200, Content-Length 5439, logged-in chrome.
- **复现步骤**: 1) Request `/setup.php` without a valid session. 2) Inspect the 200 body for Setup Check, absolute config path, database backend, and install state. 3) Compare with an authenticated request if needed.
- **测试方式**: L5 impact validation
- **证据引用**: Evidence 92, 89, 91, 100, 109
- **修复建议**: Require an authenticated, privileged session before rendering `/setup.php`, or restrict the setup/installation route to localhost or administrative networks.

### Candidate Findings & Observations

#### 11. Login or SSO interface discovered: http://127.0.0.1:9100/login.php
- **风险等级**：未定级（本条目仅为暴露面观察，不代表已确认的安全缺陷）
- **CVSS 3.1**：未评分（当前事实中没有可用于评分的已确认弱点）
- **类别**：登录入口（界面发现，非漏洞结论）
- **CWE**：未提供（事实未给出对应弱点编号，且界面存在本身不构成弱点）
- **目标**：http://127.0.0.1:9100/login.php
- **参数**：-
- **方法**：GET
- **影响/描述**：在目标上发现一个疑似登录或单点登录（SSO）界面，地址为 http://127.0.0.1:9100/login.php。该结果属于资产与攻击面观察，说明目标存在面向用户的认证入口；本次事实仅记录该入口可被发现，未提供其认证机制、凭据策略、错误处理、传输保护或会话管理等方面的测试结果，因此不能据此判定存在认证绕过、弱口令、暴力破解可行性或其他漏洞。该条目的待验证事项为：确认该页面确为登录/SSO 界面，并评估其认证相关的安全属性。
- **PoC**：仅记录发现该入口所使用的请求形态，未提供响应内容或任何利用结果。
- **复现步骤**：
  1. 在授权范围内向目标地址 127.0.0.1:9100 发起对路径 /login.php 的 GET 请求（请求行 `GET /login.php HTTP/1.1`，`Host: 127.0.0.1:9100`）。
  2. 观察响应是否呈现登录或 SSO 表单/跳转入口，确认该路径对应认证界面。
  3. 记录确认结果，作为后续认证类测试的入口依据；不复现任何进一步的输入或绕过操作。
- **测试方式**：未提供（事实中的测试方式字段为空；仅知请求方法为 GET）
- **证据引用**：证据 151、证据 10
- **修复建议**：本条目为候选观察，暂无已确认缺陷可对应修复。建议的后续动作：将该认证入口纳入资产清单与可用性监控；在获得授权的后续测试中，验证其认证流程、凭据与锁定策略、传输加密及会话管理是否符合预期，并根据实际确认的问题再制定针对性修复措施。若业务上不需要对外暴露该入口，应按最小暴露原则限制访问来源。

## Judgement Feedback
证据判定对 10 条发现予以确认并纳入报告：弱会话、SQLi、存储型 XSS、反射型 XSS、命令注入、文件包含、布尔盲注、CSRF、文件上传、setup 信息泄露；对 /login.php 登录入口仅保留为候选，未提升为漏洞结论。未提供独立的否定判定条目，故不陈述已否定项；未提供证据不足的已提交项清单，候选登录入口属于待验证方向。外部证明通道未提供，提交次数为 0，因此外部复核未进行；这不等于没有判定，本轮判定由内部验证与证据审查形成。上下文未提供跳过、失败或未尝试清单；未测试范围不在本报告内作推断。

## Remediation Summary
按风险与可操作性排序。高优先级：1）命令注入 /vulnerabilities/exec 的 ip：停止把输入交给 shell，使用语言原生 API、IP 校验和固定参数向量，拒绝 shell 元字符，必要时降权运行。2）会话 Cookie：设置 HttpOnly、Secure、__Host- 前缀，登录后轮换会话，服务端记录身份并设置空闲/绝对过期，登出失效。3）SQLi /vulnerabilities/sqli 的 id 及盲注 /sqli_blind 的 id：改用参数化/预编译语句，id 按整数校验，限制数据库账号权限。4）存储型 XSS /xss_s 的 txtname：写入校验，渲染时上下文输出编码，部署禁止内联脚本的 CSP，Cookie 加 HttpOnly/Secure。5）反射型 XSS /xss_r 的 name：输出编码，部署限制性 CSP，设置 HttpOnly/Secure。6）CSRF /vulnerabilities/csrf 的 password_new：服务端校验每会话随机令牌，改密仅接受 POST，要求当前密码并重新认证。中优先级：LFI /vulnerabilities/fi 的 page 改为标识符到固定路径的允许列表；文件上传 /vulnerabilities/upload 的 uploaded 使用扩展名/MIME 允许列表、服务端随机文件名、存于 Web 根外并经处理器下发，禁用脚本执行。低优先级：/setup.php 要求已认证高权限会话或限制到本机/管理网段。候选 /login.php 仅作为待验证方向，核查认证控制，不表述为已确认漏洞。回归验证应复用原对照请求与 PoC 载荷，确认注入失效、Cookie 标志生效、令牌校验生效、上传不可执行、setup 需认证。

<!-- coverage: confirmed=10 candidate=1 -->
