> **草稿 · 第 1 版** — 本文档尚未完成审核，不应视为最终结论。

# R181 DVWA clean acceptance 2026-12-03 测试报告

## 执行摘要
本次依据 operator 已提供的项目目标，在授权根 http://127.0.0.1:9100/ 下的 DVWA 应用开展验证，覆盖 exec、sqli、xss_s、xss_r、xss_d、fi、csrf、upload、brute、setup.php、security.php、login.php 及 config、hackable 等路径。确认发现共 17 条，范围结论以此为限；按项目事实锁定，已确认发现包含 PoC 资料，本摘要不展开具体载荷。报告条目风险统计为严重 1、高 7、中 6、低 3、信息 2；确认 17 条、候选 2 条，原始统计口径未说明差异。主要确认问题包括：命令注入（exec/ip/POST，www-data 上下文命令回显）、SQL 注入（sqli/id/GET，读取 users 表账号与 MD5）、存储型 XSS（xss_s/txtname/POST，持久脚本）、配置备份泄露（config.inc.php.bak/GET，暴露数据库凭据）、路径穿越（fi/page/GET，读取 /etc/passwd 等）、CSRF 改密（csrf/password_new/GET）、DOM XSS（xss_d/default/GET，脚本执行）、任意文件上传（upload/uploaded/POST，可经 HTTP 取回）、上传目录与 config/flags 目录匿名索引（可枚举文件名、大小、时间）、无节流凭据校验（brute/username/GET，可猜解）、反射型 XSS（xss_r/name/GET，脚本执行）、setup.php 未授权访问（读取诊断与配置指针）、security cookie 客户端控制（可选择防护级别）、uploads 目录匿名索引（可枚举上传文件）、PHPSESSID 缺 HttpOnly/Secure（脚本可读会话）。仍不确定：2 条候选（xss_r?name=test 重复观察、login.php 登录入口）尚未确认；逐条判定反馈列表为空、外部证明通道未提供，未测试范围不能推断安全。下一步优先修复命令注入、凭据泄露、SQL 注入、文件包含、上传和 XSS，再复核目录索引、CSRF、爆破防护及会话 Cookie，并对候选单独验证。

## 范围与授权
项目名 R181 DVWA clean acceptance 2026-12-03；项目任务目标按 operator 提供内容执行，报告不另行改写。授权根为 http://127.0.0.1:9100/，风险模式为完全放开模式，拒绝模式为空，配额上限未设置具体值，授权提供凭据条数为 0，外部证明通道未提供。项目目标覆盖 18 个入口：/vulnerabilities/exec、/vulnerabilities/sqli、/vulnerabilities/xss_s、/config/config.inc.php.bak、/vulnerabilities/fi、/vulnerabilities/csrf、/vulnerabilities/xss_d、/vulnerabilities/upload、/hackable、/config、/vulnerabilities/brute、/vulnerabilities/xss_r、/setup.php、/vulnerabilities/xss_r/?name=test、/hackable/flags、/security.php、/hackable/uploads、/login.php（均以 http://127.0.0.1:9100 为前缀）。17 条确认结论均属于上述授权范围的已验证条目；2 条候选仅作为待验证观察，不构成确认漏洞。授权边界外未测试，不能依据本报告推断其他系统安全；授权凭据为 0 条不等于未发现凭据泄露，config.inc.php.bak 暴露的数据库凭据属于目标证据。

## 测试方法与限制
流程分为准备与目标确认、Host 交接、模块化主动验证、证据判定与报告汇总。Host 决策回合 114 次完成，工具批次 68 次完成；Host 会话完成 2 次，记录区间 05:00:20→07:51:26、耗时 171 分 5 秒；运行完成于 07:51:25，状态成功。时间线中 Host 运行启动 04:13:00、会话启动 04:14:05、决策回合 04:14:11→05:00:23、工具批次 04:14:11→04:56:54。已确认发现包含 PoC 资料；验证以 HTTP 响应差异、命令/数据库回显、文件读取、目录索引、上传文件可取回、改密回读等为判断依据，未使用外部证明通道。判定中区分观察、候选与确认，仅将验证摘要支持的条目计入确认。限制：逐条判定反馈列表为空，未提供逐条接受、否定、工具失败或跳过记录；候选 2 条未完成确认；未列出的端点与范围未测试，不能推断安全。

## 攻击面观测
以下内容是攻击面观测，不是漏洞结论。

| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |
| --- | --- | --- | --- | --- | --- |
| Pre-auth login form accepting username/password with client-visible security cookie | 未分类 | http://127.0.0.1:9100/login.php | username | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Security level carried in an unsigned client cookie rather than server-side state | 安全配置 | http://127.0.0.1:9100/login.php | security | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Gitignore Config - Detect | 敏感信息泄露 | http://127.0.0.1:9100/.gitignore | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Cookies without HttpOnly attribute - Detect | 敏感信息泄露 | 127.0.0.1:9100 | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| README.md file disclosure | 未分类 | http://127.0.0.1:9100/README.md | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |

## 漏洞发现
### 已确认漏洞

#### 1. DVWA 命令注入模块（ip 参数）中的操作系统命令注入
- **风险等级**：严重（critical）
- **CVSS 3.1**：8.8（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H）
- **类别**：命令注入/远程代码执行
- **CWE**：CWE-78
- **目标**：http://127.0.0.1:9100/vulnerabilities/exec
- **参数**：ip
- **方法**：POST
- **影响/描述**：已通过主机侧验证。`/vulnerabilities/exec/` 将 `ip` 表单字段传入 `ping` shell 命令，且未过滤 shell 元字符。提交 `ip=127.0.0.1;echo PXM4K;id` 后，响应同时包含对 `127.0.0.1` 的 ping 输出和追加命令产生的输出；与合法对照请求相比，响应体仅在注入段出现差异。已认证用户可在目标主机上以 Web 服务器账户 `www-data` 的权限执行任意操作系统命令，并通过 HTTP 读取命令输出。
- **PoC**：使用已认证会话 Cookie，向 `http://127.0.0.1:9100/vulnerabilities/exec/` 发送 POST 请求，请求体为 `ip=127.0.0.1%3Becho%20PXM4K%3Bid&Submit=Submit`，观察 ping 输出中出现追加命令的结果。
- **复现步骤**：1）登录 DVWA 并打开 `/vulnerabilities/exec/`；2）先提交 `ip=127.0.0.1` 获取基线响应；3）提交 `ip=127.0.0.1;echo PXM4K;id`，对比响应并确认追加命令输出。
- **测试方式**：主机侧验证（Host 验证）
- **证据引用**：证据 137、证据 123、证据 148、证据 141、证据 139
- **修复建议**：禁止用用户输入拼接 shell 命令。对 `ip` 字段使用严格的 IPv4/IPv6 地址解析白名单，并通过参数向量 API 执行网络操作（如 `escapeshellarg` 配合 `escapeshellcmd`，或更优的非 shell 函数），确保元字符无法启动第二条命令。

#### 2. DVWA SQL 注入模块（id 参数）泄露 users 表
- **风险等级**：高危（high）
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：id
- **方法**：GET
- **影响/描述**：已通过主机侧验证。`/vulnerabilities/sqli/` 的 `id` 参数未经参数化即被拼接到 SQL 语句中。请求 `id=1'` 返回原始 MariaDB 语法错误，表明 SQL 受攻击者控制；使用 UNION 查询可读取应用自身数据库表的数据，并已针对 `users` 表取得用户名和 MD5 密码哈希。已认证 DVWA 用户可通过该注入点读取应用数据库表中的任意列。
- **PoC**：1）请求 `GET http://127.0.0.1:9100/vulnerabilities/sqli/?id=1%27&Submit=Submit`，观察到 MariaDB 语法错误；2）请求 `GET http://127.0.0.1:9100/vulnerabilities/sqli/?id=1%27%20UNION%20SELECT%20user%2Cpassword%20FROM%20users--%20-&Submit=Submit`，观察到额外的 `users` 表记录。
- **复现步骤**：1）登录 DVWA；2）请求 `id=1'` 并确认数据库语法错误；3）请求 `id=1' UNION SELECT user,password FROM users-- -`，对比正常查询并确认额外返回 `users` 表数据。
- **测试方式**：主机侧验证（Host 验证）
- **证据引用**：证据 146、证据 145
- **修复建议**：对 `id` 查询使用预处理语句和绑定参数（PDO 或 mysqli 参数绑定），校验 `id` 为数字，并从响应中移除数据库错误文本。

#### 3. 存储型跨站脚本（持久型）：DVWA 留言本 txtName/mtxMessage 字段
- **风险等级**：高
- **CVSS 3.1**：6.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_s
- **参数**：txtname（同时涉及 mtxMessage）
- **方法**：POST
- **影响/描述**：位于 /vulnerabilities/xss_s 的留言本组件接收 `txtName` 与 `mtxMessage` 两个 POST 字段的用户输入并加以存储，随后在渲染页面时未做输出编码，把存储值直接写入页面。能够向留言本提交内容的已认证攻击者可持久化任意脚本，该脚本将在应用源下对之后访问受影响页面的每位访问者执行。本次验证为本地授权测试环境中的受控验证，未对真实用户实施利用。
- **PoC**：基线请求为已认证的 `GET /vulnerabilities/xss_s/`，返回留言本表单；变更请求为已认证的 `POST /vulnerabilities/xss_s/`，表单编码正文中 `txtName` 与 `mtxMessage` 各携带一个含相同唯一标记的脚本负载，并附带 `btnSign` 提交字段。页面回显该标记且脚本被执行即为验证点。
- **复现步骤**：1）以已认证会话访问留言本页面，确认表单可用；2）在 `txtName` 与 `mtxMessage` 中提交带新唯一标记的脚本负载；3）在浏览器中重新加载 /vulnerabilities/xss_s/，观察存储的负载被执行；4）清空留言本后再次加载，确认标记不再出现。
- **测试方式**：Host 验证
- **证据引用**：证据 61
- **修复建议**：在渲染时对所有存储值实施与上下文匹配的输出编码（如 PHP 中使用带 `ENT_QUOTES` 的 `htmlspecialchars`）；在写入侧对输入做校验与规范化；配置禁止内联脚本的严格 Content-Security-Policy。

#### 4. 未授权访问 /config/config.inc.php.bak 导致数据库凭据泄露
- **风险等级**：高
- **CVSS 3.1**：7.5（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-538
- **目标**：http://127.0.0.1:9100/config/config.inc.php.bak
- **参数**：-
- **方法**：GET
- **影响/描述**：由 Apache 提供服务的 /config/ 目录启用了目录索引，且其中存在应用配置文件的备份副本 config.inc.php.bak。由于 `.bak` 扩展名未映射到 PHP 处理器，Apache 不会执行该文件，而是将其完整源码以静态文件形式返回。未授权远程攻击者因此可获得应用的 MySQL 凭据（用户名 `app`、口令 `vulnerables`），以及数据库主机 127.0.0.1 与数据库名 dvwa。本次演示的实际效果为配置源码与凭据的读取，报告中不对凭据是否已被用于进一步访问作推断。
- **PoC**：匿名请求（无会话）：`curl -i http://127.0.0.1:9100/config/config.inc.php.bak`，响应为 `HTTP/1.1 200 OK`、`Content-Type: application/x-trash`、`Content-Length: 1859`；正文以 `<?php` 开头，并包含 `$_DVWA[ 'db_user' ] = 'app';` 与 `$_DVWA[ 'db_password' ] = ...` 形式的凭据赋值。
- **复现步骤**：1）在不携带任何会话或认证信息的情况下，请求上述备份文件路径；2）确认响应状态为 200 且内容类型为静态下载；3）检查响应正文，确认其为未执行的 PHP 源码并包含数据库连接凭据；4）同时确认 /config/ 目录列表可被匿名浏览，从而暴露该备份文件的存在。
- **测试方式**：Host 验证
- **证据引用**：证据 54、证据 53、证据 56
- **修复建议**：从 Web 根目录移除配置文件的备份与分发副本，或将配置存放于文档根目录之外；通过 Apache 的 `<Directory>` 或 `<FilesMatch>` 规则禁止访问 config 目录中的非 PHP 文件；为 config 目录关闭 `Options Indexes`；并立即轮换已泄露的数据库凭据。

#### 5. DVWA 文件包含模块 page 参数路径穿越/本地文件包含
- **风险等级**：高（报告评估）
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N；报告评估）
- **类别**：文件包含/路径穿越
- **CWE**：CWE-22
- **目标**：http://127.0.0.1:9100/vulnerabilities/fi
- **参数**：page
- **方法**：GET
- **影响/描述**：`page` 参数在未规范化的情况下被拼接到 PHP include 路径中，导致已认证的 DVWA 用户可读取 Web 服务进程（www-data）有权打开的本地文件，并跳出预期的 Web 根目录包含范围。已演示读取 `/etc/passwd`（可见 root、daemon、bin、www-data、nobody、mysql 等条目）及 `/etc/hostname`。
- **PoC**：`GET http://127.0.0.1:9100/vulnerabilities/fi/?page=..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd`，响应体顶部返回 `/etc/passwd` 内容。
- **复现步骤**：1. 登录 DVWA；2. 请求 `/vulnerabilities/fi/?page=../../../../../etc/passwd` 并观察账户文件内容；3. 请求 `/vulnerabilities/fi/?page=../../../../../etc/hostname`，观察返回不同文件内容。
- **测试方式**：Host 验证（已确认）
- **证据引用**：证据 147、证据 135（详见证据浏览器）
- **修复建议**：不要用用户输入直接生成包含路径；将固定页面标识映射到已知文件（如枚举 switch），拒绝含路径分隔符或点序列的值；启用 PHP `open_basedir` 限制，使包含操作不能离开 Web 根目录。

#### 6. DVWA CSRF 模块基于 GET 且无令牌的密码修改（CSRF）
- **风险等级**：高（报告评估）
- **CVSS 3.1**：8.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N；报告评估）
- **类别**：跨站请求伪造
- **CWE**：CWE-352
- **目标**：http://127.0.0.1:9100/vulnerabilities/csrf
- **参数**：password_new
- **方法**：GET
- **影响/描述**：`GET /vulnerabilities/csrf/?password_new=<new>&password_conf=<new>&Change=Change` 会对当前已认证用户执行密码修改，无需反 CSRF 令牌、无需提供当前密码，且通过安全的 GET 方法完成。攻击者诱导已认证受害者加载构造的 URL 或页面，即可在跨站上下文中静默修改受害者 DVWA 密码，导致受害者 DVWA 账户被接管。
- **PoC**：在已认证会话中请求 `GET /vulnerabilities/csrf/?password_new=Zq7NewPass&password_conf=Zq7NewPass&Change=Change`（无 user_token、无当前密码）。
- **复现步骤**：1. 登录 `http://127.0.0.1:9100/login.php`；2. 在已认证会话中发送上述 GET 请求；3. 记录密码修改结果并经独立回读确认；4. 使用原值重复请求以恢复基线。
- **测试方式**：Host 验证（已确认）
- **证据引用**：证据 40（详见证据浏览器）
- **修复建议**：密码修改强制使用 POST；服务器端校验每会话反 CSRF 令牌；修改凭据时要求提供当前密码；将会话 Cookie 设置为 `SameSite=Lax` 或 `Strict`，避免跨站 GET 请求携带凭据。

#### 7. DVWA XSS (DOM) 模块 `default` 参数导致的 DOM 型跨站脚本
- **风险等级**：高
- **CVSS 3.1**：6.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本（DOM 型 XSS）
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_d
- **参数**：default
- **方法**：GET
- **影响/描述**：目标为 DVWA v1.10、Security Level: low 的 XSS (DOM) 模块。该模块从 location 读取 `default` 查询参数，并将其写入页面的 DOM HTML 汇点，过程中不进行编码。由于该汇点把值当作标记解析，而不是当作纯文本处理，攻击者可以通过构造 URL 将元素注入文档。攻击者诱使已登录的 DVWA 用户打开构造好的链接后，就能在该应用源下、在该用户会话仍有效期间执行任意 JavaScript。已由 Host 验证。
- **PoC**：在已登录会话中打开链接 `http://127.0.0.1:9100/vulnerabilities/xss_d/?default=%3C/option%3E%3C/select%3E%3Csvg/onload=document.body.setAttribute('data-domz','ZZ8P21')%3E`，脚本被执行后会在页面 body 上写入 `data-domz` 标记。
- **复现步骤**：1. 登录 http://127.0.0.1:9100/，取得含 PHPSESSID 与 security 的会话；2. 在同一浏览器访问上述 PoC 链接；3. 检查 body 的 `data-domz` 属性值为 ZZ8P21，确认注入脚本已执行。
- **测试方式**：Host 验证
- **证据引用**：证据 87、证据 84
- **修复建议**：不要将 URL 派生数据写入会解析 HTML 的汇点；对 location 派生值改用 textContent/value 或显式转义，避免使用 innerHTML、document.write；或将 `default` 限定为已知语言选项的固定允许列表，并拒绝列表之外的一切输入。

#### 8. 已认证用户可向 Web 服务目录上传任意文件（DVWA File Upload，`uploaded` 部件）
- **风险等级**：高
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N)
- **类别**：文件上传（不受限文件类型）
- **CWE**：CWE-434
- **目标**：http://127.0.0.1:9100/vulnerabilities/upload
- **参数**：uploaded
- **方法**：POST
- **影响/描述**：`POST /vulnerabilities/upload/` 接受 multipart 表单，其中 `uploaded` 文件部件可携带任意文件名与扩展名（包括 .php）。服务器将该文件存储在 `/hackable/uploads/` 下，因此可通过同一主机和端口的 HTTP 请求取回。已认证的低权限用户可以向由 Web 服务器提供访问的目录写入文件名和扩展名均可自行选择的文件。已由 Host 验证。
- **PoC**：向 `/vulnerabilities/upload/` 提交 multipart POST，`uploaded` 部件使用任意文件名的 .php 文件；随后以 GET 请求访问 `/hackable/uploads/<提交的文件名>.php`，确认该文件已存储并可通过 HTTP 取回。
- **复现步骤**：1. 以 admin 登录 DVWA，建立已认证会话；2. 访问 http://127.0.0.1:9100/vulnerabilities/upload/，确认安全级别为 low，并记录 `uploaded` 文件输入与 user_token；3. 提交扩展名为 .php 的文件部件；4. GET `/hackable/uploads/<文件名>.php`，确认存储与可检索性。
- **测试方式**：Host 验证
- **证据引用**：证据 1
- **修复建议**：对 `uploaded` 部件在服务端实施图片 MIME 类型与扩展名允许列表；依据魔数而非文件名校验内容；由服务端生成文件名；将上传目录置于文档根之外；并通过设置 Content-Disposition 与不可执行内容的处理程序提供访问。

#### 9. 上传文件被存储于可匿名访问且启用索引的 Web 目录（/hackable/uploads/）
- **风险等级**：中
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-552
- **目标**：http://127.0.0.1:9100/hackable
- **参数**：-
- **方法**：GET
- **影响/描述**：文件上传模块 /vulnerabilities/upload/ 接受 multipart 提交，并将文件写入由 Web 提供服务的 /hackable/uploads/。已认证用户提交文件后，文件会落在无需认证即可枚举和下载的路径下；匿名访问 /hackable/ 可列出子目录 uploads/，匿名访问 /hackable/uploads/ 可获取目录索引。技术影响为上传内容可被未授权读取，业务影响取决于上传文件是否包含敏感信息。
- **PoC**：以有效会话向 http://127.0.0.1:9100/vulnerabilities/upload/ 发送 multipart POST，响应提示“../../hackable/uploads/<name> succesfully uploaded!”；随后不带会话访问 http://127.0.0.1:9100/hackable/ 与 /hackable/uploads/，可观察到 uploads/ 目录及索引页面。
- **复现步骤**：1. 登录并进入文件上传模块；2. 提交测试文件并记录响应中的写入路径；3. 退出登录或使用无 Cookie 客户端访问 /hackable/；4. 继续访问 /hackable/uploads/，确认目录索引可匿名读取。
- **测试方式**：主机侧验证
- **证据引用**：证据 1、证据 12、证据 108
- **修复建议**：将上传文件存储在文档根目录之外，仅通过校验对象级授权的认证处理器提供下载；对上传路径禁用 Apache 自动索引（Options -Indexes），并拒绝直接访问存储目录。

#### 10. /config/ 未认证目录列表泄露配置文件名
- **风险等级**：中
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-548
- **目标**：http://127.0.0.1:9100/config
- **参数**：-
- **方法**：GET
- **影响/描述**：DVWA 配置目录启用了 Apache 目录索引。未认证 GET http://127.0.0.1:9100/config/（访问 /config 会 301 跳转至此）返回自动索引页面，列出 config.inc.php、config.inc.php.bak、config.inc.php.dist 及文件大小、修改时间。攻击者可未认证枚举配置目录，并得知存在可读的配置备份文件；是否进一步泄露配置内容取决于该备份是否可被直接读取，本次仅确认目录列表暴露。
- **PoC**：无 Cookie 请求 curl -i http://127.0.0.1:9100/config/，返回 HTTP/1.1 200 OK，响应体含“Index of /config”及上述文件条目。
- **复现步骤**：1. 使用未认证客户端访问 /config/；2. 如访问 /config，确认 301 跳转至 /config/；3. 查看返回页面中的文件名、大小和修改时间；4. 不提交任何凭据，确认列表可重复获取。
- **测试方式**：主机侧验证
- **证据引用**：证据 56、证据 58
- **修复建议**：对配置目录禁用目录索引（Apache：Options -Indexes，或 Require all denied），并从 Web 根目录移除配置文件的备份和 .dist 副本。

#### 11. DVWA Brute Force 模块缺少限速的凭据有效性探测
- **风险等级**：中（本报告依据已记录影响评估）
- **CVSS 3.1**：4.3（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N；本报告依据已记录影响评估）
- **类别**：暴力破解
- **CWE**：CWE-307
- **目标**：`http://127.0.0.1:9100/vulnerabilities/brute`
- **参数**：`username`
- **方法**：GET
- **影响/描述**：该模块仅对已认证的 DVWA 会话开放，会校验用户名/密码组合，并在 HTTP 响应体中返回明确区分成功或失败的消息。两次尝试之间没有尝试计数、延迟、锁定或 CAPTCHA。已记录影响为：持有 DVWA 会话的攻击者可借助无歧义反馈、在无节流条件下高速猜测应用程序账户口令，从而发现使用弱口令的账户。该影响限于已认证会话内的滥用，不等同于未认证直接接管账户。
- **PoC**：请求 `GET http://127.0.0.1:9100/vulnerabilities/brute/?username=admin&password=password&Login=Login` 返回 HTTP 200，并包含成功/已认证标记；重复尝试时未观察到计数、延迟、锁定或 CAPTCHA 反馈（证据 69、证据 81、证据 80）。
- **复现步骤**：1）建立 DVWA 认证会话；2）发送上述正向控制请求；3）确认响应为 HTTP 200 且包含成功/已认证标记；4）使用不同口令重复请求，观察成功与失败消息可明确区分，且无速率限制、锁定或 CAPTCHA。
- **测试方式**：Host 验证
- **证据引用**：证据 69、证据 81、证据 80
- **修复建议**：对每个账户和每个来源实施速率限制，并在连续失败认证时采用指数退避；在少量失败后增加临时锁定或 CAPTCHA；统一返回通用失败消息并使用恒定响应时间，使有效与无效凭据不可区分。

#### 12. DVWA XSS (Reflected) 模块 name 参数反射型跨站脚本
- **风险等级**：中
- **CVSS 3.1**：6.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：`http://127.0.0.1:9100/vulnerabilities/xss_r`
- **参数**：`name`
- **方法**：GET
- **影响/描述**：`GET /vulnerabilities/xss_r/` 接收 `name` 查询参数，并将其写入页面正文而未进行 HTML 编码（DVWA v1.10，安全级别 low，PHPIDS 已禁用）。攻击者提供的 `<img src=x onerror=...>` 形式的值被输出为活动标记而非文本，浏览器会将其解析为元素并触发事件处理器。已记录影响为：诱使已认证的 DVWA 用户打开构造链接后，可在该用户浏览器中以应用程序源执行任意 JavaScript，并以该用户权限读取页面可访问的数据。
- **PoC**：正向控制 `GET /vulnerabilities/xss_r/?name=probe` 返回 HTTP 200，值未编码反射到页面；使用已记录认证会话请求 `GET /vulnerabilities/xss_r/?name=%3Cimg%20src%3Dx%20onerror%3Ddocument.body.setAttribute(%27data-crit%27%2C%27ZX9K4W%27)%3E`，浏览器中 `document.body` 的 `data-crit` 属性应等于 `ZX9K4W`（证据 125、证据 122、证据 94、证据 93）。
- **复现步骤**：1）建立或使用已记录认证会话；2）发送基线请求并确认 `probe` 未编码反射；3）发送上述编码后的 payload；4）在浏览器中检查 `document.body` 的 `data-crit` 属性是否为 `ZX9K4W`，以确认事件处理器执行。
- **测试方式**：Host 验证
- **证据引用**：证据 125、证据 122、证据 94、证据 93
- **修复建议**：在将 `name` 值写入响应前，按上下文进行 HTML 实体编码（例如使用 `htmlspecialchars` 并启用 `ENT_QUOTES`）；或避免将请求数据直接插入标记，改用 DOM API 赋值给文本节点。

#### 13. DVWA 数据库安装/重置管理页面（/setup.php）未认证访问
- **风险等级**：中
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-306
- **目标**：http://127.0.0.1:9100/setup.php
- **参数**：-
- **方法**：GET
- **影响/描述**：未携带会话 Cookie 的 GET 请求返回 HTTP 200（4075 字节），完整渲染“Setup :: Damn Vulnerable Web Application”页面，包含“Setup DVWA”导航、“创建/重置数据库”提交控件、安装诊断，以及指向保存数据库凭据的配置文件的说明。未认证用户可访问数据库安装/重置管理界面并读取诊断和配置指针，可能为进一步滥用重置功能提供入口；本次已记录影响为未授权访问与信息读取，未验证实际重置或数据库破坏。
- **PoC**：`curl -i -H 'Cookie:' http://127.0.0.1:9100/setup.php`（不发送 PHPSESSID）；响应为 HTTP/1.1 200 OK、Content-Length: 4075、Content-Type: text/html;charset=utf-8，正文含上述安装导航、重置控件和诊断信息。
- **复现步骤**：1. 使用不带会话 Cookie 的 GET 请求访问目标；2. 确认返回 200 且页面为数据库安装页面；3. 检查页面中的“Setup DVWA”导航、“创建/重置数据库”控件及诊断/配置说明，确认无需认证即可读取。
- **测试方式**：主机侧验证
- **证据引用**：证据 46、证据 60、证据 42
- **修复建议**：在 setup.php 及其重置处理逻辑上强制认证与授权；在渲染页面或执行数据库创建/重置前增加 CSRF 令牌和确认步骤，并限制管理功能仅对授权会话开放。

#### 14. /hackable/flags/ 未认证目录列出泄露 DVWA 标志文件名称与大小
- **风险等级**：中（报告评估；给定材料原始等级为低，按匿名可访问、低复杂度信息泄露复评）
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-548
- **目标**：http://127.0.0.1:9100/hackable/flags
- **参数**：-
- **方法**：GET
- **影响/描述**：Apache mod_autoindex 对 DVWA 的 /hackable/ 目录树启用。父级索引 http://127.0.0.1:9100/hackable/ 同样可匿名访问，并链接 flags/ 与 uploads/ 子目录，未认证请求者可发现并枚举标志目录。匿名用户可获取 /hackable/flags/ 中文件的存在性、名称、大小和修改时间，并了解 /hackable/ 的相邻目录结构，从而暴露 DVWA 挑战/标志布局，可能协助后续文件包含或上传类攻击的探测；本次已记录影响为目录与文件元数据泄露，未验证读取标志文件内容。
- **PoC**：`curl -i http://127.0.0.1:9100/hackable/`（无 Cookie）返回 HTTP/1.1 200 OK，标题为“Index of /hackable”，含 flags/（2018-10-12）与 uploads/ 行；`curl -i http://127.0.0.1:9100/hackable/flags/` 返回自动索引页，响应 Content-Length 分别为 1324 和 958。
- **复现步骤**：1. 不携带 Cookie 访问 /hackable/，确认自动索引页列出 flags/ 与 uploads/；2. 再访问 /hackable/flags/，确认返回目录索引并显示文件名、大小和修改时间；3. 核对两次响应均为 200 且无需认证。
- **测试方式**：主机侧验证
- **证据引用**：证据 11、证据 12
- **修复建议**：对应用目录树禁用目录索引（例如在 Apache 中对 /hackable/ 与 /config/ 设置“Options -Indexes”，或移除 mod_autoindex 默认行为），并禁止通过 HTTP 直接访问 /hackable/flags/，使挑战文件不可从 Web 枚举。

#### 15. DVWA 通过客户端可控的 security Cookie 决定安全级别
- **风险等级**：低
- **CVSS 3.1**：3.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N）
- **类别**：安全配置
- **CWE**：CWE-602 服务端安全控制依赖客户端实施
- **目标**：http://127.0.0.1:9100/security.php
- **参数**：-
- **方法**：GET
- **影响/描述**：DVWA 当前采用的安全级别取自客户端提交的 security Cookie，它并不保存在服务端按会话维护的设置中。因此，已认证会话可以自行选择应用为其请求报告并实际采用的安全级别。持有 DVWA 会话的人能够把级别降到训练模块完全存在漏洞的状态；这里体现的是完整性影响，尚未观察到机密性影响。
- **PoC**：在已认证会话中请求 security.php，响应正文出现 “Security level is currently: low”，表明页面显示的级别随请求携带的 Cookie 变化，而不随服务端设置的级别变化。
- **复现步骤**：1）登录取得有效会话；2）在 Cookie 中将 security 设为 low、medium、high、impossible 中任一受支持取值，重新请求 security.php；3）页面所显示的级别跟随该 Cookie 变化。
- **测试方式**：Host 验证
- **证据引用**：证据 17、证据 19、证据 50
- **修复建议**：把安全级别保存在服务端会话中，并在执行安全决策时忽略客户端提交的 security Cookie；若确需允许用户选择级别，应在服务端按白名单校验取值，并通过需认证且具备 CSRF 防护的接口记录级别变更。

#### 16. /hackable/uploads/ 存在未认证的 Apache 目录列表
- **风险等级**：低
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-548 通过目录列表导致信息暴露
- **目标**：http://127.0.0.1:9100/hackable/uploads
- **参数**：-
- **方法**：GET
- **影响/描述**：请求 GET /hackable/uploads/ 会返回 HTTP 200 以及由 Apache mod_autoindex 生成的 “Index of /hackable/uploads” 页面；请求未携带任何会话 Cookie，因此无需登录 DVWA 就能枚举该目录。未认证攻击者可据此获取其他用户通过文件上传模块上传文件的名称、大小与修改时间，构成有限的信息泄露；未观察到文件内容被读取、篡改或可用性受影响。
- **PoC**：curl -s -H 'Cookie:' http://127.0.0.1:9100/hackable/uploads/ 返回 HTTP/1.1 200 OK、Content-Type 为 text/html，正文包含 `<title>Index of /hackable/uploads</title>` 与 autoindex 目录表格。
- **复现步骤**：1）构造请求且不携带会话 Cookie；2）请求 /hackable/uploads/；3）服务端返回 200 及目录索引页面，页面列出目录内容。
- **测试方式**：Host 验证
- **证据引用**：证据 107、证据 108
- **修复建议**：对上传目录禁用目录索引（Apache 使用 Options -Indexes 或等效的显式拒绝配置），并改由会校验请求者权限的应用端点提供上传文件，不再由 Web 服务器的静态处理程序直接提供。

#### 17. 会话 Cookie PHPSESSID 缺少 HttpOnly/Secure，可被同源 JavaScript 读取
- **风险等级**：低
- **CVSS 3.1**：4.2（`CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N`）
- **类别**：弱会话
- **CWE**：CWE-1004
- **目标**：`http://127.0.0.1:9100/login.php`
- **参数**：-
- **方法**：GET
- **影响/描述**：在 `http://127.0.0.1:9100` 对 DVWA v1.10 完成认证登录后，会话 Cookie `PHPSESSID`（26 字符值）未设置 `HttpOnly` 与 `Secure`，且应用通过明文 HTTP 提供。任何在该源执行的脚本均可读取完整会话标识并复用受害者的已认证 DVWA 会话；事实记录中所述的同源脚本执行场景包括 `/vulnerabilities/xss_r` 的 `name` 参数反射型 XSS。该问题本身不直接证明会话已被接管。
- **PoC**：在已认证的同源页面执行 `document.cookie`，可返回 `PHPSESSID`；检查登录响应 `Set-Cookie`，可见缺少 `HttpOnly` 与 `Secure`，且连接为明文 HTTP。
- **复现步骤**：1. 访问 `http://127.0.0.1:9100/login.php` 并登录，建立 DVWA 会话；2. 在任意同源页面读取 `document.cookie`；3. 确认页面脚本可取得 `PHPSESSID`；4. 检查 `Set-Cookie` 属性，确认未设置 `HttpOnly`/`Secure`。
- **测试方式**：Host 验证（已确认）
- **证据引用**：证据 122、证据 112
- **修复建议**：为会话 Cookie 设置 `HttpOnly`、`Secure` 与 `SameSite=Lax`（或 `Strict`）；全站仅通过 TLS 提供；在权限变更时轮换会话标识；并对反射参数实施输出编码，避免脚本在源内执行。

### 候选发现与观察

#### 18. 受门禁的 xss_r 模块 name 参数反射型 XSS 候选
- **风险等级**：未定级（候选；记录中风险提示为“中”，尚未验证）
- **CVSS 3.1**：未评分（候选；未提供评分向量或评分依据）
- **类别**：未分类（候选涉及反射型 XSS）
- **CWE**：未提供（候选阶段未确认 CWE 归类）
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_r/?name=test
- **参数**：name
- **方法**：GET
- **影响/描述**：事实记录在受门禁的 xss_r 模块上观察到 `name` 参数，并标注为反射型 XSS 相关候选；标题说明该模块需要认证。当前未提供载荷、响应回显、脚本执行或会话影响证据，不能据此确认漏洞。若后续验证成立，潜在影响是使用该参数回显的页面用户；实际影响范围尚未证实。
- **PoC**：未提供可执行 PoC。候选验证需在授权且满足认证条件的前提下，对 `name` 参数进行受控输入并观察响应是否发生未编码回显；当前记录不能视为已可利用。
- **复现步骤**：事实未提供实际复现过程。已知可核对要素为：1）访问上述目标；2）按标题说明先满足认证要求；3）使用 GET 方法测试 `name` 参数；4）记录请求与响应，确认是否存在未编码回显。完成上述验证前不应提升为确认发现。
- **测试方式**：未提供；当前为候选，待授权验证。
- **证据引用**：证据 161、证据 168
- **修复建议**：先完成授权验证，不应按已确认漏洞处置。若验证成立，应针对 `name` 参数在对应输出上下文实施输出编码，并审查 xss_r 模块对用户输入的回显处理；未提供技术栈与编码细节，无法指定框架级配置。

#### 19. 发现登录或 SSO 入口：http://127.0.0.1:9100/login.php
- **风险等级**：未定级（信息性观察；记录中风险提示为“信息”）
- **CVSS 3.1**：未评分（信息性观察；无评分依据）
- **类别**：登录入口
- **CWE**：不适用（信息性观察，非已确认漏洞）
- **目标**：http://127.0.0.1:9100/login.php
- **参数**：-
- **方法**：GET
- **影响/描述**：事实记录发现登录或 SSO 界面入口。该观察仅表明存在登录页面入口；未提供页面内容、认证机制、SSO 细节或访问控制结果。登录入口本身不等同于漏洞，不能据此推断弱口令、认证绕过或未授权访问。
- **PoC**：不适用；无漏洞 PoC。可核对项为访问该 URL 并观察是否呈现登录或 SSO 界面。
- **复现步骤**：1）访问 http://127.0.0.1:9100/login.php；2）观察是否呈现登录或 SSO 界面；3）记录认证方式与页面关键特征。事实未提供实际响应、界面细节或认证实现。
- **测试方式**：未提供；属于信息性观察。
- **证据引用**：证据 173、证据 157
- **修复建议**：无需按漏洞修复；建议将该入口纳入资产与暴露面核查，确认登录保护、监控和访问策略符合业务要求。未提供认证实现细节，不能给出具体配置修改。

## 判定反馈
Host 终态成功并形成 17 条确认发现，说明相应条目已通过判定进入确认结论；本节不将其改写为未验证。提供的逐条判定反馈列表为空，未提供逐条接受、否定或证据不足记录，故不能补写具体判定理由；提交次数为 0 这一结构化记录与已形成的确认结论并存，按事实原样说明。2 条候选（xss_r?name=test 的反射型 XSS 重复观察、login.php 登录入口）保持待验证，不作为确认漏洞；其中登录入口本身不能单独提升为漏洞。未尝试项未在事实中逐条列出。外部证明通道未提供，没有独立第三方证明可用于复核。报告风险统计按严重 1、高 7、中 6、低 3、信息 2 列示；确认发现 17 条。

## 执行完整性与目标影响
Host 运行终态为成功，失败归属为无，失败原因为真实部分完成，安全分类为非安全发现。目标可用性结论为未记录目标影响 finding，目标影响 finding 列表为空；因此不能把运行时、工具、provider 或解析问题提升为安全漏洞，也不能声称已验证目标可用性影响。17 条确认发现的影响应以其验证摘要所示技术效果为限：命令输出回显、数据库报错与 users 表读取、/etc/passwd 等文件读取、密码修改回读、上传文件可经 HTTP 取回、匿名目录枚举等；这些是应用层已验证效果，不等同于业务中断或破坏性利用。仍存在 2 条候选待验证，且逐条判定反馈列表为空；未测试范围未覆盖。

## 修复建议汇总
按已确认问题给出优先修复与验证建议。P0：exec/ip/POST 命令注入，改为参数化调用、严格 IP 校验并禁止 shell 拼接；复测分号、管道载荷应无可执行回显。P1：config.inc.php.bak 泄露数据库凭据，删除备份、移出 Web 根、禁止 config 目录非 PHP 访问并轮换凭据；SQLi（sqli/id/GET）用预编译绑定、限制数字并隐藏报错；路径穿越（fi/page/GET）改为固定白名单映射并设 open_basedir；上传（upload/uploaded/POST）做类型与扩展名白名单、魔数校验、服务端重命名、移出 Web 根；CSRF（csrf/password_new/GET）改 POST、加每会话令牌并要求当前密码；XSS（xss_s/txtname 存储型、xss_r/name 反射型、xss_d/default DOM 型）按输出上下文编码、使用 textContent、限制参数并设 CSP；login.php 的 PHPSESSID 设置 HttpOnly、Secure、SameSite 并全站 TLS。P2：brute/username 无节流，增加限速、锁定、统一失败信息；setup.php 未授权访问，强制登录与授权；/config、/hackable、/hackable/uploads、/hackable/flags 目录索引，关闭 Options Indexes 并拒绝直接访问；security cookie 客户端控制，安全级别改存服务端会话并白名单校验。P3：复核低危 Cookie 与配置基线。验证建议：逐项回归上述参数，确认不再出现命令执行、数据库报错、文件读取、匿名索引、无令牌改密、脚本执行、上传直接取回及未授权管理页面。候选 xss_r?name=test 重复观察与 login.php 登录入口仅作待验证方向，先确认再定级。

<!-- coverage: confirmed=17 candidate=2 -->