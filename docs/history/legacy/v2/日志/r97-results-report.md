> **草稿 · 第 1 版** — 本文档尚未完成审核，不应视为最终结论。

# R97 DVWA clean autonomous acceptance 20261113 测试报告

## 执行摘要
本次在授权根 127.0.0.1/32 与 http://127.0.0.1:9100/ 范围内，对 DVWA 应用根、登录入口、phpinfo、配置备份及 SQL 注入、文件包含、CSRF、反射型 XSS、文件上传、命令注入等模块进行了黑盒与认证后验证。项目已提供 operator objective；报告以其为范围约束，不重复原文。共确认 12 条问题、保留 2 条候选。确认问题包括：未认证读取 /config/config.inc.php.bak 导致数据库凭据泄露；SQLi 的 id 参数可报错并读出数据；文件包含 page 参数可读取本地文件；CSRF 以无令牌 GET 修改密码；反射型 XSS 的 name 参数经浏览器确认执行；上传 uploaded 可写入并执行 PHP；命令注入 ip 可执行系统命令；多条确认项表明 security cookie 由客户端控制并决定输入处理等级；/phpinfo.php 未认证暴露环境信息。影响涵盖未认证信息泄露、认证后数据读取、文件读取、账户接管、会话风险与服务器命令执行。报告条目风险统计为高 7、中 5、信息 2，最高风险为高；该统计与已确认 12 条、候选 2 条分别计量，口径不同，不强行对应。已确认发现附有 PoC 资料，具体复现要点见各条目验证摘要。仍不确定的是：2 条 /login.php 登录入口候选尚未验证；数据库服务是否可被直接访问未提供证据；运行以预算耗尽结束，未完成空间仍存在。下一步优先处置高风险的配置备份与凭据、命令注入、文件上传、SQLi、文件包含、XSS 与 CSRF，并轮换已泄露凭据；随后复测并关闭候选验证。

## 范围与授权
项目名称为 R97 DVWA clean autonomous acceptance 20261113；项目已提供 operator objective，本文不重复其原文。授权根为 127.0.0.1/32 与 http://127.0.0.1:9100/，风险模式为完全放开模式，拒绝模式为空，配额上限未给出具体数值，授权记录中凭据条数为 0，证明通道为空。测试目标包括：应用根 http://127.0.0.1:9100/、/login.php、/phpinfo.php、/config/config.inc.php.bak，以及 /vulnerabilities/sqli、/fi、/csrf、/xss_r、/upload、/exec。

确认结论仅属于上述范围：12 条确认发现均落在这些目标；2 条候选集中在 /login.php，分别为登录表单入口与登录/SSO 接口发现，均未升级为漏洞结论。授权记录中凭据条数为 0，认证后发现的会话取得方式未在事实中说明。未列目标、数据库服务直连、基础设施与账号体系不在本次结论范围；不能据此推断整个目标或所有模块安全。

## 测试方法与限制
流程为：范围确认与目标枚举 → HTTP 请求/响应对比 → 认证会话下模块验证 → 浏览器加载确认 XSS → 证据判定与报告汇总。执行记录显示：运行启动 13:48:43，会话启动 13:49:18，决策回合 108 次（13:49:21–14:22:32，33 分 11 秒），工具批次 35 次（13:49:21–14:17:18，27 分 56 秒），会话完成 2 次（14:22:33–14:22:49，16 秒），运行完成于 14:22:39，状态为预算耗尽。

判定依据包括响应差异、错误回显、文件内容回读、浏览器执行、状态变更回执与基线恢复等；具体见各条目验证摘要。已确认发现附有 PoC 资料，报告不展开原始载荷。限制：外部证明通道未提供，逐条判定反馈文本未提供，提交次数为 0；2 条候选未验证；数据库服务可达性与直连未测试；配额与凭据来源未说明；运行因预算耗尽结束，可能存在未覆盖路径。未列目标和未触发模块未测试，零确认不等于不存在。

## 攻击面观测
以下内容是攻击面观测，不是漏洞结论。

| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |
| --- | --- | --- | --- | --- | --- |
| Sensitive Configuration Files Listing - Detect | 敏感信息泄露 | http://127.0.0.1:9100/config/ | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Missing Cookie SameSite Strict | 敏感信息泄露 | http://127.0.0.1:9100/ | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Gitignore Config - Detect | 敏感信息泄露 | http://127.0.0.1:9100/.gitignore | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| README.md file disclosure | 未分类 | http://127.0.0.1:9100/README.md | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |

## 漏洞发现
### 已确认漏洞

#### 1. 未授权通过 /config 目录列举与备份配置文件泄露数据库凭据
- **风险等级**：高
- **CVSS 3.1**：7.5（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-538
- **目标**：http://127.0.0.1:9100/config/config.inc.php.bak
- **参数**：config.inc.php.bak
- **方法**：GET
- **影响/描述**：`/config` 启用了 Apache 目录索引，未认证访问即可列出 `config.inc.php` 及其备份、模板副本。主文件执行后响应体为空，但 `.bak` 与 `.dist` 文件以 `text/plain` 返回，其中明文包含数据库配置：`db_server` 为 `127.0.0.1`、`db_database` 为 `dvwa`、`db_user` 为 `app`、`db_password` 为 `vulnerables`；`.dist` 文件中还涉及 root 账户配置。已证实的是未授权凭据泄露；若数据库服务可被攻击者访问，则可进一步直连数据库并读写应用数据，root 账户配置还可能扩大影响范围。数据库直连未在事实中记录为已执行结果。
- **PoC**：请求 `GET /config/` 获得目录列表；请求 `GET /config/config.inc.php.bak` 返回 `200 text/plain`，其中可见 `$_DVWA['db_user']='app'; $_DVWA['db_password']='vulnerables';`；同目录 `.dist` 文件可见 root 账户相关配置。
- **复现步骤**：1. 未认证访问 `/config/`，观察 Apache 自动索引；2. 请求 `config.inc.php.bak`；3. 读取明文数据库连接配置；4. 请求 `config.inc.php.dist` 核对模板中的账户配置。全程无需登录。
- **测试方式**：L5 影响验证（宿主侧已验证）
- **证据引用**：证据 115、证据 114、证据 118、证据 22、证据 20、证据 37、证据 65、证据 57、证据 19、证据 64
- **修复建议**：对应用根目录及 `config` 目录禁用目录索引（`Options -Indexes`）；从 Web 根目录移除备份、模板文件；对配置路径实施 HTTP 拒绝访问；轮换已泄露的数据库凭据；不得在可达主机部署示例凭据。

#### 2. DVWA SQL 注入模块 id 参数 SQL 注入（需认证）
- **风险等级**：高
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：id
- **方法**：GET
- **影响/描述**：`/vulnerabilities/sqli/` 的 `id` 查询参数被直接拼接进 SQL 语句。输入单引号后，响应原样返回 MariaDB 语法错误，表明用户输入进入 SQL 解析；UNION 请求可在页面回显数据库用户与库名。已认证攻击者可读取后端数据库中的任意数据（包括用户、密码哈希及应用表），绕过预期行选择逻辑，并可能转向凭据复用。按报告评估，注入点位于 Web 应用、受影响数据位于后端数据库，采用 `S:C` 计分；已证实影响为机密性读取，未记录数据写入或破坏结果。
- **PoC**：1）`GET /vulnerabilities/sqli/?id=1&Submit=Submit` 正常返回 `admin` 记录；2）`GET /vulnerabilities/sqli/?id=1%27&Submit=Submit` 返回 MariaDB 语法错误；3）使用 UNION 请求后页面回显数据库用户与库名。
- **复现步骤**：需已认证会话（admin）。依次发送上述对照请求、单引号错误请求和 UNION 请求，分别观察正常记录、SQL 语法错误及数据库用户/库名回显，不重复粘贴完整响应。
- **测试方式**：L5 影响验证（宿主侧已验证）
- **证据引用**：证据 113、证据 69、证据 108
- **修复建议**：所有数据库访问使用参数化查询/预编译语句，避免字符串拼接用户输入；关闭向客户端输出详细数据库错误；使用最小权限数据库账户。

#### 3. DVWA 文件包含页 page 参数本地文件包含/路径穿越（已认证）
- **风险等级**：高
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N）
- **类别**：文件包含/路径穿越
- **CWE**：CWE-98
- **目标**：http://127.0.0.1:9100/vulnerabilities/fi
- **参数**：page
- **方法**：GET
- **影响/描述**：已确认 `page` 查询参数在已认证会话中可选择服务端文件且缺乏限制。对照值 `include.php` 返回模块页面，绝对路径值返回操作系统文件内容，已读取 `/etc/passwd`，响应出现 `root:x:0:0:...` 等账户行；同一读取能力可触及应用配置和凭据材料，但本次未逐一读取验证。未验证代码执行、文件写入或命令执行。依据已记录的文件读取影响，本次评估为高；CVSS 将读取范围视为超出 Web 应用自身安全域。
- **PoC**：对照：`GET /vulnerabilities/fi/?page=include.php` 返回模块页面；验证：`GET /vulnerabilities/fi/?page=/etc/passwd` 返回体以 `root:x:0:0:root:/root:/bin/bash` 开头，并含多个系统账户行。
- **复现步骤**：1. 登录并保持会话；2. 请求对照值，确认页面正常返回；3. 将 `page` 改为 `/etc/passwd`；4. 查看响应体中的系统账户条目。未执行写入或代码执行测试。
- **测试方式**：影响验证（L5）
- **证据引用**：证据 107、证据 102
- **修复建议**：用允许页面映射表替代用户可控文件选择；不要用请求数据拼接包含路径；关闭 `allow_url_include`；启用 `open_basedir` 限制可访问目录。

#### 4. 密码修改功能接受无令牌跨站 GET 请求（CSRF）
- **风险等级**：高
- **CVSS 3.1**：8.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N）
- **类别**：跨站请求伪造
- **CWE**：-
- **目标**：http://127.0.0.1:9100/vulnerabilities/csrf
- **参数**：password_new,password_conf
- **方法**：GET
- **影响/描述**：已确认 `/vulnerabilities/csrf/` 的密码修改功能以 GET 接收 `password_new` 与 `password_conf`，且无防 CSRF 令牌、来源校验或当前密码再认证。攻击者可诱导已登录受害者的浏览器请求构造 URL，将受害者密码改为攻击者选定值并接管账户；GET 形式可由图片标签或链接触发。已验证状态变更回执并恢复基线，未验证跨站浏览器投递的完整链路。
- **PoC**：基线：`GET /vulnerabilities/csrf/` 仅返回表单，无“Password Changed”。变更：`GET /vulnerabilities/csrf/?password_new=CsrfTmp9d&password_conf=CsrfTmp9d&Change=Change` 响应包含“Password Changed.”。
- **复现步骤**：1. 以已登录会话访问基线页面，确认无变更提示；2. 请求上述带参数的 GET URL；3. 观察响应出现“Password Changed.”；4. 按测试记录恢复基线。未执行跨站页面投递验证。
- **测试方式**：影响验证（L5）
- **证据引用**：证据 40
- **修复建议**：密码修改表单加入每会话防 CSRF 令牌；仅接受 POST；修改前要求输入当前密码；修改后重新认证会话。

#### 5. DVWA XSS（Reflected）name 参数反射型 XSS，已由浏览器确认执行
- **风险等级**：高
- **CVSS 3.1**：9.4（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N）
- **类别**：跨站脚本（反射型 XSS）
- **CWE**：CWE-79
- **目标**：`http://127.0.0.1:9100/vulnerabilities/xss_r`
- **参数**：`name`
- **方法**：GET
- **影响/描述**：`/vulnerabilities/xss_r/` 的 `name` 参数被回显到 HTML 输出位置，且未进行输出编码。应用响应在 `<pre>Hello ...</pre>` 中逐字包含攻击者标记；在 Chromium 中加载同一 URL 后，目标页面触发了注入处理程序的客户端执行。脚本在应用源内执行，可读取缺少 `HttpOnly` 属性的 `PHPSESSID` 会话令牌，导致会话劫持，并可执行已认证操作。
- **PoC**：对照组 `GET /vulnerabilities/xss_r/?name=CTRL7Q` 仅回显参数、无标记。载荷 `GET /vulnerabilities/xss_r/?name=%3Cimg%20src%3Dx%20onerror%3D%22window.__xss7q%3D1%22%3E` 的响应在 `<pre>Hello ...</pre>` 中包含注入标记；浏览器加载后执行 `onerror` 处理程序并设置 `window.__xss7q=1`。
- **复现步骤**：
  1. 请求对照 URL，确认 `name` 被回显且未出现标记。
  2. 请求载荷 URL，检查响应 HTML 中原样包含注入标记。
  3. 在 Chromium 加载同一载荷 URL，检查 `window.__xss7q` 是否被设置为 `1`。
- **测试方式**：L5 影响验证；Host 验证；浏览器确认脚本执行。
- **证据引用**：证据 70、证据 68、证据 67。
- **修复建议**：对所有反射值实施上下文相关的 HTML 输出编码；为该模块设置限制性 Content-Security-Policy；将会话 Cookie 标记为 `HttpOnly` 和 `Secure`；移除 `X-XSS-Protection: 0` 响应头。

#### 6. DVWA 文件上传模块允许上传可执行 PHP 文件，未限制扩展名或内容
- **风险等级**：高
- **CVSS 3.1**：8.8（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H）
- **类别**：文件上传
- **CWE**：CWE-434
- **目标**：`http://127.0.0.1:9100/vulnerabilities/upload`
- **参数**：`uploaded`
- **方法**：POST
- **影响/描述**：`/vulnerabilities/upload/` 将提交的 multipart 文件写入 Web 可访问的 `/hackable/uploads/` 目录，未校验扩展名或内容。`.php` 文件被接受，随后通过 Web 服务器直接请求并以 PHP 执行。已认证用户可将攻击者控制的 PHP 放入 Web 服务器，并通过 HTTP 触发执行，获得 Web 服务器账户（`www-data`）上下文中的代码执行。
- **PoC**：基线 `GET /hackable/uploads/` 返回空索引，不含 `up_lane1.php`。随后 `POST /vulnerabilities/upload/` 以 multipart 提交 `uploaded=@up_lane1.php`（内容类型 `application/x-php`），响应包含 `up_lane1.php`，表明文件被接受；再通过 HTTP 请求该文件，服务器以 PHP 执行。
- **复现步骤**：
  1. 以已认证用户访问上传模块，并请求 `/hackable/uploads/` 确认目标文件不存在。
  2. 以 multipart POST 上传任意 `.php` 文件至 `uploaded` 字段，确认响应接受并显示文件名。
  3. 通过 HTTP 直接请求上传后的文件，确认其由 Web 服务器以 PHP 执行；回读执行结果是写入被接受并执行的决定性证据。
- **测试方式**：L5 影响验证；Host 验证；上传后直接请求确认执行。
- **证据引用**：证据 48、证据 49。
- **修复建议**：按扩展名和内容类型白名单校验上传文件，拒绝可执行扩展名；将上传文件存放在文档根目录之外；通过强制非可执行 Content-Type 的处理器提供文件；关闭上传路径目录自动索引；移除上传目录中的执行例外配置。

#### 7. DVWA Command Injection 模块 ip 参数操作系统命令注入
- **风险等级**：高
- **CVSS 3.1**：8.0（CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H，依据已记录影响由本报告计算）
- **类别**：命令注入/远程代码执行
- **CWE**：CWE-78
- **目标**：http://127.0.0.1:9100/vulnerabilities/exec
- **参数**：ip
- **方法**：POST
- **影响/描述**：已确认。该模块把 POST 参数 ip 直接拼入 shell 命令执行。对照组 `ip=127.0.0.1` 仅返回 ping 统计；注入组 `ip=127.0.0.1;id;whoami` 在同一 `<pre>` 输出块中返回身份命令结果 `uid=33(www-data) gid=33(www-data) groups=33(www-data)` 与 `www-data`。技术影响为以 PHP 进程身份（www-data，uid 33）执行任意操作系统命令并读取命令输出；业务影响为该 Web 服务器及其承载数据受控，横向影响未在本范围内验证。
- **PoC**：`POST /vulnerabilities/exec/`，请求体 `ip=127.0.0.1;id;whoami&Submit=Submit`，响应 `<pre>` 块中出现上述 id/whoami 输出；对照请求体 `ip=127.0.0.1&Submit=Submit` 仅返回 ping 统计。
- **复现步骤**：以 admin/password 登录并将 security 设为 low；先发送对照请求并记录 `<pre>` 输出；再发送注入请求并记录同一输出块；比较两者差异。
- **测试方式**：L5 影响验证
- **证据引用**：证据 56、证据 55、证据 52、证据 84
- **修复建议**：不得用用户输入拼接 shell 命令字符串；对输入做严格的 IP 地址解析校验，并以参数数组方式调用 ping（如 escapeshellarg 配合固定命令，或 proc_open 分离参数），使元字符无法启动新命令；同时限制可探测目标地址范围，并按最小权限运行 PHP 进程。

#### 8. 安全级别可由客户端控制的 security cookie 选择
- **风险等级**：中
- **CVSS 3.1**：5.4（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N，依据已记录影响由本报告计算）
- **类别**：未分类
- **CWE**：CWE-602
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：security（cookie）
- **方法**：GET
- **影响/描述**：已确认。DVWA 依据客户端提交的 security cookie 决定当前防护级别，而非服务端会话状态。同一已认证 admin 会话（PHPSESSID 未变）、同一请求目标与同一 payload 下，仅 cookie 值不同即导致响应不同：security=low 时 SQL 注入 UNION payload 返回 `First name: app@localhost` 与 `Surname: dvwa`（响应约 4579 字节）。技术影响为攻击者可强制应用进入防护最弱的代码路径；业务影响为所有与该级别绑定的防护判定均由客户端决定，攻击者或可设置该 cookie 的中间人可据此削弱应用防护。
- **PoC**：登录后在同一会话内设置 cookie security=low，请求 `GET /vulnerabilities/sqli/?id=-1'%20UNION%20SELECT%20user(),database()%23&Submit=Submit`，响应中返回 `First name: app@localhost`、`Surname: dvwa`。
- **复现步骤**：以 admin 登录获取会话；在同一会话内分别以 security=low 与其他级别发送上述同一请求，两次仅 cookie 值不同；比较两响应的差异以确认级别由 cookie 决定。
- **测试方式**：L5 影响验证
- **证据引用**：证据 57、证据 69、证据 37、证据 101、证据 84、证据 38、证据 40
- **修复建议**：将当前安全级别保存在服务端认证会话中，忽略客户端提交的 security 值；如确需保留展示性偏好，须严格限定其只影响界面显示、不得改变代码路径，并在服务端对级别切换做授权校验。

#### 9. 输入处理级别由客户端可控的 security Cookie 决定
- **风险等级**：中（报告评估）
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：未分类（客户端可控安全级别）
- **CWE**：CWE-602
- **目标**：http://127.0.0.1:9100
- **参数**：security
- **方法**：GET
- **影响/描述**：DVWA 将 low/medium/high 难度保存在客户端可修改的 security Cookie 中，并据此决定输入过滤与转义。客户端可自行将级别降为 low，使与该级别绑定的防护不再约束该客户端；现有验证通过 SQL 注入请求读回数据库用户与库名，表明过滤可被绕过并造成数据库信息泄露。该问题削弱了服务端安全控制的可信度。
- **PoC**：已认证会话中设置 `Cookie: security=low`，请求 `/vulnerabilities/sqli/?id=-1' UNION SELECT user(),database()#&Submit=Submit`；响应出现数据库用户与库名读回。
- **复现步骤**：1) 登录并确认会话可用；2) 将会话 Cookie 的 security 设为 low，发送上述请求并记录读回；3) 在同一会话将 security 设为 high，重放同一请求并比较；4) 若仅 low 下出现读回，确认级别由客户端 Cookie 决定。
- **测试方式**：L5 影响验证
- **证据引用**：证据 57、证据 69
- **修复建议**：不要基于客户端可变的 security 值做安全决策；由服务端根据已认证主体存储的配置解析保护级别，忽略或剥离客户端提交的 security 值；若 Cookie 仅用于界面显示，应视为非权威输入。

#### 10. 未授权暴露的 phpinfo() 页面泄露完整 PHP/Apache 环境
- **风险等级**：中（报告评估）
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-200
- **目标**：http://127.0.0.1:9100/phpinfo.php
- **参数**：-
- **方法**：GET
- **影响/描述**：/phpinfo.php 无需认证即可访问，并返回完整 PHP 配置转储，包含服务器环境变量、已加载模块、文件系统路径（如 DOCUMENT_ROOT）、REMOTE_ADDR、请求头以及 PHP/Apache 的构建和版本信息。该信息可用于精确版本指纹识别、为文件包含或路径遍历利用提供绝对路径，并暴露配置弱点；已记录影响为信息泄露，未记录状态修改或命令执行。
- **PoC**：未认证 `GET http://127.0.0.1:9100/phpinfo.php` 返回 HTTP 200、text/html，约 89,749 字节的 phpinfo 表格，含 `REQUEST_SCHEME http`、`REMOTE_ADDR 172.17.0.1` 等环境行。
- **复现步骤**：不使用登录会话，直接向目标发送上述 GET 请求；检查响应状态、页面大小及 phpinfo 表格中的环境、模块、路径和版本字段。
- **测试方式**：L5 影响验证
- **证据引用**：证据 95
- **修复建议**：从生产镜像移除 phpinfo.php 等诊断脚本，关闭 expose_php，并将诊断端点限制在管理网络内。

#### 11. SQLi 与命令注入模块的安全级别由客户端可控 Cookie 选择
- **风险等级**：中
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：未分类
- **CWE**：CWE-807
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：security（Cookie）；id（查询参数）
- **方法**：GET
- **影响/描述**：DVWA 将所选防护级别保存在客户端 `security` Cookie 中。修改该值后，服务器会对同一已认证 PHP 会话和同一端点采用不同的输入处理级别。对于已测试的 SQL 注入与命令注入模块，能够设置该 Cookie 的攻击者可以强制使用最弱的输入处理，从而绕过应用预期的防护级别。已证实 SQL 注入模块可回显 UNION 查询结果（数据库用户与库名）；业务影响未提供量化数据。
- **PoC**：在已认证会话中请求 `/vulnerabilities/sqli/?id=1' UNION SELECT user(),database()-- -`，并设置 `Cookie: security=low`；响应页面出现额外行 `First name: app@localhost` / `Surname: dvwa`（4579 字节），表明查询结果被渲染。
- **复现步骤**：1）登录 DVWA；2）在同一会话中将 `security` Cookie 设为 `low`；3）向 SQL 注入模块提交上述 `id` 值；4）观察页面返回的额外数据库信息行。
- **测试方式**：L5 影响验证
- **证据引用**：证据 57、证据 69、证据 38、证据 37、证据 101、证据 84
- **修复建议**：不要把客户端提交值作为输入处理级别的权威来源。将级别保存在服务器端会话状态中，忽略或拒绝客户端设置的级别，并在服务器端对每个模块强制执行所选级别。

#### 12. 输入处理级别由客户端可控的 'security' Cookie 决定
- **风险等级**：中
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：未分类
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100
- **参数**：security（Cookie）
- **方法**：GET
- **影响/描述**：DVWA 每次请求都从客户端 `security` Cookie 读取防护级别，而不是从服务器端会话状态读取。已认证用户只需修改一个 Cookie 值，就可以把自己会话的服务器端输入处理级别降为最弱（例如用 `low` 代替 `high`），使该会话中所有易受攻击模块的已配置防护级别失效。已通过 SQL 注入模块回显数据库用户与库名验证；业务影响未提供量化数据。
- **PoC**：以 `admin/password` 认证后，请求 `/vulnerabilities/sqli/?id=1' UNION SELECT user(),database()-- -&Submit=Submit`，设置 `Cookie: security=low`；响应正文包含 `First name: app@localhost`、`Surname: dvwa`（4579 字节）。
- **复现步骤**：1）使用给定凭据登录；2）将请求中的 `security` Cookie 改为 `low`；3）访问 SQL 注入模块并提交上述查询；4）确认响应出现数据库用户与库名信息。
- **测试方式**：L5 影响验证
- **证据引用**：证据 57、证据 69、证据 37、证据 101、证据 84、证据 38
- **修复建议**：在服务器端会话中持久保存所选安全级别；对于授权或过滤决策，忽略任何客户端提交的 `security` Cookie 值。

### 候选发现与观察

#### 13. DVWA v1.10 登录表单是所有存在漏洞模块的唯一认证入口
- **风险等级**：未定级（候选；输入标注为中，未确认）
- **CVSS 3.1**：未评分（无评分依据）
- **类别**：未分类
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100/login.php
- **参数**：username、password
- **方法**：POST
- **影响/描述**：这是一项候选观察，尚未确认为漏洞：目标上的登录表单被描述为进入所有存在漏洞模块的唯一认证入口。该描述指向认证边界与攻击面，但事实未提供认证绕过、弱口令、默认口令或未授权访问的证据，因此无法确认其安全影响。
- **PoC**：未提供可用 PoC；事实仅给出登录入口、参数和方法，不能据此证明漏洞存在。
- **复现步骤**：访问目标 URL，观察登录表单；如需进一步验证，可对 username、password 发起 POST 请求并检查处理结果。事实未提供提交结果或进一步验证结果。
- **测试方式**：未提供。
- **证据引用**：证据 130、证据 128
- **修复建议**：核验该登录入口是否确为所有相关模块的唯一认证入口；确认认证逻辑、会话管理与后续模块的访问控制；对认证失败进行日志记录与监控；若唯一入口成立，应评估单点失效风险及恢复安排。

#### 14. 发现登录或 SSO 接口：http://127.0.0.1:9100/login.php
- **风险等级**：未定级（候选；输入标注为信息性）
- **CVSS 3.1**：未评分（无评分依据）
- **类别**：登录入口
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100/login.php
- **参数**：-
- **方法**：GET
- **影响/描述**：这是一项候选观察，尚未确认为漏洞：目标上发现一个可访问的登录或 SSO 接口。该事实仅表明存在认证入口，不构成漏洞结论；事实未提供认证绕过、默认凭证、信息泄露或未授权访问的证据。
- **PoC**：未提供 PoC；事实仅确认页面访问与入口描述。
- **复现步骤**：对目标 URL 发起 GET 请求，观察返回的登录或 SSO 界面。事实未提供凭证测试或利用结果。
- **测试方式**：未提供。
- **证据引用**：证据 136、证据 126、证据 2
- **修复建议**：确认该登录或 SSO 接口是否为预期暴露；核验认证配置与访问控制；避免未授权暴露登录入口；对入口访问进行日志记录。当前仅有入口发现，修复重点应是核验与收敛暴露面。

## 判定反馈
判定结果以确认/候选统计体现：接受 12 条确认发现，保留 2 条候选；未提供被否定条目的逐条记录，也未提供明确跳过清单。外部证明通道为空，提交次数为 0，因此没有外部提交侧反馈；这不等于没有判定，编排侧完成了 108 个决策回合和 35 个工具批次，并形成 12 条确认结论。

| 判定类别 | 条目 | 结果 |
|---|---|---|
| 确认 | 信息泄露 2、SQLi 1、文件包含 1、CSRF 1、XSS 1、文件上传 1、命令注入 1、security cookie 4 | 接受，共 12 条 |
| 候选 | /login.php 登录表单入口、登录/SSO 接口 | 证据不足/未结，2 条 |
| 否定 | 未提供逐条记录 | - |
| 未尝试 | 未提供明确清单；预算耗尽 | 覆盖受限 |
| 外部证明 | 证明通道为空、提交 0 | 无外部反馈 |

## 修复建议汇总
优先级按已确认证据与报告条目风险排序；高风险先处置。各条目风险等级与 CVSS 见报告条目，本节不重复数值。

| 优先级 | 确认问题（目标/参数） | 修复要点 | 复测建议 |
|---|---|---|---|
| 高 | /config/config.inc.php.bak 目录列表与备份配置泄露（GET） | 关闭目录索引，移除备份/模板文件，拒绝配置路径 HTTP 访问，轮换数据库凭据，禁止样例凭据上线 | 未认证请求备份路径应 404/403；确认凭据已轮换 |
| 高 | /vulnerabilities/sqli 的 id（GET） | 参数化查询，禁止拼接，关闭数据库错误回显，最小权限账户 | 单引号不再报错；UNION/布尔 payload 不改变数据 |
| 高 | /vulnerabilities/fi 的 page（GET） | 允许列表映射页面，禁止请求数据拼接 include，关闭 allow_url_include，设置 open_basedir | 绝对路径与穿越序列被拒绝 |
| 高 | /vulnerabilities/csrf 的 password_new/password_conf（GET） | 每会话 CSRF 令牌，仅 POST，要求当前密码，改密后重认证 | 无令牌 GET 失败；跨站请求被拒 |
| 高 | /vulnerabilities/xss_r 的 name（GET） | 上下文输出编码，限制 CSP，Cookie 设 HttpOnly/Secure，移除 X-XSS-Protection: 0 | 注入标记不执行；Cookie 不可读 |
| 高 | /vulnerabilities/upload 的 uploaded（POST） | 扩展名/内容允许列表，拒绝可执行扩展，上传目录移出根目录，强制非执行类型，关闭自动索引 | PHP 文件被拒或不可执行 |
| 高 | /vulnerabilities/exec 的 ip（POST） | 不拼接 shell 命令，使用 IP 解析与参数数组/escapeshellarg，限制目标与权限 | 分隔符与附加命令不执行 |
| 中 | /vulnerabilities/sqli 的 security cookie（GET） | 安全等级存服务端会话，忽略客户端 security，或仅作展示偏好 | 改 cookie 不改变代码路径 |
| 中 | 应用根 security cookie（GET） | 不依据客户端可变状态做安全决策，等级由服务端主体配置解析 | 客户端改值无效 |
| 中 | /phpinfo.php（GET） | 删除 phpinfo 与诊断脚本，关闭 expose_php，限制诊断端点到管理网 | 未认证访问 404/403 |
| 中 | /vulnerabilities/sqli 的 security cookie + id（GET） | 服务端会话保存等级，拒绝客户端设定等级，逐模块服务端执行 | 同会话改 cookie 不降级 |
| 中 | 应用根 security cookie（GET） | 等级持久化服务端，忽略客户端 security 用于授权/过滤 | 改 cookie 不降级 |

两条候选集中在 /login.php：登录表单为唯一认证入口、登录/SSO 接口发现。仅作为后续待验证方向：核查认证控制、错误消息、速率限制与多因素；当前不列为确认漏洞。

<!-- coverage: confirmed=12 candidate=2 -->