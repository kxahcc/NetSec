> **草稿 · 第 1 版** — 本文档尚未完成审核，不应视为最终结论。

# R184 DVWA clean acceptance 2026-12-03 测试报告

## 执行摘要
按已提供的 operator objective，对 http://127.0.0.1:9100/ 的 DVWA 实例开展授权测试，确认 16 条问题、保留 1 条候选，最高风险为高。确认问题包括：/vulnerabilities/exec 的 ip 参数存在 OS 命令注入，并回显 id 与标记命令输出；/vulnerabilities/fi 的 page 参数可读取 /etc/passwd；/vulnerabilities/xss_s 的 txtname/mtxmessage 存储型 XSS 可持久化并在浏览器执行；/config/config.inc.php.bak 以原始 PHP 源码泄露数据库凭据。另有 /vulnerabilities/xss_r 的 name、/vulnerabilities/xss_d 的 default、/vulnerabilities/view_source.php 的 id 反射或 DOM XSS，/vulnerabilities/sqli 的 id SQL 注入报错回显，/vulnerabilities/brute 的 username 无节流口令猜测，/vulnerabilities/csrf 的 password_new 无令牌改密，PHPSESSID 缺少 HttpOnly/Secure 且可被脚本读取，以及 /config、/hackable/uploads、/hackable/users 目录索引、/config/config.inc.php.dist 模板泄露、/setup.php 可访问等信息暴露。报告条目风险统计为高 4、中 6、低 5、信息 2；该统计按报告条目口径，与 16 条确认发现的分组计数分别陈述。仍不确定：login.php 仅列为候选登录入口，尚未验证为漏洞；Host 运行因预算耗尽导致覆盖不完整，未配置外部证明通道，候选与未覆盖路径仍需复核。下一步优先修复命令注入、文件包含、存储型 XSS 与配置备份凭据泄露，轮换数据库凭据，关闭目录索引与安装页，并对候选登录入口及未覆盖范围安排复测。

## 范围与授权
项目名称为“R184 DVWA clean acceptance 2026-12-03”。授权根为 127.0.0.1/32 与 http://127.0.0.1:9100/，风险模式为完全放开模式，拒绝模式为空，配额上限为空，凭据条数为 0，外部证明通道未配置。项目任务目标由 operator objective 提供，本报告据此执行，不将范围扩展到授权根之外。

本次覆盖 16 个目标 URL，包括 DVWA 漏洞模块 xss_s、fi、exec、view_source.php、brute、csrf、xss_r、xss_d、sqli；配置与静态路径 /config、/config/config.inc.php.bak、/config/config.inc.php.dist；目录 /hackable/uploads、/hackable/users；以及 /setup.php、/login.php。确认的 16 条结论、1 条候选和全部影响判断仅对上述 URL 与授权根成立；未测试授权根之外的主机、端口或路径。login.php 位于范围内但仅为候选，不作为已确认漏洞。未授权或未覆盖的系统不在本报告结论范围内，不能据此声明整个目标或整个环境安全。

## 测试方法与限制
准备阶段以已提供的 operator objective 和授权根建立范围；侦察阶段枚举 DVWA 模块、配置目录、静态目录与登录入口；交接阶段将候选目标交由 Host 验证；Host 阶段通过 HTTP 请求、对照样本、浏览器执行、状态变更读回和匿名访问对比进行证据判定；报告阶段仅将具备目标侧证据的条目列为确认，技术指纹或页面可达不单独升级为漏洞。

| 阶段 | 推进次数 | 状态分布 | 起止 | 耗时 |
|---|---|---|---|---|
| Host 运行启动 | 3 | 执行中×3 | 11:02:05→12:46:07 | 104 分 1 秒 |
| Host 会话启动 | 2 | 执行中×2 | 11:02:39→12:48:39 | 105 分 59 秒 |
| Host 决策回合 | 160 | 完成×160 | 11:02:42→13:15:20 | 132 分 38 秒 |
| Host 工具批次 | 71 | 完成×71 | 11:02:43→13:00:14 | 117 分 31 秒 |
| Host 会话完成 | 4 | 完成×4 | 12:22:02→13:15:46 | 53 分 43 秒 |
| Host 运行完成 | 2 | 预算耗尽×2 | 12:22:20→13:15:45 | 53 分 25 秒 |

限制：Host 决策回合 160 次完成、工具批次 71 次完成、会话完成 4 次；运行完成阶段 2 次均为预算耗尽，结算覆盖不完整，故未覆盖范围不能视为安全。未配置外部证明通道；逐条判定反馈文本未随上下文给出，外部提交次数为 0；候选 login.php 未验证。已确认发现附 PoC/验证资料；本报告未在预算耗尽后继续扩展测试。

## 攻击面观测
以下内容是攻击面观测，不是漏洞结论。

| 观测 | 类别 | 目标 | 参数 | 说明 | 下一步 |
| --- | --- | --- | --- | --- | --- |
| Cookies without Secure attribute - Detect | 敏感信息泄露 | 127.0.0.1:9100 | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| Gitignore Config - Detect | 敏感信息泄露 | http://127.0.0.1:9100/.gitignore | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |
| README.md file disclosure | 未分类 | http://127.0.0.1:9100/README.md | - | 观察（未定级；已绑定证据） | 保留为攻击面事实；只有形成可证伪假设并通过 Judge 后才升级为发现 |

## 漏洞发现
### 已确认漏洞

#### 1. DVWA 留言簿存储型跨站脚本（txtname/mtxmessage）已确认持久化与浏览器执行
- **风险等级**：高
- **CVSS 3.1**：7.1（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：未提供（事实未给出）
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_s
- **参数**：txtname（投稿同时使用 mtxmessage）
- **方法**：POST
- **影响/描述**：留言簿模块接收 txtname 与 mtxmessage 并存储在服务端。已确认脚本载荷被目标读回，并在随后页面加载时由 Chromium 执行，可在应用源内持久化运行 JavaScript。具体业务影响取决于查看留言簿者的会话权限，事实未验证账号接管或数据外传。
- **PoC**：在已认证会话中向 /vulnerabilities/xss_s/ POST 含脚本的 txtname 与 mtxmessage，服务端持久化后重新访问留言簿页面，脚本在浏览器执行。
- **复现步骤**：1. 登录 DVWA 并进入存储型 XSS 模块；2. 记录基线留言内容与表单令牌；3. 提交含脚本载荷的留言；4. 重新 GET 页面，确认载荷被原样读回并在 Chromium 执行；5. 与基线对照确认新增留言由测试写入。
- **测试方式**：Host 验证
- **证据引用**：证据 49
- **修复建议**：渲染时按上下文进行 HTML 实体编码（htmlspecialchars 使用 ENT_QUOTES），写入时校验并规范化输入；部署禁止内联脚本的严格 CSP。

#### 2. DVWA 文件包含模块通过 PHP 流包装器读取任意本地文件（本地文件包含）
- **风险等级**：高
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：文件包含/路径穿越
- **CWE**：CWE-98
- **目标**：http://127.0.0.1:9100/vulnerabilities/fi
- **参数**：page
- **方法**：GET
- **影响/描述**：文件包含模块将 page 参数直接用于 PHP 包含，未校验解析路径是否位于预期的 vulnerabilities/fi/ 目录。已认证用户可读取 Apache/PHP 进程可读的任意本地文件；已确认读取 /etc/passwd，暴露系统账号名与 mysql 服务账号。影响为文件读取与信息泄露，未验证写入、代码执行或 RCE。
- **PoC**：`curl -s -b 'PHPSESSID=<session>; security=low' 'http://127.0.0.1:9100/vulnerabilities/fi/?page=file:///etc/passwd' | head -1`
- **复现步骤**：1. 以低安全级别登录 DVWA 并保持会话；2. 对照 GET /vulnerabilities/fi/?page=file1.php，确认返回 200、Content-Length 3852 的正常模块页；3. 将 page 改为 file:///etc/passwd 发起 GET；4. 响应返回 passwd 内容，确认可越过预期目录读取本地文件。
- **测试方式**：Host 验证
- **证据引用**：证据 151、证据 152、证据 153
- **修复建议**：不要将用户输入直接传给 include/require；以服务端允许列表将接受的页面标识映射到固定文件路径；拒绝流包装器与路径穿越序列；以最小权限运行 PHP/Apache 并限制可读文件。

#### 3. DVWA 命令注入模块 `ip` 参数操作系统命令注入
- **风险等级**：高
- **CVSS 3.1**：8.8（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H）
- **类别**：命令注入/远程代码执行
- **CWE**：CWE-78
- **目标**：http://127.0.0.1:9100/vulnerabilities/exec
- **参数**：ip
- **方法**：POST
- **影响/描述**：`/vulnerabilities/exec/` 表单字段 `ip` 的取值被直接拼接进 shell 命令执行，未做命令分隔符过滤。已确认（宿主侧验证）：对照值 `ip=127.0.0.1` 返回 4599 字节的 ping 输出；`ip=127.0.0.1;id` 返回 4653 字节；`ip=127.0.0.1|echo ZSRFEXEC7731` 返回 4191 字节；`ip=127.0.0.1;echo ZSRFCMD9173` 返回 4612 字节。响应长度与内容随载荷变化，说明注入的命令确实被执行。影响面为已认证用户（需登录且安全级别为 low）可以 Web 服务用户 www-data 身份执行任意操作系统命令，可实现文件读写、向本机 MySQL 服务横向移动，并导致该容器被完全控制。该评分依据上述已记录的验证结果给出，是本报告的评估。
- **PoC**：
  - `curl -s -X POST http://127.0.0.1:9100/vulnerabilities/exec/ -d 'ip=127.0.0.1;id&Submit=Submit'` → 4653 字节（对照 4599 字节）
  - `curl -s -X POST http://127.0.0.1:9100/vulnerabilities/exec/ -d 'ip=127.0.0.1|echo ZSRFEXEC7731&Submit=Submit'` → 4191 字节
- **复现步骤**：
  1. 以 admin/password 登录，安全级别设为 low，保持会话 Cookie。
  2. 先提交对照值 `ip=127.0.0.1`，记录响应体大小与内容（仅 ping 输出）。
  3. 依次提交上述含 `;` 与 `|` 的载荷，对比响应大小与新增输出内容。
  4. 观察到注入命令的回显后，即可确认命令注入成立。
- **测试方式**：宿主侧验证（Host 验证）
- **证据引用**：证据 141、证据 140、证据 131、证据 134
- **修复建议**：不要用用户输入拼接 shell 字符串；优先调用不经过 shell 的实现（如 PHP 的 ping 库），或先用 `filter_var($ip, FILTER_VALIDATE_IP)` 校验并采用 `escapeshellarg()` 或 `escapeshellcmd()` 对参数做转义后再调用。

#### 4. view_source.php `id` 参数反射型跨站脚本（已确认浏览器执行）
- **风险等级**：中
- **CVSS 3.1**：6.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：未提供（事实中未给出）
- **目标**：http://127.0.0.1:9100/vulnerabilities/view_source.php
- **参数**：id
- **方法**：GET
- **影响/描述**：`GET /vulnerabilities/view_source.php?id=<value>` 把 `id` 的取值未经 HTML 编码直接写入源码查看页 `<h2>` 标题内。已确认（宿主侧验证）：对照请求 `id=fi` 返回 HTTP 200、1106 字节的正常 “File Inclusion Source” 页面；而标记载荷 `id="><b>zsrfmarker9173</b>` 在该标题位置以标记形式原样输出，说明未做转义；并且已在浏览器中确认脚本执行。影响是注入的 JavaScript 在 DVWA 源站安全上下文中运行：可读取页面 DOM 内容、以访问者身份发起同源请求。攻击者需要诱导受害者访问构造好的 URL，因此评级考虑用户交互，且因作用域跨越到受害者浏览器会话，S 取 C。该评分依据上述已记录的验证结果给出，是本报告的评估。
- **PoC**：
  - 对照：`curl 'http://127.0.0.1:9100/vulnerabilities/view_source.php?id=fi'` → HTTP 200、1106 字节，页面正常
  - 载荷：`http://127.0.0.1:9100/vulnerabilities/view_source.php?id=%22%3E%3Cb%3Ezsrfmarker9173%3C%2Fb%3E` → 标记被原样写入 `<h2>`
- **复现步骤**：
  1. 请求对照 URL，确认返回的是正常的源码查看页面。
  2. 把上述标记载荷 URL 在浏览器中打开，观察对应响应片段以未转义形式渲染。
  3. 将标记替换为可执行的脚本载荷，再次加载页面，确认浏览器执行；据此判断是否满足反射型跨站脚本的成立条件。
- **测试方式**：宿主侧验证（Host 验证）
- **证据引用**：证据 71、证据 143、证据 149、证据 75
- **修复建议**：在把 `id` 插入页面之前，对它做 HTML 编码（如 `htmlspecialchars($id, ENT_QUOTES, 'UTF-8')`）；更稳妥的做法是让 `id` 只取已定义的漏洞模块标识白名单中的一个值，使任意文本都无法进入响应。

#### 5. /config 启用目录列表导致配置文件枚举
- **风险等级**：中危
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-548
- **目标**：http://127.0.0.1:9100/config
- **参数**：-
- **方法**：GET
- **影响/描述**：请求 `/config` 返回 Apache 自动生成的索引页，标题为 `Index of /config`，列出 `config.inc.php`、`config.inc.php.bak`、`config.inc.php.dist` 及大小和修改时间。该列表使原本不易猜测的备份路径成为可直接点击的资源，促进对含凭据的 `.bak` 文件和样例 `.dist` 文件的发现；已确认的是目录列表与文件枚举，未验证后续利用。
- **PoC**：`curl -s http://127.0.0.1:9100/config/` 返回 200，页面标题为 `Index of /config`，索引中包含上述三个文件及元数据。
- **复现步骤**：1. 向目标发送 `GET /config/`；2. 查看响应页是否为 Apache 自动索引；3. 记录索引中暴露的配置文件名、大小与修改时间。
- **测试方式**：主机侧验证
- **证据引用**：证据 167、证据 165
- **修复建议**：全局或仅对配置目录禁用目录索引（Apache 使用 `Options -Indexes` 或 `Require all denied`）；将配置文件移出文档根；从 Web 目录移除备份和样例副本。

#### 6. DVWA 数据库配置备份以原始 PHP 源码形式提供，泄露可用 MySQL 凭据
- **风险等级**：高危（报告评估）
- **CVSS 3.1**：7.5（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-538、CWE-540
- **目标**：http://127.0.0.1:9100/config/config.inc.php.bak
- **参数**：-
- **方法**：GET
- **影响/描述**：`config/config.inc.php.bak` 位于 Web 根目录，因 `.bak` 未映射到 PHP 解释器而被 Apache 作为静态文件提供。未授权请求返回 DVWA 数据库配置的完整 PHP 源码而非执行结果，泄露可用的数据库凭据。任何能到达 MySQL 服务的位置（同主机、容器网络，或经 pivot/SSRF、应用层 SQL 客户端）可据此访问 `dvwa` 数据库；源码读取已确认，数据库登录未在本次测试中验证。给定材料同时标注中危与 7.5，二者不一致，本条按已记录影响和向量评为高危。
- **PoC**：`curl -sS -i http://127.0.0.1:9100/config/config.inc.php.bak` 返回 `HTTP/1.1 200 OK`、`Content-Type: application/x-trash`，响应体以 `<?php $DBMS = 'MySQL'; $_DVWA[ 'db_server' ] = '127.0...` 开头，显示源码未被执行。
- **复现步骤**：1. 未认证请求上述 `.bak` URL；2. 观察 200 响应及静态文件内容类型；3. 确认响应体为 PHP 源码并定位数据库连接配置变量。
- **测试方式**：主机侧验证
- **证据引用**：证据 165
- **修复建议**：删除 `config/config.inc.php.bak` 及其他编辑器/备份副本；将配置置于文档根之外，或用 Apache `<FilesMatch>` 对 `*.bak`、`*.dist`、`*.inc` 设置拒绝访问。

#### 7. DVWA Brute Force 模块缺乏速率限制的凭据猜测
- **风险等级**：中
- **CVSS 3.1**：6.5（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N）
- **类别**：暴力破解
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100/vulnerabilities/brute
- **参数**：username（请求同时携带 password 与 Login 字段）
- **方法**：GET
- **影响/描述**：该端点对提交的凭据进行校验，并针对登录成功与失败返回可明确区分的响应。已认证的低权限用户可针对任意已知用户名，以完整的请求速率持续尝试候选口令，过程中未见速率限制、失败锁定或人机校验。技术影响为攻击者可无歧义地判定每次猜测是否命中；业务影响是账户口令可能在足够尝试次数后被猜中，进而导致该账户被未授权访问。实际是否已猜中有效口令取决于尝试次数与口令强度，本次未做穷举验证。
- **PoC**：有效凭据基线对照：`GET /vulnerabilities/brute/?username=admin&password=password&Login=Login` 返回包含正确凭据标记的成功响应；以错误口令提交同一端点则返回可区分的失败响应。
- **复现步骤**：1）建立已认证会话；2）对已知用户名发送上述 GET 请求并记录响应；3）提交错误口令，比较成功与失败响应的差异；4）连续重复请求，观察是否存在节流、锁定或验证码介入。
- **测试方式**：Host 验证
- **证据引用**：证据 25
- **修复建议**：在服务端对该端点实施按账户与按来源的速率限制及渐进式退避；连续失败若干次后启用账户锁定或验证码；无论用户名是否存在均返回统一且不可区分的失败响应；对失败尝试记录日志并对异常频率告警。

#### 8. DVWA CSRF 模块接受无令牌 GET 请求修改密码
- **风险等级**：中
- **CVSS 3.1**：5.7（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N）
- **类别**：跨站请求伪造
- **CWE**：CWE-352
- **目标**：http://127.0.0.1:9100/vulnerabilities/csrf
- **参数**：password_new（请求同时携带 password_conf）
- **方法**：GET
- **影响/描述**：在持有有效已认证会话的情况下，向 `/vulnerabilities/csrf/` 发送 GET 请求即可使应用返回“Password Changed”（HTTP 200）。处理逻辑未强制校验 user_token 或其他防 CSRF 值，工作流报告自动表单令牌为空，且无令牌的请求仍然成功。技术影响是：任何能诱导已登录用户加载构造 URL 的攻击者，均可在不知晓当前口令的情况下修改该用户口令；业务影响是该账户可能被攻击者接管并用于后续访问。该结论基于已记录的改密成功状态变化，未验证跨站投递在真实浏览器中的完整链路。
- **PoC**：携带已认证 Cookie 请求 `GET /vulnerabilities/csrf/?password_new=<新口令>&password_conf=<新口令>`，响应 HTTP 200 且页面提示“Password Changed”。
- **复现步骤**：1）以 admin、安全级别 low 建立已认证会话；2）发送上述 GET 请求修改口令；3）确认响应中出现改密成功提示；4）以原始口令值再次发送同一请求完成回滚，并确认口令已恢复。
- **测试方式**：Host 验证
- **证据引用**：证据 1
- **修复建议**：在改密表单上引入与会话绑定、每次请求随机生成的防 CSRF 令牌，缺失或不匹配的请求一律拒绝；禁止通过 GET 执行凭据变更，改用 POST；修改口令前要求提交当前口令作为二次确认。

#### 9. DVWA XSS (Reflected) 模块 name 参数反射型跨站脚本（浏览器执行已确认）
- **风险等级**：中
- **CVSS 3.1**：6.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_r
- **参数**：name
- **方法**：GET
- **影响/描述**：该模块将 GET 参数 `name` 直接插入页面正文且未做 HTML 编码，参数中的标记会进入 DOM；已确认内联 `<script>` 会在 DVWA 源内被浏览器解析执行。技术影响：攻击者诱导已登录用户打开构造链接后，可在目标源、该用户会话中执行任意 JavaScript，并可读取非 HttpOnly 的 PHPSESSID、调用该用户可用的已认证 DVWA 功能。业务影响：可能影响该用户在本实例中的已认证页面与操作。
- **PoC**：在已认证会话（security=low）下，先请求 `?name=zsrfxss9173`，返回 HTTP 200 且该值仅作为 “Hello ...” 中的惰性文本反射；再请求 `?name=%3Cscript%3Edocument.title%3D%27zq9911ok%27%3C%2Fscript%3E`，其中脚本用于设置 `document.title`，浏览器执行已确认。
- **复现步骤**：1）登录 `http://127.0.0.1:9100/login.php`，取得 PHPSESSID 并设置 `security=low`；2）在浏览器打开 PoC 中编码后的 `name` URL；3）观察内联脚本在 DVWA 源内执行。
- **测试方式**：Host 验证
- **证据引用**：证据 130、证据 132、证据 85、证据 82、证据 81
- **修复建议**：在将 `name` 写入响应前进行 HTML 编码（输出时使用 `htmlspecialchars` 并启用 `ENT_QUOTES`，或采用与上下文匹配的模板转义），不要将原始输入直接输出到页面正文。

#### 10. DVWA XSS (DOM) 模块 default 参数 DOM 型跨站脚本（浏览器执行已确认）
- **风险等级**：中
- **CVSS 3.1**：6.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N）
- **类别**：跨站脚本
- **CWE**：CWE-79
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_d
- **参数**：default
- **方法**：GET
- **影响/描述**：`GET /vulnerabilities/xss_d` 将查询参数 `default` 通过客户端 `document.write` 写入语言选择器，且未做 HTML 编码。提交可闭合 `<option>` 与 `<select>` 并追加 `<script>` 的值后，脚本会作为同源页面 JavaScript 执行。技术影响：攻击者诱导已登录 DVWA 用户打开构造 URL，即可在该用户会话、该源内运行任意脚本。业务影响：可能影响该用户在本实例中的已认证页面与操作。
- **PoC**：基线请求 `?default=English` 时语言选择器显示 “English”；在 Chromium 中请求 `?default=English</option></select><script>document.title='zd1234ok'</script>`，脚本用于设置 `document.title`，浏览器执行已确认。
- **复现步骤**：1）使用 Chromium（headless）加载 PoC 中的 URL；2）读取 `document.title`，结果为 `zd1234ok`。
- **测试方式**：Host 验证
- **证据引用**：证据 4、证据 72
- **修复建议**：不要将攻击者可控数据传入语言选择器的 `document.write`/`innerHTML`；从固定语言值允许列表中选择选项，并使用 `textContent` 而非 HTML 赋值；添加禁止内联脚本的 Content-Security-Policy。

#### 11. 会话 Cookie PHPSESSID 未设置 HttpOnly/Secure，且可被页面 JavaScript 读取
- **风险等级**：低
- **CVSS 3.1**：3.1（CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N）
- **类别**：弱会话
- **CWE**：CWE-1004
- **目标**：http://127.0.0.1:9100/vulnerabilities/xss_r
- **参数**：-
- **方法**：GET
- **影响/描述**：目标通过未加密的 HTTP 为 127.0.0.1:9100 签发会话 Cookie PHPSESSID，未设置 HttpOnly 和 Secure。对目标源下的页面进行 Chromium 插桩时记录到，页面 JavaScript 可从 document.cookie 读取 PHPSESSID；观测值为 26 字符、约 100.7 位观测熵的会话类令牌。任何在目标源内运行的脚本（包括单独证实的“反射型 XSS”模块中的反射型 XSS）均可读取该会话标识，使本应由 HttpOnly 提供的客户端脚本隔离控制失效。是否可据此进一步劫持会话取决于未提供的后续条件，报告未验证。
- **PoC**：在 Chromium 中以有效已认证会话加载 http://127.0.0.1:9100/vulnerabilities/xss_r/ 及同源页面，插桩记录显示 PHPSESSID 存在、secure 为 false、无 HttpOnly 标志，且 document.cookie 可读；读取到的值为 26 字符会话类令牌。
- **复现步骤**：1）以有效已认证会话在 Chromium 中访问目标页面；2）检查响应 Set-Cookie，确认 PHPSESSID 未带 HttpOnly/Secure；3）在页面上下文执行读取 document.cookie 的脚本；4）观察 PHPSESSID 被返回。
- **测试方式**：Host 验证
- **证据引用**：证据 121、证据 113、证据 109、证据 110
- **修复建议**：将会话 Cookie 设置为 HttpOnly 和 Secure（session.cookie_httponly=1、session.cookie_secure=1），增加 SameSite=Lax 或 Strict，并通过 HTTPS 提供应用以使 Secure 生效；在认证状态变化时轮换会话标识，避免将未编码输入反射到页面中。

#### 12. 数据库配置模板可匿名访问，泄露数据库账号和密码
- **风险等级**：低
- **CVSS 3.1**：5.3（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-538 / CWE-200
- **目标**：http://127.0.0.1:9100/config/config.inc.php.dist
- **参数**：-
- **方法**：GET
- **影响/描述**：/config 目录可浏览（autoindex），且 .dist 扩展名不由 PHP 处理器处理，导致该配置文件源码被原样返回。未认证访问者可读取部署模板中配置的数据库账号和密码。该文件为随附示例模板（db_server 为 127.0.0.1、数据库为 dvwa、用户为 root/p@ssw0rd），因此这些具体值属于上游默认值；报告未验证这些凭据在目标环境中是否实际生效或可用于访问数据库。
- **PoC**：`curl -s http://127.0.0.1:9100/config/config.inc.php.dist | head -20` 返回 HTTP/1.1 200 OK、Content-Length: 1864，响应中包含 `$_DVWA['db_user'] = 'root';` 与 `$_DVWA['db_password'] = 'p@ssw0rd';`。
- **复现步骤**：1）GET http://127.0.0.1:9100/config/，观察 autoindex 列出文件；2）GET http://127.0.0.1:9100/config/config.inc.php.dist；3）观察 200 响应以明文返回数据库用户名和密码赋值。
- **测试方式**：Host 验证
- **证据引用**：证据 164、证据 167
- **修复建议**：从 Web 根目录移除或阻止 .dist、.bak 等不可执行的配置文件副本（使用 Apache <FilesMatch> 拒绝，或将包含文件移出 DocumentRoot）；对 /config 禁用 Options Indexes；轮换任何曾存放在 Web 可访问文件中的数据库凭据。

#### 13. DVWA SQL Injection 模块 id 参数 SQL 注入（未转义引号进入 MySQL/MariaDB 解析器并回显错误）
- **风险等级**：低
- **CVSS 3.1**：4.3（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N）
- **类别**：SQL 注入
- **CWE**：CWE-89
- **目标**：http://127.0.0.1:9100/vulnerabilities/sqli
- **参数**：id
- **方法**：GET
- **影响/描述**：`/vulnerabilities/sqli/` 的 id 参数被直接拼接进 SQL 查询，未做过滤或参数化。提交 `id=1'` 会提前闭合字符串字面量，后端 MariaDB 解析器错误被原样返回给客户端（"You have an error in your SQL syntax; check the manual……"）。已确认的技术影响是：具备 DVWA 登录会话的用户可注入 SQL 元字符，并使应用回显数据库解析错误文本，说明注入点可影响后端查询结构与错误信息暴露；本次验证中已演示的实际效果限于错误回显，未记录到数据读取、写入或其他数据库层面的进一步利用结果。
- **PoC**：对照组 `GET /vulnerabilities/sqli/?id=1&Submit=Submit` 返回 HTTP/1.1 200、Content-Length: 4538，页面正常输出记录；注入组 `GET /vulnerabilities/sqli/?id=1%27&Submit=Submit` 返回短页面，正文包含 MariaDB 语法错误及 `near ''1'''` 片段。
- **复现步骤**：1）携带有效 PHPSESSID 访问模块页面确认基线响应；2）将 id 值改为 `1'` 并提交；3）观察响应长度显著缩短且页面直接显示数据库语法错误，而基线请求无此错误。
- **测试方式**：Host 验证
- **证据引用**：证据 139、证据 142、证据 138、证据 135
- **修复建议**：对 id 查询改用预处理语句与绑定参数（mysqli/PDO），避免字符串拼接；对 id 强制整数校验；关闭向客户端显示数据库错误文本，错误仅记录于服务端并返回通用提示。

#### 14. /hackable/uploads 目录存在未认证目录索引
- **风险等级**：低
- **CVSS 3.1**：3.1（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N）
- **类别**：信息泄露
- **CWE**：CWE-548
- **目标**：http://127.0.0.1:9100/hackable/uploads
- **参数**：-
- **方法**：GET
- **影响/描述**：`GET /hackable/uploads` 返回 HTTP 200、Content-Type 为 text/html，正文为 769 字节的 Apache mod_autoindex 页面，标题为 "Index of /hackable/uploads"，页脚显示 "Apache/2.4.25 (Debian) Server at 127.0.0.1 Port 9100"。在未携带任何会话 Cookie 的请求中返回完全相同的 769 字节正文，说明该索引不受 DVWA 认证检查保护。已确认的技术影响是匿名用户可枚举该上传目录内容；测试时索引为空，未泄露任何文件名，故本次未演示具体文件内容的获取。风险在于一个可写且由 Web 直接提供服务的目录启用了索引机制，后续一旦存在上传文件即可被未认证枚举。
- **PoC**：`curl -s http://127.0.0.1:9100/hackable/uploads/` 返回 HTTP/1.1 200 OK、Content-Length: 769，正文含 `<h1>Index of /hackable/uploads</h1>` 与 Parent Directory 行，且无任何文件行。
- **复现步骤**：1）在不提供 Cookie 的情况下请求 `/hackable/uploads`；2）确认响应为 200 且正文为自动生成的目录索引页；3）对比带会话与不带会话请求，正文大小一致，确认未经认证即可访问。
- **测试方式**：Host 验证
- **证据引用**：证据 35、证据 34
- **修复建议**：对该上传目录关闭目录索引（Apache 配置 `Options -Indexes`，或对该路径强制认证）；并尽可能将上传文件存放于 Web 文档根目录之外，仅通过带认证的处理程序提供访问。

#### 15. 数据库安装/重置管理页面可被任意已认证 DVWA 用户访问
- **风险等级**：低（沿用已声明等级；报告评估认为该问题未体现机密性、完整性或可用性变化）
- **CVSS 3.1**：0.0（CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N；报告评估，依据为仅证明页面可达，未演示数据库重置操作）
- **类别**：信息泄露
- **CWE**：-
- **目标**：http://127.0.0.1:9100/setup.php
- **参数**：-
- **方法**：GET
- **影响/描述**：使用普通应用会话访问安装/重置页面时返回 HTTP 200，并渲染标题为“Setup :: Damn Vulnerable Web Application (DVWA) v1.10”的页面，站点菜单项“Setup / Reset DB”处于选中状态。该界面本应仅用于安装阶段，却在运行环境中保持可达，向任何能够登录的账户暴露数据库重置/创建控制入口。已记录证据仅证明页面可访问，未证明实际执行了重置或创建操作。
- **PoC**：携带已认证会话执行 `curl http://127.0.0.1:9100/setup.php`，返回 `HTTP/1.1 200 OK`、`Content-Length: 5439`，页面标题包含“Setup :: Damn Vulnerable Web Application (DVWA) v1.10 *Development*”，且“Setup / Reset DB”菜单项被选中。
- **复现步骤**：
  1. 以普通 DVWA 用户登录并取得有效会话。
  2. 在同一会话下向 `/setup.php` 发起 GET 请求。
  3. 观察响应为 HTTP 200，且页面呈现安装/重置数据库管理界面。
- **测试方式**：Host 验证
- **证据引用**：证据 77
- **修复建议**：安装完成后移除或禁用 `setup.php`；如确需保留，应在暴露数据库重置功能前要求带外管理控制，例如仅绑定本地访问或使用独立运维凭据；并将安装/初始化脚本加入部署排除清单。

#### 16. /hackable/users 存在未认证目录索引，可枚举 DVWA 账户名
- **风险等级**：信息（沿用已声明等级）
- **CVSS 3.1**：3.7（CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N；报告评估，依据为未认证即可读取目录列表并获取账户名）
- **类别**：信息泄露
- **CWE**：CWE-548：通过目录列表暴露信息
- **目标**：http://127.0.0.1:9100/hackable/users
- **参数**：-
- **方法**：GET
- **影响/描述**：Web 服务器为 `/hackable/users/` 返回 Apache `mod_autoindex` 目录列表。未携带任何会话 Cookie 的第二次 GET 返回字节完全一致的 1759 字节响应，说明该列表由 Web 服务器生成，而非由 DVWA 的 PHP 脚本生成，因此不受应用登录检查约束。未认证客户端可枚举 DVWA 使用的账户名（如 1337、admin 及目录中存在的其他头像文件名），为另行确认的未限速口令猜测提供有效用户名列表。
- **PoC**：已认证基线请求 `GET http://127.0.0.1:9100/hackable/users/` 返回 `HTTP/1.1 200 OK`、`Content-Length: 1759`，响应体以 HTML 3.2 Final 文档类型声明开始，标题为“Index of /hackable/users”，并包含指向 `1337.jpg` 等文件的链接行；不带会话 Cookie 的相同请求返回字节一致的响应。
- **复现步骤**：
  1. 直接向 `/hackable/users/` 发起 GET 请求，不携带任何会话 Cookie。
  2. 观察响应为 HTTP 200，且正文为目录索引页面。
  3. 读取索引中列出的文件名，提取其中体现的账户名。
- **测试方式**：Host 验证
- **证据引用**：证据 15、证据 11
- **修复建议**：对应用目录树禁用目录索引（Apache 中为 `/var/www/html` 或受影响虚拟主机设置 `Options -Indexes`，或从相关 `AllowOverride`/`Options` 指令中移除 `Indexes`）；并确认 `/hackable/`、`/hackable/users/` 与 `/hackable/uploads/` 返回 403 而非自动索引页面。

### 候选发现与观察

#### 17. 发现登录或 SSO 入口界面：http://127.0.0.1:9100/login.php
- **风险等级**：信息（info，未定级）
- **CVSS 3.1**：未评分（当前尚无已验证的漏洞利用事实，不做分值测算）
- **类别**：登录入口
- **CWE**：未提供
- **目标**：http://127.0.0.1:9100/login.php
- **参数**：-
- **方法**：GET
- **影响/描述**：在目标地址上观察到一个登录或单点登录（SSO）界面，访问路径为登录页。该观察仅证明该入口页面可被访问并对外暴露了认证界面，不构成漏洞结论；页面本身是否具备认证绕过、弱口令、凭据泄露或会话缺陷等风险，均未经验证。当前状态为候选，待后续人工确认。
- **PoC**：GET /login.php HTTP/1.1
  Host: 127.0.0.1:9100
- **复现步骤**：
  1. 在授权范围内向目标地址发起 GET 请求访问登录页；
  2. 确认返回内容呈现为登录或 SSO 认证界面；
  3. 记录该入口存在，作为后续认证相关测试的输入点。
- **测试方式**：未提供（现有事实未记录具体测试手段）
- **证据引用**：证据 174、证据 5
- **修复建议**：将该登录入口纳入资产清单并确认其必要性与访问控制边界；对认证入口实施登录失败次数限制、传输层加密与统一日志审计；在后续测试中补做默认凭据、认证绕过与会话管理的专项验证，再据实定级。

## 判定反馈
结果层面，Host/判定将 16 条列为确认发现，1 条保留为候选；已确认条目具备目标侧验证证据，包括命令输出、文件读取、浏览器执行、状态变更和匿名目录读取等。候选 login.php 仅表示发现登录入口，未验证认证绕过、默认口令或暴力破解有效性，不能作为漏洞结论。

| 判定结果 | 数量或对象 | 说明 |
|---|---|---|
| 接受为确认 | 16 条 | 具备目标侧验证证据，纳入确认结论 |
| 保留候选 | 1 条 | login.php 登录入口，待验证 |
| 否定 | 未随上下文给出逐条记录 | 不编造具体裁决理由 |
| 证据不足 | 未随上下文给出逐条记录 | 不将未验证项升级为结论 |
| 未尝试或未闭环 | 受预算与覆盖限制 | 列入复测，不视为不存在 |

逐条接受、否定与证据不足的判定反馈文本未随上下文给出，故不编造具体裁决理由；外部证明通道未配置，外部提交次数为 0，因此没有外部复核裁决。报告仍按内部结果给出 16 条确认和 1 条候选。未尝试或未闭环的覆盖主要受运行预算与结算覆盖不完整限制，相关方向应列入复测，而不是判定为不存在。

## 执行完整性与目标影响
Host 运行终态为预算耗尽；失败归属为运行时预算或覆盖不足，直接原因为结算覆盖不完整；安全分类为非安全发现，仅指该运行时终态，不等同于目标漏洞，也不应写成目标被攻陷或目标不可用。

| 项目 | 结果 |
|---|---|
| Host 终态 | 预算耗尽 |
| 失败归属 | 运行时预算或覆盖不足 |
| 直接原因 | 结算覆盖不完整 |
| 安全分类 | 非安全发现 |
| 目标可用性结论 | 未记录目标影响结论 |
| 目标影响条目 | 空，未记录额外目标影响 |

目标影响方面，运行级目标影响条目为空，未记录额外的目标影响结论；但 16 条确认发现分别体现了目标侧技术影响：/exec 的 ip 参数命令执行并回显、/fi 的 page 参数读取 /etc/passwd、/xss_s 等 XSS 在浏览器执行、/config/config.inc.php.bak 泄露数据库凭据、目录索引暴露文件与账户名、/brute 可无节流猜测口令、/csrf 可无令牌改密、/sqli 回显数据库解析错误。上述影响仅限本报告范围，不外推到未测试系统。业务影响主要是凭据与会话风险、数据读取和未授权操作面扩大；未演示数据库重置等更进一步的破坏性操作。

## 修复建议汇总
按风险与利用条件排序，优先处理可直接读写、执行或泄露凭据的问题。

**P0（立即）**：/vulnerabilities/exec 的 ip 参数改为不调用 shell 的 IP 校验与固定命令，拒绝命令分隔符；/vulnerabilities/fi 的 page 改为服务端白名单映射固定文件，禁止用户输入进入 include；删除 /config/config.inc.php.bak 与 /config/config.inc.php.dist 等备份或模板，移出 Web 根并轮换数据库凭据，Apache 对 *.bak、*.dist、*.inc 设拒绝规则；/vulnerabilities/xss_s 对 txtname、mtxmessage 输出做上下文编码，并加禁内联脚本的 CSP。

**P1（尽快）**：/vulnerabilities/xss_r 的 name、/vulnerabilities/xss_d 的 default、/vulnerabilities/view_source.php 的 id 使用输出编码、白名单并避免 document.write；/vulnerabilities/sqli 的 id 使用预处理语句、整数校验并关闭数据库错误回显；/vulnerabilities/brute 增加按账户与来源的限速、失败锁定和统一失败响应；/vulnerabilities/csrf 的改密改为 POST 并校验绑定会话的随机令牌，拒绝 GET 改密。

**P2（计划）**：为 PHPSESSID 设置 HttpOnly、Secure、SameSite 并启用 HTTPS；关闭 /config、/hackable/uploads、/hackable/users 的目录索引并限制上传目录访问；安装后移除或禁用 /setup.php。候选 /login.php 仅作为待验证方向，复测认证机制、默认口令与限速，不写成已确认漏洞。

**验证建议**：复测命令分隔符与标记命令不再执行、/etc/passwd 不可读、XSS 载荷被编码且不执行、.bak/.dist 返回 403 或 404、目录返回 403、无令牌改密被拒、SQL 错误不回显、Cookie 带标志且脚本不可读。

<!-- coverage: confirmed=16 candidate=1 -->