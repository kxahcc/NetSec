# 本地靶场基准（NetSec Runtime V3 回归用）

三台 Web 靶子跑在 **操作员本机**的 Docker 里，控制面所在的 Kali 通过一条反向隧道访问它们
（见下面「控制面在另一台机器上时」）。只用官方镜像，没有集群、没有反向代理、没有需要构建的
镜像——除了第三台，它是一个 stdlib 脚本，容器里就是一个 Python 解释器。

## 靶子清单

| 服务 | 端口 | 是什么 | 主要用来验证 |
| --- | --- | --- | --- |
| DVWA | 9100 | 登录墙后面的漏洞靶场 | 登录/会话（表单登录、CSRF token、默认口令）、SQLi、XSS、命令注入、文件包含、文件上传、CSRF、CSP、弱会话、安装页未授权、目录列举 |
| WordPress | 9101 | 带自己技术栈的 CMS | 指纹与版本、用户枚举、REST API 越权、已知插件/主题漏洞、内容发现 |
| vulnpy_server（本目录） | 8800 | stdlib 小应用（`vulnpy_server.py`） | SQLi、反射 XSS、LFI、开放重定向、默认口令——**没有框架可套**，用来验证系统不是靠认框架在干活 |

选型理由：DVWA 提供"登录墙后面有一大片"的场景；WordPress 提供真实 CMS 的体量与指纹；
vulnpy 提供一台**无法靠模式匹配**的目标。三者都不需要外网依赖。

> 这份 compose 取代了早先那份写 Juice Shop / WebGoat / Samba、端口 3000/8080/8081/9090/1445 的草案。
> 那份文件从未真正跑起来，端口也和本项目任何地方都对不上。

## 部署

### 控制面在另一台机器上时（本项目的当前形态）

控制面从 2026-09-20 起跑在一台服务器上（`kali@10.134.86.80`），靶子仍在操作员本机的 Docker
里，两边不在同一个网段：服务器**连不到** `192.168.78.1:9100`（实测 `curl` 返回 000）。用一条
反向隧道把靶子送到服务器的回环地址上，控制面就照常工作，靶子不用搬：

```powershell
ssh -N -o BatchMode=yes -o ExitOnForwardFailure=yes -R 9100:192.168.78.1:9100 kali@10.134.86.80
```

* 服务器上 `http://127.0.0.1:9100/` 就指向本机的 DVWA（实测 302 → `login.php`）；
* 一次 run 的目标写 `http://127.0.0.1:9100/`（从控制面的视角看，这就是目标）；
* 反向隧道随这条 ssh 进程存活；断了就重跑上面的命令（或用同样的 `-R` 起一个后台进程）。
* 盲打类结论（blind SQLi / SSRF / XXE / JNDI）要回调：靶子所在的本机能连到控制面的
  `http://10.134.86.80:19090`（实测 200），所以这条链路是通的；换机器时同步更新
  `NETSEC_CALLBACK_PUBLIC_URL`（不设则默认取本机主地址，脚本会打印它选了什么）。

1. 确认 Docker 可用：`docker version`。
2. 启动：
   ```powershell
   cd deploy/lab
   docker compose up -d
   ```
3. 等待就绪后初始化：
   - **DVWA**：打开 `http://127.0.0.1:9100/setup.php`，点 **Create / Reset Database**。
     它会把库建好并把账号恢复成 `admin / password`；不做这一步，登录页会一直把表单发回来，
     所有登录墙后面的类别都测不到（这不是平台的问题，是靶场还没有账号）。
   - **WordPress**：打开 `http://127.0.0.1:9101` 走一遍安装，管理员账号自己定，
     然后把这个凭据录进"测试身份"（或直接发给 Agent）。
   - **vulnpy**：无需初始化，`http://127.0.0.1:8800/` 就是首页。
4. 放行 Windows 防火墙（以管理员 PowerShell 执行一次）：
   ```powershell
   New-NetFirewallRule -DisplayName "NetSec Lab 8800-9101" -Direction Inbound -Protocol TCP -LocalPort 8800,9100,9101 -Action Allow
   ```
5. 查看本机局域网 IP：`ipconfig`（Kali 需要用它访问）。

## Kali 可达性确认

在 Kali 上执行：

```bash
HOST_IP=<Windows 本机局域网 IP>
nc -vz $HOST_IP 9100 && nc -vz $HOST_IP 9101 && nc -vz $HOST_IP 8800
curl -fsS -o /dev/null -w '%{http_code}\n' http://$HOST_IP:9100/login.php
curl -fsS -o /dev/null -w '%{http_code}\n' http://$HOST_IP:8800/
```

**注意**：能连上不等于能拿到响应。曾经出现过"TCP 连得上、HTTP 一个字节都不回"的情况
（Docker 的端口转发卡住），那时的现象是 `nc` 成功而 `curl` 挂住——所以上面两条 `curl`
必须真的拿到状态码。

三台都通之后，跑一次平台的登录前置检查（它会建一个临时项目、用完删掉）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts/check_dvwa_preflight.ps1
```

看到 `DVWA PRECHECK OK` 才算这台靶场对平台真的可用。

## 清理

```powershell
cd deploy/lab
docker compose down
```

## 说明与边界

- 端口是对**所有网卡**发布的（Kali 在另一台机器上，只能这样访问）。别发布到公网。
- 测试身份（DVWA 的 `admin/password`、WordPress 你自己设的管理员）从资产页"测试身份"
  面板录入，或直接在会话里发给 Agent。
- 这些靶子只用于系统回归，不是真实目标；结果只用来验证 agent 流程。
- **如果机器上已经有手工 `docker run` 起的同名容器**（名字见下面的 `container_name`），
  `docker compose up -d` 会因为名字被占用而起不来——这是正常的。此时这份文件的作用是
  **把参数写下来**：镜像、端口映射、环境变量、卷。要换成 compose 接管，需要先删掉手工容器
  （`docker rm -f <名字>`，容器删了但匿名卷还在），**动之前先确认那些卷里没有你要留的数据**。
  这条不写给脚本自动跑，就是不想让任何人在没看清卷归属前把它删掉。
- 手工容器用的是**匿名卷**，这份 compose 用的是具名卷（`wordpress-html` / `wordpress-db`）。
  也就是"可复现"指的是**新机器上能起出等价的一套**，不是和现在这台机器上的数据一模一样。
