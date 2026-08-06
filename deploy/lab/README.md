# 本地靶场基准（NetSec V2 回归用）

目标：用一台 Windows 本机 Docker 起 3 个 Web 靶子 + 1 个主机侧 CVE 容器，
让 Kali（192.168.78.129）上的 NetSec V2 直接扫描本机 IP。环境尽量简单：
不引入集群、数据库编排或额外代理。

## 靶子清单

| 容器 | 端口 | 覆盖漏洞类别 | Stage2 路线 | 通过标准（示例） |
| --- | --- | --- | --- | --- |
| OWASP Juice Shop | 3000 | SQLi、XSS、越权/IDOR、认证绕过、SSRF、文件上传、逻辑漏洞 | Web 主线 L2'/L3' | 登录接口 SQLi 验证：请求对出现可证明的响应差异并进入已认证面 |
| DVWA | 8081 | SQLi、XSS、命令注入、文件上传、CSRF、暴力破解面 | Web 主线 L2'/L3' | IDOR/越权验证：低权限会话访问高权限对象返回差异数据 |
| WebGoat + WebWolf | 8080 / 9090 | JWT、SSRF、XXE、SQLi、IDOR、反序列化 | Web 主线 L2'/L3' | JWT 弱签名/算法混淆候选被验证并产出证据 |
| Samba CVE-2017-7494 | 1445（宿主 445 被 Windows 占用，改映射） | 已知 CVE 服务利用 | 直接 Host 主线 L1→L3 | 服务指纹识别 + nuclei/已知 CVE 模板命中 + 证据 |

选型理由：三个 Web 靶子都是单容器、官方镜像、无外部依赖；Samba 容器补一条
非 Web 的 Host 路线。将来需要更难的回归时，可扩展 CVE-Bench（每个 CVE 一个
Docker 沙箱）或 HackWorld 评估框架，但那会显著增加部署复杂度，暂不纳入。

## 部署

1. 确认 Docker 可用：`docker version`。
2. 启动：
   ```powershell
   cd deploy/lab
   docker compose up -d
   ```
3. 等待就绪后初始化：
   - DVWA：浏览器打开 `http://127.0.0.1:8081`，点击 `Create/Reset Database`，
     默认账号 `admin / password`（这是靶场自身凭据，可录入“测试身份”）。
   - Juice Shop：浏览器打开 `http://127.0.0.1:3000` 即可。
   - WebGoat：浏览器打开 `http://127.0.0.1:8080/WebGoat` 注册学习账号即可。
   - Samba：无需初始化。
4. 放行 Windows 防火墙（以管理员 PowerShell 执行一次）：
   ```powershell
   New-NetFirewallRule -DisplayName "NetSec Lab 3000-9090" -Direction Inbound -Protocol TCP -LocalPort 3000,8080,8081,9090,1445 -Action Allow
   ```
5. 查看本机局域网 IP：`ipconfig`（Kali 需要用它访问）。

## Kali 可达性确认

在 Kali 上执行：

```bash
HOST_IP=<Windows 本机局域网 IP>
nc -vz $HOST_IP 3000 && nc -vz $HOST_IP 8081 && nc -vz $HOST_IP 8080 && nc -vz $HOST_IP 1445
curl -fsS http://$HOST_IP:3000/ | head -5
```

全部通之后，在 NetSec V2 里分别建两个项目验证两条路线：

- URL 起点：`http://<HOST_IP>:3000` → Web 主线（先 web_surface_assessment）；
- IP/服务起点：`<HOST_IP>:1445` → 直接 Host 主线（Samba CVE）。

## 清理

```powershell
cd deploy/lab
docker compose down
```

## 说明与边界

- 靶子只监听本机端口，不要发布到公网。
- 测试身份（DVWA admin、WebGoat 注册账号）用资产页“测试身份”面板录入，
  或直接在会话里发给 Agent，由 Agent 调用 `test_identity_register` 注册。
- 这些靶子用于系统回归，不属于真实目标；扫描结果只用于验证 agent 流程。
