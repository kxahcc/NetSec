# NetSec Agent V2 Kali 部署与人工验证指南

本指南面向 Kali 单机产品部署：覆盖全新部署、增量升级、运行维护、人工验收与故障恢复。Windows 只用于开发和静态验证；真实模型、数据栈、MCP、安全工具与授权目标验证统一在 Kali 完成。

## 使用路径

### 路径 A：全新 Kali 部署

从空 Kali 开始安装基础依赖、Kali 原生工具、知识数据栈（PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama）与控制面，然后完成 Web 首次配置和人工验收。推荐在“验收后的运行维护”路径下持续运行。

### 路径 B：已有 Kali 环境的增量升级

已有环境升级到新版本时，按“升级前记录与备份 → 替换范围确认 → 按变更范围执行维护 → 重启与分层回归”的顺序进行。升级不是复制整份 `runtime/`；只替换代码与只读配置，保留 Web 配置、密钥、数据库、Knowledge 原始对象与运行证据。回归按“基础服务 → 控制面与 Web → Knowledge → 工具面 → 端到端任务”分层执行。

### 路径 C：验收后的运行维护

日常使用只需按“启动控制面 → 检查健康状态 → 使用 Web → 关机重启后恢复”维护。安装与配置已经固化，不需要每次启动前手工执行完整 bootstrap。

### 命令分类

本指南中的命令按可重复性分类：幂等安装/预检命令（可安全重跑）；一次性初始化命令（失败后按故障章节恢复，不重复创建）；日常启动命令（关机重启后使用）；验收命令（只读检查）。涉及 sudo 的命令按 Kali 指南处理。

## 1. 部署目标与边界

部署目标是单机 Kali 上运行完整平台：控制面（FastAPI + 嵌入式 Agent Worker）、Web 静态资源、知识数据栈（PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama）、Kali 原生安全工具、可选 Burp Pro / ZAP 接入与 MCP 连接器。所有服务默认只监听回环地址；远程访问通过 SSH tunnel，不在未启用认证时把控制面暴露到网络。

## 2. 最终部署形态

| 组件 | 默认形态 | 说明 |
| --- | --- | --- |
| 控制面 | `bash deploy/scripts/kali/start-control-plane.sh`（等价 `python -m netsec_control_plane --host 127.0.0.1 --port 8000 ...`） | 含 Web 静态资源、嵌入式 Worker 与 OOB 回调服务 |
| OOB 回调服务（随控制面） | HTTP `19090`、LDAP `1389`、DNS `53`（可选） | 通用出网回调：SSRF/XXE/盲 XSS 用 HTTP，JNDI/Log4Shell/Fastjson 用 LDAP，DNS-only 用 DNS 域 |
| 数据库 | PostgreSQL + pgvector | SQLite 仅用于 Windows 初验与轻量 fallback |
| 知识栈 | Docker Compose（OpenSearch、Neo4j、TEI）+ Ollama | pgvector 随 PostgreSQL 提供 |
| Embedding | Ollama `bge-m3`（1024 维） | 本地推理，不依赖外部服务 |
| 重排 | TEI `BAAI/bge-reranker-v2-m3` | 只重排有限候选集 |
| 安全工具 | Kali apt / ProjectDiscovery / rustscan / fscan / ZAP / 浏览器 | 由 `configs/tool-registry.yaml` 结构化契约使用 |
| MCP | GitHub Security / CVE / OSINT stdio 连接器 | 服务器级批准后可用 |
| 运行时状态 | `runtime/state/` | 通道状态、Canary、流量、浏览器会话、PoC、治理、CVE、阶段门、RoE、遥测、学习推荐、子 Agent 一致性、SPA 快照等 JSON 存储 |

## 3. 配置文件的职责

| 文件 | 职责 |
| --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值与 Kali bootstrap 基线 |
| `configs/tool-registry.yaml` | 只读原生工具契约（含 `http_replay`/intruder、浏览器会话、PoC、CVE、治理工具） |
| `configs/subagent-profiles.yaml` | 子 Agent 专家 Profile |
| `runtime/config/` | Web 保存的系统、模型、MCP 当前配置 |
| `runtime/secrets/` | 数据库、模型、MCP 和集成密钥 |
| `runtime/state/` | 运行时状态（JSON 存储，可备份可迁移） |
| `knowledge/objects/` | Knowledge 原始对象 |

## 4. Windows 迁移前检查

从 Windows 开发仓库迁移到 Kali 前，确认：代码与配置已提交到 Git 或完整复制；`runtime/` 中的密钥与本地状态不被误传（应复制清单见下一节）；Windows 上使用的 SQLite 数据如需保留，先导出或复制对应文件；Node/Python 版本与 Kali 一致（Node 22+、Python 3.13）；Docker 与 Ollama 在 Kali 可用。

## 5. 应复制和不应复制的内容

### 5.1 必须复制

项目代码（排除 `.git` 中的大文件）；`configs/` 只读配置；`skills/` 技能包；`knowledge/objects/`（如已在 Windows 导入）；`runtime/config/`（Web 配置）；`runtime/secrets/`（密钥，通过安全通道传输）；已发布 Experience Skills；SQLite fallback 数据（如需要迁移）。

### 5.2 不应复制

`node_modules/`、`.venv/`、`.tmp/`、`artifacts/` 运行产物、浏览器缓存、临时日志。Kali 上重新 `npm ci`、重建虚拟环境并重新探测工具。

### 5.3 `ref/` 的处理

参考资料目录仅用于人工查阅，不参与运行；需要进入 Knowledge 时通过 Web 上传或 URL 抓取，不直接复制到服务目录。

## 6. 代码获取与日常同步（Git 跟踪 main）

Kali 上的 `/home/kali/netsec` 是 Git 仓库，跟踪 GitHub 的 `main` 分支。Windows 侧把改动合入 main 并 push 后，Kali 直接拉取，不再逐文件 scp。

```bash
cd /home/kali/netsec
# 首次：初始化并拉取 main（浅克隆即可）
git init -b main
git remote add origin git@github.com:kxahcc/NetSec_v2.git
git fetch --depth=1 origin main
git checkout -f -B main origin/main
# 日常同步：Windows push main 后
git pull --ff-only origin main
```

注意：`runtime/`、`artifacts/`、`.venv/`、`knowledge/objects/` 等由 `.gitignore` 排除，不参与 Git。首次从旧环境迁移仍可用 WinSCP/SFTP 一次性完整复制（保留符号链接与权限），但日常升级一律走 `git pull`。若工作区因手工同步产生未提交差异导致 pull 中止，先 `git stash` 或 `git reset --hard origin/main`（只覆盖跟踪文件，不影响 runtime/artifacts）。

稳定版本锚点：`main` 分支上的 `v2-stable-mature-20260822` tag（当前 v1 稳定基线）。日常开发在 `dev/v2-development`，确认后合入 `main` 并打新 tag；Kali 拉取 `main` 即运行稳定版。

清理历史测试：控制面提供 `DELETE /engagements/{engagement_id}` 删除旧项目及其任务/事件/报告；删除后可在 Kali `artifacts/runs` 手工清理不再被保留项目引用的运行产物（先核对保留项目的事件证据引用，再删除，避免误删基准证据）。

## 7. Kali 主机建议规格

建议 8 核 16GB 以上，磁盘 100GB 以上（知识栈镜像、模型数据、Evidence 与工具输出均会增长）；Ollama `bge-m3` 与 TEI 重排模型各占数 GB 内存；OpenSearch 需要设置 `vm.max_map_count`。靶场回归建议额外准备本机 Docker 靶机或隔离虚拟机。

## 8. 基础系统依赖

安装 Docker Engine、Compose 插件、curl/jq/git、Python 3.13、Node.js 22+ 与 build 工具。Docker Registry 与 daemon 可能需要配置镜像代理（中国网络环境），在 `/etc/docker/daemon.json` 配置 `registry-mirrors` 后重启 Docker，并执行预检确认拉取可用。OpenSearch 需要执行 `sysctl -w vm.max_map_count=262144`（持久化写入 `/etc/sysctl.conf`）。

## 9. Python 3.13

Kali 默认 Python 可能低于 3.13，按发行版方式安装 `python3.13`，确保 `python3.13 -m venv` 可用。项目虚拟环境统一使用 3.13；依赖通过 `requirements.txt` 安装（含 LiteLLM、Playwright、文档解析与 SQL 驱动）。

## 10. Node.js

安装 Node.js 22+ 与 npm。Web 前端在项目内执行 `npm --prefix apps/web ci` 与 `npm --prefix apps/web run build`，产物由控制面静态托管，不需要单独部署 Node 服务。

## 11. Ollama 与 bge-m3

安装 Ollama 并拉取 `bge-m3`：`ollama pull bge-m3`。确认服务监听 `127.0.0.1:11434`，执行样例 embedding 验证。首次嵌入较慢属正常；Embedding 只用于 Knowledge 投影与检索，不影响工具执行。

## 12. OpenSearch 主机参数

OpenSearch 需要 `vm.max_map_count>=262144`，否则容器启动失败。确认 `/etc/sysctl.conf` 已持久化，并预留内存（建议 2GB 以上）。

## 13. Kali 原生安全工具

| 工具 | 安装方式 | 验证命令 | 备注 |
| --- | --- | --- | --- |
| nmap / nikto / hydra / john / hashcat / smbclient / enum4linux-ng / netexec / wpscan / gobuster / feroxbuster | `apt install` | 各工具 `--version` / `-h` | 常规 Kali 工具 |
| subfinder / pd-httpx / tlsx / cdncheck / naabu / katana / nuclei | go install 或固定 release | `subfinder -version`、`pd-httpx -version`、`nuclei -version` | 加入 `$HOME/.local/bin` 与 `$HOME/go/bin` 到 PATH |
| rustscan | cargo install | `rustscan -V` | 需 2.4.1+ |
| fscan | release 二进制到 `/usr/local/bin` | `fscan -h` | 仅授权内网/靶场 |
| sqlmap / ffuf | apt 或官方 | `sqlmap --version`、`ffuf -V` | Web 通道验证 |
| Playwright Chromium | `python -m playwright install chromium --with-deps` | 运行 `browser_verify` 冒烟 | 控制面 bootstrap 会尝试自动安装 |
| ZAP | 官方 tar 用户级安装到 `~/apps/`（校验 243895361 字节） | `curl "http://127.0.0.1:8080/JSON/core/view/version/?apikey=netsec-zap-local-key"` | 本地 API key 默认写入配置，`NETSEC_ZAP_API_KEY` 可覆盖 |
| mitmproxy | 已随 Kali 提供 | `mitmproxy --version` | 可选代理面 |
| seclists | `git clone --depth 1` 到 `~/tools/SecLists` | 检查 `~/tools/SecLists` | 词库接入 Intruder/目录发现 |
| wfuzz / arjun | apt / `pipx install arjun` | `wfuzz -h`、`arjun --help` | 参数发现 |
| jwt_tool / phpggc | `git clone --depth 1` 到 `~/tools/` | `python3 ~/tools/jwt_tool/jwt_tool.py --help`、`php -d phar.readonly=0 ~/tools/phpggc/phpggc -l` | 构造助手 |
| ysoserial | 下载 jar 到 `~/tools/ysoserial.jar` | `java -jar ~/tools/ysoserial.jar -h` | 反序列化构造 |
| ssh-audit | `pipx install ssh-audit` | `ssh-audit --help` | SSH 服务审计 |
| dnsx | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` | `dnsx -version` | 快速 DNS 解析 |
| responder | 已随 Kali 提供 | `responder --help` | 内网场景 |

安装完成后执行控制面工具预检；二进制存在但没有经过审核的 adapter 时，不会自动成为结构化 Tool。

### 13.1 apt 工具

安装 nmap、nikto、hydra、john、hashcat、smbclient、enum4linux-ng、netexec、wpscan、gobuster、feroxbuster、exiftool、curl、wget 等 Kali 常规工具。

### 13.2 ProjectDiscovery 工具

安装 subfinder、httpx（安装为 `pd-httpx`）、tlsx、cdncheck、naabu、katana、nuclei（固定版本或 go install）。安装后把 `$HOME/.local/bin` 与 `$HOME/go/bin` 加入 PATH，并验证 `subfinder -version`、`pd-httpx -version`、`nuclei -version` 可用。工具探测由控制面预检完成，安装后无需手工注册。

### 13.3 rustscan

通过 cargo 安装 `rustscan 2.4.1` 以上版本，确认 `rustscan -V` 可用。

### 13.4 fscan

下载官方 release 到 `/usr/local/bin/fscan`，确认 `fscan -h` 输出正常。fscan 仅用于授权内网/靶场场景。

### 13.5 通道验证与浏览器工具

Playwright 已写入 `requirements.txt`，控制面 bootstrap 会执行浏览器二进制安装；若失败可手动执行 `python -m playwright install chromium` 与 `--with-deps chromium`。验证 `browser_verify` 能启动无头 Chromium。sqlmap、ffuf 通过 apt 或官方安装。

### 13.6 Web 测试工具面

以下工具按“免 sudo 用户级安装”部署（Kali 访问 GitHub 不稳定时，下载命令需多次重试并校验大小）：

```bash
# ZAP 官方 tar：下载后必须校验大小等于 243895361 字节，否则重新下载
curl -fL --retry 5 --retry-all-errors -C - -o /tmp/zap.tar.gz \
  "https://github.com/zaproxy/zaproxy/releases/download/v2.17.0/ZAP_2.17.0_Linux.tar.gz"
stat -c %s /tmp/zap.tar.gz
mkdir -p ~/apps && tar -xzf /tmp/zap.tar.gz -C ~/apps

# 启动 ZAP daemon（本地默认 API key：netsec-zap-local-key）
cd ~/apps/ZAP_2.17.0
nohup ./zap.sh -daemon -host 127.0.0.1 -port 8080 \
  -config api.key=netsec-zap-local-key \
  -config api.addrs.addr.name=localhost -config api.addrs.addr.regex=true \
  > ~/apps/zap-daemon.log 2>&1 &
# 验证（URL 必须加引号，避免 shell 通配）
curl -fsS "http://127.0.0.1:8080/JSON/core/view/version/?apikey=netsec-zap-local-key"

# 词库与构造助手（用户级）
git clone --depth 1 https://github.com/danielmiessler/SecLists.git ~/tools/SecLists
git clone --depth 1 https://github.com/ticarpi/jwt_tool ~/tools/jwt_tool
git clone --depth 1 https://github.com/ambionics/phpggc.git ~/tools/phpggc
curl -fL --retry 5 --retry-all-errors -o ~/tools/ysoserial.jar \
  https://github.com/frohoff/ysoserial/releases/latest/download/ysoserial-all.jar

# 参数发现与浏览器（用户级）
pipx install arjun
pipx install playwright && playwright install chromium
pipx install ssh-audit
go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest

# 让脚本工具成为标准二进制（Tool Runtime 以二进制名调用）
ln -sf /home/kali/tools/jwt_tool/jwt_tool.py ~/.local/bin/jwt_tool
ln -sf /home/kali/tools/phpggc/phpggc ~/.local/bin/phpggc
printf '#!/usr/bin/env bash\nexec java -jar /home/kali/tools/ysoserial.jar "$@"\n' > ~/.local/bin/ysoserial
chmod +x ~/.local/bin/ysoserial
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
```

配置默认值已写入 `configs/runtime.defaults.yaml` 的 `integrations.zap`：`enabled: true`、`base_url: http://127.0.0.1:8080`、`api_key: netsec-zap-local-key`；部署环境使用不同 key 时通过环境变量 `NETSEC_ZAP_API_KEY` 覆盖，无需改配置。启动控制面后，在“设置 > 工具”确认 `zap_*` 适配器可用，并在“设置 > 边界与风险”为真实目标配置 RoE 后使用。

GitHub 直连缓慢时，有 sudo 的环境也可用 `sudo apt install zaproxy`（仓库版本可能略旧）；安装后启动 daemon 的方式与上述命令一致。

### 13.7 工具预检

控制面提供工具预检命令与 Web“设置 > 工具”页面。预检区分“二进制已安装”与“adapter 已注册”；二进制存在但没有 adapter 时不会自动成为结构化 Tool。对 nmap 这类需要 raw socket 的工具，按提示一次性授予 `setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip`，避免每次 sudo。

## 14. 路径 A：全新 Kali 一次性 bootstrap

全新部署按以下幂等流程执行：安装系统依赖与 Kali 工具；配置 Docker/Ollama/OpenSearch 参数；创建 Python 3.13 虚拟环境并安装 `requirements.txt`；`npm ci` 并构建 Web；启动知识数据栈（PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama）；启动控制面（首次会自动执行数据库迁移、工具预检与维护任务）；按第 18–25 节完成 Web 首次配置与验收。

### 14.1 TEI Reranker 部署与恢复

TEI 容器加载 `BAAI/bge-reranker-v2-m3`，监听 `127.0.0.1:8081`。首次启动会下载模型，网络慢时可预先手动拉取。TEI 不可用时检索自动回退确定性融合排序；恢复后重新测试连接即可，不需要重建索引。

## 15. 路径 B：已有 Kali 环境的增量升级

### 升级前记录与备份

记录当前提交/版本、运行中的服务与端口、`runtime/config` 与 `runtime/secrets` 变更；备份 PostgreSQL 数据、Knowledge 原始对象、Evidence、已发布 Experience Skills、`runtime/state/` 与 `runtime/config`。备份后执行一次健康检查作为升级基线。

### 拉取代码

```bash
cd /home/kali/netsec && git pull --ff-only origin main
```

### 替换范围

`git pull` 只替换代码与只读配置（`configs/`、`skills/` 按版本说明更新）；保留 `runtime/`、`knowledge/objects/` 与数据库。若升级涉及 `configs/runtime.defaults.yaml` 的默认值，先对比差异，避免覆盖 Web 已保存配置。

### 按变更范围执行维护

代码变更：重建虚拟环境依赖（`pip install -e .`）并重新构建前端；数据库/契约变更：重启控制面执行迁移；工具契约变更：替换 `configs/tool-registry.yaml` 后重启并重新探测工具；知识栈变更：按第 15 节健康检查与 reindex；MCP 变更：重新 probe 并审核。运行时状态存储（`runtime/state/`）保持向后兼容，必要时先备份再升级。

### 重启与分层回归

按“基础服务 → 控制面与 Web → Knowledge → 工具面 → 端到端任务”分层回归：先确认 PostgreSQL/OpenSearch/Neo4j/TEI/Ollama 健康；再确认控制面健康检查与 Web 可访问；接着检查 Knowledge 检索与图谱投影；然后确认工具预检与 MCP 目录；最后用演示模式或靶场目标跑通一次 Stage 1 → Host 交接 → Stage 2 端到端流程，并抽查通道状态、Canary、RoE 与运行统计。

## 16. Knowledge 服务健康检查

通过 Web“设置 > 存储与 Knowledge”逐一检查：数据库状态（PostgreSQL + pgvector）、Embedding（Ollama bge-m3 探测与样例）、重排（TEI `/rerank` 实际请求）、OpenSearch（连接/索引/cluster health）、Neo4j（连接与投影）、对象存储（读写）。异常时按故障章节恢复；索引投影异常通过 reindex 修复，不手工修改索引文档。

### 16.1 资产图 Neo4j 同步（跨域图谱）

确认 Stage 1 评估落库后，资产/服务/发现/攻击路径节点与 `ASSET_*` 边已按 engagement 命名空间写入 Neo4j，并可按技术栈/风险词 `RELATES_TO` 知识实体。同步失败只记录事件，不阻塞流程。

### 16.2 跨目标攻击链验证

创建跨目标 Handoff 后，确认攻击链已物化：前一步完成前下一步不启动；后一步继承前序证据；链产物只传引用；可手动 `advance`、`publish-artifact` 与 `rollback`。

## 17. 路径 C：运行、关机重启与日常维护

### 17.1 启动控制面和 Web

激活虚拟环境后运行控制面。控制面启动时自动拉起嵌入式 Worker 与维护任务。Web 访问 `http://127.0.0.1:8000/app/`。

开发/单机模式（无登录，默认）：

```bash
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

多人使用或对外部署（强制登录）：

```bash
NETSEC_ADMIN_PASSWORD='<强密码>' \
  python -m netsec_control_plane --host 127.0.0.1 --port 8000 --auth-enabled
```

- `--auth-enabled`：开启用户认证，未登录不可访问任何页面/API；admin 账户只在首次启动（用户表为空）时引导，密码优先级：`NETSEC_ADMIN_PASSWORD` > 显式开发默认 `admin`/`admin123`（需 `--dev-default-admin-password`，仅回环）> 生产强随机密码（控制台打印一次，不落盘）。
- 已有 admin 的密码不会被重启或环境变量隐式重置；忘记密码时在回环环境执行 `python -m netsec_control_plane --database-url <url> --auth-enabled --reset-admin-password <新密码>` 显式重置（最少 8 位），命令执行后退出、不启动服务。
- `--allow-self-registration`：可选追加，开放访客自助注册；默认关闭，由 admin 在 Web“设置 > 用户管理”创建用户。
- 对外绑定非回环地址（如 `--host 0.0.0.0`）时 `--auth-enabled` 为强制要求，未开启会拒绝启动（fail-closed）。
- 认证模式下内部 Worker daemon 使用系统主体令牌自调用，无需额外配置。

#### 17.1.1 OOB 回调服务启动参数

控制面同时内置 OOB 回调服务（随进程启停），跨主机/容器靶场需要把监听绑定到可路由地址并声明公共 URL：

```bash
python -m netsec_control_plane --host 127.0.0.1 --port 8000 \
  --interaction-callback-host 0.0.0.0 \
  --interaction-callback-public-url http://<kali-ip>:19090 \
  --interaction-callback-ldap-port 1389
```

- HTTP 回调默认 `19090`（SSRF/XXE/盲 XSS/命令注入出网），LDAP 默认 `1389`（JNDI/Log4Shell/Fastjson/WebLogic JNDI 回调），DNS 默认 `53`（需 `--interaction-callback-dns-domain` + NS 委托，可选）。
- 防火墙需放行 `19090` 与 `1389` 的入站（目标所在宿主机/容器到 Kali 的出站通路）。
- 验证：`GET /interactions:status` 应返回 `enabled=true, ldap_enabled=true`；`POST /interactions:start` 返回 `callback_url` 与 `ldap_callback_url`；从目标侧请求该地址后 `interaction_poll` 命中回调记录。
- 生产模板见 `deploy/scripts/kali/start-control-plane.sh`（可用环境变量 `NETSEC_CALLBACK_BIND_HOST` / `NETSEC_CALLBACK_PUBLIC_URL` / `NETSEC_CALLBACK_LDAP_PORT` 覆盖）。

### 17.2 Kali 关机重启后的恢复

重启后按顺序恢复：启动 Docker（`systemctl start docker`）；启动知识栈（Compose）；启动 Ollama；确认 PostgreSQL/OpenSearch/Neo4j/TEI 健康；启动控制面；确认 Web 可访问、工具预检恢复、MCP 目录恢复、运行时状态（通道状态等）已加载。控制面从 checkpoint 与事件流恢复任务，已完成的代不会重复物化。

### 17.3 自动服务没有恢复时

检查 systemd/Docker 服务状态与日志；确认端口未被占用；确认 OpenSearch `vm.max_map_count` 与内存；确认 Ollama 模型已拉取；确认控制面日志无迁移/连接错误；按故障章节逐步恢复，不重跑已成功的初始化。

### 17.4 日常停止、日志与状态维护

停止顺序建议：先暂停任务（Web 操作），再停止控制面，最后停止知识栈。日志位于控制面 stdout 与 `runtime/` 日志；定期检查磁盘占用（Evidence、Knowledge 对象、Docker 镜像）。不需要每次启动前执行完整 bootstrap。

## 18. 从 Windows 浏览器访问 Web

Kali 控制面默认监听回环。Windows 浏览器通过 SSH tunnel 访问：`ssh -L 8000:127.0.0.1:8000 kali@<host>`，然后打开 `http://127.0.0.1:8000/app/`。不要直接把未启用认证的控制面端口暴露到公网。

## 19. Web 首次配置顺序

### 19.1 语言和基本状态

若以 `--auth-enabled` 启动，先使用 admin 账户登录（或由部署者创建账号），再开始配置。选择中文或 English；确认顶部状态无连接失败。

### 19.2 风险模式

首次端到端验证选择 `manual_review`；隔离靶场可后续切换 `open_mode`；只读演示使用 `safe_mode`。

### 19.3 模型和 API Key

配置默认 Provider（LiteLLM）、Base URL、模型 ID 与 API Key，执行连接测试；需要时覆盖角色模型（含 Report Writer，建议用较强模型）。API Key 写入 `runtime/secrets`，不回显。

## 20. Web 检查 Knowledge 配置

按第 16 节逐一检查数据库、Embedding、TEI、OpenSearch、Neo4j 与对象存储；连接测试通过后保存并受控重启，再对已有文档执行重新索引。

## 21. MCP 安装、探测和服务器审核

在“设置 > MCP”新建并保存 Connector（GitHub Security、CVE、OSINT 的 stdio 命令），执行 probe（仅 `initialize` 与 `tools/list`），查看完整工具目录与 Schema，审核服务器来源后批准并启用。启用后其工具以 `external_mcp:<server_id>:<tool_name>` 进入 Agent 目录。npm 首次安装可能无输出或超时，按故障章节处理。

## 22. 内置联网能力

系统内置受限联网检索（带引用结果），用于在线搜索与情报获取；结果按 Knowledge 处理。如环境不允许外联，可在配置中关闭或限制。

## 23. 导入 CyberStrike Knowledge

将 CyberStrike 文档包放入 `knowledge/inbox` 或通过 Web 上传。上传后系统解析、切分、嵌入并写入 BM25 与图谱候选。之前导入失败时，检查原始对象与解析状态，重新上传即可恢复，不需要手工重建索引。

## 24. 建立向量和 BM25 索引

文档入库后执行 reindex：控制面维护任务会把权威 chunk 投影到 pgvector 与 OpenSearch。检查每个文档的投影状态；Embedding 慢属正常，可等待后台任务，不阻塞前端。

## 25. 知识图谱候选和 Neo4j

在 Knowledge 页面审核实体/关系候选：确认实体标准化、关系方向、来源 chunk 与 ontology version；批准后触发后台重建并入 Neo4j。新文档版本发布会替换旧版本的候选。

## 26. Skills 验证

### 26.1 技能插件

把符合规范的技能包放入 `skills/<name>/SKILL.md`（可含 `references/` 与 `scripts/`）后刷新 Skills 页面即可发现。大型集合可携带 `index.json`。

### 26.2 测试经验与学习推荐

完成一个成功任务后，确认 Experience Skill 草稿生成并可审核发布；确认通道失败归因生成学习推荐，推荐可忽略/排队/蒸馏。

## 27. 首轮完整用户路径

### 27.1 新建会话和任务

按“设置模型 → 检查数据栈 → 探测 MCP → 导入 Knowledge → 检查 Skills → 配置 RoE → 新建会话”顺序，输入授权目标并确认 Scope。

**一键 URL 摄入验证**：创建 Engagement 时可直接提供 URL 目标，一次调用完成授权、资产批准与 Stage1 启动：

```bash
curl -s -X POST http://127.0.0.1:8000/engagements -H 'Content-Type: application/json' -d '{
  "engagement_id": "eng-lab-1",
  "root_urls": ["http://192.168.78.1:9100/login.php"],
  "risk_mode": "open_mode"
}'
```

预期：响应 `allowed_roots` 含该 URL；`GET /engagements/<id>/assets` 出现 `status=approved` 的 URL 资产；数分钟内 Stage1 Web 评估自动开始并产生候选。

### 27.2 Stage 1 资产与 Web Surface

确认发现代（passive_recon/dns_ownership）先运行，再出现 Web 评估代；检查覆盖状态、关联簇、验证计划与攻击路径；默认自动批准范围内资产。

### 27.3 Host Handoff

选择建议目标或自行勾选，确认 Handoff 预览后创建 Host Mission；批准 Host Start Gate（注意 safe_mode 下未验证交接通道的风险模式警告）。

### 27.4 Host L1-L5

按阶段查看通道验证（L1'/L2'/L3'）与主机主线（L1–L5）；确认 Evidence Judge 与独立复核；检查通道状态、Canary 与动作治理台账；需要时在深测看板下发结构化转向。

### 27.5 报告

确认实时摘要 → 确定性草稿 → Report Writer 生成双报告草稿（测试结果报告 / 过程审计报告，各自独立文档族）→ 审核 → 最终报告；报告页两个标签页均可正常加载与切换（live 报告带签名缓存，审计页懒加载）。高等级结论可跳转 observation/evidence。

### 27.6 Skill 沉淀和复用

审核 Experience Skill 草稿与学习推荐，发布后在新任务开始前显式加载。

## 28. MCP 实际调用验证

在授权目标或靶场上验证已批准 MCP 工具可被 Agent 调用：工具进入目录、调用产生统一 ToolResultEnvelope、Scope/RoE 在调用时生效、公共情报按 Knowledge 标记。注意 MCP 只读工具探测不执行真实工具。

## 29. pause、continue、fork 和 checkpoint

### 29.1 Pause/Continue

运行中 Pause 停止领取新节点；Continue 从当前图状态继续。

### 29.2 Fork

从持久 Checkpoint 创建新分支，确认原会话与新分支并存、来源 Checkpoint 可见、消息/工具/报告互不覆盖。

### 29.3 Checkpoint Resume

选择 Checkpoint 查看恢复预览后批准 Resume Gate，确认不重复已完成工具调用、不重新消费旧 Gate。

### 29.4 执行动态与人工干预

确认并行 Worker 有界执行、消息投递可中断模型调用、子 Agent 一致性报告可查、可自愈失败自动重试而非生成人工修复卡片。

## 30. 跨重启恢复

运行中重启控制面，确认任务从 checkpoint 恢复、Agent 协作图从事件重建、通道状态与 Canary 从运行时状态恢复、已完成的代不重复物化。

## 31. Recorded provider 离线验收

使用 `demo_mode=true` 演示项目或录制回放配置验证完整流程：录制模型回复 + 禁用工具执行，流程展示与真实项目一致且不产生真实流量。离线验收通过后再接真实模型与真实目标。

## 32. 可选外部 Agent Worker

单机默认使用嵌入式 Worker。需要进程隔离或长期守护时，可用 systemd 运行外部 worker（`--agent-worker-mode external`）；外部 worker 与嵌入式 worker 不能同时竞争同一队列。

## 33. 常见问题

### 33.1 Docker Hub 超时

直连 Docker Hub 拉取镜像超时/失败（网络受限）时，可在 Windows/其它可联网主机用镜像加速源拉取并起靶场，Kali 经 NAT 地址访问（本验证环境使用 `docker.1ms.run` 前缀，例如 `docker pull docker.1ms.run/vulhub/bash:4.3.0-with-httpd`；GitHub 直连可达时可 clone vulhub 仓库按 compose 构建）。

配置 registry mirror 后重启 Docker，重新拉取；镜像已部分拉取时清理后重试。

### 33.2 端口冲突与 OpenSearch 启动失败

确认 `vm.max_map_count`、内存与端口占用；OpenSearch 首次启动较慢，等待健康后再继续。

### 33.3 MCP npm 安装无输出或超时

确认 npm 网络与 registry；手动执行对应 `npx -y <server>@<version>` 验证，再回到 Web probe。

### 33.4 Bootstrap 中断后的恢复

先查看已经成功的服务与配置写入位置；修复 Registry、端口、`vm.max_map_count` 或 Ollama 后重新预检；不确定中断位置时安全地重跑完整幂等流程。按“服务已启动但配置未写入 / 配置已写入但迁移未完成 / 仅 MCP 失败”三种情况分别处理。

### 33.5 工具状态与安装不一致

确认二进制实际路径与 PATH；执行工具预检；对 nmap 等按提示授予 capability；区分“二进制缺失”与“adapter 未注册”。

## 34. 备份和重建原则

定期备份 PostgreSQL、Knowledge 原始对象、Evidence 与最终 artifact、已发布 Experience Skills、`runtime/config`、`runtime/secrets` 与 `runtime/state`。OpenSearch 与 Neo4j 是可重建投影，但生产使用仍应配置快照；重建时从 PostgreSQL 权威状态整体投影。

## 35. 最终验收矩阵

| 项 | 验收标准 |
| --- | --- |
| 基础服务 | PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama 全部健康 |
| 控制面与 Web | 健康检查通过，页面可访问，任务可创建 |
| 模型路由 | LiteLLM 连接正常，角色模型可覆盖 |
| Knowledge | 文档可导入/更新/回滚，混合检索命中，图谱候选可审核 |
| 工具面 | 预检全部计划工具可用，ZAP/浏览器等可选能力就绪 |
| MCP | 三个连接器可 probe、审核、启用并实际调用 |
| OOB 回调服务 | `interaction_start` 返回 HTTP/LDAP 地址，跨主机回调可命中，`interaction_poll` 取回记录 |
| CVE 基线 | `cve_lookup` 命中确定性基线；外部命中自动进入学习候选，admin 可审核批准（批准写入基线文件） |
| Payload 基线 | `payload_generate` 命中数据文件基线；admin 可在“设置 > 情报治理”提交/审批新 payload，批准写入基线 |
| 一键摄入 | `root_urls` 一次调用完成授权+批准+Stage1 启动 |
| Stage 1 | 发现代→评估代→摘要顺序正确，覆盖状态与关联簇可见 |
| Stage 2 | 通道验证与 L1–L5 走通，Evidence Judge 与独立复核生效 |
| 通道状态 | 尝试/归因/难度/推荐可见，replay/intruder 自动投影 |
| Canary | 双通道确认规则生效，过期 canary 不再参与 |
| 治理 | RoE 拒绝越界动作，破坏性指数与回滚审计可见 |
| 阶段门 | 不满足判据时任务停留本阶段并给出 blocker |
| 恢复 | pause/continue/fork/resume/跨重启恢复全部通过 |
| 报告 | 生命周期与证据跳转正确；results/audit 双文档族独立；Report Writer 自动生成成熟草稿 |
| 确定性能力探针 | 已退役。Host 终态后平台不得新增目标请求；弱会话/DOM XSS/setup 等机制必须由 Agent 在目标会话中选择工具、生成证据并提交 claim。`POST /host-runs/{run_id}:run-capability-probes` 已移除。 |
| 学习闭环与能力提议 | Host 确认发现蒸馏证据学习、已验证 payload 沉淀 payload 学习；`cve_lookup`/`payload_generate`/工作台可复用 approved 条目；Agent 提议探针规格经校验与人工审核后写入 `configs/probe-specs.yaml`；“设置 > 情报治理”统一审核 |
| 学习 | Experience Skill 与学习推荐可审核、可发布 |

## 36. 三条路径检查清单

### 36.1 全新 Kali

基础依赖 → 工具 → 知识栈 → 控制面 → Web 首次配置 → MCP → Knowledge → Skills → 演示/靶场端到端 → 验收矩阵。

### 36.2 已有 Kali 增量升级

备份与基线 → 替换代码/只读配置 → 重启 → 分层回归（基础服务/控制面/Knowledge/工具/端到端）→ 验收矩阵。

### 36.3 已验收环境日常开机

知识栈 → Ollama → 控制面 → 健康检查 → Web 使用；关机重启按第 17 节恢复。

## 37. 相关文档

- [系统说明](../design/NetSec%20Agent%20V2系统说明.md)
- [系统设计白皮书](../design/NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](../guides/NetSec%20Agent%20V2用户使用手册.md)
