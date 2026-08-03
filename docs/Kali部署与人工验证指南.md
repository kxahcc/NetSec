# NetSec Agent V2 Kali 部署与人工验证指南

> 适用对象：全新 Kali 部署、已有 Kali 开发环境增量升级与回归验证、验收后的日常运行维护
>
> 产品入口：Web UI
>
> CLI/脚本用途：首次安装、服务维护、诊断和自动化验证

## 使用路径

这份指南覆盖三个不同阶段。先确定当前场景，再按对应路径执行；不要把首次部署、版本升级和日常启动的命令混在一起运行。

| 当前场景 | 应执行的路径 | 不应执行的操作 |
| --- | --- | --- |
| 全新 Kali，没有项目运行状态 | 路径 A：第 4～15 节完成迁移、环境和 bootstrap，跳过“已有 Kali 环境的增量升级”；第 16～25 节完成配置与数据初始化；第 26～34 节验收 | 不复制 Windows 的 `.venv`、`runtime`、密钥和数据库 |
| Kali 已部署过，需要替换新代码并确认改动 | 路径 B：先执行“已有 Kali 环境的增量升级”，再按改动影响范围复测第 19～34 节 | 不删除 `runtime`、`knowledge/objects` 或 Docker 数据卷；不要无条件重导 Knowledge |
| 环境已经验收，只是关机重启或日常使用 | 路径 C：只执行第 16 节运行维护和必要健康检查 | 不重跑 bootstrap、migration、MCP 安装、Knowledge 导入或 reindex |

### 路径 A：全新 Kali 部署

执行顺序：

```text
迁移项目文件
  -> 安装 Kali/Python/Node/Docker/Ollama/安全工具
  -> 完整 product bootstrap
  -> 启动控制面和 Web
  -> 设置模型/API Key
  -> 验证 Knowledge/MCP/Skills
  -> 导入 Knowledge 并建立投影
  -> 跑完整 Agent 用户路径
  -> 完成最终验收矩阵
```

这是唯一默认需要运行 `bootstrap-kali-product.sh` 的路径。

### 路径 B：开发更新、增量升级与回归确认

执行顺序：

```text
记录当前提交和运行状态
  -> 停止控制面
  -> 备份 runtime 配置/密钥
  -> 只替换仓库代码和受版本控制文件
  -> 按变更矩阵更新依赖、Compose、schema 或 MCP
  -> 重启控制面
  -> 做连接检查和受影响功能回归
  -> 必要时恢复 Knowledge 投影
  -> 更新最终验收矩阵
```

已成功导入的原始文档、document/version、chunk 和数据卷是应保留的运行状态。代码更新不等于重新部署数据库。

### 路径 C：验收后的运行维护

正常开机时 Docker、PostgreSQL、OpenSearch、Neo4j、TEI 和 Ollama 会自动恢复。默认只需重新启动控制面并建立 SSH tunnel。具体命令、异常恢复和日志维护统一放在第 16 节。

### 命令分类

| 类别 | 典型命令 | 使用频率 |
| --- | --- | --- |
| 首次安装 | `bootstrap-kali-product.sh`、`import-cyberstrike-knowledge.sh` | 新环境一次 |
| 增量更新 | `pip install -e .`、Web build、Compose `up -d`、schema migration | 仅对应代码或配置发生变化时 |
| 日常启动 | `python -m netsec_control_plane ...` | 每次 Kali 重启后一次 |
| 日常检查 | `/health`、`system/status`、Compose `ps`、MCP `probe` | 按需 |
| 投影恢复 | `/knowledge:reindex` | 文档、模型、chunk 策略或投影降级时 |

所有路径都遵守两个原则：不要把未认证的控制面暴露到外网；不要执行 `docker compose down -v`，除非明确要永久删除 Knowledge Stack 数据。

## 1. 部署目标与边界

本指南完成以下目标：

1. 把当前 Windows 项目文件夹迁移到 Kali，不制作发布压缩包。
2. 在 Kali 准备 Python、Node、Docker Compose、Ollama 和原生安全工具。
3. 启动 PostgreSQL/pgvector、OpenSearch、Neo4j、Ollama `bge-m3` 和 TEI `BAAI/bge-reranker-v2-m3`。
4. 安装并配置三个固定版本 MCP 连接器。
5. 构建 Web UI，启动控制面和内嵌 Agent Worker。
6. 通过 Web 保存模型、API Key、Knowledge、MCP 和风险模式配置。
7. 导入预处理 Knowledge，建立向量、BM25 和知识图谱投影。
8. 从真实用户路径验证 Stage 1、Host、报告、Skill、pause/resume/fork/checkpoint 和跨重启恢复。

只允许对明确授权的域名、IP、CIDR、服务或靶场执行测试。首轮应使用自有实验环境，不要直接使用未知公网目标。`open_mode` 只应用于完全隔离、明确授权且可以承受影响的环境。

当前部署基线是单用户、回环监听和 SSH tunnel。不要为了方便直接把未启用认证的控制面暴露到局域网或公网。

## 2. 最终部署形态

```text
浏览器
  -> SSH tunnel
    -> FastAPI 控制面 + React Web
       -> embedded AgentWorkerDaemon
          -> LangGraph / LiteLLM / native tools / tools from approved MCP servers
       -> PostgreSQL + pgvector
       -> OpenSearch
       -> Neo4j
       -> Ollama bge-m3
       -> TEI bge-reranker-v2-m3
       -> Kali 原生安全工具
       -> 本地 Knowledge 对象存储
```

默认端口全部只监听 Kali 回环地址：

| 组件 | 地址 |
| --- | --- |
| NetSec Web/API | `127.0.0.1:8000` |
| PostgreSQL | `127.0.0.1:5432` |
| OpenSearch | `127.0.0.1:9200` |
| Neo4j Browser | `127.0.0.1:7474` |
| Neo4j Bolt | `127.0.0.1:7687` |
| Ollama | `127.0.0.1:11434` |
| TEI Reranker | `127.0.0.1:8081` |
| Metasploit RPC | `127.0.0.1:55552` |

## 3. 配置文件的职责

迁移前先明确四类配置，避免继续使用 V1 的散乱配置方式。

| 路径 | 作用 | 是否由 Web 修改 |
| --- | --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值和首次 bootstrap 配置 | 否 |
| `configs/tool-registry.yaml` | 经过审核的原生工具 adapter contract | 否 |
| `runtime/config/*.json|yaml` | Web 管理的当前运行配置 | 是 |
| `runtime/secrets/*.env` | 本地密钥、数据库密码、模型 Key、MCP Key | 是或 bootstrap 生成 |

Web 不会改写 `runtime.defaults.yaml`。用户在 Web 中修改模型、数据库、Embedding、OpenSearch、Neo4j 或 MCP 后，结果写入 `runtime/config`，密钥写入 `runtime/secrets`。因此正常启动不需要手工 export 一组环境变量。

`tool-registry.yaml` 不是“Kali 所有命令列表”。它只声明可被 Agent 结构化调用的原生 adapter。系统内置工具、Skills 和外部 MCP 不写入这个文件。

## 4. Windows 迁移前检查

在 Windows PowerShell 进入项目根目录：

```powershell
cd C:\Users\kxahc\Desktop\netsec
git status --short
git log -1 --oneline
```

当前工作区可能包含未提交修改和未跟踪文件。直接复制目录会保留这些文件，但 `git rev-parse HEAD` 只记录基线提交，不能代表未提交内容。迁移后应同时保存 Windows 侧 `git status --short` 输出作为版本记录。

迁移前确认以下关键内容存在：

```powershell
Test-Path pyproject.toml
Test-Path requirements.txt
Test-Path deploy\scripts\kali\bootstrap-kali-product.sh
Test-Path deploy\compose\knowledge-stack.yaml
Test-Path knowledge\import-sources\cyberstrike\manifest.json
Test-Path skills\cyberstrike\.netsec-skill-index.json
```

六项都应返回 `True`。

## 5. 应复制和不应复制的内容

### 5.1 必须复制

```text
agent/
apps/
configs/
deploy/
docs/
knowledge/import-sources/
packages/
scripts/
services/
skills/
tests/
pyproject.toml
requirements.txt
README.md
```

特别注意：

- `knowledge/import-sources/cyberstrike/` 必须复制，否则无法导入预处理 MITRE/NIST 内容。
- `skills/cyberstrike/` 和普通 `skills/<name>/SKILL.md` 必须复制。
- `tests/` 建议复制，bootstrap 和 Kali 首轮验证会使用。
- `.git/` 可选。保留它便于后续查看差异和更新；运行系统本身不依赖它。

### 5.2 不应复制

```text
.venv/
.tmp/
.pytest_cache/
__pycache__/
artifacts/
output/
data/
runtime/
evidence/
logs/
model-cache/
models/
knowledge/objects/
apps/web/node_modules/
apps/web/dist/
*.db
*.sqlite
*.sqlite3
本地 .env、API Key、证书和私钥
```

这些目录包含 Windows 依赖、测试产物、运行状态或本地密钥。Kali bootstrap 会重新创建干净的 `.venv`、Web build、`runtime`、Knowledge 对象和数据库状态。

### 5.3 `ref/` 的处理

Kali 运行不依赖 `ref/`。迁移时可以跳过该目录，Windows 原目录保持不动。

## 6. 直接传输项目文件夹

### 6.1 推荐：WinSCP/SFTP 直接复制目录

1. 在 Kali 执行 `ip addr` 获取 IP。
2. 确认 SSH 服务：

```bash
sudo systemctl enable --now ssh
```

3. 在 WinSCP 连接 `kali@<KALI_IP>`。
4. 把 `C:\Users\kxahc\Desktop\netsec` 复制到 `/home/kali/netsec`。
5. 在传输过滤器中排除上一节列出的生成目录和 `ref/`。

这种方式仍是普通文件夹复制，没有创建 zip/tar 包。

### 6.2 简单 SCP

如果 Windows 项目中已经没有需要排除的生成目录，可在 PowerShell 使用：

```powershell
scp -r C:\Users\kxahc\Desktop\netsec kali@<KALI_IP>:/home/kali/
```

`scp -r` 没有方便的排除规则。如果 `runtime/` 中有 Windows 密钥或测试状态，不要直接用此命令，优先使用 WinSCP 过滤。

### 6.3 Kali 接收后检查

```bash
cd ~/netsec
pwd
test -f pyproject.toml
test -d services/api/netsec_control_plane
test -f knowledge/import-sources/cyberstrike/manifest.json
test -f skills/cyberstrike/.netsec-skill-index.json
```

如果文件来自 Windows 且脚本出现 `bash\r` 错误，执行：

```bash
sudo apt install -y dos2unix
find deploy/scripts -type f -name '*.sh' -exec dos2unix {} +
find deploy/scripts -type f -name '*.sh' -exec chmod +x {} +
```

## 7. Kali 主机建议规格

推荐最低配置：

| 资源 | 建议 |
| --- | --- |
| CPU | 4 vCPU，推荐 8 vCPU |
| 内存 | 最低 12 GB，推荐 16 GB 或更多 |
| 磁盘 | 至少 40 GB 可用空间 |
| GPU | 非必须；有兼容 GPU 时 Ollama embedding 更快 |
| 网络 | 能访问 Python/npm/Docker/Ollama/Go 依赖源 |

OpenSearch、Neo4j、PostgreSQL、Ollama、TEI reranker、控制面和安全工具会并行占用资源。TEI 首次启动还会下载 `BAAI/bge-reranker-v2-m3`；内存低于 12 GB 时，应减少并发并避免同时运行大型本地生成模型。

## 8. 基础系统依赖

```bash
sudo apt update
sudo apt full-upgrade -y
sudo apt install -y \
  git curl wget jq ripgrep unzip ca-certificates gnupg lsb-release \
  build-essential pkg-config openssl dos2unix tmux \
  python3 python3-venv python3-pip python3-dev \
  nodejs npm \
  docker.io \
  golang-go cargo
```

安装 Docker Compose 插件。Kali 软件源的包名可能是以下之一：

```bash
sudo apt install -y docker.io docker-compose
sudo systemctl enable --now docker

docker --version
docker compose version
```

启动 Docker：

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
docker version
docker compose version
docker run --rm hello-world
```

如果 `newgrp docker` 后仍无权限，退出 Kali 图形/SSH 会话并重新登录。

### 8.1 Docker Registry 与 daemon 代理预检

Knowledge Stack 首次启动前，先区分“当前终端能联网”和“Docker daemon 能拉镜像”这两件事：

```bash
curl -4 -I --connect-timeout 20 https://registry-1.docker.io/v2/
curl -4 -I --connect-timeout 20 https://ghcr.io/v2/
docker info | grep -iE 'proxy|mirror|registry'
docker pull pgvector/pgvector:pg17
docker pull ghcr.io/huggingface/text-embeddings-inference:cpu-1.8
```

Docker Hub 或 GHCR 的 `/v2/` 返回 `401 Unauthorized` 是匿名请求的正常结果，表示网络路径已经连通。`curl` 成功但 `docker pull` 超时，通常说明终端代理可用而 Docker daemon 没有代理。终端的 `HTTP_PROXY`、npm proxy 和 Docker daemon proxy 是三套独立配置，不能用其中一项的成功推断另外两项。

需要给 Docker daemon 配置代理时，使用 systemd drop-in，并替换成 Kali 实际可访问的代理地址：

```bash
sudo systemctl edit docker
```

写入：

```ini
[Service]
Environment="HTTP_PROXY=http://<PROXY_HOST>:<PORT>"
Environment="HTTPS_PROXY=http://<PROXY_HOST>:<PORT>"
Environment="NO_PROXY=127.0.0.1,localhost"
```

然后应用并复查：

```bash
sudo systemctl daemon-reload
sudo systemctl restart docker
docker info | grep -iE 'proxy|mirror|registry'
docker pull pgvector/pgvector:pg17
docker pull ghcr.io/huggingface/text-embeddings-inference:cpu-1.8
```

如果代理运行在虚拟机宿主机上，Kali 内的 `127.0.0.1` 指向 Kali 自己，不能用作宿主机代理地址；应填写虚拟机可访问的宿主机 IP，并确认宿主机代理监听该地址。不默认使用来源不明的公共镜像站，避免镜像完整性和可用性不可控。

## 9. Python 3.13

项目要求 Python `>=3.13`：

```bash
python3 --version
```

如果版本已达到 3.13，继续下一节。不要降低 `pyproject.toml` 的版本要求。

如果 Kali Rolling 尚未提供 3.13，可使用 pyenv 安装独立解释器，不替换系统 Python：

```bash
sudo apt install -y \
  make libssl-dev zlib1g-dev libbz2-dev libreadline-dev libsqlite3-dev \
  llvm libncursesw5-dev xz-utils tk-dev libxml2-dev libxmlsec1-dev \
  libffi-dev liblzma-dev

curl https://pyenv.run | bash
```

把 pyenv 初始化写入当前 shell 配置，重新登录后选择最新可用的 3.13 patch 版本：

```bash
LATEST_313="$(pyenv install --list | sed 's/^ *//' | grep '^3\.13\.[0-9][0-9]*$' | tail -1)"
pyenv install "$LATEST_313"
pyenv global "$LATEST_313"
python3 --version
```

最终 `python3` 必须是 3.13 或更高。

## 10. Node.js

Vite 8 需要较新的 Node。先检查：

```bash
node --version
npm --version
```

建议使用当前 Node LTS。若 Kali apt 版本过低，可用 nvm 安装 LTS：

```bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh | bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"
nvm install --lts
nvm alias default 'lts/*'
node --version
npm --version
```

确保 `node` 和 `npm` 在新终端中仍可用，因为 MCP stdio 子进程也需要 Node。

## 11. Ollama 与 bge-m3

安装 Ollama：

```bash
curl -fsSL https://ollama.com/install.sh | sh
sudo systemctl enable --now ollama
curl -fsS http://127.0.0.1:11434/api/version | jq
```

拉取 Embedding 模型：

```bash
ollama pull bge-m3
ollama list
```

`bge-m3` 在当前系统中配置为 1024 维。后续不要在已有索引上直接改维度；修改模型或维度后要执行 migration 并完整 reindex。

## 12. OpenSearch 主机参数

OpenSearch 要求：

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-netsec-opensearch.conf
sudo sysctl --system
sysctl vm.max_map_count
```

输出应至少为 `262144`。

## 13. Kali 原生安全工具

### 13.1 apt 工具

先安装常用 Kali 包：

```bash
sudo apt install -y \
  nmap masscan arp-scan fping \
  whatweb wafw00f nikto ffuf gobuster feroxbuster sqlmap \
  amass enum4linux-ng smbclient \
  metasploit-framework exploitdb
```

某个可选包在当前 Kali 源中不存在时，可先移除该包继续安装，再按工具预检的 install hint 单独处理。

### 13.2 ProjectDiscovery 工具

```bash
mkdir -p "$HOME/.local/bin"
grep -q 'HOME/.local/bin' "$HOME/.bashrc" || echo 'export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"' >> "$HOME/.bashrc"
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

install -m 755 "$(go env GOPATH)/bin/subfinder" "$HOME/.local/bin/subfinder"
install -m 755 "$(go env GOPATH)/bin/httpx" "$HOME/.local/bin/pd-httpx"
install -m 755 "$(go env GOPATH)/bin/tlsx" "$HOME/.local/bin/tlsx"
install -m 755 "$(go env GOPATH)/bin/cdncheck" "$HOME/.local/bin/cdncheck"
install -m 755 "$(go env GOPATH)/bin/naabu" "$HOME/.local/bin/naabu"
install -m 755 "$(go env GOPATH)/bin/katana" "$HOME/.local/bin/katana"
install -m 755 "$(go env GOPATH)/bin/nuclei" "$HOME/.local/bin/nuclei"
```

系统 adapter 和预检脚本都使用 `pd-httpx`，避免与 Python HTTPX 同名 CLI 混淆。不要覆盖、替换或为 Python 的 `httpx` 命令创建同名链接；两者可以同时存在。

`pd-httpx` 启用技术指纹（`-td`）时，部分版本首次运行会尝试从 huggingface.co 下载 `.dit` 模型（存于 `~/.dit/model.json`）；在无法访问 HuggingFace 的网络（或代理仅终端生效）上，首次探测会卡到超时，模型下载成功后则正常。系统适配器默认显式传 `-td=false` 并透传模型设定的 `-timeout`，基础探测不依赖该模型；需要技术指纹时，先在可联网环境运行一次 `pd-httpx -td -u https://example.com` 完成模型下载（你 Kali 上 v1.10.0 已确认该方式可行），或为 pd-httpx 配置可用代理。注意 `-dashboard` 是 ProjectDiscovery Cloud 功能，需要 PDCP API key，Agent 从不使用，请忽略其 API key 提示。`whatweb`、`curl_http_probe` 不依赖该模型，可作为无外网环境下的指纹替代。

更新 nuclei 模板并记录版本：

```bash
nuclei -update-templates
nuclei -version
```

首轮真实测试前应固定并记录具体工具版本。上面的 `@latest` 适合首次实验环境准备；形成稳定基线后，应把验证通过的版本固定到内部安装清单。

### 13.3 rustscan

```bash
sudo apt install -y rustscan || cargo install rustscan
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
rustscan --version
```

如果通过 Cargo 安装，确保 `~/.cargo/bin` 在控制面启动用户的 PATH 中。

### 13.4 fscan

从审核过的官方源码构建：

```bash
mkdir -p "$HOME/tools"
cd "$HOME/tools"
git clone https://github.com/shadow1ng/fscan.git
cd fscan
go build -trimpath -ldflags='-s -w' -o fscan .
sudo install -m 755 fscan /usr/local/bin/fscan
fscan -h
cd ~/netsec
```

`fscan` 的高级参数没有在 adapter 层被删除。Scope、风险模式、Policy 和 Human Gate 决定是否执行，输出首先只作为候选发现，仍需后续验证。

### 13.5 通道验证与浏览器工具

除 ProjectDiscovery 工具外，通道验证还依赖以下工具（Kali 默认自带 `hydra`、`curl`）：

```bash
# playwright 已写入 requirements.txt，控制面 bootstrap 会执行浏览器二进制安装；
# 若 bootstrap 时浏览器安装失败，可手动补齐：
python -m playwright install chromium

# 验证
command -v hydra curl python3
python3 services/web-intel-agent/netsec_web_intel_agent/browser_verify.py --url https://example.com
```

代理转发验证（SOCKS/HTTP，配合 pivot 场景）使用 curl 自带 `-x`，无需安装。`webshell_probe`、`proxy_request`、`browser_verify`、`hydra_wordlist_brute` 均为人工门禁工具，出现在 Host 阶段工具目录；未安装 Playwright 时 `browser_verify` 会返回明确安装提示，不影响其他工具。Burp 系列工具面向 Professional REST API：社区版无 API，系统在 `integrations.burp.enabled=false` 下自动降级；激活 Pro 后按使用手册 6.1 配置即可。

### 13.6 工具预检

```bash
cd ~/netsec
bash deploy/scripts/kali/check-tooling.sh
bash deploy/scripts/kali/check-tooling.sh --json | tee /tmp/netsec-tooling.json
```

严格检查：

```bash
bash deploy/scripts/kali/check-tooling.sh --strict
```

首轮可以接受少量 optional 缺失，但 required 工具、`pd-httpx` identity、Docker 和产品实际要调用的 adapter 必须正常。

## 14. 路径 A：全新 Kali 一次性 bootstrap

前置条件全部满足后：

先执行严格预检。该步骤会验证 Docker daemon、Docker Hub HTTP 路径、实际 `docker pull`、OpenSearch 主机参数、Ollama 和以下端口：

| 端口 | 服务 |
| --- | --- |
| 5432 | PostgreSQL |
| 9200 | OpenSearch |
| 7474 | Neo4j HTTP |
| 7687 | Neo4j Bolt |
| 8081 | TEI Reranker |
| 11434 | Ollama |

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh preflight "$PWD"
```

预检只报告未知占用，不会自动停止服务或容器。若 `5432` 被 Kali 自带 PostgreSQL 占用，先确认它是否还有其他用途：

```bash
sudo systemctl status postgresql
sudo ss -ltnp | grep ':5432'
```

确认无其他用途后，可由操作者明确停用：

```bash
sudo systemctl disable --now postgresql
```

再次运行 `preflight`，通过后再执行完整 bootstrap：

```bash
cd ~/netsec
find deploy/scripts -type f -name '*.sh' -exec chmod +x {} +
bash deploy/scripts/kali/bootstrap-kali-product.sh "$PWD"
```

该脚本按顺序完成：

1. 创建 `.venv`。
2. 安装 `requirements.txt` 和本地 Python 包。
3. 安装 Web npm 依赖、执行 typecheck 和 production build。
4. 运行聚焦后端测试和 Kali 工具快速预检。
5. 生成 Knowledge 服务本地密码。
6. 启动 PostgreSQL/pgvector、OpenSearch、Neo4j 和 TEI reranker。
7. TEI 首次启动下载 `BAAI/bge-reranker-v2-m3`，Ollama 拉取 `bge-m3`。
8. 把数据库、Embedding、Reranker、OpenSearch、Neo4j 写入 Web 管理配置。
9. 应用 pgvector/HNSW migration。
10. 本地安装固定版本 MCP 包并生成连接器配置。

bootstrap 生成的重要本地文件：

```text
runtime/config/system.json
runtime/config/mcp-connectors.yaml
runtime/secrets/system.env
runtime/secrets/knowledge-stack.env
runtime/secrets/mcp-connectors.env
```

检查权限：

```bash
find runtime/secrets -maxdepth 1 -type f -printf '%m %p\n'
```

密钥文件应仅当前用户可读写，通常为 `600`。

### 14.1 TEI Reranker 部署与恢复

`bge-m3` 和 `bge-reranker-v2-m3` 是两个独立组件：

- Ollama `bge-m3` 生成 1024 维 embedding，结果写入 pgvector。
- TEI `BAAI/bge-reranker-v2-m3` 对混合检索候选做 Cross-Encoder 重排序。
- TEI 不参与文档切分或向量生成，TEI 故障不需要重新导入文档。

TEI 镜像来自 GHCR，模型来自 Hugging Face。Kali 宿主机能访问 Hugging Face，并不代表 Docker bridge 中的容器也能访问。需要代理时，在 `runtime/secrets/knowledge-stack.env` 设置容器可访问的代理地址：

```dotenv
NETSEC_TEI_HTTP_PROXY=http://host.docker.internal:<PORT>
NETSEC_TEI_HTTPS_PROXY=http://host.docker.internal:<PORT>
NETSEC_TEI_NO_PROXY=127.0.0.1,localhost,postgres,opensearch,neo4j
NETSEC_TEI_HF_ENDPOINT=https://huggingface.co
NETSEC_TEI_HF_TOKEN=
NETSEC_TEI_HF_HUB_OFFLINE=0
```

Compose 已把 `host.docker.internal` 映射到宿主网关。代理位于虚拟机外部宿主机时，应改成 Kali 可达的宿主机地址；不能填写容器自身或 Kali 自身的 `127.0.0.1`。修改后只重建 reranker 容器：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  up -d --force-recreate reranker
```

首次预热时若 Kali 只有约 8 GB 内存，同时运行 PostgreSQL、OpenSearch、Neo4j，TEI 可能被 OOM Killer 终止：

```
Out of memory: Killed process ... text-embeddings
anon-rss: 4175392kB
```

建议：

- Kali 内存最低 12 GB。
- 推荐 16 GB。
- 保留至少 8 GB swap。

不要把 `--max-batch-tokens` 降到模型最大输入长度以下。以下配置会因为模型最大输入长度为 8192 且未启用 `--auto-truncate` 而启动失败：

```
--max-batch-tokens 4096
```

Compose 使用适合首轮 CPU 验证的受控并发参数。TEI 原始高并发默认值会使预热变慢并增加内存和 swap 压力：

```
max_concurrent_requests=512
max_batch_tokens=16384
max_client_batch_size=32
```

这会导致 CPU 环境预热很慢、内存和 swap 压力过高。

最终稳定参数为：

```
command:
  - --model-id
  - ${NETSEC_RERANKER_MODEL:-BAAI/bge-reranker-v2-m3}
  - --port
  - "80"
  - --tokenization-workers
  - "2"
  - --max-concurrent-requests
  - "16"
  - --max-batch-tokens
  - "8192"
  - --max-batch-requests
  - "4"
  - --max-client-batch-size
  - "8"
```

以下日志本身不代表最终启动失败：

```
Model ONNX files not found
Could not start ORT backend
```

`bge-reranker-v2-m3` 仓库没有 TEI 所寻找的 ONNX 文件。TEI 会自动回退：

```
model.safetensors
Starting Bert model on Cpu
Warming up model
```

最终出现以下日志才表示成功：

```
Starting HTTP server: 0.0.0.0:80
Ready
```

`/health` 正常响应正文为空，不能通过“有没有输出”判断。应检查 HTTP 状态码：

```
curl -sS -o /dev/null \
  -w 'TEI health: HTTP %{http_code}\n' \
  http://127.0.0.1:8081/health
```

预期为 `HTTP 200`。

**模型存储位置**

模型不是存放在项目目录，而是存放在 Docker Named Volume：

```
netsec-knowledge_netsec-tei-cache
```

容器内挂载位置：

```
/data
```

Hugging Face 缓存目录：

```
/data/models--BAAI--bge-reranker-v2-m3/
```

当前模型快照类似：

```
/data/models--BAAI--bge-reranker-v2-m3/snapshots/953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e/
```

Docker 宿主机物理位置通常是：

```
/var/lib/docker/volumes/netsec-knowledge_netsec-tei-cache/_data
```

不建议直接操作 `/var/lib/docker`，应通过临时容器导出和恢复。

注意：快照目录中的文件可能是指向 `blobs/` 的符号链接。不能只复制 `snapshots/<revision>`，否则迁移后可能出现断链。应导出整个 Volume。

**导出模型缓存**

在已成功运行 TEI 的机器上：

```
cd ~/netsec
mkdir -p ~/netsec-transfer

docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  stop reranker

docker run --rm \
  --entrypoint sh \
  -v netsec-knowledge_netsec-tei-cache:/source:ro \
  -v "$HOME/netsec-transfer:/backup" \
  pgvector/pgvector:pg17 \
  -c 'tar -C /source -czf /backup/bge-reranker-v2-m3-tei-cache.tar.gz .'

sha256sum ~/netsec-transfer/bge-reranker-v2-m3-tei-cache.tar.gz
ls -lh ~/netsec-transfer/bge-reranker-v2-m3-tei-cache.tar.gz
```

导出后可重新启动源机器服务：

```
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  up -d reranker
```

如果目标服务器也无法访问 GHCR，还应导出 TEI 镜像：

```
docker save \
  ghcr.io/huggingface/text-embeddings-inference:cpu-1.8 |
  gzip -1 > ~/netsec-transfer/tei-cpu-1.8-image.tar.gz

sha256sum ~/netsec-transfer/tei-cpu-1.8-image.tar.gz
```

**传输到服务器**

```
scp ~/netsec-transfer/*.tar.gz user@server:/path/to/netsec-transfer/
```

传输后在服务器验证 SHA256 与源机器一致。

**服务器恢复**

如果同时传输了镜像：

```
gzip -dc /path/to/netsec-transfer/tei-cpu-1.8-image.tar.gz |
  docker load
```

创建并恢复模型卷：

```
docker volume create netsec-knowledge_netsec-tei-cache

docker run --rm \
  --entrypoint sh \
  -v netsec-knowledge_netsec-tei-cache:/target \
  -v /path/to/netsec-transfer:/backup:ro \
  pgvector/pgvector:pg17 \
  -c 'tar -C /target -xzf /backup/bge-reranker-v2-m3-tei-cache.tar.gz'
```

验证模型：

```
docker run --rm \
  --entrypoint sh \
  -v netsec-knowledge_netsec-tei-cache:/data \
  pgvector/pgvector:pg17 \
  -c '
    find /data/models--BAAI--bge-reranker-v2-m3/snapshots \
      -mindepth 1 -maxdepth 1 -type d
    test -e /data/models--BAAI--bge-reranker-v2-m3/snapshots/*/model.safetensors
  '
```

随后使用已经调整好的 Compose 参数启动：

```
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  up -d reranker
```

**完全离线启动建议**

如果服务器完全不能访问 Hugging Face，最好让 TEI 直接使用本地快照路径，避免每次启动探测远程 ONNX 文件：

```
NETSEC_RERANKER_MODEL=/data/models--BAAI--bge-reranker-v2-m3/snapshots/953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e
```

将这行写入服务器的：

```
runtime/secrets/knowledge-stack.env
```

然后强制重建：

```
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  up -d --force-recreate reranker
```

这样 TEI 直接读取迁移过来的本地 `safetensors` 权重，不依赖 Hugging Face。

最终验证：

```
curl -sS -o /dev/null \
  -w 'TEI health: HTTP %{http_code}\n' \
  http://127.0.0.1:8081/health

curl -fsS -X POST http://127.0.0.1:8081/rerank \
  -H 'Content-Type: application/json' \
  -d '{
    "query":"security knowledge",
    "texts":["security testing guidance","cooking recipe"],
    "truncate":true
  }' | jq
```

迁移过程中不要执行 `docker compose down -v`。该命令会删除 TEI 缓存以及 Knowledge Stack 的其他命名卷。

## 路径 B：已有 Kali 环境的增量升级

这一节用于开发过程中反复替换代码、部署脚本或前端构建后确认系统仍可用。它不重新初始化已部署环境。

### 升级前记录与备份

先停止前台控制面，用下面的命令记录当前基线：

```bash
cd ~/netsec
git status --short
git log -1 --oneline

docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps

curl -fsS http://127.0.0.1:8000/knowledge/index-runs 2>/dev/null | jq '.index_runs[0] // {}'
```

备份 Web 管理配置和密钥：

```bash
cd ~/netsec
cp -a runtime "../netsec-runtime-backup-$(date +%Y%m%d-%H%M%S)"
```

数据库已包含真实任务或 Knowledge 后，还应按第 33 节执行数据库与对象存储备份。`runtime` 备份不能替代 PostgreSQL 备份。

### 替换范围

更新仓库代码、默认配置、Compose、部署脚本、Knowledge 导入源和 Skills。保留下列 Kali 运行状态：

```text
runtime/config/
runtime/secrets/
runtime/state/
knowledge/objects/
Docker named volumes
已发布 Experience Skills
Evidence、报告和任务 artifacts
```

不要用 Windows 的 `runtime`、`.venv`、`node_modules` 或密钥覆盖 Kali。若采用 Git 更新，先确认本地运行配置均已被 `.gitignore` 排除；若采用 SFTP，只覆盖本轮提交涉及的受版本控制文件。

本轮会话可观测性、状态同步和有界 Context Assembly 修复至少替换以下受版本控制内容：

```text
agent/llm/base.py
agent/llm/openai_compatible.py
agent/llm/litellm_provider.py
agent/llm/recorded.py
agent/llm/fallback.py
agent/core/tool_registry.py
agent/core/tool_result_envelope.py
agent/core/config.py
agent/core/models.py
agent/core/executor.py
agent/core/tool_arguments.py
agent/integrations/burp.py
agent/integrations/mcp.py
packages/contracts/netsec_v2_contracts/models.py
configs/tool-registry.yaml
configs/runtime.defaults.yaml
services/api/netsec_control_plane/agent_worker_daemon.py
services/api/netsec_control_plane/agent_worker_runner.py
services/api/netsec_control_plane/app.py
services/agent-framework/netsec_agent_framework/agent_execution.py
services/agent-framework/netsec_agent_framework/host_stage_graph.py
services/api/netsec_control_plane/agent_actions.py
services/api/netsec_control_plane/agent_runtime.py
services/api/netsec_control_plane/cli.py
services/api/netsec_control_plane/context_planner.py
services/api/netsec_control_plane/missions.py
services/api/netsec_control_plane/operator_intake.py
services/api/netsec_control_plane/resource_reader.py
services/api/netsec_control_plane/server.py
services/api/netsec_control_plane/tool_capabilities.py
services/knowledge-service/netsec_knowledge_service/catalog.py
services/knowledge-service/netsec_knowledge_service/sql_store.py
apps/web/src/features/cockpit/AgentExecutionActivity.tsx
apps/web/src/features/cockpit/HumanGatePanel.tsx
apps/web/src/product/engagement-event-refresh.ts
apps/web/src/api.ts
apps/web/src/components/agent-execution-details.tsx
apps/web/src/components/agent-conversation-turns.tsx
apps/web/src/features/cockpit/AgentConversation.tsx
apps/web/src/features/cockpit/AgentExecutionActivity.tsx
apps/web/src/styles/cockpit.css
apps/web/src/types/tools.ts
apps/web/src/types/host-reports.ts
apps/web/src/locales/generated.ts
docs/NetSec Agent V2系统设计白皮书.md
docs/NetSec Agent V2用户使用手册.md
apps/web/src/app/requestBuilders.ts
apps/web/src/app/useEngagementWorkflowActions.ts
apps/web/src/features/settings/ArchivedConversationsCard.tsx
apps/web/src/features/settings/SettingsPage.tsx
apps/web/src/features/cockpit/ConversationSidebar.tsx
apps/web/src/features/cockpit/AgentConversation.tsx
apps/web/src/components/agent-conversation-console.tsx
apps/web/src/product/app-shell.tsx
apps/web/src/app/App.tsx
apps/web/src/components/agent-conversation-labels.ts
apps/web/src/components/agent-conversation-turns.tsx
apps/web/src/i18n.tsx
apps/web/src/locales/generated.ts
```

如果使用 Git，直接切换到已验收的 `dev/v2-development` 后按下面的增量命令执行；如果使用 SFTP，只覆盖这些源码/测试/文档文件，不覆盖 Kali 的 `runtime/`、`.venv/`、`node_modules/` 或密钥。控制面必须重启，Knowledge Stack 和已完成索引不需要重建。

本轮额外修复了三个会直接卡住真实任务的问题：

- 模型可见的工具目录不再包含无执行器的 `v2_*` 能力（如 `v2_amass_passive`）；Agent 只会看到 Tool Runtime 注册表中可执行的真实工具 id（`httpx_probe`、`curl_http_probe`、`whatweb_fingerprint`、`subfinder_passive`、`amass_passive` 等）。如果模型仍按旧记忆调用 `v2_*`/`legacy_*` 名称，Tool Runtime 现在会自动映射到当前注册工具（`v2_amass_passive → amass_passive`），`tool_detail` 与 `tool_call` 均支持，不再出现 “Unknown registered tool_id” 卡死。
- 工具失败后的反思指令现在附带具体恢复提示：被 scope 策略拦截的 OSINT/HTTP 请求会直接提示改用本地授权工具（`subfinder_passive`/`amass_passive` 做被动发现、`httpx_probe` 做 HTTP 指纹），并明确第三方 OSINT 网页接口（crt.sh、dnsdumpster、hackertarget、securitytrails 等）会被拦截；依赖缺失、超时、参数错误也会给出对应纠正路径，减少模型反复试错。
- 执行过程可观测性补齐：每个工具结果 envelope 现在带 `result_preview`（真实 stdout/JSON 的脱敏截断预览，上限 1400 字符），`key_facts`/`parsed_findings_preview`（结构化发现）会随事件与工具循环历史下发；对话里每个“工具执行与观察”会展示模型意图（reason）、结果预览、解析发现、实际命令、退出码与产出文件，不再只有“完成/exit 0”的空壳。紧凑提示投影同样携带 600 字符的结果预览，减少模型为确认结果而反复重读同一 artifact 的无效轮次。
- 会话体验接近成熟 Agent 对话：Worker 提示模型在每轮工具调用前先输出 1-2 句可见分析（显示在对话流中），历史记录携带 `llm_message`（模型原文 + 工具调用）；对话时间线把“模型分析文字 + 工具执行详情 + 结果预览”作为同一卡片呈现（角色为 agent），模型调用进行中还会出现“模型实时分析”气泡，逐字流式刷新。
- 主 Agent（supervisor）从“只能协调”改为通用执行者：工具目录不再对其返回空集，而是暴露完整的安全工具目录（nmap/subfinder/amass/httpx/curl/whatweb/知识库/Skills 等，执行时仍受 scope/mode/gate 约束），一个 case 可以在同一循环里完成发现→枚举→探测→分析→结论，不再因为主 Agent 无工具而弹回“需要注册适配器”。执行策略明确要求：schema 只读一次、确认注册后直接执行、同一 artifact 最多重读 3 次且整个任务 artifact 读取总预算 15 次（超限由运行时拒绝并提示继续），最终响应的 asset_discoveries/candidate_findings/web_assessment/service 观察统一落库供资产管线使用。
- Stage 1 角色边界修正：`web_asset_intelligence` 不再暴露 nmap/rustscan/masscan/fscan 等端口/服务枚举工具，攻击面识别阶段严格限定为资产发现（子域/归属）与 Web/API 攻击面探测（curl/httpx/whatweb/ffuf/gobuster）；端口与服务枚举归 Stage 2 Host 阶段。UI 文案已将 “Stage 1” 统一改名为“资产攻击面识别（Attack Surface Recon）”。
- 启动提速：系统启动时不再等待 LiteLLM 拉取远程模型成本表（内置 `LITELLM_LOCAL_MODEL_COST_MAP=True`，只用随包本地备份，零网络请求），受限网络下不会再卡几十秒。
- 工具超时模型可调：每个工具保留默认 `timeout_seconds`，并新增 `max_timeout_seconds` 硬上限（如 nmap 3600s、subfinder/amass 1800s、httpx 600s、shell 类 3600s）。模型可在调用时自行设置 `timeout_seconds`（快探给短超时、全量扫描给长超时），运行时按“默认值 ≤ 请求值 ≤ 上限”夹取；预计数分钟以上的任务应使用 `kali_bash_exec background:true` + `kali_bash_status` 轮询，而不是无限阻塞。
- Stage 1 资产结果落库：所有攻击面识别 worker（passive_recon / dns_ownership / web_surface 等）最终响应中的 `asset_discoveries` 都会作为候选资产摄入资产管线，显示在“资产与 Web 攻击面”页与对话时间线（“候选资产已入资产管线 · N”），无需再从 JSON 里肉眼找结果。dns_ownership 新增 `ownership_conclusions` 输出契约。
- 对话结论卡片：worker 的最终响应不再以大段原始 JSON 呈现；会解析为“Agent 结论”卡片，展示分析结论、本轮结果（资产发现/归属结论/候选发现/证据裁判计数）、下一步与修复项；“已完成但含建议修复项”的回合显示“已提交，含建议修复项”，不再误标为“需要失败修复”。
- 对话紧凑化：工具执行项默认折叠，头部一行显示“工具名 · 状态 · 结果摘要”，点开才见请求参数/实际命令/结果预览/解析发现；结论卡中的候选发现（漏洞标题）、发现资产与 Web URL 以标签形式直接展示。
- Stage 1 攻击面通道：`web_surface`/`safe_validation` 输出契约新增通道枚举指导——为每个表单/查询参数/JSON·XML 输入/上传端点记录候选发现（channel_type、url、param、method），类别覆盖 sqli/xss/command_injection/ssrf/open_redirect 等；Stage 1 只做观测级假设（safe_mode 不执行 sqlmap/nuclei 验证），这些通道作为 Stage 2 的攻击面/通道交接。sqlmap_safe_probe 保持 manual_review（Stage 2 验证用）。
- Burp 集成（分析调试）：新增 `burp_status`/`burp_active_scan`/`burp_scan_status`/`burp_findings` 工具，通过 Burp Suite Professional REST API（默认 http://127.0.0.1:1337）让 Agent 检查工具链、对已授权 URL 发起主动扫描、轮询进度并拉取 issues。默认关闭；Kali 配置：Burp Professional → Settings → Suite → REST API 启用并复制 API key，写入 `runtime/secrets/model-provider.env`（或系统环境）的 `NETSEC_BURP_API_KEY`，并在 `configs/runtime.defaults.yaml` 的 `integrations.burp` 置 `enabled: true`。主动扫描受 manual_review 门禁与 scope 校验约束，状态/结果读取在 safe_mode 可用。
- 资产审批自动化：默认按已在 intake 确认的 scope 自动批准范围内候选资产（子域、URL、由其解析出的 IP、服务），范围外候选自动拒绝；只有显式关闭（intake/配额 `auto_approve_candidates=false`）时才保留逐个人工审批。资产评审不再阻塞 Stage 1，自动批准后直接进入 Web/API 攻击面探测。
- 资产测绘增强：被动发现新增 DNS 解析 pass（`dig`），为每个子域补齐 A/AAAA/CNAME 记录并落库 IP 资产与 `resolves_to`/`cname_to` 关系；修复 subfinder 结果把域名中的 `waf`（如 nwafu.edu.cn）误判为 WAF 标志的缺陷；修复 LLM 把多个域名塞进一条发现值时生成脏资产的问题（自动按 `;`/`,` 拆分）。
- 资产图拓扑化与风险预估：Web 资产图改为分层拓扑布局（根域 → 子域 → IP → 服务/外部引用），节点带风险标记点；新增“资产分析与风险预估”面板（风险分布、归属构成、高关注资产、存活 Web 目标），风险等级为本地启发式预估，仅用于排序关注度，不等同漏洞判定。
- 特权工具与 sudo 处理：Agent 在非交互环境中无法输入 sudo 密码，因此 Kali 上所有会触发 sudo 密码提示的工具都必须提前处理。通用原则是“能不用 sudo 就不用，必须提权就 NOPASSWD 或 setcap”。具体做法：`amass enum -passive` 不需要 root，若系统上的 amass 被 sudo 包装（报 `sudo: a terminal is required` / `a password is required`），把它重装到用户 PATH（如 `go install github.com/owasp-amass/amass/v4/...@latest` 到 `~/go/bin`）或删除 sudo 包装，必要时用 `sudo visudo` 加 `kali ALL=(ALL) NOPASSWD: /usr/bin/amass`；`nmap` 的 SYN 扫描需要 root，用一次性 `sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip $(command -v nmap)` 授权后普通用户即可运行，避免每次交互式提权；sqlmap、metasploit 等按需验证工具如确需提权同样用 NOPASSWD 或用户级安装处理。`deploy/scripts/kali/check-tooling.sh` 现在会探测 amass 的 sudo 包装与 nmap 的 capability，并输出精确修复命令（`sudo_password_required` 计数），运行 `bash deploy/scripts/kali/check-tooling.sh --strict` 可在测试前一次发现这类阻塞。
- 性能修复：事件读取改为 SQL 游标分页（`/events`、SSE stream、工具循环历史、快照均只加载最近窗口，不再每次全量拉取并 pydantic 校验全部历史）；工具循环写入路径的证据验收只读最近 500 条事件；SQLite 启用 WAL + busy_timeout + 跨线程连接，Worker 轮询与页面读写不再互相阻塞。压测 1500 条事件写入单次 ≤ 300ms、`/events?limit=1000` 读取 43ms。
- 达到 `max_turns_per_task` 时，Worker 会自动进入下一段持续执行（status=ready）而不是要求人工重试；默认单段 16 轮、任务级总预算 120 轮（可用 `--agent-worker-max-total-turns` 调整）。只有真正耗尽总轮次预算、token 预算或遇到需要人工的 Gate 才会暂停，摘要里会说明已完成多少次工具调用、保留了多少观测。
- 预算现在按模型驱动：控制面会依据所选模型上下文窗口推导各角色生效的 `max_context_tokens`（窗口 90%）、`max_output_tokens`（窗口 25%，上限 16k）、`per_run_token_budget`（至少窗口 ×10）与 `max_tool_calls`（随窗口缩放，下限 64）。角色配置中的显式数值仍作为下限/上限参与合并：上下文和输出永远不会超过模型窗口；任务轮次不再成为常见瓶颈，真正停止条件是 token 预算、窗口容量或需要人工的 Gate。
- 模型调用现在实时流式输出：Agent 的推理文本会逐段写入控制面内存流，工具调用只显示“正在构造工具调用: <tool>”的简洁行（不再刷原始 JSON 参数），Cockpit 的“模型实时输出”面板每 350ms 刷新显示（不落库，完成事件仍以 model_call/tool-loop 事件为准）。
- 模型调用中途可被安全中断：daemon 停机或会话暂停时会立即中止当前流式调用并释放租约，任务以 `deferred`（`worker_stopped`/`operator_pause`）保留待恢复，不会继续消耗 token 或把任务打成 failed。
- `resource_read` 现在同时支持 `netsec://artifacts/<relative-path>` 与控制面/本地工件路径；intake 规划模型调用增加 20 秒超时，模型路由慢时会快速回退到确定性解析，而不是长时间转圈。
- 模型可见工具目录中的必需工具不再被 `max_tools` 截断挤出；intake 的 LLM 输出按“提示覆盖层”容错合并，单个多余字段或畸形 target 数组不会丢弃整轮模型判断。

这组修复不会改变 chunk、embedding、OpenSearch alias 或 Neo4j generation。此前因 `context_assembly` 超时而失败的任务不需要删除 Engagement，也不需要重新上传文档或执行 `/knowledge:reindex`；升级并重启控制面后，在原任务上使用“重试并继续”即可。新版事件顺序应当是：

```text
agent_runtime.task_leased
→ agent_runtime.context_assembly_started
→ agent_runtime.context_assembly_completed
→ agent_runtime.model_call_queued / agent_runtime.model_call_started
→ agent_runtime.tool_call_* 或阶段结果
```

### 按变更范围执行维护

| 本轮变化 | 必要操作 | 通常不需要 |
| --- | --- | --- |
| 仅 Python 业务代码 | 保留 `.venv`，执行 `pip install -e .`，重启控制面 | 重建 Knowledge Stack、reindex |
| `requirements.txt` 或 Python 包元数据 | 在现有 `.venv` 更新依赖并执行 `pip install -e .` | 删除并重建数据库 |
| React/TypeScript/CSS | `npm ci`（仅 lockfile 变化时）、typecheck、production build | Knowledge migration |
| Compose 或镜像参数 | `docker compose config` 后 `up -d` | `down -v` |
| SQL schema、pgvector 维度或 ANN 参数 | 执行 Knowledge migration，再重启控制面 | 重新上传原始文档 |
| Embedding 模型或 chunk 策略 | migration 后执行新的 reindex generation | 删除 document/version |
| OpenSearch/Neo4j 投影代码 | 修复连接后执行 reindex | 清空 PostgreSQL 权威数据 |
| MCP 包版本或默认连接器 | `prepare`、`configure`、重启控制面、`probe` | 重新安装 Knowledge Stack |
| 普通 Skill 文件 | 刷新 Skills 目录并验证索引/懒加载 | 重启数据库 |
| Knowledge 导入源新版本 | 通过正式 ingestion 更新，再 reindex | 清理其他来源 |

常见的 Python 代码更新只需要：

```bash
cd ~/netsec
source .venv/bin/activate
python -m pip install -e .
```

前端源码变化时执行：

```bash
npm --prefix apps/web ci
npm --prefix apps/web run typecheck
npm --prefix apps/web run build
```

如果 `package-lock.json` 没有变化，可以跳过 `npm ci`，直接 typecheck 和 build。

Compose 变化时先解析配置，再幂等更新容器：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml config --quiet

docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml up -d
```

只有 schema 或向量索引配置变化时才执行：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate "$PWD"
```

只有 MCP 依赖或连接器基线变化时才执行：

```bash
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh prepare "$PWD"
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh configure "$PWD"
```

`configure` 会刷新默认 Connector 的可执行路径和服务器配置，但保留独立 secrets 文件。重启控制面后再执行 `probe`。

不要把 `bootstrap-kali-product.sh` 当作每次更新命令。它会重新跑依赖安装、Web build、聚焦测试和标准后端配置，只适合全新环境，或操作者已经备份并明确接受当前默认配置覆盖的情况。

### 重启与分层回归

按第 16 节启动控制面后，先做基础健康检查：

```bash
curl -fsS http://127.0.0.1:8000/health | jq
curl -fsS http://127.0.0.1:8000/system/status | jq
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status "$PWD"
```

然后按影响范围验证：

1. 基础层：控制面、Web、模型 live probe、工具 inventory。
2. 组件层：只验证本轮涉及的 Knowledge、MCP、Skills、任务、Host 或报告流程。
3. 闭环层：进入准备迁移/发布的节点时，按第 26～29 节跑完整用户路径和跨重启恢复。
4. 验收层：更新第 34 节矩阵，记录提交、配置差异、失败项和恢复结果。

组件测试按改动范围选择，不要求每次小改都在 Kali 跑全量测试：

| 改动范围 | 最小自动验证 | 必要人工验证 |
| --- | --- | --- |
| Knowledge/RAG/图谱 | `test_knowledge_service_registry.py`、`test_deploy_assets.py` | 连接测试、reindex 状态、混合检索、citation、Neo4j 计数 |
| MCP | `test_mcp_and_skills.py`、`test_mcp_probe.py` | server probe、工具目录可见、低风险真实调用 |
| Skills | `test_skill_service_registry.py`、`test_mcp_and_skills.py` | 普通/索引插件发现、懒加载、强制任务加载 |
| Agent Runtime | `test_agent_framework.py`、`test_agent_worker_daemon.py` | 会话规划、Gate、工具调用、报告闭环 |
| Host/Handoff | `test_host_run_scheduler.py`、`test_stage_handoff_builder.py` | Stage 1 到 Host、L1～L5、Evidence Judge |
| 控制面/API | 受影响的 `test_control_plane_*.py` | 刷新恢复、按钮反馈、状态一致性 |
| Web | typecheck、production build、相关 Playwright 流程 | 桌面/移动视口、交互反馈、溢出和滚动 |
| 部署脚本/Compose | `test_deploy_assets.py`、Compose `config --quiet` | 幂等升级、端口、日志和重启恢复 |

示例：只改 Knowledge/RAG 时执行：

```bash
cd ~/netsec
source .venv/bin/activate
python -m pytest \
  tests/unit/test_knowledge_service_registry.py \
  tests/unit/test_deploy_assets.py \
  -q --tb=short
```

准备进入新的迁移或发布节点时，再执行 bootstrap 脚本列出的聚焦测试集合和第 26～29 节端到端人工验收。耗时全量回归不应替代真实组件连接和用户路径验证。

每次升级至少记录：

```text
升级前提交 / 升级后提交
替换的文件或目录
runtime/config 差异（不记录密钥值）
执行过的 migration/reindex/MCP 操作
自动测试命令与结果
人工验证路径与结果
最新 Knowledge index_id 及 vector/search/graph 状态
未解决问题和恢复方式
```

已有 Knowledge 内容正确、仅 pgvector/OpenSearch/Neo4j 投影降级时，按第 22.1 节原地恢复。不要重新上传 28 个 CyberStrike 文档。旧 failed index run 作为审计记录保留，新 generation 达到 `vector/search/graph = synced` 后才视为恢复完成。

## 15. Knowledge 服务健康检查

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status "$PWD"
```

也可以直接检查：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps

curl -fsS 'http://127.0.0.1:9200/_cluster/health?pretty'
curl -fsS http://127.0.0.1:11434/api/version | jq
curl -fsS http://127.0.0.1:8081/health
ollama list
```

验证 reranker 的真实请求契约：

```bash
curl -fsS -X POST http://127.0.0.1:8081/rerank \
  -H 'Content-Type: application/json' \
  -d '{"query":"security knowledge","texts":["security guidance","cooking recipe"],"truncate":true}' | jq
```

返回结果应包含按相关性排序的索引/分数。TEI 第一次启动需要下载模型，在纯 CPU 或网络较慢的机器上可能需要数分钟；查看进度使用：

```bash
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml logs -f reranker
```

检查 PostgreSQL/pgvector：

```bash
set -a
source runtime/secrets/knowledge-stack.env
set +a
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  exec -T postgres psql -U netsec -d netsec -c '\dx vector'
```

检查 Neo4j：

```bash
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml \
  exec -T neo4j cypher-shell -u neo4j -p "$NETSEC_NEO4J_PASSWORD" 'RETURN 1;'
```

这些 `source` 只用于当前维护终端读取本地服务密码，产品控制面本身仍从 `runtime/secrets/system.env` 加载，不要求日常 export。

### 15.1 资产图 Neo4j 同步（跨域图谱）

控制面会把每个任务的资产/服务/发现/攻击路径同步到 Neo4j（节点 `NetsecAsset`、`NetsecService`、`NetsecFinding`、`NetsecAttackPath`，边 `ASSET_RELATION`、`ASSET_HOSTS_SERVICE`、`ASSET_HAS_FINDING`、`ASSET_IN_PATH`，并按技术栈/风险词与知识实体建立 `RELATES_TO` 边）。要求 `configs/runtime.defaults.yaml` 中 `knowledge.graph.provider: neo4j` 且 `runtime/secrets` 提供 `NETSEC_NEO4J_PASSWORD`。验证：

```bash
curl -fsS -X POST http://127.0.0.1:8000/engagements/<engagement_id>/asset-graph:sync-neo4j \
  -H 'Content-Type: application/json' -d '{"asset_ids":["<asset_id>"],"actor_id":"operator"}'
```

成功返回 `synced: true` 与计数；未启用 Neo4j 时返回 `synced: false` 与原因。跨域图谱扩展（资产 → 知识实体路径）：

```bash
curl -fsS -X POST http://127.0.0.1:8000/engagements/<engagement_id>/attack-graph:expand \
  -H 'Content-Type: application/json' -d '{"asset_ids":["<asset_id>"],"max_hops":2,"actor_id":"operator"}'
```

### 15.2 跨目标攻击链验证

跨目标攻击链（同一攻击路径的多个目标）默认自动编排：前一步成功后自动启动下一步；也可手动控制：

```bash
# 手动推进当前链
curl -fsS -X POST http://127.0.0.1:8000/engagements/<engagement_id>/attack-chains/<chain_id>:advance \
  -H 'Content-Type: application/json' -d '{"asset_ids":["<asset_id>"],"actor_id":"operator"}'

# 从前序步骤发布链产物（凭据引用/会话/代理端点/webshell URL，value_ref 只存引用）
curl -fsS -X POST http://127.0.0.1:8000/engagements/<engagement_id>/attack-chains/<chain_id>:publish-artifact \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","asset_id":"<source_asset_id>","artifact":{"kind":"credential","value_ref":"secret://chain/step-1","notes":"captured from step 1"}}'
```

链状态体现在 Host run 的 `chain_id / chain_step / chain_total` 与 `chain_artifacts` 字段中；`host_run.chain_artifact_published`、`host_run.chain_evidence_refreshed` 事件可在会话时间线查看。

## 16. 路径 C：运行、关机重启与日常维护

### 16.1 启动控制面和 Web

首轮在前台或 tmux 中启动，便于观察错误：

```bash
cd ~/netsec
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

默认行为：

- 从 `runtime/config/system.json` 读取 PostgreSQL/Knowledge 配置。
- 从 `runtime/config/model-provider.json` 读取模型路由。
- 从 `runtime/secrets` 读取密钥。
- 启动 embedded Agent Worker。
- 启动 Knowledge maintenance daemon。
- 提供 `/app/` Web UI、REST API、SSE 和 WebSocket。

不要额外传 `--database-url` 或一组 Knowledge 环境变量覆盖 bootstrap 配置，除非正在诊断。

另开一个 Kali 终端检查：

```bash
curl -fsS http://127.0.0.1:8000/health | jq
curl -fsS http://127.0.0.1:8000/system/status | jq
curl -fsS http://127.0.0.1:8000/tool-inventory | jq '.metrics, .warnings'
```

### 16.2 Kali 关机重启后的恢复

首次 bootstrap 完成后，日常开机不需要重新执行环境安装、Knowledge bootstrap、MCP bootstrap、migration、CyberStrike 导入或完整 reindex。各部分的重启行为如下：

| 组件 | 默认重启行为 | 日常操作 |
| --- | --- | --- |
| Docker daemon | 安装阶段已执行 `systemctl enable --now docker`，随 Kali 启动 | 通常无需操作 |
| PostgreSQL/pgvector | Compose 使用 `restart: unless-stopped` | Docker 启动后自动恢复已有数据卷 |
| OpenSearch | Compose 使用 `restart: unless-stopped` | 自动恢复已有索引和 alias |
| Neo4j | Compose 使用 `restart: unless-stopped` | 自动恢复已有图投影 |
| TEI Reranker | Compose 使用 `restart: unless-stopped` | 自动加载 `netsec-tei-cache` 中的模型，CPU 预热需要时间 |
| Ollama/bge-m3 | 安装阶段已启用 `ollama.service` | 自动启动并复用已下载模型 |
| 控制面/API/Web | 首轮指南使用前台进程，不是 systemd 服务 | 每次 Kali 重启后手动执行一次启动命令 |
| embedded Agent Worker | 属于控制面进程 | 随控制面启动，不单独启动 |
| Knowledge maintenance daemon | 属于控制面进程 | 随控制面启动，不单独启动 |
| MCP stdio 服务器 | 由 MCP runtime 按需拉起 | 不单独常驻，也不需要重新 bootstrap |
| Windows SSH tunnel | 连接会随关机断开 | Kali 启动后重新建立 tunnel |

正常开机后先检查自动服务：

```bash
cd ~/netsec

systemctl is-active docker ollama

docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps
```

如果四个 Compose 服务均为 `running`/`healthy`，只需启动控制面：

```bash
cd ~/netsec
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

该命令同时提供 API、`/app/` Web、SSE/WebSocket、embedded Agent Worker 和 Knowledge maintenance daemon，不需要再单独启动 Web dev server 或 Agent Worker。建议首轮实机验证继续在前台或 tmux 中运行，以便直接看到异常：

```bash
tmux new -s netsec
cd ~/netsec
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

tmux 中使用 `Ctrl+B`、再按 `D` 可退出但保持进程运行；重新进入使用：

```bash
tmux attach -t netsec
```

Kali 关机后 tmux 会话不会保留，因此下次开机仍需重新执行控制面启动命令。控制面启动后会从 PostgreSQL 和 runtime 配置恢复会话、任务、Gate、checkpoint、报告、Knowledge 与 Skill 状态；不会重新执行已经完成的 Agent 节点。

最后从 Windows 重新建立 SSH tunnel：

```powershell
ssh -L 8000:127.0.0.1:8000 kali@<KALI_IP>
```

访问 `http://127.0.0.1:8000/app/`。

### 16.3 自动服务没有恢复时

如果 Docker 已启动，但 Compose 服务没有运行，先检查它们是否曾被手工 `stop`：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps -a
```

`restart: unless-stopped` 不会自动恢复曾被操作员明确停止的容器。此时使用下面的幂等启动命令，不需要重跑 bootstrap：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml up -d
```

如果 Ollama 没有启动：

```bash
sudo systemctl start ollama
sudo systemctl status ollama --no-pager
```

如果 Docker 没有启动：

```bash
sudo systemctl start docker
sudo systemctl status docker --no-pager
```

服务恢复后只做健康检查，不要因此重新导入 Knowledge：

```bash
curl -fsS http://127.0.0.1:11434/api/version | jq
curl -fsS 'http://127.0.0.1:9200/_cluster/health?pretty'
curl -fsS -o /dev/null -w 'TEI HTTP %{http_code}\n' http://127.0.0.1:8081/health
curl -fsS http://127.0.0.1:8000/health | jq
```

TEI 开机后需要重新把模型加载到内存，短时间内处于 `starting` 不代表模型丢失。查看启动日志：

```bash
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml logs -f --tail=100 reranker
```

### 16.4 哪些操作不是日常启动步骤

下面的操作只在对应条件出现时执行：

| 操作 | 需要执行的条件 |
| --- | --- |
| `bootstrap-v2-control-plane.sh` | 首次部署，或 Python/Node 依赖、Web 构建产物需要完整重建 |
| `bootstrap-knowledge-stack.sh bootstrap` | 首次部署，或 Knowledge 服务配置需要重新生成和完整预检 |
| `bootstrap-knowledge-stack.sh migrate` | Schema、pgvector 维度或 ANN 配置发生变化 |
| `bootstrap-mcp-connectors.sh bootstrap` | 首次安装，或 MCP 包版本/默认服务器配置发生变化 |
| `import-cyberstrike-knowledge.sh` | 首次导入，或明确需要导入新的上游版本 |
| `/knowledge:reindex` | 文档、chunk 策略、embedding 模型、OpenSearch 或 Neo4j 投影发生变化/降级 |
| `ollama pull bge-m3` | 首次安装、模型不存在或明确升级模型 |
| `npm ci` / Web build | Web 依赖或前端源码发生变化 |

普通关机重启不会改变 schema、模型、文档版本或索引 generation，因此不需要执行这些操作。

### 16.5 日常停止、日志与状态维护

正常停止控制面时在其终端按 `Ctrl+C`。控制面会在下次启动时从持久状态恢复。关机前不要求停止 Compose 容器，可以直接正常关闭 Kali；不要删除命名数据卷。

常用日志命令：

```bash
# Knowledge Stack
docker compose \
  --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml logs --tail=200 postgres opensearch neo4j reranker

# Docker 与 Ollama
journalctl -u docker -n 100 --no-pager
journalctl -u ollama -n 100 --no-pager
```

常用只读状态检查：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status "$PWD"
bash deploy/scripts/kali/check-tooling.sh --json | jq
curl -fsS http://127.0.0.1:8000/system/status | jq
curl -fsS http://127.0.0.1:8000/knowledge/index-runs | jq '.index_runs[0]'
```

如果 MCP 连接在重启后异常，先执行只读 probe，不要先重装 npm 包：

```bash
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe "$PWD"
```

只有 probe 明确显示包缺失或配置迁移失败时，才重新运行 MCP bootstrap。

## 17. 从 Windows 浏览器访问 Web

推荐从 Windows 建立 SSH tunnel：

```powershell
ssh -L 8000:127.0.0.1:8000 kali@<KALI_IP>
```

保持该终端打开，在 Windows 浏览器访问：

```text
http://127.0.0.1:8000/app/
```

如果端口被占用，可使用：

```powershell
ssh -L 18000:127.0.0.1:8000 kali@<KALI_IP>
```

然后访问 `http://127.0.0.1:18000/app/`。

## 18. Web 首次配置顺序

### 18.1 语言和基本状态

1. 在左下角设置中选择中文或英文。
2. 中文模式检查页面是否完整中文，英文模式检查是否完整英文。
3. 打开“部署验证”或系统状态页面。
4. 确认 API、数据库、Agent Worker、LangGraph、Knowledge 和工具状态可加载。

### 18.2 风险模式

首轮使用 `manual_review`：

| 模式 | 行为 |
| --- | --- |
| `safe_mode` | 只执行安全模式允许的低风险操作 |
| `manual_review` | 高风险操作产生明确 Human Gate，批准后单次执行 |
| `open_mode` | Scope 内允许模型自行决定所有行为，仍保留审计和 Evidence Judge |

不要在首轮直接使用 `open_mode`。

### 18.3 模型和 API Key

打开“设置 -> 模型”：

1. 确认后端显示 LiteLLM 可用，而不是 legacy fallback。
2. 选择 provider。
3. 填写 provider 的真实模型 ID、Base URL 和 API Key。
4. 保存默认路由。
5. 执行配置检查，再执行 live probe。
6. 根据需要配置角色覆盖。

建议首次最少配置：

- Supervisor：任务理解和全局决策。
- Web Asset Intelligence：Stage 1。
- Host Pentest：Stage 2。
- Knowledge：Query Rewrite 和知识图谱候选提取。
- Skill Distiller：成功路径沉淀。
- Skill Reviewer：草稿复核辅助。
- Evidence Judge：证据判定。

可以先让所有角色继承同一默认模型，验证稳定后再拆分模型。模型列表只是产品候选提示，最终以 provider 实际支持的模型 ID 为准。

密钥保存位置：

```text
runtime/config/model-provider.json
runtime/secrets/model-provider.env
```

API 响应和 Web 不应回显密钥原文。

配置 Knowledge 角色模型后，建议停止控制面并重新启动一次，使 Query Rewrite 和图谱提取 runnable 在本次进程中确定启用。

## 19. Web 检查 Knowledge 配置

打开“设置 -> 数据与 Knowledge”，逐项检查：

### 19.1 数据库

- Backend：PostgreSQL。
- Host：`127.0.0.1`。
- Port：`5432`。
- Database/User：`netsec`。
- pgvector schema/migration：ready。
- Vector algorithm：HNSW。

### 19.2 Embedding

- Provider：Ollama。
- Model：`bge-m3`。
- Base URL：`http://127.0.0.1:11434`。
- Dimension：`1024`。
- Normalize：开启。

执行“Ollama/Embedding 探测”。

### 19.3 Cross-encoder 重排

- Provider：TEI。
- Model：`BAAI/bge-reranker-v2-m3`。
- Base URL：`http://127.0.0.1:8081`。
- API Path：`/rerank`。
- Top N：首轮使用 `24`。

执行连接测试。测试必须发送真实 query/texts 请求并获得排序结果。TEI 本地服务不需要 API Key；“HTTP Cross-encoder”只用于接入其他兼容服务。

### 19.4 OpenSearch

- Provider：OpenSearch。
- Base URL：`http://127.0.0.1:9200`。
- Index：`netsec-knowledge-v1`。
- TLS verify：关闭，因为当前只使用回环 HTTP。

执行连接测试。

### 19.5 Neo4j

- Provider：Neo4j。
- URI：`bolt://127.0.0.1:7687`。
- Database：`neo4j`。
- User：`neo4j`。

执行连接测试。

### 19.6 对象存储

首轮使用 local：

```text
knowledge/objects
```

这里保存上传原始文件的内容寻址对象。PostgreSQL 保存文档版本、URI、哈希、chunk 和生命周期；OpenSearch 和 Neo4j 是可重建投影。以后可在 Web 切换 S3-compatible 存储，但首次验证不需要。

数据库、Embedding、向量维度、Reranker、OpenSearch、Neo4j、对象存储属于 restart-bound 配置。Web 提示 pending restart 时：

1. 暂停活跃任务。
2. 停止控制面。
3. 重新启动同一命令。
4. 数据库或向量配置变化时重新运行 migration。
5. 完整 reindex。

手动 migration 命令：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate "$PWD"
```

## 20. MCP 安装、探测和服务器审核

bootstrap 已安装：

```text
github-security-mcp@0.1.0
cve-mcp@0.2.0
osint-mcp-server@0.2.0
```

可选密钥文件：

```text
runtime/secrets/mcp-connectors.env
```

根据实际拥有的凭据填写，不需要的保持空值：

```bash
chmod 600 runtime/secrets/mcp-connectors.env
nano runtime/secrets/mcp-connectors.env
```

控制面运行时执行 probe：

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe "$PWD"
```

脚本会依次探测三个服务器、保存只读工具目录，然后按默认部署基线批准并启用这三个固定版本服务器。完成后应看到：

- enabled：是。
- server approval：approved。
- tool catalog：非空。
- 工具可用数：等于该服务器当前目录中的工具数；实际调用仍受 Scope 和系统全局风险模式约束。

随后在 Web“设置 -> MCP”：

1. 打开每个连接器。
2. 查看服务器发布的真实工具目录、参数和描述。
3. 核对服务器启动命令/地址、来源、完整工具目录和默认执行风险。
4. 确认服务器已经批准并启用；需要时可整体停用或撤销批准。
5. 再次 probe，确认目录刷新后新工具自动继承服务器批准，已删除工具不再残留。

系统不逐个审核或启停 MCP 工具。服务器是信任边界；服务器批准并启用后，其当前及后续发现的全部工具一起可用。工具调用仍通过角色/阶段过滤、Scope、三种风险模式、必要的 Human Gate 和 ToolResultEnvelope。

验证密钥隔离时，不要把模型 Key 写入 `mcp-connectors.env`。MCP 子进程只接收该连接器 allowlist 中的密钥。

## 21. 内置联网能力

系统联网搜索是内置 direct HTTP 能力，不依赖 Bing/Google/Search API，也不需要单独开关。

- 明确 URL：直接 HTTP 获取。
- 自由文本查询：使用配置的 HTML 搜索入口获取候选网页。
- 网页内容默认是不可信 Knowledge，不是目标现场 observation。
- 用户或 Agent 可把适合长期使用的内容导入 Knowledge，保留 URL、抓取时间和 citation。

联网失败时应显示真实 HTTP/解析错误，不应伪造搜索结果。

## 22. 导入 CyberStrike Knowledge

在以下条件满足后再导入：

- 控制面正在运行。
- PostgreSQL/OpenSearch/Neo4j/Ollama/TEI 检查通过。
- Knowledge 角色模型已经配置并重启控制面。
- Web 显示 Knowledge maintenance daemon 可用。

执行：

```bash
cd ~/netsec
bash deploy/scripts/kali/import-cyberstrike-knowledge.sh "$PWD"
```

脚本会：

1. 验证 `manifest.json`。
2. 验证 28 个 bundle 的 SHA256。
3. 通过正式 Knowledge upload API 上传。
4. 把 2,504 条 MITRE/NIST 内容排入 ingestion。

在 Web Knowledge 页面观察：

- Document 状态从 queued/processing 进入 active/indexed。
- 原始对象 URI 和 SHA256 存在。
- parser、版本、chunk 数量可见。
- 失败文档有 retry 和错误原因。
- 更新、停用、回滚不会静默遗留旧索引。

如果需要立即触发维护：

```bash
curl -fsS -X POST http://127.0.0.1:8000/knowledge/maintenance:run | jq
```

### 22.1 之前导入失败时如何恢复

不要把所有异常都当成“清空重导”。先在 Web Knowledge 文档库查看 document、version、ingestion job 和 replication 状态，再按下面三种情况处理。

**文档和 chunk 已完成，OpenSearch 成功，但 pgvector 或 Neo4j 降级**

这是投影恢复，不是重新导入。保留原始对象、28 个 document/version、现有 chunk、OpenSearch 索引和所有数据卷。更新代码后执行：

```bash
cd ~/netsec
source .venv/bin/activate
python -m pip install -e .

bash deploy/scripts/kali/bootstrap-knowledge-stack.sh configure "$PWD"
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate "$PWD"

# 按本机采用的启动方式重启控制面，然后确认新进程已加载配置
curl -fsS http://127.0.0.1:8000/health | jq
```

`configure` 会把 Ollama 调整为 8 条初始批次、180 秒超时；运行时仍会在批次超时时自动二分。`migrate` 会保留现有表和 pgvector 数据，并增加 embedding 输入指纹字段。重启后执行一次新 generation 的 reindex：

```bash
curl -fsS -X POST http://127.0.0.1:8000/knowledge:reindex \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","reason":"resume vector and graph projections after backend repair"}' | jq
```

向量按成功批次立即提交。中途再次超时或进程中断时，已经写入的向量不会清空；下一次 reindex 会按 provider、model 和完整 embedding 输入指纹复用，只补剩余 chunk。另开终端可查看最近运行的进度：

```bash
watch -n 5 'curl -fsS http://127.0.0.1:8000/knowledge/index-runs | jq ".index_runs[0] | {index_id,chunk_count,embedding_count,vector:.metadata.vector_index,graph:.metadata.replication.knowledge_graph}"'
```

最终必须同时满足：

- `embedding_count == chunk_count`。
- `metadata.vector_index.status == "synced"`。
- `metadata.vector_index.resumable == false`。
- `metadata.replication.search_index.status == "synced"`。
- `metadata.replication.knowledge_graph.status == "synced"`。

旧的 failed index run 保留为审计记录，不需要删除。Neo4j 修复后的 reindex 会从权威 SQL 图记录替换投影；不要手工复制 SQL 图表到 Neo4j。

**只有个别文档解析、Embedding 或投影失败**

保留原始文件和文档生命周期记录。在文档详情中使用“重试失败任务”；如果 parser/chunk 策略已经调整，使用“从原始来源重处理”。重处理会创建新版本，不会原地篡改旧 chunk。随后运行维护任务并检查该版本的 PostgreSQL、pgvector、OpenSearch 和 Neo4j replication。

**文档内容正确，只是刚启用 bge-m3、TEI、OpenSearch 或 Neo4j**

不删除文档，也不重新上传。确认配置生效并重启控制面后，直接执行完整 reindex：

```bash
curl -fsS -X POST http://127.0.0.1:8000/knowledge:reindex \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","reason":"rebuild CyberStrike projections after Knowledge backend activation"}' | jq
```

这会以 PostgreSQL 中的 active document/version/chunk 为权威状态，重新生成 pgvector、OpenSearch BM25 和 Neo4j 投影。不要直接在 OpenSearch 或 Neo4j 中手工删除单条 chunk/关系，否则会绕开 outbox 和 generation 一致性控制。

**早期错误导入、来源重复或 source id 不正确，需要重新开始**

先只列出带 `cyberstrike` 标签的正式文档，确认不会匹配手工 Knowledge：

```bash
curl -fsS http://127.0.0.1:8000/knowledge/documents | \
  jq -r '.documents[] | select((.tags // []) | index("cyberstrike")) | [.document_id,.source_id,.status,.title] | @tsv'
```

优先在 Web 文档库逐项执行“永久删除”，并输入对应 document id 或 source id 作为确认值。批量恢复时可以使用下面的同等 API 流程；它只处理 `cyberstrike` 标签文档：

```bash
set -euo pipefail
curl -fsS http://127.0.0.1:8000/knowledge/documents | \
  jq -r '.documents[] | select((.tags // []) | index("cyberstrike")) | [.document_id,.source_id] | @tsv' |
while IFS=$'\t' read -r document_id source_id; do
  echo "Purging CyberStrike document: $document_id ($source_id)"
  payload="$(jq -nc \
    --arg actor 'operator' \
    --arg confirmation "$document_id" \
    --arg reason 'reset failed CyberStrike import before clean reimport' \
    '{actor_id:$actor,confirmation:$confirmation,reason:$reason}')"
  curl -fsS -X DELETE \
    "http://127.0.0.1:8000/knowledge/documents/$document_id" \
    -H 'Content-Type: application/json' \
    -d "$payload" | jq '{document_id,source_id,replica_cleanup_pending}'
done
```

删除结果中的 `replica_cleanup_pending` 如果为 `true`，先修复对应后端并执行一次完整 reindex。Web 如果仍显示“待接管来源”，逐项核对 source id；只删除确认属于旧 CyberStrike 导入的 orphan，不要删除手工上传或联网保存的来源。

确认文档列表中已没有旧 CyberStrike 正式文档后，重新运行导入和维护：

```bash
bash deploy/scripts/kali/import-cyberstrike-knowledge.sh "$PWD"
curl -fsS -X POST http://127.0.0.1:8000/knowledge/maintenance:run | jq
```

等待 28 个 bundle 全部进入 active/indexed，再执行第 23 节的完整 reindex 和混合检索验证。原始对象采用内容寻址存储；文档 purge 不会立即物理删除仍在安全保留期内的对象。最后通过 Web“存储清理”预览无引用对象，人工确认后再回收，不能直接删除 `knowledge/objects`。

## 23. 建立向量和 BM25 索引

等待 ingestion 完成后，在 Web 点击“重建索引”，或使用：

```bash
curl -fsS -X POST http://127.0.0.1:8000/knowledge:reindex \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","reason":"initial Kali hybrid index build"}' | jq
```

通过标准：

- `source_count > 0`。
- `chunk_count > 0`。
- embedding count 与应索引 chunk 数一致。
- pgvector replication 为成功。
- OpenSearch replication 为成功。
- 不存在 silent partial success；某个投影失败时 Web 明确显示 degraded/stale。

执行混合检索：

```bash
curl -fsS -X POST http://127.0.0.1:8000/knowledge:search \
  -H 'Content-Type: application/json' \
  -d '{
    "query":"SQL injection authentication bypass testing and evidence requirements",
    "max_results":5,
    "rewrite_mode":"auto",
    "include_adjacent_chunks":true,
    "include_parent_section":true,
    "context_token_budget":2400
  }' | jq
```

检查响应：

- `information_source` 为 `knowledge`。
- 每个 hit 有 citation、source version、chunk hash 和 ranking。
- retrieval channels 包含 lexical/BM25 和 vector；图谱可用时显示 graph。
- Knowledge chunk 标记 `evidence_eligible=false`。

## 24. 知识图谱候选和 Neo4j

文档 ingestion 可产生 entity/relation 候选。候选不能未经审核直接成为已发布图谱事实。

在 Web Knowledge 页面：

1. 打开“图谱候选”。
2. 按 source、version、confidence 和 validation error 检查。
3. 确认实体标准化和关系方向。
4. 对正确候选执行 Confirm。
5. 对错误或越权候选执行 Reject，并填写原因。
6. 确认后系统重新投影到 Neo4j。

通过标准：

- 候选保留模型、prompt version、ontology version 和 source chunk。
- Confirm/Reject 都有审计记录。
- 停用或回滚源文档后，旧图谱关系不会继续作为 active 结果。
- Web 图谱页可以从实体执行 1 至 2 hop 有界扩展。
- 图谱结果仍带 source/citation，不作为目标现场 observation。

## 25. Skills 验证

打开 Skills 页面，检查两类：

### 25.1 技能插件

- 普通插件：`skills/<name>/SKILL.md`。
- CyberStrike 大集合：`skills/cyberstrike/.netsec-skill-index.json`。
- 普通插件无需根索引，刷新后自动发现。
- 大集合只加载索引元数据，`skill_load` 时才读单个正文。

预期数量基线：

- 普通精选插件至少 3 个。
- CyberStrike 索引插件 152 个。

验证：

1. “全部”和“技能插件”筛选数量一致合理。
2. 搜索一个技术/CWE，只返回元数据结果。
3. 打开详情时再加载 Markdown 正文和资源。
4. 禁用后 Agent 自动目录不可见。
5. 在新 Mission 创建前选择插件后，该 Skill 作为强制上下文提供给 LLM。

### 25.2 测试经验

测试经验来自成功任务：

1. Agent/Skill Distiller 生成草稿。
2. 草稿在 Skills 页面审核，不要求回到原会话。
3. 检查脱敏、证据引用、适用条件和失败边界。
4. 用户批准后发布。
5. 经验 Skill 默认不自动搜索，在新任务开始前显式选择。

## 26. 首轮完整用户路径

使用自有靶场或明确授权目标。建议先用 `manual_review`。

### 26.1 新建会话和任务

1. 在左侧新建 Agent 会话。
2. 输入授权目标、测试目标和边界，例如授权域名或实验网 IP。
3. 在 Composer 选择模型、风险模式、强制 Skill、Knowledge 和 MCP 状态。
4. 发送后观察 Agent Intake 和规划。
5. 审核 Scope、阶段、配额和 proposed actions。
6. 点击确认后创建 Stage 1 Mission，或对明确 IP/IP:port 进入 Host 直达路径。

通过标准：

- 发送按钮在运行时变为中断按钮。
- 中间时间线显示 Agent 消息、Tool call、Observation、Evidence Judge 和 Gate。
- “执行动态”必须显示当前聚焦的实际 Worker，而不是只显示 Supervisor 根任务：状态应明确区分排队、调用模型、调用工具、等待人工、失败和完成。
- 模型调用事件至少显示 provider/model、调用轮次、耗时和缓存状态；工具事件显示真实工具 ID、状态、耗时和安全失败原因。不会展示 API Key、完整 prompt、原始模型响应或隐藏推理内容。
- 如果任务中心显示运行中，而会话显示“就绪/等待 Worker”，先看执行动态里的 Worker 心跳和有效租约；只有存在活跃租约时才算执行中。任务中心不应在活跃租约期间提供“继续”，应提供“暂停”或等待当前轮完成。
- 右侧只显示当前任务的阶段、Agent、工具、待确认项、Knowledge/Skill 和下一步。
- 任务中心出现用户 Mission，不把每个内部节点平铺为用户任务。

页面顶部的短暂“正在处理请求”只覆盖一次状态提交或会话切换；长连接事件流本身不会被当成页面 loading。若超过 10 秒仍未消失，检查浏览器 Network 中是否有失败的控制面请求，并按第 32 节的 Worker/控制面排障处理。

### 26.2 Stage 1 资产与 Web Surface

1. 观察 passive discovery 和 online/direct HTTP 工具调用。
2. 检查候选资产、来源、DNS/ASN/证书/CDN/WAF/跳转关系。
3. 候选资产保持 candidate，不应自动成为主动扫描目标。
4. 人工批准 in-scope 资产，拒绝第三方/SaaS/共享基础设施。
5. 对批准资产运行 Web surface assessment。
6. 检查 URL、API、管理入口、登录面、技术栈和候选发现。

Stage 1 只建立候选和安全验证，不应把 banner、CVE Knowledge 或工具 attempted 当作成功漏洞。

### 26.3 Host Handoff

1. 在 Assets 页面选择已批准资产/服务。
2. 预览 Handoff package。
3. 检查目标、端口、Web surface、候选漏洞、Skill refs、Knowledge citations 和 evidence refs。
4. 创建 Host Mission。
5. 在明确的 Host Start Gate 中查看批准后将启动什么。
6. 批准后进入独立 Host Conversation 和 Host run。

多选资产应创建相互隔离的 Host Mission，不应混成一个共享 proof-loop。

### 26.4 Host L1-L5

依次观察：

| 阶段 | 验收重点 |
| --- | --- |
| L1 | 服务复核，工具和目标严格匹配 |
| L2 | 漏洞假设有事实、Knowledge citation 和验证计划 |
| L3 | 安全验证有目标现场 observation，不以 Knowledge 代替证据 |
| PoC | 选择策略、模块和证据标准 |
| Command Primitive | 目标侧输出/readback/session/callback 等可验证证据 |
| L4 | 控制能力 before/after 或目标侧反馈 |
| L5 | 有界影响验证，必须满足模式和 Gate |
| Evidence Judge | attempted、banner、check、session、readback、impact 分级正确 |
| Reflection | 失败能归因并生成 repair action，不无限重试 |

`manual_review` 下高风险动作必须出现在 Cockpit 的 Human Gate：

- 显示工具、参数摘要、目标、风险、预期作用和批准后的下一步。
- Approve 只消费一次。
- Reject 后图进入明确的修复/终止状态。
- 页面刷新后待处理 Gate 仍存在。

### 26.5 报告

任务结果不能只以 `report_id` 表示。验证完整生命周期：

1. 实时摘要随任务更新。
2. 创建报告草稿。
3. Markdown 阅读版显示 Scope、资产路径、Web surface、Host chain、证据等级和修复建议。
4. 提交审核。
5. 最终确认后生成 final report。
6. 高级详情显示 artifact URI/hash、event ID 和审计记录。

报告中的高等级结论必须能点回 observation/evidence，Knowledge citation 只能作为背景参考。

### 26.6 Skill 沉淀和复用

1. 成功测试后检查 Experience Skill 草稿。
2. 在 Skills 页面审核和发布。
3. 新建会话/新 Mission。
4. 在任务开始前显式选择该 Experience Skill。
5. 验证 Context Assembly 标记它为 forced Skill。
6. LLM 可以参考，但仍需根据当前目标重新验证，不得把旧证据当作新任务证据。

## 27. MCP 实际调用验证

选择一个来自已批准服务器的低风险 MCP 工具，例如 CVE 查询：

1. 在 Web 确认 MCP server approved/enabled，且只读工具目录中存在该工具。
2. 在 Cockpit 提出需要公开 CVE 背景的任务。
3. 检查 LLM 是否通过统一 Tool call 调用外部 MCP。
4. 检查 ToolResultEnvelope、超时、错误和 citation。
5. 确认 MCP 返回被标为 Knowledge，不是目标 observation。

如果 LLM 看不到 MCP：

- 检查父 MCP 服务器的 approval/enabled 状态。
- 检查 probe 是否成功保存非空工具目录。
- 检查 allowed roles/phases。
- 检查连接器 probe。
- 检查 `runtime/secrets/mcp-connectors.env` 中该连接器所需密钥。

## 28. pause、continue、fork 和 checkpoint

### 28.1 Pause/Continue

1. 在任务执行时点击暂停。
2. 确认 embedded worker 不再领取该任务的新节点。
3. 刷新页面，暂停状态仍存在。
4. 只在执行动态显示“已暂停、等待人工或可恢复失败”时点击继续；如果存在活跃租约，继续按钮应不可用，避免重复提交同一任务。
5. 点击继续后，观察 `model_call_queued -> model_call_started -> model_call_completed` 以及后续 `tool_call_*` 事件，任务从当前图位置恢复，不重复已完成工具调用。

### 28.2 Fork

1. 从有持久 checkpoint 的会话创建 Fork。
2. 左侧会话列表应同时存在原会话和新分支。
3. 新分支具有 parent/source checkpoint 信息。
4. Fork 后的消息、工具调用和报告不覆盖原会话。

### 28.3 Checkpoint Resume

1. 在 Host 页面选择 checkpoint。
2. 查看恢复预览和将恢复的节点。
3. 通过明确 Resume Gate 执行恢复。
4. 验证恢复后不会再次消费已完成 Gate 或伪造旧 observation。

### 28.4 执行动态与人工干预

执行动态是会话中观察 Agent 的唯一产品入口。它记录持久化事件而不是前端本地日志：

| 事件 | 含义 | 用户可做的事 |
| --- | --- | --- |
| `model_call_queued/started/completed` | 当前 Worker 正在排队或调用所选模型 | 核对模型路由、耗时和 cache 状态；不要重复点击继续 |
| `model_call_failed` | 模型调用在明确阶段失败 | 查看失败阶段/类型，修复模型配置后在原会话重试 |
| `tool_call_started/completed` | Worker 正在执行或已完成真实工具调用 | 查看工具 ID、耗时与结果摘要 |
| `tool_call_failed` | 工具被 Scope、策略、参数或运行环境阻止/失败 | 根据安全失败原因调整目标或参数，再重试；不要把失败当成证据 |
| `tool_call_waiting_user` | 工具动作已进入人工确认 | 在当前会话批准或拒绝，不能在其它任务页重复批准 |
| Worker 心跳/有效租约 | 说明哪个任务确实被 Worker 接管 | 无租约时显示“等待 Worker”，先检查 Worker 状态或调度，不要反复继续 |

失败任务仍保留在原会话。发送一条简短的调整指令会创建同一会话下的 `ready` 重试任务；成功后旧失败任务保留审计记录，不会被覆盖。

## 29. 跨重启恢复

1. 创建一个存在 Mission、Conversation、Runtime Task、Gate 或 Host checkpoint 的任务。
2. 记录 Engagement ID、Mission ID、Conversation ID、Host run ID。
3. 在控制面终端按 `Ctrl+C` 正常停止。
4. 不删除 `runtime/`，不执行 Docker volume reset。
5. 使用原命令重启：

```bash
cd ~/netsec
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

6. 刷新 Web。

必须仍能看到：

- Engagement、Mission 和主/Fork Conversation。
- 待处理 Human Gate。
- LangGraph/checkpoint 位置。
- Host run 和 Evidence。
- Knowledge/Skill 选择。
- 报告草稿和生命周期。
- embedded worker 恢复轮询，但不重复完成的节点。

## 30. Recorded provider 离线验收

真实 provider 不稳定时，可以使用 recorded replay 验证生产 tool-loop，不应使用规则 planner 假装真实结果。

外部诊断命令示例：

```bash
source .venv/bin/activate
python -m netsec_control_plane \
  --agent-worker-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8000 \
  --agent-worker-recorded-llm <FIXTURE_PATH> \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 12 \
  --no-agent-worker-execute-tools
```

这是测试/诊断入口。正式单机产品仍使用控制面内嵌 Agent Worker。

## 31. 可选外部 Agent Worker

只有需要独立 systemd 守护或多进程隔离时，才把控制面设置为 external worker 模式，并安装服务。不要让 embedded 和 external 同时抢同一任务。

```bash
deploy/scripts/kali/install-agent-worker-user-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8000 \
  --real-llm \
  --execute-tools
```

```bash
systemctl --user status netsec-v2-agent-worker@<ENGAGEMENT_ID>.service
journalctl --user -u netsec-v2-agent-worker@<ENGAGEMENT_ID>.service -f
```

首次 Kali 验收不需要此步骤。

## 32. 常见问题

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `Python 3.13+ is required` | 系统 Python 太旧 | 使用 Kali Rolling 更新或 pyenv 3.13，不改项目要求 |
| npm/Vite 失败 | Node 太旧或 Windows `node_modules` 被复制 | 删除 Kali 上复制来的 `apps/web/node_modules`，用当前 Node LTS 执行 bootstrap |
| `docker compose` 不存在 | Compose 未安装或版本不支持该子命令 | 按第 8 节安装并用 `docker compose version` 验证 |
| Docker permission denied | 用户不在 docker 组 | `usermod -aG docker` 后重新登录 |
| OpenSearch 启动失败 | `vm.max_map_count` 太低或内存不足 | 设置 262144，检查 Docker logs 和内存 |
| PostgreSQL ready 但 vector 不可用 | migration 未执行 | 运行 `bootstrap-knowledge-stack.sh migrate` |
| Embedding disabled/0 | Ollama/bge-m3 未启用或未 reindex | 探测 Ollama，确认 1024 维，重启并 reindex |
| Reranker disabled/失败 | TEI 未启动、GHCR/模型下载失败或 Web 仍配置为普通 HTTP provider | 检查 8081 `/health` 和 `/rerank`，查看 reranker 日志，在 Web 选择 TEI |
| OpenSearch 有旧 chunk | 文档状态投影部分失败 | 查看 reindex replication，修复后完整 reindex，不手改索引 |
| Neo4j 没有关系 | Knowledge 角色模型未启用或候选未审核 | 配置 Knowledge 模型，重新 ingestion/refresh，审核候选 |
| LiteLLM 显示 fallback | venv 依赖未正确安装 | 激活 `.venv`，检查 `python -c 'import litellm'`，重新 bootstrap |
| 模型 configured 但不工作 | model ID/Base URL/API Key 不匹配 | 先配置检查，再 live probe；使用 provider 真实模型 ID |
| Agent 一直 waiting_for_model | 没有可用默认/角色路由 | 在 Web 保存模型并 live probe |
| 任务中心显示运行中但会话没有模型/工具事件 | Cockpit 聚焦了没有租约的 Supervisor 根任务，或 Worker 尚未接管 | 刷新当前会话，查看执行动态的实际 Worker、心跳和租约；更新后的版本会优先聚焦活跃子 Worker，活跃租约期间不会显示“继续” |
| 会话一直显示正在处理请求 | 一次提交/切换请求失败或前端状态未收口；事件流长连接本身不是 loading | 等待 10 秒后看 Network/控制面日志；确认 `/system/status`、会话 timeline、runtime 和 events 请求均为 200，再重试一次 |
| 模型/工具事件只有通用 tool_call | 旧 Worker 只记录动态包装器名称 | 更新 `services/api/netsec_control_plane/agent_worker_runner.py` 后重启控制面；新事件会显示嵌套的真实工具 ID |
| 工具失败但页面无原因 | 旧事件或未加载当前会话事件流 | 打开同一会话的执行动态并刷新；更新版本会显示 Scope、参数、超时或运行环境的脱敏失败原因 |
| 工具页显示 2/8 等低数量 | Kali 二进制或 adapter 缺失 | 运行 `check-tooling.sh --json`，按 layer 查看，不把所有二进制等同 adapter |
| `pd-httpx` identity warning | `pd-httpx` 缺失或不是 ProjectDiscovery 版本 | 将 ProjectDiscovery 二进制安装为 `pd-httpx`；不要改动 Python `httpx` |
| MCP enabled 但 LLM 看不到 | 父服务器未批准、目录为空或角色/阶段不允许 | probe 服务器目录，在 Web 批准并启用整个服务器，检查角色/阶段 |
| MCP probe 超时 | Node、包、密钥或 stdio 入口错误 | 检查 `runtime/mcp` 和连接器日志，重新 bootstrap/probe |
| Knowledge 被当成漏洞证据 | 来源标记或报告使用错误 | 必须保留 `source=knowledge`、`evidence_eligible=false`，仅 observation 可升级证据 |
| Human Gate 不出现 | 风险模式/工具动态风险未命中或页面焦点不对 | 使用 `manual_review`，检查当前 Conversation 的 action requests 和工具参数 |
| Fork 看起来覆盖原会话 | 未从持久 checkpoint fork 或 UI 选择错误 | 在会话列表确认 parent/source checkpoint 和两个 conversation ID |
| 页面打不开 | Web 未 build 或 tunnel 错误 | 检查 `apps/web/dist/index.html`、`/health` 和 SSH tunnel |
| 控制面重启后数据丢失 | 实际仍用内存/SQLite 临时覆盖 | 检查 Web 数据库状态和 `runtime/config/system.json`，不要传临时 `--database-url` |

### 32.1 Docker Hub 超时

先执行三层检查：

```bash
curl -4 -I --connect-timeout 20 https://registry-1.docker.io/v2/
docker info | grep -iE 'proxy|mirror|registry'
docker pull pgvector/pgvector:pg17
```

- `401 Unauthorized` 表示 Registry 可达，不是认证失败。
- `curl` 失败：先处理 Kali 当前终端的 DNS、路由或代理。
- `curl` 成功而 `docker pull` 失败：按第 8.1 节配置 Docker daemon 代理；终端代理不会自动传入 daemon。
- 宿主机代理不能在 Kali 虚拟机中写成 `127.0.0.1`。
- 不用来源不明的镜像站掩盖网络问题。

修复后先运行：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh preflight "$PWD"
```

### 32.2 端口冲突与 OpenSearch 启动失败

查看本机进程和 Docker 端口：

```bash
sudo ss -ltnp | grep -E ':(5432|9200|7474|7687|11434)\b'
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'
```

`5432` 常被 Kali 自带 PostgreSQL 占用。先检查其用途；确认没有其他数据库后，才由操作者执行：

```bash
sudo systemctl status postgresql
sudo systemctl disable --now postgresql
```

脚本不会自动停止任何未知进程、systemd 服务或容器。若需要保留现有 PostgreSQL，应先自行调整端口和对应 Web 数据库配置，而不是强行抢占端口。

OpenSearch 未健康时查看容器退出码、日志和集群状态：

```bash
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps -a

OPENSEARCH_ID="$(docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml ps -q opensearch)"
docker inspect --format 'exit={{.State.ExitCode}} status={{.State.Status}} error={{.State.Error}}' "$OPENSEARCH_ID"

docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml logs --tail=200 opensearch

curl -fsS 'http://127.0.0.1:9200/_cluster/health?pretty'
```

退出码 `64` 并出现 `setting [plugins.security.disabled] already set`，说明使用了同时传入两个禁用安全插件参数的旧 Compose 文件。更新仓库后只应保留 `DISABLE_SECURITY_PLUGIN: "true"`，再执行：

```bash
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml up -d --force-recreate opensearch
```

该命令重建容器但保留命名数据卷；不要为修复配置错误执行 `down -v`。

### 32.3 MCP npm 安装无输出或超时

npm Registry、npm 代理和 Docker daemon 代理互不共享。先检查：

```bash
node --version
npm --version
npm config get registry
npm config get proxy
npm config get https-proxy
npm ping --registry=https://registry.npmjs.org/
curl -4 -I --connect-timeout 20 https://registry.npmjs.org/
```

需要代理时只在确认地址后配置 npm；虚拟机同样不能用宿主机的 `127.0.0.1`：

```bash
npm config set proxy http://<PROXY_HOST>:<PORT>
npm config set https-proxy http://<PROXY_HOST>:<PORT>
```

安装长时间没有输出时，可中断当前 npm 进程，打开详细日志并只重跑 MCP package 准备阶段：

```bash
npm_config_loglevel=verbose \
npm_config_fetch_timeout=60000 \
npm_config_fetch_retries=2 \
  bash deploy/scripts/kali/bootstrap-mcp-connectors.sh prepare "$PWD"
```

成功后继续配置；控制面启动后再 probe：

```bash
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh configure "$PWD"
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe "$PWD"
```

### 32.4 Bootstrap 中断后的恢复

Knowledge bootstrap 是幂等流程。失败摘要会显示停止阶段、已有 Compose 服务、Secrets/系统配置是否已写入，以及该阶段的恢复命令。已经下载的镜像层、`runtime/secrets`、`runtime/config` 和命名数据卷会保留，重跑不会从头重复所有下载，也不会清空数据。

通用恢复顺序：

```bash
# 1. 查看已经成功的服务
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status "$PWD"

# 2. 修复 Registry、端口、vm.max_map_count 或 Ollama 后重新预检
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh preflight "$PWD"

# 3. 不确定中断位置时，安全地重跑完整幂等流程
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh bootstrap "$PWD"
```

若只剩后半段失败，可单独恢复：

```bash
# 服务已启动，但系统配置尚未写入
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh configure "$PWD"

# 配置已写入，但 pgvector migration 尚未完成
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate "$PWD"

# 仅 MCP npm 安装或配置失败
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh bootstrap "$PWD"
```

除非明确要删除 Knowledge 数据，不执行 `docker compose down -v`，也不删除 `runtime/secrets` 或 `runtime/config`。

查看服务日志：

```bash
docker compose --env-file runtime/secrets/knowledge-stack.env \
  -f deploy/compose/knowledge-stack.yaml logs --tail=200 postgres opensearch neo4j
```

## 33. 备份和重建原则

首轮验证稳定后，应备份：

```text
runtime/config/
runtime/secrets/
knowledge/objects/
PostgreSQL 数据
必要的 OpenSearch/Neo4j 快照
已发布 Experience Skills
最终报告和 Evidence artifacts
```

权威数据是 PostgreSQL、原始 Knowledge 对象、运行 Evidence 和发布 Skill。OpenSearch 与 Neo4j 是可重建投影，但生产使用前仍应配置快照与恢复流程。

不要把 `runtime/secrets`、真实目标信息、Evidence 和客户数据提交到 Git。

## 34. 最终验收矩阵

| 验收项 | 通过标准 | 结果 |
| --- | --- | --- |
| 项目迁移 | 必需目录齐全，无 Windows venv/runtime 污染 | 待填 |
| Python | 3.13+，依赖和 editable install 通过 | 待填 |
| Web | i18n、typecheck、build 通过，页面可访问 | 待填 |
| Docker | Compose 可用，PostgreSQL/OpenSearch/Neo4j/TEI 四服务运行正常 | 待填 |
| PostgreSQL/pgvector | schema/migration/HNSW ready | 待填 |
| OpenSearch | cluster healthy，BM25 投影成功 | 待填 |
| Neo4j | Bolt 可连接，审核关系可查询 | 待填 |
| Ollama | `bge-m3` 可 embed，维度 1024 | 待填 |
| TEI Reranker | `BAAI/bge-reranker-v2-m3` healthy，真实 `/rerank` 请求通过 | 待填 |
| LiteLLM | Web 显示正常，真实 live probe 通过 | 待填 |
| Tools | required 正常，计划使用的 adapter callable | 待填 |
| MCP | 三服务器 probe，服务器级批准/启用后完整工具目录可调用 | 待填 |
| Knowledge | 上传、版本、chunk、reindex、citation 正常 | 待填 |
| Hybrid RAG | BM25 + vector + graph trace 正常 | 待填 |
| Skills | 普通/索引插件懒加载，经验 Skill 可发布复用 | 待填 |
| Stage 1 | 规划、Scope、资产、Web surface 跑通 | 待填 |
| Handoff | 资产选择和 Host Start Gate 清晰 | 待填 |
| Host | L1-L5/Evidence Judge/Reflection 正常 | 待填 |
| Human Gate | approve/reject/单次消费/刷新恢复正常 | 待填 |
| Reports | 摘要、草稿、审核、最终报告正常 | 待填 |
| Recovery | pause/continue/fork/checkpoint/restart 正常 | 待填 |
| Evidence | Knowledge 与 observation 严格区分 | 待填 |

## 35. 三条路径检查清单

### 35.1 全新 Kali

```text
[ ] 项目文件按第 5 节迁移，没有 Windows runtime/venv/node_modules 污染
[ ] Kali 规格、系统包、Docker、Python、Node、Ollama 和安全工具满足要求
[ ] Registry、端口和 vm.max_map_count 预检通过
[ ] bootstrap-kali-product.sh 完成
[ ] PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama 健康
[ ] 控制面和 /app/ Web 启动
[ ] 模型/API Key 与角色路由 live probe 通过
[ ] 三个 MCP 服务器完成 probe、服务器级批准和启用
[ ] CyberStrike Knowledge 通过正式 API 导入
[ ] pgvector、BM25 和 Neo4j generation 全部 synced
[ ] Skills 发现、懒加载和强制任务加载通过
[ ] 第 26～29 节完整 Agent 路径和跨重启恢复通过
[ ] 第 34 节验收矩阵已填写
```

首次部署核心命令：

```bash
cd ~/netsec
sudo sysctl -w vm.max_map_count=262144
ollama pull bge-m3
bash deploy/scripts/kali/bootstrap-kali-product.sh "$PWD"

source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

控制面启动后，在另一个终端执行 MCP probe；完成 Web 模型配置并重启控制面后，再导入 Knowledge：

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe "$PWD"
bash deploy/scripts/kali/import-cyberstrike-knowledge.sh "$PWD"
curl -fsS -X POST http://127.0.0.1:8000/knowledge/maintenance:run | jq
curl -fsS -X POST http://127.0.0.1:8000/knowledge:reindex \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","reason":"initial Kali hybrid index build"}' | jq
```

### 35.2 已有 Kali 增量升级

```text
[ ] 已记录升级前 Git 提交、服务状态和最新 index generation
[ ] 已停止控制面并备份 runtime；必要时完成 PostgreSQL/对象备份
[ ] 只替换受版本控制文件，保留 Kali runtime、对象和数据卷
[ ] 已根据变更矩阵执行必要的 pip/npm/Compose/migrate/MCP 操作
[ ] 未无条件重跑完整 bootstrap
[ ] 控制面使用原有 runtime 配置重新启动
[ ] 基础健康检查和受影响组件回归通过
[ ] 如投影降级，已原地 reindex；未重复上传正确文档
[ ] 发布/迁移节点已跑完整用户路径与跨重启验证
[ ] 第 34 节矩阵和失败记录已更新
```

### 35.3 已验收环境日常开机

```text
[ ] Docker 和 Ollama 为 active
[ ] PostgreSQL、OpenSearch、Neo4j、TEI 已自动恢复
[ ] TEI 完成模型预热
[ ] 控制面已手动启动
[ ] /health 和 /system/status 正常
[ ] Windows SSH tunnel 已重连
```

日常开机不执行 bootstrap、migration、Knowledge 导入或 reindex。自动服务异常时按第 16.3 节恢复；功能或数据异常时才进入对应组件的诊断章节。

完成第 34 节全部适用项后，才能把当前环境视为“Kali 完整环境验证完成”。

## 36. 相关文档

- [系统说明](./NetSec%20Agent%20V2系统说明.md)
- [系统设计白皮书](./NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](./NetSec%20Agent%20V2用户使用手册.md)
