# NetSec Agent V2 Kali 部署与人工验证指南

> 适用对象：从当前 Windows 工作区直接迁移到单用户 Kali 主机或 Kali VM 进行首次完整验证
>
> 产品入口：Web UI
>
> CLI/脚本用途：首次安装、服务维护、诊断和自动化验证

## 1. 部署目标与边界

本指南完成以下目标：

1. 把当前 Windows 项目文件夹迁移到 Kali，不制作发布压缩包。
2. 在 Kali 准备 Python、Node、Docker Compose、Ollama 和原生安全工具。
3. 启动 PostgreSQL/pgvector、OpenSearch、Neo4j 和 Ollama `bge-m3`。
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
          -> LangGraph / LiteLLM / native tools / approved MCP
       -> PostgreSQL + pgvector
       -> OpenSearch
       -> Neo4j
       -> Ollama bge-m3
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

OpenSearch、Neo4j、PostgreSQL、Ollama、控制面和安全工具会并行占用资源。内存低于 12 GB 时，应减少并发并避免同时运行大型本地生成模型。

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
sudo apt install -y docker-compose-plugin || sudo apt install -y docker-compose-v2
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
ln -sfn "$HOME/.local/bin/pd-httpx" "$HOME/.local/bin/httpx"
install -m 755 "$(go env GOPATH)/bin/tlsx" "$HOME/.local/bin/tlsx"
install -m 755 "$(go env GOPATH)/bin/cdncheck" "$HOME/.local/bin/cdncheck"
install -m 755 "$(go env GOPATH)/bin/naabu" "$HOME/.local/bin/naabu"
install -m 755 "$(go env GOPATH)/bin/katana" "$HOME/.local/bin/katana"
install -m 755 "$(go env GOPATH)/bin/nuclei" "$HOME/.local/bin/nuclei"
```

系统 adapter 使用 `pd-httpx`，避免与 Python HTTPX 同名 CLI 混淆；预检脚本同时检查 `httpx` 是否确实是 ProjectDiscovery 版本。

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

### 13.5 工具预检

```bash
cd ~/netsec
bash deploy/scripts/kali/check-tooling.sh
bash deploy/scripts/kali/check-tooling.sh --json | tee /tmp/netsec-tooling.json
```

严格检查：

```bash
bash deploy/scripts/kali/check-tooling.sh --strict
```

首轮可以接受少量 optional 缺失，但 required 工具、`httpx` identity、Docker 和产品实际要调用的 adapter 必须正常。

## 14. 一次性完整 bootstrap

前置条件全部满足后：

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
6. 启动 PostgreSQL/pgvector、OpenSearch 和 Neo4j。
7. 拉取 `bge-m3`。
8. 把数据库、Embedding、OpenSearch、Neo4j 写入 Web 管理配置。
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

## 15. Knowledge 服务健康检查

```bash
cd ~/netsec
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh status "$PWD"
```

也可以直接检查：

```bash
curl -fsS http://127.0.0.1:9200/_cluster/health | jq
curl -fsS http://127.0.0.1:11434/api/version | jq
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

## 16. 启动控制面和 Web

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

### 19.3 OpenSearch

- Provider：OpenSearch。
- Base URL：`http://127.0.0.1:9200`。
- Index：`netsec-knowledge-v1`。
- TLS verify：关闭，因为当前只使用回环 HTTP。

执行连接测试。

### 19.4 Neo4j

- Provider：Neo4j。
- URI：`bolt://127.0.0.1:7687`。
- Database：`neo4j`。
- User：`neo4j`。

执行连接测试。

### 19.5 对象存储

首轮使用 local：

```text
knowledge/objects
```

这里保存上传原始文件的内容寻址对象。PostgreSQL 保存文档版本、URI、哈希、chunk 和生命周期；OpenSearch 和 Neo4j 是可重建投影。以后可在 Web 切换 S3-compatible 存储，但首次验证不需要。

数据库、Embedding、向量维度、OpenSearch、Neo4j、对象存储属于 restart-bound 配置。Web 提示 pending restart 时：

1. 暂停活跃任务。
2. 停止控制面。
3. 重新启动同一命令。
4. 数据库或向量配置变化时重新运行 migration。
5. 完整 reindex。

手动 migration 命令：

```bash
bash deploy/scripts/kali/bootstrap-knowledge-stack.sh migrate "$PWD"
```

## 20. MCP 安装、探测和审核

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

probe 后连接器应该是：

- enabled：是。
- schema 已发现：是。
- schema review：pending/not reviewed。
- expose to LLM：否。

随后在 Web“设置 -> MCP”：

1. 打开每个连接器。
2. 查看发现的真实 tool schema、参数、描述、风险和适用角色。
3. 逐个批准需要的工具。
4. 只对需要的 Agent 角色和阶段开放。
5. 开启 LLM exposure。
6. 再次 probe/测试。

“连接器启用”和“工具暴露给 LLM”是两个状态。未经 schema 审核不暴露是产品安全边界，不是配置失败。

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
- PostgreSQL/OpenSearch/Neo4j/Ollama 检查通过。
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
- 右侧只显示当前任务的阶段、Agent、工具、待确认项、Knowledge/Skill 和下一步。
- 任务中心出现用户 Mission，不把每个内部节点平铺为用户任务。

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

选择一个已审核且低风险的 MCP 工具，例如 CVE 查询：

1. 在 Web 确认 connector enabled、schema approved、LLM exposed。
2. 在 Cockpit 提出需要公开 CVE 背景的任务。
3. 检查 LLM 是否通过统一 Tool call 调用外部 MCP。
4. 检查 ToolResultEnvelope、超时、错误和 citation。
5. 确认 MCP 返回被标为 Knowledge，不是目标 observation。

如果 LLM 看不到 MCP：

- 检查 schema review 状态。
- 检查 approved tool names。
- 检查 allowed roles/phases。
- 检查连接器 probe。
- 检查 `runtime/secrets/mcp-connectors.env` 中该连接器所需密钥。

## 28. pause、continue、fork 和 checkpoint

### 28.1 Pause/Continue

1. 在任务执行时点击暂停。
2. 确认 embedded worker 不再领取该任务的新节点。
3. 刷新页面，暂停状态仍存在。
4. 点击继续，任务从当前图位置恢复，不重复已完成工具调用。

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
  --agent-worker-max-turns 6 \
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
| `docker compose` 不存在 | Compose 插件未安装 | 安装 `docker-compose-plugin` 或 `docker-compose-v2` |
| Docker permission denied | 用户不在 docker 组 | `usermod -aG docker` 后重新登录 |
| OpenSearch 启动失败 | `vm.max_map_count` 太低或内存不足 | 设置 262144，检查 Docker logs 和内存 |
| PostgreSQL ready 但 vector 不可用 | migration 未执行 | 运行 `bootstrap-knowledge-stack.sh migrate` |
| Embedding disabled/0 | Ollama/bge-m3 未启用或未 reindex | 探测 Ollama，确认 1024 维，重启并 reindex |
| OpenSearch 有旧 chunk | 文档状态投影部分失败 | 查看 reindex replication，修复后完整 reindex，不手改索引 |
| Neo4j 没有关系 | Knowledge 角色模型未启用或候选未审核 | 配置 Knowledge 模型，重新 ingestion/refresh，审核候选 |
| LiteLLM 显示 fallback | venv 依赖未正确安装 | 激活 `.venv`，检查 `python -c 'import litellm'`，重新 bootstrap |
| 模型 configured 但不工作 | model ID/Base URL/API Key 不匹配 | 先配置检查，再 live probe；使用 provider 真实模型 ID |
| Agent 一直 waiting_for_model | 没有可用默认/角色路由 | 在 Web 保存模型并 live probe |
| 工具页显示 2/8 等低数量 | Kali 二进制或 adapter 缺失 | 运行 `check-tooling.sh --json`，按 layer 查看，不把所有二进制等同 adapter |
| `httpx` identity warning | 命中了 Python HTTPX CLI | 安装 ProjectDiscovery 二进制为 `pd-httpx`，并让 `httpx` symlink 指向它 |
| MCP enabled 但 LLM 看不到 | schema 未审核或角色/阶段不允许 | Web 审核 tool schema 并开启 exposure |
| MCP probe 超时 | Node、包、密钥或 stdio 入口错误 | 检查 `runtime/mcp` 和连接器日志，重新 bootstrap/probe |
| Knowledge 被当成漏洞证据 | 来源标记或报告使用错误 | 必须保留 `source=knowledge`、`evidence_eligible=false`，仅 observation 可升级证据 |
| Human Gate 不出现 | 风险模式/工具动态风险未命中或页面焦点不对 | 使用 `manual_review`，检查当前 Conversation 的 action requests 和工具参数 |
| Fork 看起来覆盖原会话 | 未从持久 checkpoint fork 或 UI 选择错误 | 在会话列表确认 parent/source checkpoint 和两个 conversation ID |
| 页面打不开 | Web 未 build 或 tunnel 错误 | 检查 `apps/web/dist/index.html`、`/health` 和 SSH tunnel |
| 控制面重启后数据丢失 | 实际仍用内存/SQLite 临时覆盖 | 检查 Web 数据库状态和 `runtime/config/system.json`，不要传临时 `--database-url` |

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
| Docker | Compose 可用，三服务 healthy | 待填 |
| PostgreSQL/pgvector | schema/migration/HNSW ready | 待填 |
| OpenSearch | cluster healthy，BM25 投影成功 | 待填 |
| Neo4j | Bolt 可连接，审核关系可查询 | 待填 |
| Ollama | `bge-m3` 可 embed，维度 1024 | 待填 |
| LiteLLM | Web 显示正常，真实 live probe 通过 | 待填 |
| Tools | required 正常，计划使用的 adapter callable | 待填 |
| MCP | 三连接器 probe，schema 审核后可调用 | 待填 |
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

## 35. 建议执行顺序总览

```bash
cd ~/netsec

# 1. 基础环境、Docker、Node、Python、Ollama 和 Kali 工具准备完成后
sudo sysctl -w vm.max_map_count=262144
ollama pull bge-m3

# 2. 完整产品 bootstrap
bash deploy/scripts/kali/bootstrap-kali-product.sh "$PWD"

# 3. 启动产品
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

另一个终端：

```bash
cd ~/netsec

# 4. MCP schema 探测
bash deploy/scripts/kali/bootstrap-mcp-connectors.sh probe "$PWD"

# 5. Web 配置模型和角色，重启控制面后导入 Knowledge
bash deploy/scripts/kali/import-cyberstrike-knowledge.sh "$PWD"

# 6. 必要时立即跑维护和索引
curl -fsS -X POST http://127.0.0.1:8000/knowledge/maintenance:run | jq
curl -fsS -X POST http://127.0.0.1:8000/knowledge:reindex \
  -H 'Content-Type: application/json' \
  -d '{"actor_id":"operator","reason":"initial Kali hybrid index build"}' | jq
```

最后在 Web 按以下顺序人工验收：

```text
设置模型/API Key
  -> 检查数据库/Embedding/OpenSearch/Neo4j
  -> 审核 MCP schema
  -> 导入和检索 Knowledge
  -> 新建 Agent 会话
  -> 规划和 Scope 确认
  -> Stage 1 资产/Web surface
  -> Host Handoff 和 Host Start Gate
  -> Host L1-L5/Evidence Judge
  -> 报告草稿/审核/最终版
  -> Experience Skill 审核发布
  -> 新任务强制复用 Skill
  -> pause/continue/fork/checkpoint/restart
```

全部通过后，系统才能从“Windows 理论产品级收口”更新为“Kali 完整环境验证完成”。

## 36. 相关文档

- [系统说明](./NetSec%20Agent%20V2系统说明.md)
- [系统设计白皮书](./NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](./NetSec%20Agent%20V2用户使用手册.md)
