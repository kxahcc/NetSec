# NetSec Agent V2 Kali 部署与人工验证指南（最新版）

状态：可以迁移到 Kali 进行首轮实机部署与人工验证
适用场景：从 Windows 开发目录直接复制整个项目到 Kali，完成环境安装、Web 控制面启动、Knowledge/Skill/模型配置、两阶段 Agent 流程验证，以及真实 Kali 工具执行前的分层检查。

本指南以当前 V2 项目真实依赖为准。NetSec Agent V2 不是“只需要 Kali 工具”的单脚本项目，它包含：

| 层级 | 是否必须 | 作用 |
| --- | --- | --- |
| Python 3.13+ / venv / pip | 必须 | FastAPI 控制面、Agent runtime、LangGraph/LangChain、Knowledge/Skill、Host adapter |
| Node.js / npm | 必须，若使用新版 Web UI | 构建 React/Vite Operator Console，访问 `/app/` |
| SQLite | 推荐首测必用 | 控制面状态、任务、Knowledge catalog、Skill、报告、恢复信息持久化 |
| PostgreSQL/pgvector | 可选/后续生产化验证 | 生产级数据库与向量库方向；当前首测不必卡在这一步 |
| Ollama + bge-m3 | 可选但推荐 | 本地 Knowledge embedding/reindex |
| LLM provider/API key | 真实 Agent 必须 | DeepSeek、OpenAI-compatible、Ollama、vLLM、OpenRouter 等 provider |
| Kali 安全工具 | 真实工具执行必须 | subfinder、httpx、nmap、rustscan、fscan、nuclei、katana、Metasploit 等 |

当前结论：

- 可以把当前项目目录复制到 Kali 开始测试。
- Windows 侧已经验证了产品控制面、React Web UI、FastAPI 路由契约、SQLite 持久化、Knowledge/Skill 基础链路、模型配置 API、SSE 实时事件和 dry-run 主流程。
- Kali 首测需要验证的是真实系统环境：真实 LLM provider、真实 Kali 工具、真实授权靶场、Metasploit RPC、Ollama embedding、长任务恢复和工具输出质量。
- 模型 provider、API key、角色模型、预算和 fallback 可以在 Web UI 中配置；不需要每次启动前手工 `export DEEPSEEK_API_KEY`。
- 数据库和 embedding provider 当前仍是启动级运行参数，建议写进启动脚本或 systemd environment；Knowledge source、reindex、搜索、Skill 审核、任务与报告在 Web UI 中操作。

当前已知限制：

- 还没有在你的 Kali 环境里跑过真实 LLM + 真实工具 + 真实授权靶场，所以首测应按 dry-run、真实 LLM 不执行工具、真实 LLM 执行工具三层逐步放开。
- Knowledge embedding 可以用 `disabled`、`ollama`、OpenAI-compatible provider，但当前不是 Web 热切换；变更 embedding provider 后需要重启控制面并重新 reindex。
- PostgreSQL/pgvector 是成熟产品方向，但首轮不建议把它作为阻塞项；先用 SQLite 跑通，再迁移到 PostgreSQL/pgvector 做长期运行验证。
- Web UI 默认走 SSE 事件流；WebSocket 是可选增强，不是首测阻塞项。

Windows 迁移前最新验收：React typecheck/build、Python compileall、Control Plane API 全量 `81 passed`；Playwright 已检查中文/英文、1440/1024/760 响应式、设置沉底、模型表单、Conversation/Fork 恢复、Human Gate 和任务中心 Mission 投影，控制台无 error/warning。以上只证明 Windows 理论产品链路和界面契约，不替代 Kali 真实工具效果验证。

首轮目标不是马上打靶，而是按顺序确认：

```text
目录复制干净
  ↓
Python / Web / DB / Knowledge / Tooling 环境就绪
  ↓
控制面启动，/app/ 可访问
  ↓
模型、Knowledge、Skill 可配置与检索
  ↓
新建会话 → Engagement 授权项目 → Stage 1 Mission → 资产发现/审批/Web surface
  → 每个目标独立 Host Mission + Conversation → Host Gate → Host proof-loop
  ↓
Agent worker dry-run → 真实 LLM 不执行工具 → 真实 LLM + 真实工具
```

所有真实扫描、验证和利用只能面向你确认授权的靶场或资产。

产品对象在 Kali 验证时应始终按以下关系理解：

```text
Engagement（授权、Scope、配额和资产总容器）
└─ Mission（用户可见测试任务）
   ├─ Conversation / Fork Conversation
   ├─ LangGraph Run / Thread / Checkpoint
   ├─ ActionRequest / Human Gate
   ├─ Runtime Worker Tasks
   ├─ Evidence
   └─ Mission Report
```

Web 左侧管理 Conversation，任务中心管理 Mission，Scope 页面管理 Engagement。暂停只阻止当前 Conversation 对应 session 领取新任务，不会杀死正在安全收尾的工具进程；继续不会自动批准 Human Gate。Fork 必须生成与原会话并存的独立 Conversation 和 Graph Run。

---

## 1. 从 Windows 复制项目目录

你可以直接复制整个目录到 Kali，不必使用打包脚本。

PowerShell 示例：

```powershell
scp -r "C:\Users\kxahc\Desktop\netsec" kali@<KALI_IP>:~/netsec
```

如果你想减少复制体积，可以在复制时排除运行产物；不要删除 Windows 源目录里的 `ref/`，它是你保留的参考资料：

```bash
rsync -av \
  --exclude runtime \
  --exclude artifacts \
  --exclude .pytest_cache \
  --exclude apps/web/node_modules \
  --exclude apps/web/dist \
  ./netsec/ kali@<KALI_IP>:~/netsec/
```

`ref/` 不参与运行，也不进 git。保留它不会影响系统启动；空间有限时可以在“复制命令”中排除。

到 Kali 后：

```bash
cd ~/netsec
test -f pyproject.toml
test -d services/api/netsec_control_plane
test -d apps/web
```

如果 shell 脚本因为 Windows 换行出错：

```bash
sudo apt install -y dos2unix
find deploy/scripts/kali -name '*.sh' -exec dos2unix {} +
chmod +x deploy/scripts/kali/*.sh
```

可选：如果你使用的是 zip 包而不是直接复制目录，再运行包校验：

```bash
bash deploy/scripts/kali/verify-v2-package.sh
```

直接复制目录时没有 `NETSEC_PACKAGE_MANIFEST.json` 是正常的，不需要跑 package verifier。

---

## 2. 安装 Kali 基础环境

先安装基础包：

```bash
sudo apt update
sudo apt install -y \
  git curl jq ripgrep unzip build-essential pkg-config \
  python3 python3-venv python3-pip python3-dev \
  nodejs npm \
  sqlite3
```

检查 Python：

```bash
python3 --version
```

当前项目 `pyproject.toml` 要求 Python `>=3.13`。如果 Kali 的 `python3` 低于 3.13，不要改坏系统 Python，使用单独的 Python 3.13 解释器创建 venv：

```bash
python3.13 --version
python3.13 -m venv .venv
```

如果系统没有 `python3.13`，可选择 Kali/apt 可用的 Python 3.13 包、pyenv、源码安装或你已有的 3.13 运行时。原则是：项目 venv 用 Python 3.13+，系统 Python 保持不动。

激活 venv 并安装 Python 依赖：

```bash
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
python -m pip install -e .
```

快速确认核心包可 import：

```bash
python - <<'PY'
import fastapi, uvicorn, sqlalchemy, langchain, langgraph, litellm
import netsec_control_plane, netsec_agent_framework
print("python runtime ok")
PY
```

如果出现 `No module named netsec_control_plane`，通常是 venv 没激活或忘了执行：

```bash
python -m pip install -e .
```

---

## 3. 构建 React Web UI

`apps/web/node_modules` 和 `apps/web/dist` 不应从 Windows 复制过来，Kali 上需要重新构建。

```bash
cd apps/web
npm ci
npm run typecheck
npm run build
cd ../..
```

构建成功后应存在：

```bash
test -f apps/web/dist/index.html
```

控制面启动后优先访问：

```text
http://127.0.0.1:8000/app/
```

如果没有构建 React，系统会回退到旧静态控制台：

```text
http://127.0.0.1:8000/console/operator-console.html
```

后续主要以 `/app/` 为产品级操作入口，CLI 只作为开发、维护和分层验证工具。

如果 `npm ci` 或 `vite build` 因 Node 版本过低失败，建议安装 Node.js 20 LTS 或更高版本。可以用 Kali apt、NodeSource、nvm 或你本地常用方式安装。安装后重新确认：

```bash
node --version
npm --version
```

---

## 4. 本地 runtime 配置与 secrets

复制本地配置文件：

```bash
cp configs/runtime.defaults.yaml configs/runtime.local.yaml
mkdir -p artifacts/dev runtime/secrets runtime/evidence logs
```

编辑：

```bash
nano configs/runtime.local.yaml
```

重点检查：

```yaml
llm:
  provider: deepseek_official
  backend: auto
  base_url: https://api.deepseek.com
  api_path: /chat/completions
  model: deepseek-v4-pro
  auth_env: DEEPSEEK_API_KEY

integrations:
  metasploit:
    enabled: true
    adapter: rpc
    auto_start_rpc: true
    host: 127.0.0.1
    port: 55552
    ssl: false
    uri: /api/
    username: msf
    password: netsec-pass

network_context:
  mode: builtin_direct_http
  # 这是普通 HTML 结果页；显式 URL 会直接 HTTP 获取。
  html_search_url: https://duckduckgo.com/html/
  untrusted_by_default: true
  import_to_knowledge: true
  ttl_seconds: 604800
```

`configs/runtime.local.yaml` 是本地文件，不要提交 git。它主要用于 Metasploit、本地工具、默认 provider 名称、运行时路径、Knowledge/direct_http 联网上下文默认项等启动级配置。联网不需要 Bing/Tavily/SearXNG 等搜索 API；显式 URL 会直接 HTTP 获取，普通查询会通过 `html_search_url` 指向的无 API HTML 页面解析可引用链接。

模型 API key 推荐启动 Web 后在 Model Provider 页面配置，不需要每次打开系统前手工 `export`。Web 配置中的 key 是 write-only，会写入本地 ignored secret，例如：

```text
runtime/secrets/model-provider.env
```

控制面和 Agent worker 会读取对应的 `auth_env`，但 API、事件、报告、Host invocation 命令不会回显 key 值。后续如果你使用 systemd 启动 worker，也让 service wrapper 读取同一个 secret 文件。

仍需要在启动命令中明确的通常只有：

- `--runtime-config configs/runtime.local.yaml`
- `--database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3` 或 PostgreSQL URL
- `--knowledge-embedding-provider ...`
- `--knowledge-embedding-model ...`
- `--knowledge-embedding-base-url ...`

这些属于服务运行方式，建议固定在 `deploy/scripts/kali/` 的启动脚本或 systemd unit 里；不是每天手工导出的一堆 key。

---

## 5. 数据库与 Knowledge/向量检索

### 5.0 选择结论

首轮 Kali 测试建议使用 SQLite；成熟生产方向是 PostgreSQL/pgvector。

原因很简单：第一次迁移最需要确认的是控制面、Web、模型、工具和两阶段 Agent 主链路是否能跑通。SQLite 依赖少、可持久化、便于排错，已经足够验证 Engagement、任务、Knowledge catalog、Skill、报告、恢复和 Host handoff。PostgreSQL/pgvector 更适合长期运行、多 worker、多任务并发、较大 Knowledge、向量 ANN 检索和后续产品化部署，但会额外引入数据库安装、权限、扩展版本、备份和运维变量。

推荐节奏：

1. 第一轮：SQLite + disabled embedding，确认 Web 和主流程启动。
2. 第二轮：SQLite + Ollama `bge-m3`，确认本地语义检索和 reindex。
3. 第三轮：PostgreSQL/pgvector，验证成熟部署形态和长期运行性能。

### 5.1 推荐首测：SQLite 持久化

不要用纯内存做首轮完整验证。内存 store 重启会丢 Engagement、任务、Knowledge catalog、Skill 状态和报告。

推荐启动时使用 SQLite：

```bash
mkdir -p artifacts/dev
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider disabled
```

SQLite 足够验证：

- Engagement / Scope / Assets
- Worker task / session / pause / resume / fork
- Knowledge catalog 与 index run
- Skill draft / approved / deprecated / rollback
- Evidence refs / Report preview / Audit events

### 5.2 Knowledge 默认行为

当前 Knowledge 层有三部分：

- `knowledge/`：内置审核知识源，随源码迁移。
- Knowledge Gateway：检索、引用、TTL、trust level、catalog 管理。
- SQL/embedding：SQLite/PostgreSQL 存储 catalog、chunks、embedding_json、index runs。

即使 embedding 关闭，系统仍可做本地 hybrid/关键词/metadata 检索。启用 embedding 后，检索质量更接近成熟 RAG。

当前需要区分两类配置：

- Web 可管理：Knowledge source 导入/更新/停用、reindex、搜索、版本比较、回滚、Skill 推荐与审核。
- 启动级配置：embedding provider、embedding model、embedding base URL、embedding dimension、数据库 URL。

也就是说，知识库日常维护在 Web 里做；embedding 后端当前在服务启动时选定。

### 5.3 推荐本地 embedding：Ollama + bge-m3

如果 Kali 上安装了 Ollama：

```bash
ollama pull bge-m3
ollama list
```

控制面启动时加：

```bash
--knowledge-embedding-provider ollama \
--knowledge-embedding-model bge-m3 \
--knowledge-embedding-base-url http://127.0.0.1:11434
```

如果暂时没有 Ollama，可以先用：

```bash
--knowledge-embedding-provider disabled
```

`hash` provider 只用于离线测试和路径验证，不作为真实语义检索质量参考。

### 5.4 PostgreSQL/pgvector 可选说明

V2 的目标生产方向是 PostgreSQL/pgvector，但当前 Kali 首测不要求 pgvector。当前代码已经有 SQL store、Knowledge SQL schema、embedding provider、index run 记录和 pgvector DDL 指引；实际检索路径可以先通过 SQLite + `embedding_json` 跑通。

进入以下场景时再优先切 PostgreSQL/pgvector：

- 需要长期保留大量 Engagement、事件、证据、Knowledge chunk 和 Skill 版本。
- 需要多 worker 并发和更稳定的事务隔离。
- Knowledge 规模增长后，需要 pgvector ANN 与数据库侧索引性能。
- 准备把系统从单机首测推进到持续使用的产品化环境。

如果你要提前验证 PostgreSQL：

```bash
sudo apt install -y postgresql postgresql-contrib
sudo systemctl enable --now postgresql
sudo -u postgres createuser --pwprompt netsec
sudo -u postgres createdb -O netsec netsec_v2
```

如果 Kali 源里有 pgvector 包，安装后创建扩展：

```bash
sudo -u postgres psql -d netsec_v2 -c 'CREATE EXTENSION IF NOT EXISTS vector;'
```

启动时使用类似：

```bash
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url 'postgresql+psycopg://netsec:<password>@127.0.0.1:5432/netsec_v2' \
  --knowledge-embedding-provider ollama \
  --knowledge-embedding-model bge-m3 \
  --knowledge-embedding-base-url http://127.0.0.1:11434
```

如果 pgvector 包不可用，不要在首轮测试被它卡住，先用 SQLite 完成产品流程验证。

---

## 6. 安装 Kali 安全工具

先安装 Kali/apt 常用工具：

```bash
sudo apt install -y \
  nmap whatweb wafw00f amass metasploit-framework exploitdb \
  ffuf gobuster sqlmap smbclient masscan
```

安装 ProjectDiscovery 工具。Go 方式示例：

```bash
sudo apt install -y golang-go
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
export PATH="$HOME/go/bin:$PATH"
```

确认 `httpx` 是 ProjectDiscovery 版本，不是 Python 包同名命令：

```bash
which httpx
httpx -version
httpx -h | grep -Ei 'projectdiscovery|status-code|tech-detect|json'
```

如果系统已有错误的 `httpx`，确保 `$HOME/go/bin` 在 PATH 前面：

```bash
export PATH="$HOME/go/bin:$PATH"
```

必要时也可以给工具注册表准备 `pd-httpx` 别名：

```bash
mkdir -p "$HOME/.local/bin"
ln -sf "$HOME/go/bin/httpx" "$HOME/.local/bin/pd-httpx"
export PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
```

安装 Host Stage 快速发现/枚举增强工具：

```bash
# rustscan：如果 Kali apt 源可用，优先直接安装；否则用 Cargo 或官方 release。
sudo apt install -y rustscan || true
rustscan --version || true

# fscan：从你审核过的 release 或本地 Kali 工具目录放入 PATH。
mkdir -p "$HOME/.local/bin"
# 示例：cp ~/tools/fscan "$HOME/.local/bin/fscan"
chmod +x "$HOME/.local/bin/fscan" 2>/dev/null || true
fscan -h || true
```

`rustscan_fast_ports` 已在 Host Agent 工具注册表中；`fscan_intranet_enum` 是 V2 新增的 Host Stage 枚举工具，用于已授权 IP/CIDR 的主机、端口、服务和 Web 指纹候选发现。fscan 的 credential、PoC、exploit、写入、命令类参数不在适配层禁用：这些能力通过结构化字段与 `extra_args` 对 LLM 可见，系统通过 ScopeGuard、PolicyEngine、Human Gate、审计和 Evidence Judge 管理风险与结论。fscan 输出仍只作为发现/候选证据，不能直接升级成成功利用。

更新 Nuclei templates 时请记录版本；Stage 1 默认只应使用 safe/non-destructive 验证：

```bash
nuclei -version
nuclei -update-templates
```

运行只读工具预检：

```bash
bash deploy/scripts/kali/check-tooling.sh
bash deploy/scripts/kali/check-tooling.sh --json
```

该脚本不会扫描目标、不会安装包、不会调用模型。它会检查 runtime、passive discovery、Web surface、boundary detection、safe validation、Host stage、sandbox 等工具状态。

安装fscan:

```
sudo apt update
sudo apt install -y git golang-go build-essential

git clone https://github.com/shadow1ng/fscan.git
cd fscan

go build -ldflags="-s -w" -trimpath -o fscan .
sudo install -m 755 fscan /usr/local/bin/fscan

fscan -h
```

如果你想要 Web 界面版，再编一个：

```
go build -tags web -ldflags="-s -w" -trimpath -o fscan-web .
sudo install -m 755 fscan-web /usr/local/bin/fscan-web

fscan-web -h
```

如果你不想编译，也可以去官方 Releases 下载对应 Kali 架构的 Linux 发行包再解压使用。

预检里常见工具含义：

| 阶段 | 工具 | 作用 |
| --- | --- | --- |
| runtime | `python3`、`git`、`curl`、`jq`、`rg` | 控制面和维护命令 |
| passive discovery | `subfinder`、`amass` | 子域、OSINT、候选资产 |
| web surface | `httpx`、`tlsx`、`katana`、`ffuf`、`gobuster` | HTTP 存活、TLS、路径、入口识别 |
| boundary detection | `wafw00f`、`cdncheck` | WAF/CDN/边界判断 |
| safe validation | `nuclei` | safe templates、暴露面、弱配置候选 |
| host bridge | `naabu`、`nmap` | 端口/服务复核 |
| host discovery | `rustscan`、`fscan`、`masscan` | 已授权 IP/CIDR 的快速端口、服务和主机面候选发现；后续仍需 nmap/httpx/whatweb 复核 |
| host stage | `msfconsole`、`msfrpcd`、`searchsploit`、`whatweb` | Host Pentest / Metasploit / 指纹 |
| optional aux | `sqlmap`、`enum4linux-ng`、`netexec`、`smbclient`、`xfreerdp3` | 明确授权后的辅助验证 |

OSINT 工具的 provider key 按各工具自己的配置方式维护，例如 subfinder provider config。没有 OSINT key 时系统仍能 dry-run 或跑低质量公开源，但发现效果会下降。

---

## 7. Metasploit RPC

默认配置使用本地 loopback RPC：

```yaml
username: msf
password: netsec-pass
host: 127.0.0.1
port: 55552
ssl: false
```

如果 `auto_start_rpc: true`，Host Agent 会在需要 Metasploit 时尝试自动启动 `msfrpcd`。如果你想先手工验证：

```bash
msfconsole --version
msfrpcd -U msf -P netsec-pass -a 127.0.0.1 -p 55552 -S
```

另开终端确认端口：

```bash
ss -ltnp | grep 55552
```

如果你改了密码，要同步修改 `configs/runtime.local.yaml` 或对应 `MSF_RPC_PASS`。

---

## 8. 启动 V2 控制面

推荐启动命令：

```bash
source .venv/bin/activate

python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider ollama \
  --knowledge-embedding-model bge-m3 \
  --knowledge-embedding-base-url http://127.0.0.1:11434
```

如果暂时不启用 Ollama：

```bash
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider disabled
```

浏览器打开：

```text
http://127.0.0.1:8000/app/
```

如果你从 Windows 宿主机访问 Kali VM，推荐 SSH tunnel：

```bash
ssh -L 8000:127.0.0.1:8000 kali@<KALI_IP>
```

然后在 Windows 浏览器打开：

```text
http://127.0.0.1:8000/app/
```

不要直接把控制面绑定到 `0.0.0.0`。当前 alpha 对非回环绑定有保护，只有显式 `--auth-enabled` 才允许非 loopback，但正式认证硬化仍要后续实机验证。

健康检查：

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/model-provider
curl http://127.0.0.1:8000/model-provider/capabilities
```

`/health` 中 `sse_supported` 应为 `true`。Web UI 默认使用 SSE 实时事件；`websocket_supported` 取决于当前 Python 依赖是否包含 WebSocket transport，缺失时不会阻断首测。

---

## 9. 模型 Provider 配置

Web UI 是推荐配置入口。正常使用时，在这里配置 provider、model、API key、角色模型和 fallback，不需要在启动前手工 `export` 一堆模型环境变量：

1. 打开 `/app/`。
2. 进入设置 / Model Provider / Runtime 配置区域。
3. 配置全局默认模型。
4. 按需为不同角色配置独立模型：
   - Supervisor
   - Web Asset Intelligence
   - Host Pentest
   - Knowledge
   - Skill Distiller
   - Evidence Judge

建议首轮先使用一个稳定主模型，例如 DeepSeek/OpenAI-compatible provider，再配置一个本地 Ollama fallback。

当前系统通过 LiteLLM/兼容层接入多 provider。对 OpenAI-compatible 模型供应商，关键是配置：

- `provider`
- `backend`
- `model`
- `base_url`
- `api_path`
- `auth_env`
- `api_key`
- fallback chain

保存后配置会分成两类文件：

- 非 secret：`runtime/config/model-provider.json`
- secret：`runtime/secrets/model-provider.env`

`api_key` 只写入 secret 文件；API 响应、事件流、报告和日志只显示 configured 状态，不显示 key。

只做本地配置检查，不调用真实模型：

```bash
curl -X POST http://127.0.0.1:8000/model-provider:check \
  -H 'Content-Type: application/json' \
  -d '{"role":"host_pentest","live_probe":false,"actor_id":"operator"}'
```

要测试真实连通性，再在 Web UI 或 API 中开启 live probe。live probe 会发送极小模型请求，建议在确认 key 和 base URL 正确后单独执行。

---

## 10. Knowledge 与 Skill 首测

启动控制面后，先在 Web UI 做：

1. 打开 Knowledge 页面。
2. 确认内置 knowledge sources 可见。
3. 如果启用了数据库，执行 reindex。
4. 如果启用了 Ollama embedding，确认 index run 中有 embedding count。
5. 搜索一个基础问题，例如 `nmap service fingerprint`、`web safe recon`。

API 方式：

```bash
curl -X POST http://127.0.0.1:8000/knowledge:search \
  -H 'Content-Type: application/json' \
  -d '{"query":"nmap service fingerprint","max_results":3}'
```

预期：

- 返回 hits。
- 每个 hit 带 citation。
- expired/disabled source 不应进入生产检索。
- 搜索结果作为辅助上下文，不直接变成可执行命令。

Skill 验证：

1. 打开 Skill 页面。
2. 确认 approved skills 可见。
3. 在 Engagement 上下文中执行 Recommend skills。
4. 确认推荐理由与当前目标、技术栈、阶段相关。
5. 后续真实成功路径会进入 Skill draft，需人工审核后发布。

checkpoint 用于恢复同一任务，Skill 用于新任务复用经验；二者不要混淆。

---

## 11. Bootstrap 脚本说明

仓库提供了 Kali bootstrap：

```bash
bash deploy/scripts/kali/bootstrap-v2-control-plane.sh
```

它会：

- 创建 `.venv`
- 安装 `requirements.txt`
- `pip install -e .`
- 跑 V2 聚焦测试
- 跑 Kali 工具快速检查
- 打印启动命令

注意：该脚本当前不负责构建 React Web UI。要使用 `/app/`，仍需单独执行：

```bash
cd apps/web
npm ci
npm run build
cd ../..
```

首次迁移建议跑一次 bootstrap；后续日常迭代可以手动安装依赖，只跑必要验证。

---

## 12. 离线与分层验证矩阵

按顺序验证，不要一开始就真实执行工具。

| 阶段 | 命令/操作 | 通过标准 |
| --- | --- | --- |
| 目录检查 | `test -f pyproject.toml && test -d services/api/netsec_control_plane` | 项目结构完整 |
| Python runtime | `python -m pip install -e .` + import smoke | 核心包可 import |
| Web build | `npm ci && npm run typecheck && npm run build` | `apps/web/dist/index.html` 存在 |
| 工具预检 | `bash deploy/scripts/kali/check-tooling.sh --json` | required 工具齐，recommended 缺失有明确 install hint |
| 离线流程评估 | `python -m netsec_control_plane --run-flow-eval domain_to_host_handoff_dry_run --flow-eval-root-domain example.test --flow-eval-subdomain www.example.test` | 返回 passed |
| 控制面健康 | `curl /health` | 返回 ok，`sse_supported=true` |
| Web UI | 打开 `/app/` | 页面可加载，任务/Runtime/Knowledge/Skill/Report 面板可见 |
| Knowledge | `/knowledge:search` 或 Web 搜索 | 有 citation 或明确无结果原因 |
| 模型配置 | Web 保存 provider/key 后 `/model-provider:check` live_probe=false | configured 状态与 `runtime/secrets/model-provider.env` 一致，不回显 key |
| Agent dry-run | `--agent-worker-run` 不带 real/execution 参数 | 任务可领取、tool-loop history 可见 |
| 真实 LLM | `--agent-worker-real-llm` 不带 execute tools | LLM 能给计划/工具意图，不执行 Kali 命令 |
| 真实工具 | `--agent-worker-real-llm --agent-worker-execute-tools` | 只在授权 scope 内执行，ToolResultEnvelope/Evidence 可见 |

离线流程评估命令：

```bash
python -m netsec_control_plane \
  --run-flow-eval domain_to_host_handoff_dry_run \
  --flow-eval-root-domain example.test \
  --flow-eval-subdomain www.example.test
```

---

## 13. Web 产品流程验证

### 13.1 域名 / CIDR / ASN 入口

用于验证完整 Stage 1 → Stage 2：

1. 在 Agent 页面新建会话，用自然语言输入授权 root domain、CIDR 或 ASN。
2. 审核 LLM 入口计划并确认，系统创建 Engagement 授权项目和 Stage 1 Mission。
3. 检查系统识别出的起点建议。
4. 运行 Passive Discovery。
5. 查看候选资产、来源、关系、归属置信度。
6. 批量审批 in-scope 资产，拒绝 out-of-scope、第三方 SaaS、共享 CDN 风险资产。
7. 运行 Web Surface Probe，先 dry-run，再真实执行。
8. 查看 Web/API/后台/登录/路径/弱配置/暴露面候选。
9. 执行 Skill 推荐并选择适用 Skill。
10. Preview Handoff。
11. Prepare Host Run。
12. 明确点击 Start 后才启动 Host Agent。

预期：

- 候选资产不会自动变成主动扫描目标。
- Stage 1 Web Agent 默认只做非破坏性验证。
- Web surface evidence 绑定到 asset/service/run。
- Handoff 中包含 approved scope、Web surface、候选漏洞、Skill refs、证据引用。
- 多选资产会为每个目标创建相互隔离的 Host Mission、Conversation、Graph Run 和底层 Host execution run。

### 13.2 URL / Web/API/后台路径入口

用于验证 Web surface 起点：

1. 输入明确 URL，例如 `https://example.test/admin`。
2. 系统应把它理解为 Web/API surface 起点。
3. 仍需锁定授权边界。
4. 运行 Web surface / safe validation。
5. 产出候选发现与证据引用。
6. 再选择是否 handoff 到 Host Agent。

### 13.3 直接 IP / IP:port / IP:port service 入口

用于验证 Stage 2 直达路径：

```text
192.168.56.10
192.168.56.10:80
192.168.56.10:445 smb
```

预期：

- 这类输入可以等价为用户给定明确授权目标。
- 不强制先走域名资产发现或 Web assessment。
- 系统仍要把目标锁定在用户给出的 IP/host/port/scope 内，避免漂移到其它资产。
- Host Agent 可进入端口/服务复核、漏洞假设、PoC/Metasploit、Command Primitive 等 Stage 2 流程。

这部分是对 V1 能力的 V2 化接入，不是把直接 IP 再塞回 Web/ASM 前置阶段。

---

## 14. Agent worker 验证

另开终端，保持控制面运行。

### 14.1 Dry-run Agent worker

不调用真实模型，不执行真实工具：

```bash
source .venv/bin/activate

python -m netsec_control_plane \
  --agent-worker-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8000 \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 2
```

预期：

- Web Runtime Task detail 可看到任务被领取。
- Agent envelope 可加载。
- tool-loop history 有 dry-run 记录。
- lease 能释放或完成。

### 14.2 真实 LLM，不执行工具

```bash
python -m netsec_control_plane \
  --agent-worker-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8000 \
  --agent-worker-real-llm \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 4
```

预期：

- LLM 能读取上下文、Knowledge/Skill refs、目标约束、工具能力。
- LLM 产生计划、工具意图或下一步建议。
- 不执行 Kali 命令。

### 14.3 真实 LLM + 真实工具

确认 scope、目标、配额、工具预检、模型配置无误后：

```bash
python -m netsec_control_plane \
  --agent-worker-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8000 \
  --agent-worker-real-llm \
  --agent-worker-execute-tools \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 6
```

预期：

- 工具调用走 Tool Runtime envelope。
- 长输出被压缩为 summary/key facts/evidence refs/artifact URI。
- 原始输出进入 runtime/artifacts，不直接塞满上下文。
- Evidence Judge 能区分 banner、attempted、callback、readback、session、Command Primitive 等证据等级。
- 失败能进入 failure category/reflection，而不是反复盲跑。

---

## 15. Worker Pool runner 可选后台模式

首轮建议手动跑 `agent-worker-runner`。等 Web 流程确认后，再安装 worker pool user service。

一次性 runner：

```bash
python -m netsec_control_plane \
  --worker-pool-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8000 \
  --worker-pool-runner-id kali-runner-1 \
  --worker-pool-max-ticks 1
```

安装 user service：

```bash
deploy/scripts/kali/install-worker-pool-user-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8000 \
  --interval 10

deploy/scripts/kali/check-worker-pool-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8000

systemctl --user start netsec-v2-worker-pool@<ENGAGEMENT_ID>.service
systemctl --user status netsec-v2-worker-pool@<ENGAGEMENT_ID>.service
journalctl --user -u netsec-v2-worker-pool@<ENGAGEMENT_ID>.service -f
```

service 启动后再检查在线 heartbeat：

```bash
deploy/scripts/kali/check-worker-pool-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8000 \
  --require-online-runner
```

Worker Pool runner 偏调度和 safe worker tick，不应自动启动 Host RCE/L4/L5。Host run 启动仍应由用户在 Web UI 中确认。

---

## 16. Evidence / Report / Recovery 验证

在 Web UI 中检查：

| 面板 | 验证内容 |
| --- | --- |
| Session Cockpit | 当前任务、对话、状态、pause/continue/fork |
| Runtime Board | worker task、runner heartbeat、tool-loop history、Agent envelope |
| Knowledge Board | source、catalog、index run、citation、TTL、reindex |
| Skill Board | approved/draft/deprecated/rejected、推荐、评测、发布、rollback |
| Host Evidence Board | Host run 状态、checkpoint、evidence refs、proof-loop |
| Report Audit Board | report preview、Markdown 下载、audit trail、readiness、Kali validation |

报告应能呈现：

- 授权输入与 ScopePolicySnapshot
- 资产发现路径
- 资产审批与拒绝记录
- Web attack surface
- Web 安全候选
- Host attack chain
- 证据等级
- 工具输出 artifact URI/hash
- Skill 沉淀草稿
- 修复建议
- 审计事件

重启恢复验证：

1. 使用 SQLite 启动控制面。
2. 从 Agent 会话创建 Engagement 与 Stage 1 Mission，并完成至少一次资产审批或 Web assessment。
3. 停止控制面。
4. 用同一个 `--database-url` 重启。
5. Web UI 中应仍能看到 Engagement、Stage 1/Host Missions、Primary/Fork Conversations、待处理 ActionRequest、Knowledge/Skill 状态、Host run 记录和报告预览。

---

## 17. 常见环境问题与处理

| 问题 | 现象 | 处理 |
| --- | --- | --- |
| Python 版本过低 | `requires-python >=3.13` 或 import 异常 | 使用 Python 3.13+ 创建独立 `.venv` |
| venv 未激活 | `No module named netsec_control_plane` | `source .venv/bin/activate && python -m pip install -e .` |
| pip externally managed | pip 拒绝装系统环境 | 必须使用 venv，不要全局安装 |
| Node 太旧 | `npm ci` / Vite build 失败 | 安装 Node 20 LTS 或更高版本 |
| `/app/` 404 或空白 | React dist 不存在 | `cd apps/web && npm ci && npm run build` |
| `httpx` 错误 | check-tooling identity warning | 确认 ProjectDiscovery httpx 在 PATH 前面 |
| `nuclei` 模板缺失 | nuclei 无结果或报 templates | `nuclei -update-templates`，记录模板版本 |
| `msfrpcd` 不通 | Host Metasploit 阻断 | 用 `msfrpcd -U msf -P netsec-pass -a 127.0.0.1 -p 55552 -S` 手工启动验证 |
| Knowledge 没持久化 | 重启后 catalog/index 消失 | 使用 `--database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3` |
| embedding 无效果 | Knowledge 只有关键词命中 | 启用 Ollama + bge-m3，并 reindex |
| 模型 key 不生效 | provider check 显示 unconfigured | 在 Web Model Provider 重新保存 key，检查 `auth_env` 与 `runtime/secrets/model-provider.env` 一致 |
| live probe 失败 | base URL/API path/model 错误 | 先 `live_probe=false` 检查配置，再单独 live probe |
| 非回环绑定失败 | 启动拒绝 `0.0.0.0` | 使用 SSH tunnel；非回环必须启用认证保护 |
| 真实工具没有执行 | Agent worker 只产出计划 | 真实执行必须显式加 `--agent-worker-execute-tools` |
| 运行状态丢失 | 使用内存 store | 改用 SQLite 或 PostgreSQL database URL |

---

## 18. 首轮实测记录模板

完成 Kali 首测后，把结果回填到 `docs/v2/实现状态.md` 或你的测试记录中：

| 项 | 记录 |
| --- | --- |
| 项目 commit | `git rev-parse --short HEAD` |
| Kali 版本 | `cat /etc/os-release` |
| Python | `python --version` |
| Node/npm | `node --version && npm --version` |
| 控制面 URL | `http://127.0.0.1:8000/app/` |
| 数据库 | SQLite / PostgreSQL URL，不记录密码 |
| Knowledge embedding | disabled / ollama bge-m3 / openai-compatible |
| 模型 provider | provider、backend、model、base URL、auth env，不记录 key |
| Kali tooling | `check-tooling.sh --json` 摘要 |
| Web build | typecheck/build 是否通过 |
| Engagement 流程 | 创建、资产发现、审批、Web surface、handoff、Host run 是否成功 |
| Direct IP 流程 | 是否能直接进入 Stage 2 |
| Agent worker | dry-run、real LLM、execute-tools 三层结果 |
| Evidence/Report | artifact URI/hash、证据等级、报告预览是否正常 |
| 问题与修复 | 环境问题、工具缺失、模型错误、Agent 决策问题 |

---

## 19. 推荐首轮命令总览

最短可执行路径：

```bash
cd ~/netsec

sudo apt update
sudo apt install -y git curl jq ripgrep unzip build-essential pkg-config \
  python3 python3-venv python3-pip python3-dev nodejs npm sqlite3 \
  nmap whatweb wafw00f amass metasploit-framework exploitdb ffuf gobuster sqlmap smbclient masscan

python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
python -m pip install -e .

cd apps/web
npm ci
npm run typecheck
npm run build
cd ../..

cp configs/runtime.defaults.yaml configs/runtime.local.yaml
mkdir -p artifacts/dev runtime/secrets runtime/evidence logs

bash deploy/scripts/kali/check-tooling.sh --json

python -m netsec_control_plane \
  --run-flow-eval domain_to_host_handoff_dry_run \
  --flow-eval-root-domain example.test \
  --flow-eval-subdomain www.example.test

python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider disabled
```

浏览器打开：

```text
http://127.0.0.1:8000/app/
```

如果启用 Ollama Knowledge embedding，把最后启动命令换成：

```bash
ollama pull bge-m3

python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8000 \
  --runtime-config configs/runtime.local.yaml \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider ollama \
  --knowledge-embedding-model bge-m3 \
  --knowledge-embedding-base-url http://127.0.0.1:11434
```

然后按 Web UI 流程从 dry-run 到真实 LLM、真实工具逐层放开。

## 20. 迁移前 Windows 验证记录与 Kali 首轮重点

Windows 阶段已完成 Web 构建、核心页面导航和离线后端契约验证，但以下项目只能在 Kali 实机给出最终结论：

1. 在 Web 设置中保存真实 provider、模型和 API key，使用“配置检查”确认 `configured`；不要把 key 写入报告、日志或截图。
2. 在“部署验证”页确认 Python、Node/npm、SQLite/数据库连接、模型状态和 Kali 工具预检结果。
3. 先用 `knowledge-embedding-provider disabled` 跑完整流程；需要语义检索时再启动 Ollama，拉取 `bge-m3` 并执行 Knowledge reindex。
4. 先执行 dry-run/recorded provider，确认会话、工具观察、Evidence Judge、pause/continue/fork 和报告/Skill 产出；再单独启用真实 LLM。
5. 真实工具执行前检查 `httpx`、`tlsx`、`wafw00f`、`cdncheck`、`naabu`、`nmap`、`katana`、`nuclei`、`rustscan`、`fscan`、Metasploit RPC 等版本和 PATH，确保 Web UI 中的工具状态与 shell 预检一致。
6. 首轮真实任务建议使用明确授权的域名或靶场；验证“自然语言输入 → Agent 规划 → 人工确认 → Stage 1 Web → 资产选择 → Host Handoff → Host run → 报告/Skill”，每一步都记录任务 ID、证据引用和失败原因。
7. 如果 provider 不可用或某 Kali 工具缺失，系统必须显示真实失败和修复建议；不要把 dry-run、banner 或计划工具动作当作漏洞或 Command Primitive 证据。

Windows 验证中使用的当前临时控制面为内存状态；Kali 首次部署必须使用本指南中的 SQLite 或 PostgreSQL URL，以便重启后恢复 Engagement、事件、Knowledge、Skill、Host run 和报告数据。
