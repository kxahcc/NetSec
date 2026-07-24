# NetSec Agent V2 Kali 部署与人工验证指南

状态：alpha 验证入口  
目标：让操作者可以把当前 V2 项目移动到 Kali VM，启动控制面，在浏览器里验证“域名输入 → 资产发现 → Web 攻击面 → 用户确认 → Web 安全候选 → 选择目标 → Host Agent 深测”的两阶段流程。

## 1. Windows 主机打包

在 Windows 仓库根目录运行：

```powershell
powershell -ExecutionPolicy Bypass -File ./deploy/scripts/host/package-v2-for-kali.ps1
```

脚本使用 `git archive HEAD` 生成 zip 包，只包含已提交源码，不包含 `ref/`、`artifacts/`、运行证据、模型缓存、数据库卷或 secrets。
打包时会把 `NETSEC_PACKAGE_MANIFEST.json` 和 `NETSEC_SBOM.cdx.json` 写入 zip，并在 zip 旁生成 `.manifest.json`、`.sbom.cdx.json` 与 `.sha256` sidecar。manifest 记录来源 branch/commit、必需路径、Kali 入口脚本、验证命令和明确排除的运行态目录；SBOM 以 CycloneDX 风格记录 Python/Web 依赖、NOTICE 和 upstream manifest 元数据；`.sha256` 用于复制到 Kali 后核对包完整性。

如果准备正式迁移，推荐先在 Windows 侧跑聚合 release gate：

```powershell
powershell -ExecutionPolicy Bypass -File ./deploy/scripts/host/prepare-v2-kali-release.ps1
```

该脚本会集中完成 Python 编译、release-focused 回归、React typecheck/build、Kali package dry-run、zip 内 manifest/SBOM 检查，并在包目录写出 `NETSEC_V2_WINDOWS_TO_KALI_PREFLIGHT.json` 与 `NETSEC_V2_KALI_HANDOFF.md`。只有临时开发演练时才使用 `-AllowDirty -PackageAllowDirty`；正式迁移包应来自 clean HEAD。

生成路径示例：

```text
artifacts\packages\netsec-agent-v2-codex-v2-development-<commit>.zip
artifacts\packages\netsec-agent-v2-codex-v2-development-<commit>.zip.manifest.json
artifacts\packages\netsec-agent-v2-codex-v2-development-<commit>.zip.sbom.cdx.json
artifacts\packages\netsec-agent-v2-codex-v2-development-<commit>.zip.sha256
```

把 zip、`.manifest.json`、`.sbom.cdx.json` 和 `.sha256` 一起复制到 Kali VM。

## 2. Kali VM 解包

在 Kali VM 中：

```bash
mkdir -p ~/netsec-v2
unzip netsec-agent-v2-*.zip -d ~/netsec-v2
cd ~/netsec-v2
```

解包后先做只读包校验：

```bash
bash deploy/scripts/kali/verify-v2-package.sh
```

该校验不会安装依赖、不会启动服务、不会调用模型或 Kali 工具；它只确认 manifest/SBOM schema、关键源码/文档/部署入口是否存在、运行态目录是否误混入包，以及 shell 入口脚本是否语法有效。刚解包时也可以使用更严格的清洁检查：

```bash
bash deploy/scripts/kali/verify-v2-package.sh --strict-clean
```

校验通过后，建议立即运行只读工具链预检：

```bash
bash deploy/scripts/kali/check-tooling.sh --json
```

该输出使用 `netsec.v2.kali_tooling_check/1` schema，按 runtime、passive discovery、Web surface、boundary detection、safe validation、Host stage 和 sandbox 等阶段列出工具路径、版本、缺失项、安装提示和 identity warning。它不执行扫描、不安装包、不启动服务、不调用模型。

## 3. Kali 端安装与预检

运行：

```bash
bash deploy/scripts/kali/bootstrap-v2-control-plane.sh
```

该脚本会：

- 创建 `.venv`
- 安装 `requirements.txt`
- 安装当前仓库为 editable 包
- 运行 V2 聚焦测试
- 检查常用 Kali/Web 安全工具是否在 PATH 中
- 打印控制面启动命令

也可以先只做语法检查：

```bash
bash -n deploy/scripts/kali/bootstrap-v2-control-plane.sh
```

### 3.0 本地 runtime 配置

仓库默认 `configs/lab.example.yaml` 保持目标无关。真实授权范围、Metasploit RPC、模型/OSINT/API 凭据等应写入本地复制文件或 Web runtime secret，不要提交到 git：

```bash
cp configs/lab.example.yaml configs/lab.local.yaml
```

在 `configs/lab.local.yaml` 中维护 `scope` 和 `integrations.metasploit`。本地托管的 Metasploit RPC 默认使用 `username: msf`、`password: netsec-pass`、`port: 55552`；如果你要覆盖默认密码，再设置 `password_env` 对应的环境变量：

```bash
# 可选：只有覆盖 configs/lab.local.yaml 中的 password 时才需要
export MSF_RPC_PASS='<local-msf-rpc-password>'
python -m netsec_control_plane --host 127.0.0.1 --port 8765 --runtime-config configs/lab.local.yaml
```

如果 `integrations.metasploit.auto_start_rpc: true`，Host Agent 执行 Metasploit 工具前会在本机 loopback 上尝试启动 `msfrpcd`；如设为 `false`，系统只连接已有 RPC 服务并在未就绪时给出明确阻断原因。

### 3.1 Kali 工具链安装清单

V2 alpha 目前已经接入被动发现 dry-run、Host handoff、Host run 启动和 V1 invocation。后续 Web Asset Agent 的真实执行会逐步用到更多工具；建议在 Kali 中按需准备：

| 阶段 | 工具 | 用途 | 安装提示 | 验证命令 |
| --- | --- | --- | --- | --- |
| 被动发现 | `subfinder` | 子域枚举 | ProjectDiscovery go install 或 release 包 | `subfinder -version` |
| 被动发现 | `amass` | 子域/ASN/OSINT | `sudo apt install amass` 或 OWASP release | `amass -version` |
| DNS/HTTP | `httpx` | HTTP/HTTPS 存活与标题/技术栈探测 | ProjectDiscovery go install，注意不要混淆 Python `httpx` 包 | `httpx -version` |
| DNS/TLS | `tlsx` | TLS 证书与握手信息 | ProjectDiscovery go install | `tlsx -version` |
| 边界识别 | `wafw00f` | WAF 识别 | `sudo apt install wafw00f` 或 pipx | `wafw00f --version` |
| 边界识别 | `cdncheck` | CDN/云边界判断 | ProjectDiscovery go install | `cdncheck -version` |
| 端口/服务 | `naabu` | 快速端口探测 | ProjectDiscovery go install | `naabu -version` |
| 端口/服务 | `nmap` | 服务复核与版本指纹 | Kali 默认或 `sudo apt install nmap` | `nmap --version` |
| Web surface | `katana` | 爬取 URL、路径与入口 | ProjectDiscovery go install | `katana -version` |
| 安全验证 | `nuclei` | safe templates、暴露面、弱配置候选验证；V2 Stage 1 默认限制 info/low/medium、exposure/misconfig/tech，并排除高危/侵入性标签 | ProjectDiscovery go install | `nuclei -version` |
| Web 指纹 | `whatweb` | Web 技术栈辅助识别 | Kali 默认或 `sudo apt install whatweb` | `whatweb --version` |
| Stage 2 | `msfconsole`/`msfrpcd` | V1 Host Agent 的 Metasploit 能力 | Kali 默认或 `sudo apt install metasploit-framework` | `msfconsole --version` |
| 可选 Knowledge embedding | `ollama` + `bge-m3` | 本地 Knowledge embedding 索引 | 按 Ollama 官方方式安装后执行 `ollama pull bge-m3` | `ollama list` |
| 可选截图 | Chromium/Playwright | 页面截图、可视化证据 | 后续 Web Surface worker 接入时安装 | `chromium --version` |

ProjectDiscovery Go 工具可采用类似方式安装（以实际版本和 GOPATH 为准；若 Kali apt 的 Go 版本偏旧，优先使用官方 Go tarball、ProjectDiscovery release binary 或 Docker 镜像）：

```bash
sudo apt install -y golang-go
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest
go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest
go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
export PATH="$PATH:$HOME/go/bin"
```

常用 API/OSINT/model key 建议先通过 Web 界面配置模型 key。当前 Web 已支持全局默认模型与角色级模型 Profile：Supervisor、Web Asset Intelligence、Host Pentest、Knowledge、Skill Distiller、Evidence Judge 可分别配置 provider/backend/model/base URL/API path/auth env/key、预算、工具调用上限和 fallback chain；key 只写入本地 ignored secret，不会回显。模型 runtime 默认 `backend=auto`，优先使用 LiteLLM 统一接入 OpenAI、Anthropic、Gemini、DeepSeek、Qwen/DashScope、Moonshot/Kimi、Zhipu/GLM、SiliconFlow、OpenRouter、Ollama、vLLM 和任意 OpenAI-compatible endpoint；如需排障，可显式切到 `litellm` 或 legacy backend。Knowledge Gateway 当前支持只读检索、运行时 catalog 和可选 embedding 索引，OSINT key 后续仍会接入 Knowledge/Connector 配置。当前也可先用环境变量准备：

```bash
export DEEPSEEK_API_KEY="..."
export NETSEC_V2_LLM_BACKEND=auto
export NETSEC_V2_LLM_PROVIDER=deepseek_official
export NETSEC_V2_LLM_MODEL=deepseek-v4-pro
export NETSEC_V2_LLM_BASE_URL=https://api.deepseek.com
export NETSEC_V2_LLM_API_PATH=/chat/completions
export NETSEC_V2_LLM_AUTH_ENV=DEEPSEEK_API_KEY
```

V1/Host Agent 预检：

```bash
python -m agent doctor --json
python -m agent list-tools
```

## 4. 启动 V2 控制面

默认只绑定本机回环地址。快速验证可以使用内存 alpha store：

```bash
source .venv/bin/activate
python -m netsec_control_plane --host 127.0.0.1 --port 8765
```

如果要验证重启恢复，使用本地 SQLite 开发库：

```bash
mkdir -p artifacts/dev
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8765 \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3
```

如果希望启动时指定默认模型配置：

```bash
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8765 \
  --model-provider deepseek_official \
  --model-backend auto \
  --model-name deepseek-v4-pro \
  --model-base-url https://api.deepseek.com \
  --model-api-path /chat/completions \
  --model-auth-env DEEPSEEK_API_KEY
```

如果希望在 Kali 本地启用 Knowledge embedding 索引，可先准备 Ollama 与 `bge-m3`，然后带数据库启动控制面：

```bash
ollama pull bge-m3
python -m netsec_control_plane \
  --host 127.0.0.1 \
  --port 8765 \
  --database-url sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3 \
  --knowledge-embedding-provider ollama \
  --knowledge-embedding-model bge-m3 \
  --knowledge-embedding-base-url http://127.0.0.1:11434
```

默认 `--knowledge-embedding-provider disabled`，不会强制依赖 Ollama。`hash` provider 只用于离线测试和降级验证，不作为生产语义检索模型。

浏览器打开：

```text
先访问 `http://127.0.0.1:8765/app/`；如果还没有生成 React 构建，再退回 `http://127.0.0.1:8765/console/operator-console.html`
```

可选：检查 Kali 内被动发现工具可用性：

```bash
curl http://127.0.0.1:8765/web-intel/passive-discovery/tools
```

可选：检查模型配置状态。响应只会显示 env 名称、configured 状态、角色预算和 fallback 健康，不会返回 key：

```bash
curl http://127.0.0.1:8765/model-provider
curl http://127.0.0.1:8765/model-provider/capabilities
curl -X POST http://127.0.0.1:8765/model-provider:check \
  -H 'Content-Type: application/json' \
  -d '{"role":"host_pentest","live_probe":false,"actor_id":"operator"}'
```

`/model-provider:check` 默认只做本地 capability/configured 检查，不调用真实 provider。Web 面板中的 `Live probe` 或 API 中 `live_probe=true` 才会发送极小模型连通性请求；迁移到 Kali 后建议先用非 live check 确认 provider/backend/key 解析，再用 live probe 单独验证真实 API。

### 4.1 可选：启动外部 Worker Pool runner

V2 当前已经有事件溯源的 Worker Pool Control。控制面负责保存 policy、展示状态、写审计事件；外部 runner 负责按 policy 调用安全 worker-pool tick。这个 runner 只执行 Stage 1 安全非 Host worker，不会自动启动 Host Pentest、RCE、L4 或 L5。

先在 Web 的 `Agent Runtime Board -> Worker Pool Control` 中保存策略：

- `Enabled`：开启 worker pool。
- `Paused`：取消勾选后进入 running。
- `Dispatch safe workers` 区域：配置 worker kinds、dry-run、max tasks、loop max rounds 和停止条件。
- `External runners`：启动 runner 后会显示 runner id、online/stopped、hostname、PID、tick 计数、最近 heartbeat 和 stopped/error 状态。

然后在 Kali 另开一个终端运行一次 tick：

```bash
source .venv/bin/activate
python -m netsec_control_plane \
  --worker-pool-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8765 \
  --worker-pool-runner-id kali-runner-1 \
  --worker-pool-max-ticks 1
```

如果需要在本地实验中持续轮询，可设定最大 tick 数和间隔：

```bash
python -m netsec_control_plane \
  --worker-pool-run <ENGAGEMENT_ID> \
  --control-plane-url http://127.0.0.1:8765 \
  --worker-pool-runner-id kali-runner-loop-1 \
  --worker-pool-max-ticks 20 \
  --worker-pool-interval 10
```

runner 默认会上报 heartbeat；Web 会从 `agent_runtime.worker_pool_runner_heartbeat` 审计事件派生在线状态。如果需要兼容调试，可加 `--worker-pool-disable-heartbeat`。如果 policy 处于 disabled 或 paused，runner 默认会在第一次 skipped tick 后停止。确实需要人工强制验证控制链路时，可以加 `--worker-pool-force-tick`；该动作仍然只会走 safe worker dispatcher，并会在审计事件中留痕。

人工按 `Ctrl+C` 停止 runner 时，CLI 会先上报 `stopping`，再上报 `stopped: operator_interrupt`，并返回退出码 `130`。因此 Web 的 `External runners`、`Readiness` 和报告会把它显示为已停止，而不是误判为未知崩溃。

如果要把 runner 作为 Kali 用户级后台服务运行，可以安装 systemd user service：

```bash
deploy/scripts/kali/install-worker-pool-user-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8765 \
  --interval 10

deploy/scripts/kali/check-worker-pool-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8765

systemctl --user start netsec-v2-worker-pool@<ENGAGEMENT_ID>.service
systemctl --user status netsec-v2-worker-pool@<ENGAGEMENT_ID>.service
journalctl --user -u netsec-v2-worker-pool@<ENGAGEMENT_ID>.service -f

deploy/scripts/kali/check-worker-pool-service.sh <ENGAGEMENT_ID> \
  --repo "$PWD" \
  --url http://127.0.0.1:8765 \
  --require-online-runner
```

`check-worker-pool-service.sh` 是只读预检：它不会启动 service、不会 tick worker pool、不会扫描目标，也不会修改 Engagement。第一次运行用于确认仓库资产、venv Python、用户级 service/env 文件、控制面和 Worker Pool policy；service 启动后加 `--require-online-runner`，用于确认 Web `External runners` 已能看到在线 heartbeat。

同样的检查也可以在 Web 中执行：`Agent Runtime Board -> Worker Pool Control -> Service preflight`。Windows 开发阶段默认不勾选 systemd；迁移到 Kali 并安装 user service 后，可勾选 `Check systemd user service`，service 启动后再勾选 `Require online runner`。

该 service 使用 `KillSignal=SIGINT`，所以 `systemctl --user stop ...` 也会触发 runner 的 graceful stop heartbeat。确认 Web 的 `External runners` 出现对应 runner id 后，再开启/取消暂停 Worker Pool Control。

可选：用 API 更新某个角色模型 Profile。示例会让 Host Pentest Agent 使用独立 auth env，并保留一个 Ollama fallback；`api_key` 仍是 write-only：

```bash
curl -X PUT http://127.0.0.1:8765/model-provider/roles/host_pentest \
  -H 'Content-Type: application/json' \
  -d '{
    "inherit_default": false,
    "provider": "deepseek_official",
    "backend": "auto",
    "model": "deepseek-v4-pro",
    "base_url": "https://api.deepseek.com",
    "api_path": "/chat/completions",
    "auth_env": "HOST_MODEL_KEY",
    "api_key": "...",
    "temperature": 0.1,
    "per_run_token_budget": 1500000,
    "max_tool_calls": 256,
    "fallback_chain": [
      {"provider": "ollama", "backend": "auto", "model": "DeepHat-V1-7B", "base_url": "http://127.0.0.1:11434", "api_path": "/api/chat", "auth_env": null, "label": "local fallback", "reason": "offline Kali fallback"}
    ],
    "actor_id": "operator"
  }'
```

创建 Engagement 后，可检查只读部署与流程 readiness。该接口只汇总状态，不执行工具、不写事件、不改变 gate：

```bash
curl http://127.0.0.1:8765/engagements/<engagement_id>/readiness
```

如果需要从 Kali VM 外部访问控制面，不要直接绑定 `0.0.0.0`。当前 alpha 只允许在显式 `--auth-enabled` 时解除非回环绑定保护；正式认证还在后续 P8 硬化阶段。

## 4.1 Agent worker dry-run 与真实执行切换

V2 现在有两类后台 runner：

- `worker-pool-runner`：偏调度器，按 Worker Pool policy 做 safe worker tick、物化/领取/执行安全非 Host worker。
- `agent-worker-runner`：偏真实 LLM/tool-loop 执行器，领取单个 Runtime task，拉取 `AgentNodeExecutionEnvelope`，让 LLM 决定工具调用，生成 `ToolResultEnvelope`，再把每轮 tool-loop 回写控制面。

迁移到 Kali 后建议按四步走：

1. 先跑 dry-run Agent worker，确认控制面任务、envelope、tool-loop history、heartbeat 和 lease release 都正常，不调用真实模型、不执行 Kali 工具：

```bash
python -m netsec_control_plane \
  --agent-worker-run <engagement_id> \
  --control-plane-url http://127.0.0.1:8765 \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 2
```

2. 用 recorded LLM replay 验证多轮 function calling、`ToolResultEnvelope`、`resource_read` 和 tool-loop ledger。该模式不调用真实模型，也不执行真实 Kali 工具，但走真实 Agent worker runner：

```bash
python -m netsec_control_plane \
  --agent-worker-run <engagement_id> \
  --control-plane-url http://127.0.0.1:8765 \
  --agent-worker-recorded-llm runtime/replays/web_surface_replay.json \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 3
```

Replay fixture 使用 `netsec.recorded_llm_replay/1`，每个 turn 可包含 `match`、`content`、`tool_calls` 和 `usage`；`tool_calls` 使用 OpenAI function-call 形状或简写 `{tool_id, arguments}`。默认 strict 模式会在 worker kind/role 不匹配、fixture 耗尽或调用不可用工具时失败；确需调试可加 `--agent-worker-recorded-llm-relaxed`。

3. 配好 Web/API 中的 model provider 或 `runtime/secrets/model-provider.env` 后，再启用真实 LLM，但仍不执行真实工具，让模型只走工具发现和计划回写：

```bash
python -m netsec_control_plane \
  --agent-worker-run <engagement_id> \
  --control-plane-url http://127.0.0.1:8765 \
  --agent-worker-real-llm \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 4
```

4. 确认工具 registry、scope、速率、授权目标和 dry-run/replay tool-loop 都正确后，再显式启用真实 Tool Runtime：

```bash
python -m netsec_control_plane \
  --agent-worker-run <engagement_id> \
  --control-plane-url http://127.0.0.1:8765 \
  --agent-worker-real-llm \
  --agent-worker-execute-tools \
  --agent-worker-max-tasks 1 \
  --agent-worker-max-turns 6
```

Web UI 中可在 Runtime Task detail 点击 `Load Agent envelope` 查看该任务的执行包与 tool-loop 历史。LLM 不需要在主 prompt 中接收全部原始日志；需要状态或原始证据时，使用 `resource_read` 读取 `netsec://current-context`、`netsec://current-session`、`netsec://tool-result-envelope/<id>`、`netsec://event/<id>`、`netsec://evidence/<id>` 或 artifact 片段。

## 5. 人工验证流程

在 Operator Console 中按顺序验证：

| 步骤 | 操作 | 预期结果 |
| --- | --- | --- |
| 1 | 创建 Engagement，输入授权 root domain | 页面显示 `ScopePolicySnapshot`，事件流出现 `engagement.created` |
| 2 | 检查 Flow State | current phase 为 `asset_discovery`，recommended actions 提示运行 passive discovery 或导入候选资产 |
| 3 | 检查 Readiness 面板并在 `Model Provider` 面板配置全局 provider/model/base URL/API path/auth env/key；按需配置 Host/Web/Knowledge 等 Role model profiles | Readiness 显示 loopback/auth、数据库、全局与角色模型 key、Kali 工具、Stage2 gate、evidence/recovery、Knowledge/Skill 状态；key 不出现在响应、事件或命令中 |
| 4 | 点击 `Run passive discovery` | Handoff 面板显示 dry-run planned commands；资产表出现 scope seed candidates；事件流出现 `passive_discovery.completed` 和 `assets.ingested`；Flow State 推进到 scope confirmation |
| 5 | 点击 `Recommend skills` | Skill 面板展示 approved Skill 推荐，例如 `web-safe-recon`，用户可勾选 |
| 6 | 可选：手工导入额外候选资产，例如 `www.example.test` | 资产表出现 `candidate`，事件流出现新的 `assets.ingested` |
| 7 | 对 CDN/shared IP/cross-domain 等风险资产检查提示 | Handoff 面板显示 boundary assessment |
| 8 | 使用 `Select visible` 或逐项勾选多个资产，再点击 `Approve selected` | 选中资产状态变为 `approved`，事件流出现 `assets.approved`；明显越界资产可用 `Reject selected` 批量拒绝；Flow State 显示待 Web assessment 覆盖 |
| 9 | 在运行 Web surface 前尝试 `Preview handoff` 或 `Prepare Host run` | 控制面返回缺少 Web assessment 的阻断信息，不产生 Host run |
| 10 | 保持 `Dry-run Web surface commands first` 勾选，点击 `Run web surface probe` | Web Surface 面板显示 httpx/tlsx/wafw00f/cdncheck 等 planned commands；若显式勾选 katana、Nuclei safe、naabu 或 Nmap，也会显示对应安全命令；事件流出现 `web_surface.assessed`，assessment 记录实际覆盖资产、Web service observations 和 `hosts_service` relations；Flow State 显示可进入 Stage 2 handoff |
| 11 | 在授权 Kali 环境确认命令后，可取消 dry-run 再次点击 `Run web surface probe` | 控制面执行 allowlist 内安全工具，记录 command results、Web surface、URL/path/API/后台/登录/暴露面分类、service observations、relations、候选 findings 和 warnings；启用 naabu/Nmap 时还会进行 `port_scan` 配额检查；stdout/stderr artifact 写入 `runtime/evidence/web-surface/` |
| 12 | 检查 Web Security Candidates | 看到最新 Stage 1 assessment 的 assessed assets、URL/API/后台/登录/暴露面摘要、候选 findings、stage cap 和 evidence IDs |
| 13 | 检查 Asset Graph | 看到 candidate/approved asset 节点、Web service 节点、`hosts_service` 关系边、confidence 和 relation evidence IDs；dry-run 关系边可无 evidence IDs |
| 14 | 检查 Evidence Explorer | 看到 Stage 1 evidence refs、target binding、artifact URI/hash 和 confidence；dry-run 可能为空，真实执行应有 artifact refs |
| 15 | Preview handoff | 事件流出现 `targets.selected` 与 `handoffs.previewed`，Handoff 面板显示每个选中资产的 `PentestHandoff`、选中的 `skill_refs`、Web surface、模型配置元数据和 V1 `python -m agent run` invocation |
| 16 | 点击 `Prepare Host run` | Host Runs 表为每个选中目标出现独立 `prepared` run；事件流出现 `host_run.prepared` 和 `host_runs.prepared`；此时仍不会自动执行 V1；Flow State 推进到 Host run start |
| 17 | 检查命令、目标、Scope、风险模式和模型配置后点击 Host Runs 表内 `Start` | scheduler 启动 V1 Host Agent 进程；Host Runs 表显示 `running`、PID 和日志目录；事件流出现 `host_run.started` |

`Preview handoff` 与 `Prepare Host run` 都不会自动启动 Host runtime。它们默认要求目标已批准且已被最新 Web surface assessment 覆盖；明确授权的 direct IP/service 目标可作为 Stage2-ready 入口，不强制 Web assessment。Host handoff/prepare 默认不再固定 `max_steps=3`，深测轮数由本地 runtime 配置与角色模型预算控制。Host runtime 会按角色模型 Profile 或本地 `llm.local_fallback` 构建 provider routes；如果 primary 模型失败或缺少 key，成功切到 fallback 时会在 session/event 中出现 `llm_provider_route_selected`。只有操作者在 Host Runs 表中点击 `Start`，控制面才会启动进程。scheduler 不追加 `--execute` 或 `--confirmed`；后续 `agent-worker-runner --agent-worker-execute-tools` 也必须显式启用。

## 6. 验证结果回填

在 Kali VM 完成验证后，把以下信息回填到 `docs/v2/实现状态.md`：

| 字段 | 示例 |
| --- | --- |
| 包 commit | `1c42baf` |
| Kali Python | `python --version` |
| bootstrap 结果 | V2 聚焦测试通过/失败 |
| 控制面 URL | `http://127.0.0.1:8765/app/`（无构建时回退到 `/console/operator-console.html`） |
| 数据库模式 | in-memory 或 `sqlite+pysqlite:///artifacts/dev/control-plane.sqlite3` |
| 人工流程结果 | Engagement、candidate、approval、handoff preview 是否全部成功 |
| Flow State 结果 | current_phase、metrics、blockers、recommended actions 是否随流程推进变化 |
| Readiness 结果 | `/engagements/{id}/readiness` 的 overall_status、ready_for_kali_execution、ready_for_stage2、categories、install_hints 是否与 Kali 工具和流程状态一致 |
| Web surface 结果 | assessed asset ids、planned commands、command results、artifact_uri/artifact_hash、URL/path/API/后台/登录/暴露面分类、service observations、relations、技术栈/CDN/WAF、候选 findings、warnings |
| Web Security Candidates | assessment_present、assessed asset ids、surface summary、candidate findings、stage cap、evidence IDs |
| Asset Graph 结果 | asset nodes、web_service nodes、relation edges、confidence、relation evidence IDs |
| Report Preview | `report_id`、source/markdown hash、safety boundary、Web surface、Host runs、Worker Pool runner 状态、Readiness/Kali validation、修复建议、audit trail 和 Markdown 下载是否可用 |
| Host run 结果 | 是否进入 prepared/running/succeeded/failed，PID、exit code、日志目录 |
| 模型配置 | provider/model/base URL/API path/auth env、configured 状态；不要记录 key 值 |
| 证据 | 终端输出、页面截图、事件列表、handoff invocation、Host run 日志 |

## 7. 当前边界

- `present` legacy 输出语义保持冻结；Host Pentest 作为 V2 Stage 2 可继续向统一 LangGraph/Tool Runtime/Knowledge/Skill/Evidence Judge 体系迁移。
- Host run 当前可从 Web 准备、显式启动、记录 PID/日志路径并持久化状态；Host checkpoint/证据回传、高危审批队列统一视图和取消/重试仍需继续硬化。
- Web Asset Agent 在 Windows 侧已具备被动发现 dry-run/fixture、subfinder/amass parser、DNS/CNAME/ASN/cert-name relation matrix、CDN/WAF/云/SaaS/shared IP/wildcard DNS flags、受控本地 runner、归一化、去重、边界确认、多资产审批/拒绝、approved-only Web surface probe、assessment 覆盖 gate、真实执行 artifact 落盘、Nuclei safe policy、截图 evidence contract、Web/API/后台/登录/暴露面/弱配置/云暴露候选分类、Web service observations、`hosts_service` relations、Web Security Candidates、Asset Graph alpha、passive/probe relation handoff package 和资产包构建；Kali 阶段重点验证真实工具安装、真实 OSINT provider 凭据/速率、真实截图浏览器、Nuclei 模板版本锁定、CDN/WAF/所有权判断质量和目标反馈效果。
- Skill 在 Windows 侧已具备 approved registry、上下文推荐、Web 选择入口、自动草稿生成、脱敏/secret/evidence/duplicate 检查、审核发布、Markdown import/export、approved/draft/deprecated/rejected 状态、版本历史、unified diff、rollback、离线评测和 eval history；Kali 阶段重点校准真实 run 的 Skill 命中率、成功率、误用率和跨 run 效果统计。
- Knowledge 当前具备可插拔 retrieval backend、本地 hybrid 检索、SQL index run 记录、可选 embedding provider（disabled/hash/Ollama/OpenAI-compatible）、Catalog import/update/status/reindex、版本历史、unified diff、rollback，以及 Online Search Gateway（DuckDuckGo HTML/SearXNG/Tavily）到 runtime Knowledge 的 untrusted citation 入库；`requirements.txt` 会安装 `scikit-learn` 用于 TF-IDF semantic rerank。PostgreSQL/pgvector ANN 性能、真实联网 provider 凭据/速率和过期网络资料自动刷新仍在 Kali/后续实机校准中完成。
- 控制面已支持内存 store 和 SQLAlchemy SQL store；SQLite 用于 alpha 重启恢复验证，PostgreSQL/pgvector 生产部署仍在 P6/P8 前置工作中。
- Operator Console 现在优先使用 React/Vite 入口 `/app/`；旧静态 console 仅作为回退入口保留。
