# Kali 开发环境准备

版本：v0.1  
日期：2026-06-23  
目标：先把 Kali 作为 Agent 开发和完整工具调用环境准备好，再进入靶机服务部署与 Agent 编码。这里不是最小演示环境，而是面向 LLM 自动编排渗透测试流程的真实工具面。

## 1. 当前环境结论

- Kali VM：`192.168.78.129`
- Windows Server 2022 靶机：`192.168.78.130`
- VMware NAT 网关：`192.168.78.2`
- 宿主机 VMnet8 地址：`192.168.78.1`
- Kali 已有：Nmap `7.98`、Metasploit `6.4.116-dev`、Python `3.13.12`

当前阶段继续使用 NAT 方便安装依赖。首次开发样例采用直接目标模式，目标为 `192.168.78.130`；这不是最终固定目标设计。后续 Agent 还需要支持在明确授权范围内发现候选目标，并由用户确认具体测试对象。发现与选择节点实现前，不要默认扫描整个 `192.168.78.0/24`。

## 2. 本地大模型部署结论

不建议把本地大模型直接部署在 Kali VM 内并指望使用物理机 GPU。VMware Workstation 主要提供虚拟 3D 图形加速，普通 Linux 客户机通常无法直接获得物理 NVIDIA GPU 的 CUDA 计算直通能力。

本机检测到物理机 GPU：

- NVIDIA GeForce RTX 5060 Ti
- 显存：约 16 GB
- 驱动：`595.95`
- CUDA：`13.2`

推荐架构：

```text
Windows 宿主机
  └─ Ollama / DeepHat-V1-7B / GPU 推理服务
       ↑ HTTP API
Kali VM
  └─ Agent 通过 http://192.168.78.1:11435 调用本地模型
```

这样 DeepSeek 和本地模型都被 Agent 视为 HTTP API Provider，后续通过统一 `LLMProvider` 切换。

如果 DeepHat 初次对话效果很差，优先排查这几项：

- 是否调用了正确的模型名。
- 是否使用了 `chat` 接口而不是 `generate` 接口。
- 是否给了明确的 `system` 指令。
- 是否把温度降到较低值。
- 是否打开了思考/推理模式导致输出风格发散。
- 是否模型本身更偏任务专用、英文或偏指令微调格式。

本项目里，本地模型第一阶段只需要达到“稳定理解指令、按 JSON/短文本输出、能参与 Agent 调度”的最低标准，不要求一开始就像通用聊天模型一样自然；如果它更像任务模型，我们就把它用在规划、结构化输出和工具调度，而不是闲聊。

当前这版 DeepHat 在 Ollama 里被识别为 `completion` 能力，因此主测和后续接入都应优先走 `generate`，而不是把它当作标准聊天模型来用。`chat` 只作为兼容性观察项。

## 3. Python 虚拟环境

Agent 实际运行在 Kali 内，使用系统 `python3` 创建项目本地虚拟环境：

```bash
cd ~/Desktop/netsec
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip wheel setuptools
```

后续所有 Python 依赖都安装进 `.venv`。Windows 宿主机可以用于生成或编辑代码，但最终命令、路径和测试都以 Kali 为准。

## 4. Kali 工具安装

在 Kali 中复制并执行：

```bash
chmod +x deploy/scripts/kali/bootstrap-kali-dev.sh
./deploy/scripts/kali/bootstrap-kali-dev.sh
```

如果脚本不在 Kali 本地，需要先从宿主机把仓库复制到 Kali，或者手动复制脚本内容。建议后续开启 Kali SSH，便于从宿主机同步代码。

脚本安装内容应覆盖完整工具面，包括：

- Docker 与 Docker Compose 插件。
- Python venv/pipx/开发头文件。
- Git、curl、jq、ripgrep、tmux、make、build-essential。
- 安全测试辅助工具：nuclei、ffuf、gobuster、whatweb、nikto、sqlmap、enum4linux-ng、netexec 等，实际可用性以 Kali 源为准。

这些工具不是固定流水线。后续 Agent 会把它们注册为能力清单，由 DeepSeek 根据扫描结果、服务指纹、失败反馈和当前风险模式自主选择工具、参数和重试路径；Executor 负责目标白名单、风险等级、超时和证据保存。

工具注册表起点见：

```bash
configs/tool-registry.yaml
```

安装或同步仓库后，在 Kali 中运行只读检测脚本：

```bash
chmod +x deploy/scripts/kali/check-tooling.sh
./deploy/scripts/kali/check-tooling.sh
```

该脚本只检查本地命令和版本，不扫描靶机。缺失工具按影响程度处理：required 必须补齐，recommended 会降低 Agent 能力，optional 可在具体阶段再补。

## 5. Docker 验证

执行：

```bash
docker --version
docker compose version
sudo docker run --rm hello-world
```

如果希望当前用户免 sudo 使用 Docker：

```bash
sudo usermod -aG docker "$USER"
newgrp docker
docker run --rm hello-world
```

## 6. 远程 DeepSeek 测试

不要把 API Key 写入仓库。Kali 中临时设置：

```bash
export DEEPSEEK_API_KEY="sk-xxx"
export DEEPSEEK_BASE_URL="https://api.deepseek.com"
export DEEPSEEK_API_PATH="/chat/completions"
export DEEPSEEK_MODEL="deepseek-v4-pro"
python3 deploy/scripts/kali/test_deepseek.py
```

DeepSeek 按官方 API 作为独立 Provider 接入，不走 Anthropic 或 OpenAI 的兼容路径。当前目标是先确认网络、认证和基本响应链路，并将其作为第一阶段唯一主力模型。

## 7. 宿主机 Ollama 与 DeepHat

本地模型实验已推迟到 DeepSeek 主线系统完成之后。本节仅保留历史部署和后续替换模型测试参考。

在 Windows 宿主机的 Docker 环境里启动本项目独立 Ollama 容器后，拉取模型：

```powershell
ollama pull DeepHat/DeepHat-V1-7B
```

容器内 Ollama 继续监听默认端口 `11434`，宿主机通过端口映射对外暴露 `11435`。这个场景下不需要单独设置 `OLLAMA_HOST`。

从宿主机测试：

```powershell
ollama list
curl http://127.0.0.1:11435/api/tags
```

从 Kali 测试：

```bash
curl http://192.168.78.1:11435/api/tags
python3 deploy/scripts/kali/test_ollama.py
```

如 Kali 无法访问，检查 Windows 防火墙是否允许 `11435/tcp` 入站，且独立 Ollama 容器端口映射是否正常。

## 8. 建议确认顺序

1. Kali 执行 `bootstrap-kali-dev.sh`。
2. 验证 Docker。
3. 创建并激活 `.venv`。
4. 运行 `deploy/scripts/kali/check-tooling.sh`，确认完整工具面。
5. Kali 测试 DeepSeek API。
6. 更新 `configs/runtime.defaults.yaml` 和 `configs/tool-registry.yaml`；真实本地部署复制为 ignored 的 `configs/runtime.local.yaml`。
7. 开始 Agent 项目骨架开发。
8. DeepSeek 主线完成后，再回头测试 Ollama/DeepHat 替换。

## 9. 需要保留的安全边界

- 当前首次运行样例使用 `192.168.78.130` 作为直接目标；最终 Agent 还需支持指定目标、配置清单目标和授权范围发现三类入口。
- 不把 API Key、Windows 密码、Ollama 密钥或模型服务 token 写入 Git。
- Docker 容器默认不使用 `--privileged`。
- 任何 RCE、Crash、DoS 验证都等 Agent 框架和人工确认门控完成后再做。

## 10. 复测命令

每次修复后执行：

```bash
source .venv/bin/activate
./deploy/scripts/kali/check-tooling.sh
python -m pytest tests/unit
python -m agent list-tools --phase service_enumeration
python -m agent list-tools --phase service_enumeration --json | grep -A 5 pd-httpx
```

把输出发回后，记录到本地运行证据、Knowledge 条目或运行态数据库；仓库不再维护固定 lab 状态文件。

## 11. 修复步骤

### 11.1 安装或修复 nuclei

先尝试 Kali 源：

```bash
sudo apt update
sudo apt install -y nuclei
nuclei -version
```

如果 apt 没有或版本异常，使用 Go 安装 ProjectDiscovery 版本：

```bash
sudo apt install -y golang-go
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
echo 'export PATH="$PATH:$HOME/go/bin"' >> ~/.bashrc
export PATH="$PATH:$HOME/go/bin"
nuclei -version
```

模板初始化：

```bash
nuclei -update-templates
nuclei -tl | head
```

### 11.2 安装 enum4linux-ng

先尝试 Kali 源：

```bash
sudo apt update
sudo apt install -y enum4linux-ng
enum4linux-ng --version
```

如果 apt 不可用：

```bash
sudo apt install -y python3-pipx
pipx install git+https://github.com/cddmp/enum4linux-ng
pipx ensurepath
enum4linux-ng --version
```

### 11.3 安装 rustscan

当前你已通过 Rust 环境安装，但 `check-tooling.sh` 仍显示 `rustscan` 缺失，优先判断是否是 PATH 问题：

```bash
which rustscan
find "$HOME/.cargo/bin" "$HOME/.local/bin" -maxdepth 1 -type f -name 'rustscan' -print 2>/dev/null
"$HOME/.cargo/bin/rustscan" --version
```

如果 `~/.cargo/bin/rustscan` 存在，把 Cargo bin 加入 shell PATH：

```bash
echo 'export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"' >> ~/.zshrc
echo 'export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"' >> ~/.bashrc
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
rustscan --version
```

如果二进制存在但仍想固定到 `.local/bin`：

```bash
mkdir -p "$HOME/.local/bin"
ln -sf "$HOME/.cargo/bin/rustscan" "$HOME/.local/bin/rustscan"
export PATH="$HOME/.local/bin:$PATH"
rustscan --version
```

如果没有找到二进制，再尝试 Kali 源：

```bash
sudo apt update
sudo apt install -y rustscan
rustscan --version
```

如果 apt 不可用，可先暂用 `nmap` 与 `masscan`，并记录原因。后续再用 release 包安装：

```bash
# 后续如需手动安装，再根据 rustscan 官方 release 选择 Kali 对应架构的 deb 包。
```

### 11.4 修复 Docker 用户权限

确认服务状态：

```bash
sudo systemctl status docker --no-pager
sudo systemctl start docker
docker --version
sudo docker info >/tmp/docker-info.txt && head /tmp/docker-info.txt
```

让当前用户免 sudo 使用 Docker：

```bash
sudo usermod -aG docker "$USER"
newgrp docker
docker info
```

如果 `newgrp docker` 后仍不生效，退出 Kali 图形会话重新登录，再执行：

```bash
id
docker run --rm hello-world
```

当前环境已通过以上验证，说明 Docker daemon、用户组权限和容器运行链路均正常。

### 11.5 确认 httpx 身份

当前 `/usr/bin/httpx` 是 Python HTTPX CLI，ProjectDiscovery httpx 已安装为 `pd-httpx`。Agent 配置中 `httpx_probe.binary` 已改为 `pd-httpx`。验证：

```bash
which pd-httpx
pd-httpx -version
pd-httpx -h | head -n 40
```

如需重新安装 ProjectDiscovery 版本并避免覆盖系统 Python CLI：

```bash
sudo apt install -y golang-go
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
mkdir -p ~/.local/bin
ln -sf "$HOME/go/bin/httpx" "$HOME/.local/bin/pd-httpx"
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
export PATH="$HOME/.local/bin:$PATH"
pd-httpx -version
```

### 11.6 清理 pytest cache 警告

当前测试已通过，但出现 `.pytest_cache` 不是目录或缓存重命名失败的警告。清理后复测：

```bash
cd ~/Desktop/netsec
rm -rf .pytest_cache pytest-cache-files-*
python -m pytest tests/unit
```

如果仍出现权限问题：

```bash
ls -la .pytest_cache pytest-cache-files-* 2>/dev/null
sudo chown -R "$USER:$USER" .
rm -rf .pytest_cache pytest-cache-files-*
python -m pytest tests/unit
```

### 11.7 安装 feroxbuster

当前 Agent 已注册 `feroxbuster_content_discovery`，用于 Web 内容发现。你的 Kali 日志显示该外部命令缺失，属于可选但建议补齐的工具面缺口：

```bash
sudo apt update
sudo apt install -y feroxbuster
feroxbuster --version
```

如果 Kali 源暂时没有该包，可先继续使用 `ffuf_content_discovery` 和 `gobuster_content_discovery`，并把 `doctor` 输出保留给后续确认。补齐后复测：

```bash
python -m agent doctor
python -m agent tools inventory | grep feroxbuster
python -m agent dry-run-tool --tool-id feroxbuster_content_discovery --arguments '{"url":"http://192.168.78.130/","wordlist":"/usr/share/wordlists/dirb/common.txt","depth":1,"reason":"feroxbuster install verification"}'
```
