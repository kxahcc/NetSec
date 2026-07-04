# Kali 环境问题修复清单

版本：v0.1  
日期：2026-06-24  
用途：实时跟踪 Kali 环境中的缺失工具、同名冲突、权限异常和验证命令，避免问题积累到后续阶段。

## 1. 处理原则

- 发现任何环境问题，都要记录影响、修复命令、验证命令和状态。
- 即使当前阶段不阻塞，也不能只写“后面再说”；必须给出可执行修复路径。
- 修复后重新运行 `scripts/kali/check-tooling.sh`，并把结果更新到 `lab/current-lab-state.md`。
- 工具安装失败时，记录失败输出，再选择 apt、pipx、go install、源码或容器化替代方案。

## 2. 当前问题

| 项目 | 状态 | 影响 | 修复命令 | 验证命令 |
| --- | --- | --- | --- | --- |
| `nuclei` 缺失 | 已修复 | 漏洞模板验证能力已恢复 | 见 3.1 | `nuclei -version` |
| `enum4linux-ng` 缺失 | 已修复 | Windows/SMB 枚举能力已恢复 | 见 3.2 | `enum4linux-ng --version` |
| `rustscan` 不在 PATH | 已修复 | 快速端口发现能力已恢复，当前路径为 `~/.cargo/bin/rustscan` | 见 3.3 | `rustscan --version` |
| Docker 当前用户不可直接访问 | 已修复 | Docker daemon 与当前用户权限已验证通过 | 见 3.4 | `docker info` / `docker run --rm hello-world` |
| `httpx` 同名冲突待确认 | 已修复 | 使用 `pd-httpx` 避免误调用 Python HTTPX CLI | 见 3.5 | `pd-httpx -version` |
| pytest cache 警告 | 已清理 | Kali venv 下单元测试已干净通过：`6 passed` | 见 3.6 | `python -m pytest tests/unit` |
| `feroxbuster` 缺失 | 待确认 | `feroxbuster_content_discovery` 已注册，但 Kali 无二进制时无法执行；LLM 可退回 `ffuf/gobuster` | 见 3.7 | `feroxbuster --version` |

## 3. 修复步骤

### 3.1 安装或修复 nuclei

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

### 3.2 安装 enum4linux-ng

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

### 3.3 安装 rustscan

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

### 3.4 修复 Docker 用户权限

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

### 3.5 确认 httpx 身份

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

### 3.6 清理 pytest cache 警告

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

### 3.7 安装 feroxbuster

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

## 4. 复测命令

每次修复后执行：

```bash
source .venv/bin/activate
./scripts/kali/check-tooling.sh
python -m pytest tests/unit
python -m agent list-tools --phase service_enumeration
python -m agent list-tools --phase service_enumeration --json | grep -A 5 pd-httpx
```

把输出发回后，更新 `lab/current-lab-state.md`。
