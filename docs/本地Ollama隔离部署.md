# 本地 Ollama 隔离部署

目标：在不影响旧项目 Qwen/Ollama 使用的前提下，为本项目单独部署 DeepHat-V1-7B。

## 1. 结论

不要复用旧项目的 Ollama 容器、模型目录或 Docker volume。本项目单独使用：

- 容器名：`netsec-ollama-deephat`
- Docker volume：`netsec-ollama-deephat`
- 宿主机端口：`11435`
- Kali 访问地址：`http://192.168.78.1:11435`

旧项目脚本 `C:\Users\kxahc\Desktop\sec\scripts\start-ollama.ps1` 使用 docker compose 启动 `ollama` / `ollama-gpu` 服务，默认记录的端口是 `18034`。本项目不使用这些服务名、端口或 volume，因此不会修改旧项目的 Qwen 模型环境。

## 1.1 PowerShell 执行策略问题

如果直接运行脚本出现“禁止运行脚本”，这是 PowerShell Execution Policy 阻止本地脚本执行，不是 Docker 错误。使用和旧项目相同的临时绕过方式即可：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\host\run-netsec-ollama.ps1
```

如果当前目录已经在 `scripts\host`，则运行：

```powershell
powershell -ExecutionPolicy Bypass -File .\run-netsec-ollama.ps1
```

这个绕过只对本次 PowerShell 进程生效，不会永久修改系统策略。

## 2. 为什么不会影响旧项目

Ollama Docker 镜像可以共享，镜像本身是只读层。真正会互相影响的是：

- 容器名
- 端口映射
- `/root/.ollama` 模型数据目录
- 运行中的服务实例

本方案为本项目创建独立 volume，并映射到容器内 `/root/.ollama`，所以 DeepHat 模型会存入新 volume，不会写入旧项目的 Qwen 模型目录。

可以这样理解：

- image：软件安装包/系统模板，例如 `ollama/ollama:latest`，多个项目可以共用。
- container：从 image 启动出来的运行实例，例如 `netsec-ollama-deephat`。
- volume：持久化数据盘，Ollama 模型文件主要存在这里。
- port mapping：把容器内部端口暴露到宿主机端口，例如 `11435:11434`。

Ollama 在容器内部默认监听 `11434`。如果两个容器都把内部 `11434` 映射到宿主机 `11434`，就会冲突。所以本项目把容器内部 `11434` 映射到宿主机 `11435`。

```text
旧项目 Ollama        宿主机 18034 或旧配置端口  ->  容器内 11434
本项目 DeepHat       宿主机 11435              ->  容器内 11434
```

## 3. 启动独立 Ollama

在 Windows 宿主机 PowerShell 中执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\host\run-netsec-ollama.ps1
```

脚本会：

1. 创建 Docker volume `netsec-ollama-deephat`。
2. 启动容器 `netsec-ollama-deephat`。
3. 尝试使用 GPU：`--gpus all`。
4. 映射端口：`11435 -> 11434`。
5. 不删除、不停止、不修改旧项目容器或 volume。

如果 GPU 参数不可用，脚本会失败并提示；可临时去掉脚本中的 `--gpus all` 以 CPU 模式验证链路，但正式推理建议使用 GPU。

## 4. 拉取 DeepHat

容器启动后执行：

```powershell
docker exec -it netsec-ollama-deephat ollama pull DeepHat/DeepHat-V1-7B
```

查看模型：

```powershell
docker exec -it netsec-ollama-deephat ollama list
```

## 5. 宿主机测试

```powershell
$env:OLLAMA_BASE_URL="http://127.0.0.1:11435"
$env:OLLAMA_MODEL="DeepHat/DeepHat-V1-7B"
powershell -ExecutionPolicy Bypass -File .\test-ollama-from-host.ps1
```

## 6. Kali 测试

```bash
export OLLAMA_BASE_URL="http://192.168.78.1:11435"
export OLLAMA_MODEL="DeepHat/DeepHat-V1-7B"
curl "$OLLAMA_BASE_URL/api/tags"
python3 scripts/kali/test_ollama.py
```

如果 Kali 无法访问，优先检查：

- Docker 容器是否运行：`docker ps`
- 端口是否监听：`netstat -ano | findstr 11435`
- Windows 防火墙是否允许 VMware NAT 网段访问 `11435/tcp`
- Docker Desktop 是否允许绑定该端口

## 7. 防火墙建议

如需放行端口，使用管理员 PowerShell，仅允许 VMware NAT 网段：

```powershell
New-NetFirewallRule `
  -DisplayName "Netsec Ollama 11435 from VMware NAT" `
  -Direction Inbound `
  -Action Allow `
  -Protocol TCP `
  -LocalPort 11435 `
  -RemoteAddress 192.168.78.0/24
```

## 8. 停止与恢复

停止本项目 Ollama：

```powershell
docker stop netsec-ollama-deephat
```

再次启动：

```powershell
docker start netsec-ollama-deephat
```

不要执行 `docker volume rm netsec-ollama-deephat`，除非确认要删除本项目模型数据。
