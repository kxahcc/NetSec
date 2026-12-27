# 配置执行环境

执行环境描述 Shell、二进制、浏览器、Python 与 workspace 实际在哪里运行；它不等同于任务的目标语境
（实验靶场、实网、竞赛）。本页说明如何选择、创建和验证执行环境。

## 内置环境档位

仓库的 `configs/runtime-v3/environment-profiles.yaml` 提供：

| Profile | 类型 | 适用场景 |
| --- | --- | --- |
| `kali-full` | `local_vm` | 本地 Kali 或完整工具在自己的 VM 中运行 |
| `container-portable` | `container` | 可移植容器边界 |
| `competition-sandbox` | `platform_sandbox` | 平台提供的沙箱执行接口 |
| `competition-isolated` | `container` | 无网络、非 root、独立 workspace 的隔离目标容器 |
| `mcp-only` | `remote_mcp` | 通过已批准的 MCP 服务器提供能力 |

项目可以从这些档位中选择允许集合；具体会话或 Run 再在其中选择本次实际环境。

## 查看与验证

```bash
netsec env list
netsec env show kali-full
netsec env check kali-full --probe
```

`netsec env check` 区分四种状态：

- `available`：该探测项真实可用；
- `unverified`：尚未做 live probe，或远端需要执行时再确认；
- `unavailable`：明确缺少依赖/可执行文件/连接；
- `disabled`：该能力在当前档位被关闭。

`--probe` 只执行有界检查：空进程操作、Chromium 启动/关闭、远端 Python worker 导入或显式 `command -v`，
不会探测目标或运行解题任务。

## 创建本地环境

```bash
netsec env add local local-dev \
  --browser --pack exec-whitebox --approval-policy manual
```

本地 profile 的 shell 与进程都在启动控制面的主机上执行。只有在明确接受该执行面时才启用。

## 连接远端 Kali/竞赛 VM

```bash
netsec env add ssh competition-vm \
  --host 10.20.30.40 --user competitor \
  --known-hosts ~/.ssh/organizer_known_hosts \
  --remote-workspace /home/competitor/netsec \
  --capability-worker --browser-worker --browser-executable /usr/bin/chromium \
  --pack exec-whitebox --approval-policy manual
```

要点：

- `--known-hosts` 必填，禁止跳过主机身份校验；
- 远端浏览器只有同时声明 `browser_worker` 和可用 Python worker 时才 advertise 浏览器能力，绝不回退到本机浏览器；
- 远端 workspace 的 staging、增量同步与回传边界见
  [远端 Kali workspace 同步设计](../design/remote-kali-workspace-sync-design.md)；
- 远端 Python 能力不能在远端运行时必须显示不可用，不能静默在本机执行。

## 配置隔离容器

```bash
docker build -t netsec-runtime-v3-sandbox:latest \
  -f deploy/runtime-v3/sandbox/Dockerfile .

netsec env add docker competition-isolated \
  --image netsec-runtime-v3-sandbox:latest --network-mode none \
  --memory 1g --cpus 2 --pids-limit 256 --pack exec-whitebox
```

镜像缺失、Docker 不可用或资源限制不满足时应 fail-closed，不能回退到 Host 进程执行。

## 配置外部 MCP 连接器

MCP 连接器与执行环境分离。服务器级批准与工具 schema 审核是两道边界：

```bash
netsec env mcp add organizer-tools \
  --transport http --url https://mcp.example.internal/mcp \
  --credential-env ORGANIZER_MCP_TOKEN --approved

netsec env mcp probe organizer-tools
netsec env mcp list
```

Stdio 服务器使用 `--command-json '["npx","-y","server-package"]'` 传递 argv 数组，不经过 shell 拼接。
`probe` 只执行 MCP `initialize` 与 `tools/list`，不会调用发现的工具。

## 可选能力工具链

核心与产品控制面不依赖重型安全工具即可启动。按目标 VM 的真实需要安装：

- `ghidra`/`jadx`：逆向与移动端反编译深度；
- `semgrep`/`afl-fuzz`：主动漏洞与模糊测试；
- `gdb`/`readelf`/`volatility3`/`osv-scanner`：通用二进制、取证与供应链；
- `nmap` 等：侦察能力。

缺失项必须在 `netsec env check`、`/tool-inventory` 与 readiness 中显示为 `unavailable` 或 `unverified`。

