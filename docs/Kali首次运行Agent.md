# Kali 首次运行 Agent

版本：v0.1  
日期：2026-06-23  
目标：把 Windows 本机生成的代码同步到 Kali 后，完成首次本地验证。

## 1. 同步仓库

把整个 `C:\Users\kxahc\Desktop\netsec` 文件夹同步到 Kali，例如放在：

```bash
~/Desktop/netsec
```

后续命令均在 Kali 中执行：

```bash
cd ~/Desktop/netsec
```

## 2. 创建 Python venv

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip wheel setuptools
python -m pip install -r requirements.txt
```

## 3. 检查工具面

```bash
chmod +x scripts/kali/check-tooling.sh
./scripts/kali/check-tooling.sh
```

当前已知状态：

- `nuclei`、`enum4linux-ng`、Docker、`pd-httpx` 已按当前回传结果修复。
- `rustscan` 仍未出现在当前 PATH；按 `docs/Kali环境问题修复清单.md` 的 3.3 节处理。
- ProjectDiscovery httpx 使用 `pd-httpx`，`configs/tools.example.yaml` 已改为调用 `pd-httpx`，避免误用 Python HTTPX CLI。
- pytest 已通过，但 `.pytest_cache` 有缓存警告；按 `docs/Kali环境问题修复清单.md` 的 3.6 节清理。

环境问题不能只记录为“暂不阻塞”。每次发现缺失、冲突、权限异常或版本异常，都要补充修复命令和验证命令，并在影响对应阶段前复查。

## 4. 运行本地测试

```bash
python -m pytest tests/unit
```

预期：所有测试通过。

## 5. 查看工具能力

```bash
python -m agent list-tools
python -m agent list-tools --phase service_enumeration
python -m agent list-tools --phase service_enumeration --json
```

这些命令只读取配置，不扫描靶机。

## 6. Dry-run 工具调用

先生成参数文件：

```bash
cat > /tmp/nmap_service_args.json <<'JSON'
{
  "target": "192.168.78.130",
  "ports": ["80", "445"],
  "service_detection": true,
  "reason": "first Kali dry run"
}
JSON
```

执行 dry-run：

```bash
python -m agent dry-run-tool \
  --tool-id nmap_service_scan \
  --arguments-file /tmp/nmap_service_args.json
```

预期：输出策略允许结果和将要执行的 `nmap` 命令，但状态为 `dry_run`，不会真正扫描。

## 7. DeepSeek 工具选择 dry-run

设置 API Key：

```bash
export DEEPSEEK_API_KEY="sk-xxx"
```

让 DeepSeek 选择下一步工具，但不执行：

```bash
python -m agent ask-once \
  --phase service_enumeration \
  --goal "Plan the next safe service enumeration step for the authorized target." \
  --state '{"known_target":"192.168.78.130","open_ports":[80,445]}'
```

预期：模型返回一个工具调用；Agent 进行策略裁决并 dry-run。`ask-once` 只是调试 function-call schema 和策略裁决的单轮命令，不代表最终主流程。

## 8. 真实执行工具

只有 dry-run、配置、白名单和输出目录都确认正常后，才在 Kali 中显式加 `--execute`：

```bash
python -m agent run-tool \
  --tool-id nmap_service_scan \
  --arguments-file /tmp/nmap_service_args.json \
  --execute
```

真实执行结果会写入：

```bash
artifacts/runs/<run_id>/
```

## 9. LLM-first Harness 运行

当前开发主线要求 `run` 默认进入 DeepSeek 多轮 function-calling loop。同步代码到 Kali 后，先 dry-run：

```bash
export DEEPSEEK_API_KEY="sk-xxx"
python -m agent run \
  --target 192.168.78.130 \
  --max-steps 3
```

确认模型调用、scope、策略裁决和输出目录正常后，对当前靶机执行低风险枚举：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --max-steps 4 \
  --execute
```

若临时没有 DeepSeek key，必须显式使用 fallback planner：

```bash
python -m agent run \
  --target 192.168.78.130 \
  --planner heuristic \
  --max-steps 3
```

fallback planner 只用于离线测试、环境诊断或回归样例，不能代表正式 Agent 效果。

也可以从清单读取目标：

```bash
python -m agent run \
  --manifest lab/target-manifest.yaml \
  --max-steps 4 \
  --execute
```

授权范围发现模式需要显式选择目标，避免发现多个候选后自动深入测试：

```bash
python -m agent run \
  --authorized-scope 192.168.78.0/24 \
  --selected-target 192.168.78.130 \
  --max-steps 4 \
  --execute
```

运行完成后查看：

```bash
python -m agent runs list
python -m agent runs show <run_id>
cat artifacts/runs/<run_id>/report.md
```

预期当前靶机 safe recon 能识别 IIS、SMB、RDP、WinRM、ActiveMQ Web Console、ActiveMQ OpenWire 5.18.2。漏洞假设必须由 LLM 基于这些事实证据生成并通过 control JSON 写回，Observer 不应按固定规则生成 CVE-2023-46604。该阶段不执行 RCE/Crash。

## 10. 当前边界

- 当前首次运行样例采用直接目标模式，配置中的靶机为 `192.168.78.130`。
- `192.168.78.130` 不是最终系统的固定目标；后续正式 Agent 需要支持指定目标、配置清单目标和授权范围发现。
- 在授权范围发现模式中，Agent 应列出候选目标和评分，并等待用户选择具体测试对象后再进入深入验证。
- 默认 `safe_recon` 模式不会执行 RCE 或 Crash。
- RCE、Crash、Metasploit exploit、脚本执行等高风险动作必须走确认模式。
- 第一版 Metasploit search/check 命令构造已加入，但高风险 check/exploit 默认仍受模式和人工确认控制；exploit 不作为当前 safe recon 阶段执行目标。
