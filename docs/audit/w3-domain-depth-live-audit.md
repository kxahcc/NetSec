# Runtime V3.1 W3 能力域深度与真实工具链审计

状态：**VERIFIED**。clean 代码提交为 `0fea35c7daffd8c3b6a6e28408583f62a71a3fbc`；
阶段收口以该提交上的完整本地门禁、Kali 同步与真实执行回读为准。

## 1. 范围与结论

W3 为四个此前依赖通用 shell 的能力域补充了有界、可审计的真实 producer、canonical
normalizer、项目 read-model 投影、中英文 UI 标签/关系图节点和回归测试，并把四个新
capability pack 纳入默认能力清单和对应 Role 的 supporting pack 集合：

- `reverse-depth`：Ghidra headless 函数反编译、JADX APK/DEX/JAR 源码提取、libc/heap
  符号面检查；
- `vulnerability-active`：Semgrep 跨语言 taint 扫描、有界 AFL++ 模糊测试；
- `adversarial-live`：增量 JSONL/Unix socket 遥测和一次性 loopback callback listener；
- `network-pivot`：带 `network` scope 的可逆 SSH local-forward。

矩阵中的 Reverse/Pwn、Vulnerability Discovery、Adversarial、Pentesting/E2E 仍诚实保持
`partial`；本次关闭的是“有界真实 producer/normalizer/UI/测试缺失”的缺口，不把自动 heap
exploitation、完整第三方 C2 框架、whole-program taint、多主机多跳 attack chain 或
SageMath 伪装为已实现。

## 2. Registry 与基线

四个 pack 共声明 9 个 capability 和 9 个 output-kind 映射。生产 registry 由此前
47 packs / 110 pack-declared capabilities / 114 unique IDs / 111 output-kind mappings
变为 **51 / 119 / 123 / 120**；resident base 仍为 16，builtin descriptor 仍为 17。

G5.1B、G5.5A、architecture、assessment、frontend contract 与默认 capability/role
覆盖矩阵均已按新事实更新。首次 clean full gate 暴露了 default list 与 Role supporting
pack 两处漏接，始终保留“每个已安装 pack 必须有 Role 归属”的断言，并在
`0fea35c7d` 修复；没有放宽或删除门禁。

## 3. Kali 工具链

Kali 的 `sudo` 需要交互密码，因此工具在用户态安装/解包，不修改系统包数据库；核心和
控制面不依赖这些可选工具启动，缺失项继续通过 readiness 如实报告。

| 工具 | 实测版本/位置 | 说明 |
| --- | --- | --- |
| Ghidra | 12.2 / `~/.local/bin/analyzeHeadless` | 解包到 `~/.local/opt/netsec-w3`，使用已装 OpenJDK 25 |
| JADX | 1.5.7 / `~/.local/bin/jadx` | 独立入口，处理 APK/DEX/JAR/class |
| GDB | 18.1 / `~/.local/bin/gdb` | 用户态动态库包装脚本 |
| AFL++ | 5.03c / `~/.local/bin/afl-fuzz` | 发行包本体可运行；其 LLVM23 插件与 Kali LLVM21 ABI 不匹配，兼容编译入口使用系统 clang21 `trace-pc-guard` + AFL `afl-compiler-rt.o`，并移除不可用的 `afl-gcc-fast` 入口 |
| Semgrep | 1.190.0 / `~/.local/bin/semgrep` | 安装在独立 venv，避免把产品 `.venv` 的 MCP 2.3.0 降级为 Semgrep 依赖的 1.29.0；受影响的产品依赖已恢复并核验 |
| Volatility3 | 2.28.2 / `~/.local/bin/vol` | 独立 venv，不作为核心依赖 |
| osv-scanner | 2.8.1 / `~/.local/bin/osv-scanner` | Go 构建产物；构建缓存验证后清理 |

## 4. 本地门禁

在 clean `0fea35c7d` 上执行：

```text
python tests/gates/runtime_v3_fast_gate.py --full
```

- unit：`1589 passed, 5 skipped`；
- guard：`48 passed`；
- R1 gate：`358 passed`；
- frontend：typecheck、全部 i18n/运行时标签/布局合同、Vite build、bundle budget 通过。

工作树 `dirty=false`，无失败项。

## 5. Kali 真实回读与执行

Kali 仓库同步到 clean `0fea35c7d`。相关 W3/closure/process-group 测试在 Kali 上
`38 passed`（Linux 下无 Windows skip），控制面 `/health` 为
`status=ok, build_revision=0fea35c7d`。

真实工作区探测结果：

| 能力 | 真实执行结果 | 产物与投影 |
| --- | --- | --- |
| `reverse.ghidra.decompile` | 导入真实 gcc ELF，Ghidra 返回函数 `add` 与 74 字符伪代码 | `.netsec-output` 导出文件存在；normalizer 产出 `binary_artifact`、`binary_function`、`decompiled_from` |
| `mobile.apk.decompile` | JADX 处理真实 Java JAR，返回 1 个 source、1 个 class、3 个 method 声明 | 有界源码 ZIP 存在；产出 mobile source/class/method 及对应关系 |
| `pwn.libc.inspect` | 真实 libc：glibc `2.42`，Build ID `e0715e6b2fc508102cc2100d3d25a1aa4eb676f9`，发现 19 个 heap/control-flow 符号 | 产出 binary artifact、symbols 与 `contains_symbol` |
| `vuln.semgrep.scan` | Semgrep `1.190.0` 对 `os.system(input())` 返回 1 条真实 taint result | 原始 JSON 报告存在；产出 vulnerability asset/coverage/signal |
| `vuln.afl.fuzz` | 12 秒运行 43,992 次执行，保存 2 个 crash、1 个 queue 样本 | 输出归档存在；产出 fuzz campaign/crash 与 fuzz coverage/signal |
| `adversarial.telemetry.tail/socket` | 文件增量读取 1 条 EVE；Linux Unix socket 捕获 1 条 Zeek notice | 产出 telemetry source/connector、network endpoint、alert/notable signals |
| `adversarial.callback.listener` | 实际 loopback 收发 21 bytes，SHA-256 为 `a465780193d65ec359e1768ab7472841719cb6c8307b6c116e77bf73acb7583f`，stop 后 `running=false` | 产出 listener、payload、`received_callback`，无孤儿进程 |
| `repair.project.inspect` | 解析 6 个真实 manifest，生成 4 条 build edge，覆盖 npm/pnpm/TypeScript/Maven/Gradle | 产出 manifest/project/command、三类 project coverage 与 15 条关系 |
| `network.tunnel.forward` | 经真实 sshd 建立 loopback SSH local-forward；验证 listener，HTTP 返回 `NETSEC_W3_TUNNEL_OK`，stop 后监听关闭 | 临时测试公钥从 `~/.ssh/authorized_keys` 完整恢复，无残留 `ssh -N -T` 进程 |

API 回读：

- `/tool-inventory?environment_profile=kali-full`：9 个 W3 capability 全部
  `callable=true`，`analyzeHeadless/jadx/readelf/semgrep/afl-fuzz/ssh` 依赖均为
  `available`；metrics 为 builtin `17/17`、adapter `106/107`、`missing_count=1`；
- `/runtime-v3/operator/environment-profiles/kali-full/readiness?probe=true`：
  process runner、browser runtime、Python worker 检查均符合环境语义，能力计数
  `122 available / 0 unverified / 1 unavailable`；唯一不可用项仍为缺少 SageMath 的
  `crypto.sage.factor`，没有伪造为 available。

## 6. 实测发现并修复的根因

1. **Ghidra 隐藏路径拒绝**：Ghidra 不允许项目路径中出现以 `.` 开头的元素；项目临时目录改到
   无隐藏元素的系统临时路径，结构化输出仍持久化到工作区 `.netsec-output/`，并把
   stdout/stderr 同时保留在错误诊断中。
2. **AFL 可执行路径与工具链 ABI**：AFL 不接受未带路径前缀的裸相对目标名，改为绝对工作区
   路径；发行包的编译插件与宿主 LLVM 版本不一致时明确使用匹配的编译插桩路径。
3. **POSIX 进程组清理**：`InteractiveProcessSession`/`PersistentProcessSession` 未建立独立
   进程组，导致 callback listener、SSH tunnel 和子进程在 stop 后短暂或长期成为孤儿。
   POSIX 下现在为会话创建新 session/process group，关闭时终止整组；Windows 继续使用进程树
   清理。Kali 的隧道 stop 已从“端口短暂仍开放”修正为立即关闭。
4. **临时产物不可用**：Semgrep 原始报告、Ghidra 导出、JADX 源码和 AFL 崩溃样本不再只存在于
   随即删除的临时目录；它们按上限保存到任务工作区 `.netsec-output/` 并带哈希/截断状态。

## 7. 阶段清理

按仓库生命周期工具先 dry-run 后执行：

- 本机 `.tmp` 清理释放约 8.85 MB；13 个历史空目录因 Windows 访问控制被保护并保持不动；
- Kali 仓库 `.tmp` 与 `runtime/tmp` 清理释放 16,391,414 bytes；
- Kali `/tmp` 中的安装包/临时 apt 索引/探针脚本以及 Go module/build cache 清理约 3.6 GB；
  `osv-scanner --version` 在清理后仍可执行；已安装工具、durable config/secrets/state 和
  审计证据保留。

## 8. 剩余边界

- Reverse/Pwn：不包含自动 heap exploit 生成、调试器自动化和更深 DEX/dataflow holdout；
- Vulnerability Discovery：不包含 whole-program taint 和自动 fuzz harness 生成；
- Adversarial：不包含完整第三方 C2 框架适配、多主机 beacon 场景和外部检测 holdout；
- Pentesting/E2E：本次只验证单次 SSH loopback local-forward；多主机/多跳 live attack chain
  和官方外部拓扑仍归 G5.4B/post-release；
- Kali readiness 中 SageMath 仍 unavailable，按 `environment_preflight` 契约保持诚实状态。

