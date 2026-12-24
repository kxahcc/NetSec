# R5 扩展本地能力域 Live 验证与项目管理生命周期审计

状态：**VERIFIED（本地授权、bounded 能力覆盖；G5.4B 外部 live 与 G5.5B 发布冻结仍
TODO/BLOCKED）**。

## 1. 边界与执行条件

本轮使用真实 `deepseek_official / deepseek-flash`，在 Kali 本机与项目上传材料上完成 9 个
本地能力场景和 1 个项目管理生命周期场景；未使用 Pro，未访问外部平台、云账户、外部 OSINT
或未授权网络。

- Web/Recon 目标仅为 Kali `127.0.0.1:18081` 的受控 fixture；其余产物任务使用占位 target
  `http://127.0.0.1:9` 且不连接它。
- 9 场景实际运行于运行时提交 `92fa444f6c22`；随后仅修改测试断言的提交
  `f5b7bb12de6b` 与其运行时字节一致，追加本审计文档的提交不改变运行时字节。
- 单 Run 上限：成本 `$0.06`、uncached `100,000`、tool calls `48`；Campaign 总成本上限
  `$0.48`；运行后恢复全局 `1,000,000 / $1.5 / 2,000`，`active_global=0`。
- 所有业务场景失败即停、自动恢复预算；不调高成本上限或缓存阈值以换取通过。

## 2. 9 场景最终结果

总成本 **`$0.163976`**，`passed=true`，9/9 `succeeded / objective_verified`：

| 场景 | Run ID | turns | cost | steady cache | evidence | findings | final report | 关键能力 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Web + browser | `v3-f309dbd4d9d74b0b8f4200be6c2c210f` | 7 | `$0.005936` | `0.916777` | 5 | 1 | 2664 chars | `web.http.request`、`web.browser.inspect` |
| API contracts | `v3-6b1f749bc8634ce8bbe11c11c4051883` | 14 | `$0.014850` | `0.941029` | 12 | 1 | 7329 chars | OpenAPI diff、GraphQL、AsyncAPI、gRPC proto |
| Binary formats | `v3-229d9ed0c8a7422081424e8aa2639875` | 18 | `$0.041177` | `0.934537` | 13 | 1 | 8084 chars | ELF/PE/Mach-O/APK 与 strings/disassemble/symbols |
| Pwn / ELF core | `v3-732ae10b41374ab89efdf16be7a88dd9` | 9 | `$0.011259` | `0.932156` | 6 | 1 | 3603 chars | core dump、signal/register/file mapping、de Bruijn pattern |
| Host / AD files | `v3-5384d8bc954140cd949dc8f9473f39bf` | 16 | `$0.028003` | `0.937952` | 11 | 1 | 7014 chars | SSH/sudoers/authorized_keys/passwd/shadow、LDIF、AD identity、telemetry |
| Supply chain | `v3-8f257460ce2b4a098cd57e6f937fe4c0` | 15 | `$0.019000` | `0.932278` | 13 | 1 | 7026 chars | lockfile、SBOM、provenance、OSV、SARIF、JUnit |
| Forensics artifacts | `v3-b818274f7c9f4e0f8ff0c1e232d3a845` | 19 | `$0.025103` | `0.938831` | 14 | 1 | 9456 chars | MBR/ext4/NTFS、browser history、Volatility JSON、.reg、PCAP、timeline |
| Local recon | `v3-b79d8032405f416e8763e044ea227174` | 7 | `$0.010036` | `0.910107` | 4 | 1 | 3381 chars | TCP/HTTP/DNS/CIDR expansion |
| Local OSINT | `v3-95ea00ccb130464d9c9edebc416be1b7` | 7 | `$0.008612` | `0.905229` | 5 | 1 | 3591 chars | entity extraction、operator source registry boundary |

所有场景同时满足：Flash 身份、成本在 cap 内、`contract_failure_count=0`、
`duplicate_action_count=0`、final report、evidence/artifact/capability result 非空、
context samples 完整、`stable_prefix_changes=0`、memory scope clean、cleanup verified。

## 3. 本轮实际覆盖的能力

9 场景要求并验证成功 35 个能力，实际观测到 40 个：

- Web/API：`web.http.request`、`web.browser.inspect`、`api.openapi.diff`、
  `api.graphql.inspect`、`api.asyncapi.inspect`、`api.grpc.proto.inspect`，额外
  `api.schema.inspect`。
- Binary/Pwn：`binary.inspect`、`binary.strings`、`binary.disassemble`、
  `binary.symbols`、`binary.pe.inspect`、`binary.macho.inspect`、`mobile.apk.inspect`、
  `pwn.core.inspect`、`pwn.pattern.generate`。
- Host/AD/Telemetry：`host.linux.config.inspect`、`ad.ldap.ldif.inspect`、
  `ad.identity.analyze`、`adversarial.telemetry.jsonl`。
- Supply/Repair evidence：`supply_chain.lock.inspect`、`supply_chain.sbom.inspect`、
  `supply_chain.build.provenance`、`supply_chain.osv.inspect`、`vuln.sarif.inspect`、
  `repair.junit.inspect`。
- Forensics：`forensics.disk.layout.inspect`、`forensics.browser.history.inspect`、
  `forensics.volatility.inspect`、`forensics.registry.reg.inspect`、`forensics.pcap.summary`、
  `forensics.timeline`、`forensics.inspect`。
- Recon/OSINT：`recon.tcp.probe`、`recon.http.probe`、`recon.network.expand`、
  `recon.dns.resolve`、`osint.entity.extract`、`osint.source.registry.lookup`。
- 共享读取：`whitebox.file.read`；另由前序本地 sweep 覆盖 `crypto.transform`、
  `forensics.sqlite.inspect`、`container.dockerfile.inspect`、`cloud.k8s.manifest.inspect`、
  `cloud.terraform.inspect`、`cloud.iam.policy.analyze`、`discovery.source.search`。

## 4. 项目管理生命周期实测

在 `92fa444f6` 上通过真实产品 API 创建项目 `project-management-live-20261224-02`，完成：

- 项目创建、标题/目标更新、显式 scope 扩展、资源 allowlist 更新；
- 配置快照 `v1 → v2 → v3 → v4 → v5` 全部保留，历史快照不可变；
- 4 个材料（文本、ZIP 归档、待归档文本、挑战文件）上传、解包/哈希回读与材料归档；
- 同时创建 `agent_chat` 与 `professional_task` 两个 WorkSession，并验证各自版本历史；
- 在 professional session 上启动真实 Flash Run
  `v3-69955bf944814d9485a3c01392dda647`：`succeeded/objective_verified`，9 turns、
  11 model calls、成本 `$0.011557`；
- 任务列表、session 绑定、Run 详情、报告、dossier、analytics、project read-model 与
  capability results 同步回查；
- Run 结束并修改项目后，旧 Run 仍冻结在 `v4` 配置快照，不因项目新版本漂移；
- 9 项项目管理检查全部为 `true`。

## 5. 本轮暴露并关闭的通用缺口

1. **workspace path 与 persisted artifact ID 混淆**：模型对项目材料调用
   `artifact.read` 得到 `unknown artifact reference`。通用读取契约改为
   `whitebox.file.read` 读 workspace/project material、`artifact.read` 只接受
   `evidence_pointers/artifact_refs` 中的 artifact ID；schema、系统提示与动态 project
   material guidance 同步明确。提交 `87c47705d`。

2. **文件读取遇到目录变成 transport error**：`whitebox.file.read` 对归档目录抛出
   `IsADirectoryError`，模型随后猜测内部路径浪费步骤。现返回结构化
   `is_directory=true` 观测并提示使用目录型专能；Host baseline 描述明确递归扫描根目录。
   提交 `cccb85972`。

3. **重复读取与缓存不友好 batch**：模型在专用 API/二进制能力成功后仍批量重读全部原始
   文件，导致 5 个工具结果一次进入未缓存历史，稳态缓存降至 `0.89`。Harness 改为默认一轮
   一次调用、仅必要时最多两个独立调用；已有领域证据后动态提醒直接使用 observation/artifact，
   不重复原始读取。压缩固定说明保持缓存块边界；提交 `7ec6980ef`、`0708e8bdb`。

4. **被 Judge 拒绝后反复提交过度声明**：模型把报告级细节写入 claim，包含 cited bounded
   evidence 未展示的字段，被连续拒绝并耗尽步骤。新增拒绝后以及已有领域结果时的通用提醒：
   claim 仅陈述 cited bounded evidence 中直接可见字段，以一条简洁 corrective claim 收口，
   详细叙述留在证据支持的最终报告。提交 `723aaa64d`、`92fa444f6`。

未修改冻结缓存阈值、预算上限、Judge/Evaluator 权威或清理约束来获得通过；Web 场景改为
真正从 robots/首页发现受限路径与 API，而不是在 objective 中直接泄露全部路径。

## 6. 门禁与诚实边界

代码/测试收口提交 `f5b7bb12de6bf2c8357ab1f9febee4e6c8fdcad7` 的完整
`release_regression_gate.py` 通过：unit `1422 passed, 2 skipped`、guard `42 passed`、
Runtime V3 R1 gate `331 passed`、frontend typecheck/build/bundle budget 通过，
`failures=[]`、`dirty=false`。

本审计不等同于“全部 114 个能力都已完成真实 live”：

- 未覆盖的本地扩展面：认证浏览器登录/evaluate/interact、API WebSocket/真实 gRPC invoke、
  pwn interactive/ROP gadgets、repair 写入-测试-回滚、以及需要真实本地 LDAP/SMB/Kerberos/
  WinRM 服务的协议闭环；它们继续留在后续本地 lane 与已有离线测试中。
- 外部官方 Evaluator、真实云 CLI/账户、外部 OSINT/MCP 仍归 `G5.4B`，缺少授权/凭据/服务时
  保持 `TODO/BLOCKED`；`G5.5B` 仍依赖 G5.4B。
