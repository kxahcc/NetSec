# NetSec Agent Runtime V3 部署资产

普通本地安装请从 [首次本地启动](../docs/tutorials/first-local-run.md) 开始；Kali、生产运维、升级与清理
使用 [部署并运维 Kali 服务](../docs/how-to/deploy-and-operate-kali.md)。本文件只索引 `deploy/` 下的脚本。

## 标准入口

干净的 Git checkout：

```text
netsec init
netsec doctor --probe
netsec serve
```

Kali 主机：

```bash
bash deploy/scripts/kali/bootstrap-kali-product.sh
bash deploy/scripts/kali/start-control-plane.sh
```

## 脚本索引

| 脚本/资产 | 职责 |
| --- | --- |
| `deploy/scripts/kali/bootstrap-control-plane.sh` | 创建 Python 环境、安装依赖、构建 Web、执行 smoke 检查并输出 `/app/` 地址 |
| `deploy/scripts/kali/bootstrap-kali-product.sh` | 按顺序准备控制面、Knowledge 栈和固定版本 MCP |
| `deploy/compose/knowledge-stack.yaml` | 仅回环的 PostgreSQL/pgvector、OpenSearch、Neo4j 与 TEI 服务 |
| `deploy/scripts/kali/bootstrap-knowledge-stack.sh` | 生成服务凭据、启停 Knowledge 栈、持久化连接设置并应用幂等迁移 |
| `deploy/scripts/kali/bootstrap-mcp-connectors.sh` | 安装固定 stdio MCP 包、启用连接器并探测/导入工具 schema |
| `deploy/scripts/kali/run-mcp-connector.sh` | 用最小环境和连接器白名单凭据启动受管 MCP server |
| `deploy/scripts/kali/import-cyberstrike-knowledge.sh` | 通过 Knowledge ingestion API 幂等导入已准备语料 |
| `deploy/scripts/kali/check-tooling.sh` | 以文本或 JSON 检查 Kali 工具可用性 |
| `deploy/scripts/kali/verify-package.sh` | 在部署前只读验证发布包 manifest、哈希与 SBOM |
| `deploy/scripts/host/prepare-runtime-v3-kali-release.ps1` | Windows 端测试/Web 构建/发布预检 |
| `deploy/scripts/host/package-runtime-v3-for-kali.ps1` | 从干净 HEAD 生成带 manifest、SBOM 和 SHA256 的发布归档 |

## 安装层

`bootstrap-control-plane.sh` 默认使用 `full` 兼容层，也可用 `NETSEC_INSTALL_PROFILE` 选择：

- `core`：仅 Runtime 核心依赖（Pydantic/PyYAML）；
- `control-plane`：FastAPI/SQLAlchemy 等产品控制面基础；
- `production`：增加模型、浏览器、Knowledge 与能力依赖，不含开发测试依赖；
- `full`：`production` + 开发测试依赖。

缺少的可选能力应在 readiness/tool inventory 中显示，而不是在 solve loop 中自动安装。

## 配置与生成物边界

只读产品默认值在 `configs/runtime-v3/` 与 `configs/shared/`。操作员配置、写密钥和运行状态位于
`runtime/{config,secrets,state}`，不得提交 Git 或复制进发布包。

`.venv`、`apps/web/node_modules`、`apps/web/dist`（除非发布脚本显式嵌入）、`.tmp`、`runtime`、
`artifacts`、`output` 与 `ref` 都是生成/运行状态，不属于源码归档内容。

## 发布包

Windows 构建与打包：

```powershell
npm --prefix apps/web run build
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/prepare-runtime-v3-kali-release.ps1
powershell -ExecutionPolicy Bypass -File deploy/scripts/host/package-runtime-v3-for-kali.ps1
```

Kali 先验证再启动：

```bash
unzip <package>.zip -d netsec-agent-runtime-v3
cd netsec-agent-runtime-v3
bash deploy/scripts/kali/verify-package.sh --strict-clean
```

脚本的命令与版本管理流程见 [CLI 参考](../docs/reference/cli.md) 与
[版本与发布](../docs/how-to/release-and-versioning.md)。
