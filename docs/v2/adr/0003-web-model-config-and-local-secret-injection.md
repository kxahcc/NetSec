# ADR-0003：Web 模型配置与本地 secret 注入

状态：ACCEPTED  
日期：2026-07-21

## 背景

V2 需要支持 DeepSeek、Ollama 和其它 OpenAI-compatible provider。用户希望模型供应商、模型名、base URL、API path 和 key 可以在 Web 界面中配置，而不是只能修改命令行或 YAML。系统同时必须避免把 API key 暴露到前端响应、审计事件、数据库普通字段或 git。

## 决策

V2 alpha 采用“Web 可编辑配置 + 本地 ignored runtime 文件 + Host Agent 启动时环境注入”的方式：

- 非 secret 配置写入 `runtime/config/model-provider.json`。
- API key 写入 `runtime/secrets/model-provider.env`，只保存为指定 `auth_env` 的本地环境变量值。
- `/model-provider` API 返回 provider、model、base URL、API path、auth env、configured 状态和配置文件路径，不返回 key。
- Operator Console 提供表单配置 provider/model/base URL/API path/auth env/key，并支持清除本地 key。
- Host run prepare 会把 provider/model/base URL/API path/auth env 映射到 V1 CLI 参数。
- Host run start 时由 scheduler 从本地 secret 文件读取 key，并注入子进程环境。
- `runtime/` 已被 `.gitignore` 排除。

## 理由

该方案贴近成熟 Agent 产品常见做法：Web 提供可操作配置入口，执行侧通过本地 secret 或环境注入获得凭据，审计流只记录配置元数据。它适合当前 Kali 单机 alpha，也方便后续替换为 Keyring、Vault、容器 secret 或 PentAGI 风格 provider settings。

## 后果

- 当前 alpha 可直接从 Web 配置 DeepSeek 或其它 provider，并启动 Host Agent 使用该配置。
- key 不会出现在 API 响应、Host invocation 命令或 git 中。
- 本地 secret 文件需要由操作者保护；非回环 Web 访问在正式认证前仍应关闭。
- 后续 P8 硬化阶段需要接入正式认证、权限控制、配置变更审计脱敏、Keyring/Vault 和角色级 provider/budget/fallback。
