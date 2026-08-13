# NetSec Agent V2

面向授权安全测试的智能 Agent 平台：从资产攻击面识别到 Host 深测、漏洞验证与报告，由 LangGraph 编排、LLM 驱动的端到端渗透测试工作流。

![NetSec Agent V2 控制台](docs/screenshot-home.png)

## 核心能力

- **两阶段测试模型**：Stage 1 资产/Web 攻击面识别 → Stage 2 Host 深测（Web 漏洞挖掘与端口服务验证双分支汇合）
- **Agent 编排**：LangGraph 状态机 + 工具循环 + 自动契约纠正与有限重试，节点级证据绑定
- **证据驱动**：L1-L5 证据等级、独立 Evidence Judge、Canary、PoC 契约、OOB 回调验证
- **增强组件**：Skills 按需加载、Knowledge/RAG、知识图谱、MCP 连接器、多角色与子 Agent
- **完整前端**：会话、任务中心、资产图谱、探测看板、报告审核发布、知识/技能管理

## 快速开始

```bash
# 安装依赖
pip install -r requirements.txt

# 配置模型与数据库（详见 docs/Kali部署与人工验证指南.md）
# 启动控制面
python -m netsec_control_plane --host 127.0.0.1 --port 8000
```

打开 http://127.0.0.1:8000/app/ 创建任务并输入授权目标。

## 文档

| 文档 | 内容 |
| --- | --- |
| 系统说明 | 定位、分层架构、生命周期与产品形态（含图） |
| 系统设计白皮书 | 完整设计：基础层/编排层/增强层、一帧生命周期逐项说明 |
| 用户使用手册 | Web 各页面操作与含义 |
| Kali 部署与人工验证指南 | 环境部署与人工验证 |

## 项目结构

```
agent/                      Agent 核心（工具注册表、执行器、LLM、Skills、证据）
apps/web/                   Web 前端（React + Ant Design）
services/api/netsec_control_plane/  控制面（编排、任务、报告、遥测）
services/agent-framework/   LangGraph 图定义与执行
services/knowledge-service/ 知识库/RAG/知识图谱服务
configs/                    工具注册表、运行时配置
docs/                       文档与截图
```

## 状态

- 当前聚焦：真实靶场验证收口、测试效率优化（缓存命中、节点轮次、工具利用深度）
- 安全边界：仅限授权目标；所有执行受 RoE、风险模式与人工门控制