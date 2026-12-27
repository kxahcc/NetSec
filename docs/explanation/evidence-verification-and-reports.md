# 证据、判定与报告

安全和工程 Agent 的最终结果不能只由模型“说已经完成”来证明。Runtime V3 把观察、证据、主张、判定
和报告拆成可追溯对象。

## 对象链

```text
Action -> Observation -> Artifact -> Evidence -> Claim -> Verdict -> Finding -> Report
```

- **Observation**：工具或环境的执行结果与结构化摘要；
- **Artifact**：原始输出、文件、日志或其不可变副本，带哈希、大小与存储位置；
- **Evidence**：将目标、观察、产物和来源绑定后的证明对象；
- **Claim**：模型提交的主张，例如漏洞、状态或完成声明；
- **Verdict**：独立 Judge 或官方 Evaluator 对证据是否支持主张的判定；
- **Finding**：通过证据与判定收口的 canonical 结果；
- **Report**：引用 Finding/Evidence/Run 的最终可读交付。

## 独立证据与判定

模型负责提出 claim，平台负责验证。Evidence 必须可回查形态、来源、时间、Run/AgentInstance 与哈希；
Judge 不能凭模型叙述补足不存在的目标证据。对于 CTF/benchmark，官方 Evaluator 的 accepted 结果是
独立权威，不能由模型自行宣称。

同一主张只能形成一个 canonical Finding。多个 Run 的项目资产、覆盖与发现通过稳定身份聚合，不把
所有原始输出重新贴进总览。

## 清理与可证明终态

有副作用的动作需要 baseline、补偿性 rollback 和同路径 post-rollback readback。只有这些证据共同
成立，mutation 才算 cleaned；单独一次 rollback 响应不够。

终态前必须确认：

- 无仍在执行的任务、lease 或 pending claim；
- 必要清理已完成或如实标记未验证；
- 报告链走完模型叙述或确定性 fallback；
- 预算/Provider/合同失败不被改写成任务成功。

详细合同见 [05-outcome-verification-evaluator.md](../runtime-v3-contracts/05-outcome-verification-evaluator.md)
和 [15-phase-4-evidence-judge-reporter.md](../runtime-v3-contracts/15-phase-4-evidence-judge-reporter.md)。

