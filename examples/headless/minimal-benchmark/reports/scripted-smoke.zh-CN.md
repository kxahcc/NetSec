# 最小 Headless Benchmark 冒烟报告

这是一次确定性 scripted smoke test。它验证 competition task manifest、隔离工作区、
本地精确 flag evaluator、证据与报告打包链路。

该次运行不包含模型推理；真实模型求解请使用 `task.live.yaml`。
