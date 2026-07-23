# NetSec Agent Framework

This package is the V2 framework integration layer. It keeps NetSec-owned contracts, evidence, scope, policy, Tool Runtime, Knowledge and Skill stores stable, while allowing mature agent frameworks to own orchestration glue.

Initial targets:

- LangGraph for stateful multi-agent graphs, stage routing, repair, resume and handoff control flow.
- LangChain for prompt templates, model/tool/retriever adapters, Runnable/LCEL glue and framework-compatible function tools.

The package is intentionally an adapter layer, not a new product shell. Web Asset Intelligence and Host Pentest remain NetSec business stages.
