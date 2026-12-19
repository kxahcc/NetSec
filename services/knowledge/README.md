# Knowledge Service

`netsec_knowledge_service` provides the knowledge registry, ingestion,
document parsing, embeddings, hybrid retrieval, graph/index projections and
the control-plane knowledge APIs.

Data lives under `knowledge/` and runtime-persisted state under `runtime/`;
knowledge content is not embedded in Agent core code.

Repository rules: [docs/design/repository-architecture.md](../../docs/design/repository-architecture.md).
