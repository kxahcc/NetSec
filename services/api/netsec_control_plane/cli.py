from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_KNOWLEDGE_SERVICE_ROOT = Path(__file__).resolve().parents[2] / "knowledge-service"
if str(_KNOWLEDGE_SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(_KNOWLEDGE_SERVICE_ROOT))
from netsec_knowledge_service import KnowledgeEmbeddingConfig

from .app import create_app
from .flow_eval import FlowEvalRequest, run_flow_eval_scenario
from .model_config import ModelProviderDefaults, model_defaults_from_env
from .server import ServerSettings, require_safe_bind


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the NetSec Agent V2 control plane")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host. Non-loopback requires --auth-enabled.")
    parser.add_argument("--port", type=int, default=8765, help="Bind port")
    parser.add_argument("--auth-enabled", action="store_true", help="Declare that external access is protected by auth")
    parser.add_argument(
        "--database-url",
        default=os.getenv("NETSEC_V2_DATABASE_URL"),
        help="Optional SQLAlchemy database URL. Uses in-memory alpha store when omitted.",
    )
    parser.add_argument(
        "--runtime-config",
        default=os.getenv("NETSEC_V2_RUNTIME_CONFIG", "configs/lab.example.yaml"),
        help="Target-agnostic NetSec runtime config passed to Host Agent integration setup.",
    )
    parser.add_argument(
        "--model-provider",
        default=os.getenv("NETSEC_V2_LLM_PROVIDER"),
        help="Default LLM provider passed to Host Agent runs, e.g. deepseek_official or ollama.",
    )
    parser.add_argument(
        "--model-name",
        default=os.getenv("NETSEC_V2_LLM_MODEL"),
        help="Default model name passed to Host Agent runs.",
    )
    parser.add_argument(
        "--model-base-url",
        default=os.getenv("NETSEC_V2_LLM_BASE_URL"),
        help="Default provider base URL passed to Host Agent runs.",
    )
    parser.add_argument(
        "--model-api-path",
        default=os.getenv("NETSEC_V2_LLM_API_PATH"),
        help="Default provider API path passed to Host Agent runs.",
    )
    parser.add_argument(
        "--model-auth-env",
        default=os.getenv("NETSEC_V2_LLM_AUTH_ENV"),
        help="Environment variable name that contains the provider API key. The key value is never exposed.",
    )
    parser.add_argument(
        "--knowledge-embedding-provider",
        choices=("disabled", "hash", "ollama", "openai_compatible"),
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_PROVIDER", "disabled"),
        help="Embedding provider for Knowledge reindexing. Defaults to disabled.",
    )
    parser.add_argument(
        "--knowledge-embedding-model",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_MODEL", "bge-m3"),
        help="Embedding model name, e.g. bge-m3 for Ollama.",
    )
    parser.add_argument(
        "--knowledge-embedding-base-url",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_BASE_URL", "http://127.0.0.1:11434"),
        help="Embedding provider base URL.",
    )
    parser.add_argument(
        "--knowledge-embedding-api-path",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_API_PATH"),
        help="OpenAI-compatible embedding API path. Defaults to /v1/embeddings for that provider.",
    )
    parser.add_argument(
        "--knowledge-embedding-auth-env",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_AUTH_ENV"),
        help="Environment variable containing the embedding API key. The value is never exposed.",
    )
    parser.add_argument(
        "--knowledge-embedding-dimension",
        type=int,
        default=int(os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_DIMENSION", "1024")),
        help="Expected embedding dimension for local/offline providers and pgvector DDL guidance.",
    )
    parser.add_argument(
        "--knowledge-embedding-batch-size",
        type=int,
        default=int(os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_BATCH_SIZE", "32")),
        help="Batch size used when embedding Knowledge chunks during reindex.",
    )
    parser.add_argument(
        "--run-flow-eval",
        choices=("domain_to_host_handoff_dry_run",),
        help="Run an isolated offline V2 flow evaluation and exit instead of starting the server.",
    )
    parser.add_argument(
        "--flow-eval-root-domain",
        default=os.getenv("NETSEC_V2_FLOW_EVAL_ROOT_DOMAIN", "example.test"),
        help="Root domain used by --run-flow-eval.",
    )
    parser.add_argument(
        "--flow-eval-subdomain",
        action="append",
        default=[],
        help="Subdomain fixture for --run-flow-eval. May be passed multiple times.",
    )
    return parser


def settings_from_args(args: argparse.Namespace) -> ServerSettings:
    env_defaults = model_defaults_from_env()
    model_defaults = ModelProviderDefaults(
        provider=args.model_provider or env_defaults.provider,
        model=args.model_name or env_defaults.model,
        base_url=args.model_base_url or env_defaults.base_url,
        api_path=args.model_api_path or env_defaults.api_path,
        auth_env=args.model_auth_env or env_defaults.auth_env,
    )
    return ServerSettings(
        host=args.host,
        port=args.port,
        auth_enabled=args.auth_enabled,
        database_url=args.database_url,
        runtime_config_path=args.runtime_config,
        model_defaults=model_defaults,
        knowledge_embedding=KnowledgeEmbeddingConfig(
            provider=args.knowledge_embedding_provider,
            model=args.knowledge_embedding_model,
            base_url=args.knowledge_embedding_base_url,
            api_path=args.knowledge_embedding_api_path,
            auth_env=args.knowledge_embedding_auth_env,
            dimension=args.knowledge_embedding_dimension,
            batch_size=args.knowledge_embedding_batch_size,
        ),
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.run_flow_eval:
        result = run_flow_eval_scenario(
            FlowEvalRequest(
                scenario=args.run_flow_eval,
                root_domain=args.flow_eval_root_domain,
                discovered_subdomains=tuple(args.flow_eval_subdomain or ()),
            )
        )
        print(json.dumps(result.model_dump(mode="json"), ensure_ascii=False, indent=2))
        return 0 if result.status == "passed" else 1

    settings = settings_from_args(args)
    try:
        require_safe_bind(settings)
    except ValueError as exc:
        print(f"Refusing to start NetSec V2 control plane: {exc}", file=sys.stderr)
        return 2

    try:
        import uvicorn
    except ImportError:
        print("uvicorn is required to run the V2 control plane. Install requirements.txt first.", file=sys.stderr)
        return 1

    app = create_app(settings=settings)
    print(f"NetSec V2 control plane: http://{settings.host}:{settings.port}/console/operator-console.html")
    if settings.database_url:
        print("Control-plane store: SQL database")
    else:
        print("Control-plane store: in-memory alpha store")
    print(f"Default Host Agent model: {settings.model_defaults.provider}/{settings.model_defaults.model}")
    print(
        "Knowledge embedding: "
        f"{settings.knowledge_embedding.provider}/{settings.knowledge_embedding.model}"
    )
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
