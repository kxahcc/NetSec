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
from .model_config import LocalModelConfigStore, ModelProviderDefaults, model_defaults_from_env
from .server import ServerSettings, LOOPBACK_HOSTS, require_safe_bind
from .auth_backend import AuthBackend
from .auth_users import AuthConfig, validate_password
from .auth_store import SqlUserStore
from .sql_store import SqlControlPlaneStore as _ResetSqlStore
from .system_config import LocalSystemConfigStore


def reset_admin_password(settings: ServerSettings, *, new_password: str | None = None) -> int:
    """Explicit admin password reset for local loopback operation.

    Unlike the bootstrap path this never creates a user and never touches an
    existing password implicitly: the operator asked for this exact mutation.
    """

    if str(settings.host) not in LOOPBACK_HOSTS:
        print("Refusing to reset admin password: --reset-admin-password requires a loopback bind.", file=sys.stderr)
        return 2
    if not settings.database_url:
        print("Refusing to reset admin password: no persistent user store (database_url) is configured.", file=sys.stderr)
        return 2
    store = _ResetSqlStore(settings.database_url)
    user_store = SqlUserStore(store.engine)
    if new_password is None:
        import getpass

        new_password = getpass.getpass("New admin password: ")
    try:
        validate_password(new_password)
    except ValueError as exc:
        print(f"Refusing to reset admin password: {exc}", file=sys.stderr)
        return 1
    user = user_store.get_user_by_username(settings.admin_username)
    if user is None:
        print(f"No admin user '{settings.admin_username}' exists yet; nothing to reset.", file=sys.stderr)
        return 1
    backend = AuthBackend(user_store, AuthConfig(secret="reset-only", allow_self_registration=False))
    backend.reset_password_admin(user_id=user.user_id, new_password=new_password)
    print(f"Admin password for '{settings.admin_username}' reset successfully.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the NetSec Agent V2 control plane")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host. Non-loopback requires --auth-enabled.")
    parser.add_argument("--port", type=int, default=8000, help="Bind port")
    parser.add_argument("--auth-enabled", action="store_true", help="Declare that external access is protected by auth")
    parser.add_argument(
        "--allow-self-registration",
        action="store_true",
        help="Allow visitors to self-register accounts (default: admin creates users)",
    )
    parser.add_argument(
        "--dev-default-admin-password",
        action="store_true",
        default=os.getenv("NETSEC_DEV_ADMIN_DEFAULT") in {"1", "true", "yes", "on"},
        help=(
            "Bootstrap the first admin with the local development password "
            "admin/admin123 (loopback bind only; ignored once the user exists). "
            "Equivalent env: NETSEC_DEV_ADMIN_DEFAULT=1"
        ),
    )
    parser.add_argument(
        "--reset-admin-password",
        nargs="?",
        const="__prompt__",
        default=None,
        metavar="NEW_PASSWORD",
        help="Reset the existing admin password explicitly (loopback bind only) and exit.",
    )
    parser.add_argument(
        "--database-url",
        default=os.getenv("NETSEC_V2_DATABASE_URL"),
        help="Explicit SQLAlchemy database URL override. Normally configure storage from the Web settings page.",
    )
    parser.add_argument(
        "--system-config-path",
        default=os.getenv("NETSEC_V2_SYSTEM_CONFIG", "runtime/config/system.json"),
        help="Web-managed non-secret runtime configuration document.",
    )
    parser.add_argument(
        "--system-secret-path",
        default=os.getenv("NETSEC_V2_SYSTEM_SECRETS", "runtime/secrets/system.env"),
        help="Web-managed local secret environment file.",
    )
    parser.add_argument(
        "--langgraph-checkpoint-uri",
        default=os.getenv("NETSEC_V2_LANGGRAPH_CHECKPOINT_URI"),
        help=(
            "Optional dedicated LangGraph checkpoint URI. Defaults to the configured PostgreSQL URL, "
            "or runtime/state/langgraph-checkpoints.sqlite3 for a standalone deployment."
        ),
    )
    parser.add_argument(
        "--runtime-config",
        default=os.getenv("NETSEC_V2_RUNTIME_CONFIG", "configs/shared/runtime.defaults.yaml"),
        help="Target-agnostic NetSec runtime config passed to Host Agent integration setup.",
    )
    parser.add_argument(
        "--tools-path",
        default=os.getenv("NETSEC_V2_TOOLS_PATH", "configs/shared/tool-registry.yaml"),
        help="Tool Runtime registry path used by control-plane inspections and Agent workers.",
    )
    parser.add_argument(
        "--model-provider",
        default=os.getenv("NETSEC_V2_LLM_PROVIDER"),
        help="Default LLM provider passed to Host Agent runs, e.g. deepseek_official or ollama.",
    )
    parser.add_argument(
        "--model-backend",
        default=os.getenv("NETSEC_V2_LLM_BACKEND"),
        help="Default provider backend, e.g. auto, litellm, openai_compatible.",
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
        "--model-config-path",
        default=os.getenv("NETSEC_V2_MODEL_CONFIG_PATH", "runtime/config/model-provider.json"),
        help="Local model/provider routing document written by the Web configuration flow.",
    )
    parser.add_argument(
        "--model-secret-path",
        default=os.getenv("NETSEC_V2_MODEL_SECRET_PATH", "runtime/secrets/model-provider.env"),
        help="Local write-only model secret file written by the Web configuration flow.",
    )
    parser.add_argument(
        "--knowledge-embedding-provider",
        choices=("disabled", "hash", "ollama", "openai_compatible"),
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_PROVIDER"),
        help="Explicit embedding provider override. Normally configure this from the Web settings page.",
    )
    parser.add_argument(
        "--knowledge-embedding-model",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_MODEL"),
        help="Embedding model name, e.g. bge-m3 for Ollama.",
    )
    parser.add_argument(
        "--knowledge-embedding-base-url",
        default=os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_BASE_URL"),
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
        default=int(os.environ["NETSEC_V2_KNOWLEDGE_EMBEDDING_DIMENSION"])
        if os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_DIMENSION")
        else None,
        help="Expected embedding dimension for local/offline providers and pgvector DDL guidance.",
    )
    parser.add_argument(
        "--knowledge-embedding-batch-size",
        type=int,
        default=int(os.environ["NETSEC_V2_KNOWLEDGE_EMBEDDING_BATCH_SIZE"])
        if os.getenv("NETSEC_V2_KNOWLEDGE_EMBEDDING_BATCH_SIZE")
        else None,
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
    parser.add_argument(
        "--interaction-callback-host",
        default=os.getenv("NETSEC_V2_INTERACTION_CALLBACK_HOST", "127.0.0.1"),
        help="Bind address for the OOB interaction/callback listener (0.0.0.0 when lab targets are on other hosts).",
    )
    parser.add_argument(
        "--interaction-callback-port",
        type=int,
        default=int(os.getenv("NETSEC_V2_INTERACTION_CALLBACK_PORT", "19090")),
        help="Port for the in-process OOB interaction/callback listener.",
    )
    parser.add_argument(
        "--interaction-callback-public-url",
        default=os.getenv("NETSEC_V2_INTERACTION_CALLBACK_PUBLIC_URL", ""),
        help="Public base URL (e.g. http://203.0.113.10:19090) targets can reach; defaults to http://127.0.0.1:PORT/.",
    )
    parser.add_argument(
        "--interaction-callback-ldap-port",
        type=int,
        default=int(os.getenv("NETSEC_V2_INTERACTION_CALLBACK_LDAP_PORT", "1389")),
        help="Port for the LDAP OOB callback listener (JNDI/Log4Shell class callbacks).",
    )
    parser.add_argument(
        "--interaction-callback-dns-domain",
        default=os.getenv("NETSEC_V2_INTERACTION_CALLBACK_DNS_DOMAIN", ""),
        help="Authoritative DNS domain for DNS OOB callbacks (e.g. cb.example.com); NS must point at this Kali host.",
    )
    parser.add_argument(
        "--interaction-callback-dns-port",
        type=int,
        default=int(os.getenv("NETSEC_V2_INTERACTION_CALLBACK_DNS_PORT", "53")),
        help="UDP port for the DNS OOB callback listener (default 53).",
    )
    return parser


def settings_from_args(args: argparse.Namespace) -> ServerSettings:
    system_config_store = LocalSystemConfigStore(
        config_path=Path(args.system_config_path),
        secret_path=Path(args.system_secret_path),
        defaults_path=Path(args.runtime_config),
    )
    saved_system_config = system_config_store.get_document()
    saved_embedding = saved_system_config.embedding
    env_defaults = model_defaults_from_env()
    model_defaults = ModelProviderDefaults(
        provider=args.model_provider or env_defaults.provider,
        backend=args.model_backend or env_defaults.backend,
        model=args.model_name or env_defaults.model,
        base_url=args.model_base_url or env_defaults.base_url,
        api_path=args.model_api_path or env_defaults.api_path,
        auth_env=args.model_auth_env or env_defaults.auth_env,
    )
    return ServerSettings(
        host=args.host,
        port=args.port,
        auth_enabled=args.auth_enabled,
        allow_self_registration=args.allow_self_registration,
        dev_default_admin_password=args.dev_default_admin_password,
        database_url=args.database_url or system_config_store.effective_database_url(saved_system_config),
        langgraph_checkpoint_uri=args.langgraph_checkpoint_uri,
        runtime_config_path=args.runtime_config,
        tools_path=args.tools_path,
        model_defaults=model_defaults,
        model_config_path=args.model_config_path,
        model_secret_path=args.model_secret_path,
        knowledge_embedding=KnowledgeEmbeddingConfig(
            provider=args.knowledge_embedding_provider or saved_embedding.provider,
            model=args.knowledge_embedding_model or saved_embedding.model,
            base_url=args.knowledge_embedding_base_url or saved_embedding.base_url,
            api_path=args.knowledge_embedding_api_path or saved_embedding.api_path,
            auth_env=args.knowledge_embedding_auth_env or saved_embedding.auth_env,
            dimension=args.knowledge_embedding_dimension or saved_embedding.dimension,
            batch_size=args.knowledge_embedding_batch_size or saved_embedding.batch_size,
            timeout_seconds=saved_embedding.timeout_seconds,
            max_retries=saved_embedding.max_retries,
            normalize=saved_embedding.normalize,
        ),
        knowledge_vector_index=saved_system_config.vector_index,
        knowledge_reranker=saved_system_config.reranker,
        knowledge_search_index=saved_system_config.search_index,
        knowledge_graph=saved_system_config.knowledge_graph,
        knowledge_object_storage=saved_system_config.object_storage,
        interaction_callback_host=args.interaction_callback_host,
        interaction_callback_port=args.interaction_callback_port,
        interaction_callback_public_url=args.interaction_callback_public_url,
        interaction_callback_ldap_port=args.interaction_callback_ldap_port,
        interaction_callback_dns_domain=args.interaction_callback_dns_domain,
        interaction_callback_dns_port=args.interaction_callback_dns_port,
        system_config_path=args.system_config_path,
        system_secret_path=args.system_secret_path,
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

    if args.reset_admin_password is not None:
        new_password: str | None = None if args.reset_admin_password == "__prompt__" else args.reset_admin_password
        return reset_admin_password(settings, new_password=new_password)

    try:
        import uvicorn
    except ImportError:
        print("uvicorn is required to run the V2 control plane. Install requirements.txt first.", file=sys.stderr)
        return 1

    app = create_app(settings=settings, enable_background_services=True)
    print(f"NetSec V2 Web: http://{settings.host}:{settings.port}/app/")
    if settings.database_url:
        backend = (
            "PostgreSQL/pgvector"
            if str(settings.database_url).startswith("postgresql")
            else "SQLite"
        )
        print(f"Control-plane store: SQL database ({backend})")
    else:
        print("Control-plane store: in-memory alpha store")
    try:
        effective_model = LocalModelConfigStore(
            settings.model_defaults,
            config_path=Path(settings.model_config_path),
            secret_path=Path(settings.model_secret_path),
        ).get_role_status("host_pentest")
        print(f"Default Host Agent model: {effective_model.provider}/{effective_model.model}")
    except Exception:
        print(f"Default Host Agent model: {settings.model_defaults.provider}/{settings.model_defaults.model}")
    print(
        "Knowledge embedding: "
        f"{settings.knowledge_embedding.provider}/{settings.knowledge_embedding.model}"
    )
    print(
        "Knowledge vector index: "
        + (
            "pgvector (PostgreSQL ANN)"
            if str(settings.database_url or "").startswith("postgresql")
            else "not enabled (SQLite knowledge store)"
        )
    )
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        timeout_graceful_shutdown=15,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
