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
from .agent_worker_runner import AgentWorkerRunnerConfig, run_agent_worker_runner
from .worker_pool_runner import WorkerPoolRunnerConfig, run_worker_pool_runner
from .worker_pool_service_preflight import WorkerPoolServicePreflightConfig, run_worker_pool_service_preflight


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
        default=os.getenv("NETSEC_V2_RUNTIME_CONFIG", "configs/runtime.defaults.yaml"),
        help="Target-agnostic NetSec runtime config passed to Host Agent integration setup.",
    )
    parser.add_argument(
        "--tools-path",
        default=os.getenv("NETSEC_V2_TOOLS_PATH", "configs/tool-registry.yaml"),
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
        "--worker-pool-run",
        metavar="ENGAGEMENT_ID",
        help="Run an external safe worker-pool runner for an existing engagement instead of starting the server.",
    )
    parser.add_argument(
        "--agent-worker-run",
        metavar="ENGAGEMENT_ID",
        help="Run a production-shaped LLM tool-loop worker for an existing engagement instead of starting the server.",
    )
    parser.add_argument(
        "--worker-pool-preflight",
        metavar="ENGAGEMENT_ID",
        help="Run a read-only Kali worker-pool service preflight for an existing engagement and exit.",
    )
    parser.add_argument(
        "--control-plane-url",
        default=os.getenv("NETSEC_V2_CONTROL_PLANE_URL", "http://127.0.0.1:8000"),
        help="Control-plane URL used by --worker-pool-run.",
    )
    parser.add_argument(
        "--worker-pool-actor-id",
        default=os.getenv("NETSEC_V2_WORKER_POOL_ACTOR_ID", "worker_pool_runner"),
        help="Actor id recorded in worker-pool tick events.",
    )
    parser.add_argument(
        "--worker-pool-runner-id",
        default=os.getenv("NETSEC_V2_WORKER_POOL_RUNNER_ID", ""),
        help="Stable runner id shown in the Web worker-pool runner status panel. Defaults to hostname-pid.",
    )
    parser.add_argument(
        "--worker-pool-force-tick",
        action="store_true",
        help="Force a worker-pool tick even if the policy is disabled or paused.",
    )
    parser.add_argument(
        "--worker-pool-max-ticks",
        type=int,
        default=int(os.getenv("NETSEC_V2_WORKER_POOL_MAX_TICKS", "1")),
        help="Maximum runner ticks. Use 0 for continuous mode.",
    )
    parser.add_argument(
        "--worker-pool-interval",
        type=float,
        default=float(os.getenv("NETSEC_V2_WORKER_POOL_INTERVAL", "10")),
        help="Seconds between runner ticks in loop mode.",
    )
    parser.add_argument(
        "--worker-pool-continue-on-skip",
        action="store_true",
        help="Continue polling even when a tick is skipped because the pool is disabled or paused.",
    )
    parser.add_argument(
        "--worker-pool-disable-heartbeat",
        action="store_true",
        help="Disable worker-pool runner heartbeat events. Useful only for compatibility/debugging.",
    )
    parser.add_argument(
        "--worker-pool-preflight-repo",
        default=os.getenv("NETSEC_V2_REPO", ""),
        help="Repository root used by --worker-pool-preflight. Defaults to the current directory.",
    )
    parser.add_argument(
        "--worker-pool-preflight-home",
        default=os.getenv("NETSEC_V2_PREFLIGHT_HOME", ""),
        help="Home directory used to check user-level systemd/env files. Defaults to the current user's home.",
    )
    parser.add_argument(
        "--worker-pool-preflight-python",
        default=os.getenv("NETSEC_V2_PYTHON", ""),
        help="Python executable expected to run the worker service. Defaults to <repo>/.venv/bin/python.",
    )
    parser.add_argument(
        "--worker-pool-require-online-runner",
        action="store_true",
        help="Treat missing online runner heartbeat as blocked during --worker-pool-preflight.",
    )
    parser.add_argument(
        "--worker-pool-skip-systemd-check",
        action="store_true",
        help="Skip systemctl --user status during --worker-pool-preflight.",
    )
    parser.add_argument(
        "--worker-pool-reason",
        default=os.getenv("NETSEC_V2_WORKER_POOL_REASON", "external worker-pool runner tick"),
        help="Reason written to worker-pool tick events.",
    )
    parser.add_argument(
        "--agent-worker-max-tasks",
        type=int,
        default=int(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_TASKS", "1")),
        help="Maximum Agent runtime tasks to claim. Use 0 for continuous mode.",
    )
    parser.add_argument(
        "--agent-worker-max-parallel",
        type=int,
        default=int(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_PARALLEL", "4")),
        help="Maximum parallel Agent worker threads per engagement (concurrent subagents).",
    )
    parser.add_argument(
        "--agent-worker-actor-id",
        default=os.getenv("NETSEC_V2_AGENT_WORKER_ACTOR_ID", "agent_worker_runner"),
        help="Actor id recorded in Agent worker claim/tool-loop/heartbeat events.",
    )
    parser.add_argument(
        "--agent-worker-runner-id",
        default=os.getenv("NETSEC_V2_AGENT_WORKER_RUNNER_ID", ""),
        help="Stable Agent worker runner id shown in the Web runner status panel. Defaults to hostname-pid.",
    )
    parser.add_argument(
        "--agent-worker-max-turns",
        type=int,
        default=int(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_TURNS", "16")),
        help="Maximum LLM tool-loop turns per claimed task.",
    )
    parser.add_argument(
        "--agent-worker-max-total-turns",
        type=int,
        default=int(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_TOTAL_TURNS", "360")),
        help="Maximum LLM tool-loop turns a task may consume across automatic continuation segments.",
    )
    parser.add_argument(
        "--agent-worker-max-uncached-tokens",
        type=int,
        default=int(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_UNCACHED_TOKENS", "1000000")),
        help="Engagement-wide hard budget on prompt_cache_miss + completion tokens. 0 disables the cap.",
    )
    parser.add_argument(
        "--agent-worker-max-cost-usd",
        type=float,
        default=float(os.getenv("NETSEC_V2_AGENT_WORKER_MAX_COST_USD", "0")),
        help="Engagement-wide hard budget on estimated USD model cost. 0 disables the cap.",
    )
    parser.add_argument(
        "--agent-worker-interval",
        type=float,
        default=float(os.getenv("NETSEC_V2_AGENT_WORKER_INTERVAL", "0")),
        help="Seconds between claimed tasks in continuous Agent worker mode.",
    )
    parser.add_argument(
        "--agent-worker-role",
        action="append",
        default=[],
        choices=(
            "supervisor",
            "web_asset_intelligence",
            "host_pentest",
            "knowledge",
            "skill_distiller",
            "skill_reviewer",
            "evidence_judge",
            "report_writer",
        ),
        help="Restrict the Agent worker to one or more runtime roles. May be passed multiple times.",
    )
    parser.add_argument(
        "--agent-worker-kind",
        action="append",
        default=[],
        help="Restrict the Agent worker to one or more worker kinds, for example host_pentest.",
    )
    parser.add_argument(
        "--agent-worker-host-run-id",
        default=os.getenv("NETSEC_V2_AGENT_WORKER_HOST_RUN_ID"),
        help="Restrict the Agent worker to tasks for one Host run.",
    )
    parser.add_argument(
        "--agent-worker-real-llm",
        action="store_true",
        help="Use the configured provider instead of the deterministic dry-run LLM.",
    )
    agent_worker_execute_tools_default = os.getenv("NETSEC_V2_AGENT_WORKER_EXECUTE_TOOLS", "1").strip().lower() not in {
        "0",
        "false",
        "no",
        "off",
    }
    parser.add_argument(
        "--agent-worker-execute-tools",
        action=argparse.BooleanOptionalAction,
        default=agent_worker_execute_tools_default,
        help=(
            "Allow native Tool Runtime adapters to execute. Defaults to enabled for the product runtime; "
            "use --no-agent-worker-execute-tools or NETSEC_V2_AGENT_WORKER_EXECUTE_TOOLS=0 for dry development."
        ),
    )
    parser.add_argument(
        "--agent-worker-no-model-dry-run-fallback",
        action="store_true",
        help="Fail the task when the configured model provider is unavailable instead of falling back to dry-run LLM.",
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
    parser.add_argument(
        "--agent-worker-no-auto-reap",
        action="store_true",
        help="Disable automatic pre-claim expired lease reaping for this Agent worker runner.",
    )
    parser.add_argument(
        "--agent-worker-recorded-llm",
        default=os.getenv("NETSEC_V2_AGENT_WORKER_RECORDED_LLM", ""),
        help=(
            "Path to a recorded LLM replay fixture. This exercises the production Agent worker tool-loop "
            "without calling a live model provider."
        ),
    )
    parser.add_argument(
        "--agent-worker-recorded-llm-relaxed",
        action="store_true",
        help="Allow recorded replay to skip non-matching fixture turns instead of failing fast.",
    )
    parser.add_argument(
        "--agent-worker-secret-path",
        default=os.getenv("NETSEC_V2_MODEL_SECRET_PATH", "runtime/secrets/model-provider.env"),
        help="Dotenv file containing model API keys written by the local Web/config flow.",
    )
    parser.add_argument(
        "--agent-worker-reason",
        default=os.getenv("NETSEC_V2_AGENT_WORKER_REASON", "external Agent worker tool-loop"),
        help="Reason written to Agent worker claim/tool-loop/heartbeat events.",
    )
    parser.add_argument(
        "--agent-worker-mode",
        choices=("embedded", "external", "disabled"),
        default=os.getenv(
            "NETSEC_V2_AGENT_WORKER_MODE",
            (
                "embedded"
                if os.getenv("NETSEC_ALLOW_LEGACY_EXECUTION") == "1"
                else "disabled"
            ),
        ),
        help="Legacy Agent worker lifecycle. Disabled unless explicit V2 migration mode is enabled.",
    )
    parser.add_argument(
        "--allow-legacy-execution",
        action="store_true",
        default=os.getenv("NETSEC_ALLOW_LEGACY_EXECUTION") == "1",
        help="Explicit V2 migration/replay mode; new product work still defaults to Runtime V3.",
    )
    parser.add_argument(
        "--agent-worker-execution-mode",
        choices=("execution", "projection"),
        default=os.getenv("NETSEC_V2_AGENT_WORKER_EXECUTION_MODE", "execution"),
        help=(
            "Embedded daemon authority. Execution keeps the current worker handshake; "
            "projection observes without claiming work or advancing graphs."
        ),
    )
    parser.add_argument(
        "--agent-worker-poll-interval",
        type=float,
        default=float(os.getenv("NETSEC_V2_AGENT_WORKER_POLL_INTERVAL", "10")),
        help="Seconds between embedded Agent worker scheduling passes.",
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
        allow_legacy_execution=args.allow_legacy_execution,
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
        agent_worker_mode=args.agent_worker_mode,
        agent_worker_execution_mode=args.agent_worker_execution_mode,
        agent_worker_poll_interval_seconds=args.agent_worker_poll_interval,
        agent_worker_max_tasks_per_engagement=args.agent_worker_max_tasks,
        agent_worker_max_parallel_tasks_per_engagement=args.agent_worker_max_parallel,
        agent_worker_max_turns_per_task=args.agent_worker_max_turns,
        agent_worker_max_total_turns_per_task=args.agent_worker_max_total_turns,
        agent_worker_max_uncached_tokens_per_engagement=args.agent_worker_max_uncached_tokens,
        agent_worker_max_cost_per_engagement_usd=args.agent_worker_max_cost_usd,
        agent_worker_execute_tools=args.agent_worker_execute_tools,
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

    if args.worker_pool_run:
        try:
            summary = run_worker_pool_runner(
                WorkerPoolRunnerConfig(
                    control_plane_url=args.control_plane_url,
                    engagement_id=args.worker_pool_run,
                    actor_id=args.worker_pool_actor_id,
                    runner_id=args.worker_pool_runner_id,
                    force=args.worker_pool_force_tick,
                    interval_seconds=args.worker_pool_interval,
                    max_ticks=args.worker_pool_max_ticks,
                    stop_on_skipped=not args.worker_pool_continue_on_skip,
                    heartbeat_enabled=not args.worker_pool_disable_heartbeat,
                    reason=args.worker_pool_reason,
                )
            )
        except Exception as exc:
            print(f"Worker-pool runner failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary.as_dict(), ensure_ascii=False, indent=2))
        return 130 if getattr(summary, "interrupted", False) else 0

    if args.worker_pool_preflight:
        try:
            summary = run_worker_pool_service_preflight(
                WorkerPoolServicePreflightConfig(
                    control_plane_url=args.control_plane_url,
                    engagement_id=args.worker_pool_preflight,
                    repo_root=Path(args.worker_pool_preflight_repo or Path.cwd()),
                    home_dir=Path(args.worker_pool_preflight_home).expanduser()
                    if args.worker_pool_preflight_home
                    else Path.home(),
                    python_bin=Path(args.worker_pool_preflight_python).expanduser()
                    if args.worker_pool_preflight_python
                    else None,
                    require_online_runner=args.worker_pool_require_online_runner,
                    check_systemd=not args.worker_pool_skip_systemd_check,
                )
            )
        except Exception as exc:
            print(f"Worker-pool service preflight failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary.as_dict(), ensure_ascii=False, indent=2))
        return 1 if summary.overall_status == "blocked" else 0

    if args.agent_worker_run:
        try:
            summary = run_agent_worker_runner(
                AgentWorkerRunnerConfig(
                    control_plane_url=args.control_plane_url,
                    engagement_id=args.agent_worker_run,
                    actor_id=args.agent_worker_actor_id or args.worker_pool_actor_id,
                    runner_id=args.agent_worker_runner_id or args.worker_pool_runner_id,
                    config_path=args.runtime_config,
                    tools_path=args.tools_path,
                    model_secret_path=args.agent_worker_secret_path,
                    max_tasks=args.agent_worker_max_tasks,
                    max_turns_per_task=args.agent_worker_max_turns,
                    max_total_turns_per_task=args.agent_worker_max_total_turns,
                    interval_seconds=args.agent_worker_interval,
                    execute_tools=args.agent_worker_execute_tools,
                    dry_run_llm=not args.agent_worker_real_llm and not bool(args.agent_worker_recorded_llm),
                    allow_model_dry_run_fallback=not args.agent_worker_no_model_dry_run_fallback,
                    recorded_llm_path=args.agent_worker_recorded_llm,
                    recorded_llm_strict=not args.agent_worker_recorded_llm_relaxed,
                    agent_roles=tuple(args.agent_worker_role or ()),
                    worker_kinds=tuple(args.agent_worker_kind or ()),
                    host_run_id=args.agent_worker_host_run_id,
                    auto_reap_expired_leases=not args.agent_worker_no_auto_reap,
                    heartbeat_enabled=not args.worker_pool_disable_heartbeat,
                    reason=args.agent_worker_reason or args.worker_pool_reason,
                )
            )
        except Exception as exc:
            print(f"Agent worker failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(summary.as_dict(), ensure_ascii=False, indent=2))
        return 130 if getattr(summary, "interrupted", False) else 0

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
