"""Runtime V3 control-plane launcher."""

from __future__ import annotations

import argparse
import sys

from .app import create_app
from .server import ServerSettings, require_safe_bind


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the NetSec Runtime V3 control plane")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--auth", action="store_true", dest="auth_enabled")
    parser.add_argument("--allow-self-registration", action="store_true")
    parser.add_argument("--dev-default-admin-password", action="store_true")
    parser.add_argument("--database-url")
    parser.add_argument(
        "--control-plane-defaults",
        dest="control_plane_defaults_path",
        default="configs/runtime-v3/control-plane.yaml",
    )
    parser.add_argument("--system-config", dest="system_config_path", default="runtime/config/system.json")
    parser.add_argument("--model-config", dest="model_config_path", default="runtime/config/model-provider.json")
    parser.add_argument("--model-secret", dest="model_secret_path", default="runtime/secrets/model-provider.env")
    parser.add_argument("--runtime-db", dest="runtime_v3_database_path")
    parser.add_argument("--runtime-artifacts", dest="runtime_v3_artifact_directory")
    parser.add_argument("--runtime-workspaces", dest="runtime_v3_workspace_directory")
    parser.add_argument("--runtime-packages", dest="runtime_v3_package_directory")
    parser.add_argument(
        "--runtime-project-materials",
        dest="runtime_v3_project_materials_directory",
    )
    parser.add_argument(
        "--no-auto-recover",
        dest="runtime_v3_auto_recover",
        action="store_false",
        default=True,
    )
    return parser


def settings_from_args(args: argparse.Namespace) -> ServerSettings:
    values = {
        "host": args.host,
        "port": args.port,
        "auth_enabled": args.auth_enabled,
        "allow_self_registration": args.allow_self_registration,
        "dev_default_admin_password": args.dev_default_admin_password,
        "database_url": args.database_url,
        "control_plane_defaults_path": args.control_plane_defaults_path,
        "system_config_path": args.system_config_path,
        "model_config_path": args.model_config_path,
        "model_secret_path": args.model_secret_path,
        "runtime_v3_auto_recover": args.runtime_v3_auto_recover,
    }
    for key in (
        "runtime_v3_database_path",
        "runtime_v3_artifact_directory",
        "runtime_v3_workspace_directory",
        "runtime_v3_package_directory",
        "runtime_v3_project_materials_directory",
    ):
        value = getattr(args, key)
        if value:
            values[key] = value
    return ServerSettings(**values)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = settings_from_args(args)
    try:
        require_safe_bind(settings)
    except ValueError as exc:
        print(f"Refusing to start NetSec Runtime V3 control plane: {exc}", file=sys.stderr)
        return 2
    try:
        import uvicorn
    except ImportError:
        print(
            "uvicorn is required to run the Runtime V3 control plane. Install requirements.txt first.",
            file=sys.stderr,
        )
        return 1

    app = create_app(settings=settings, enable_background_services=True)
    print(f"NetSec Runtime V3 Web: http://{settings.host}:{settings.port}/app/")
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        timeout_graceful_shutdown=15,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
