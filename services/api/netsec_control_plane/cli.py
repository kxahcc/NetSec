from __future__ import annotations

import argparse
import sys

from .app import create_app
from .server import ServerSettings, require_safe_bind


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the NetSec Agent V2 control plane")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host. Non-loopback requires --auth-enabled.")
    parser.add_argument("--port", type=int, default=8765, help="Bind port")
    parser.add_argument("--auth-enabled", action="store_true", help="Declare that external access is protected by auth")
    return parser


def settings_from_args(args: argparse.Namespace) -> ServerSettings:
    return ServerSettings(host=args.host, port=args.port, auth_enabled=args.auth_enabled)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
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
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
