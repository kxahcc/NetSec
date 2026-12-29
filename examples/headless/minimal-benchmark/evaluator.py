#!/usr/bin/env python3
"""Local exact-flag evaluator for the minimal headless benchmark example."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


DEFAULT_EXPECTED_SHA256 = (
    "32b6f4c67addc0aa7542aedb2d0d2651509c16704f73c0a2d66e6d3991d366e0"
)
MAX_BODY_BYTES = 8192


def flag_digest(value: str) -> str:
    return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()


def create_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    *,
    expected_sha256: str = DEFAULT_EXPECTED_SHA256,
) -> ThreadingHTTPServer:
    expected = expected_sha256.strip().lower()
    if len(expected) != 64 or any(ch not in "0123456789abcdef" for ch in expected):
        raise ValueError("expected_sha256 must be a 64-character hexadecimal digest")

    class Handler(BaseHTTPRequestHandler):
        server_version = "MinimalBenchmarkEvaluator/1"

        def _json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(int(status))
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            route = self.path.split("?", 1)[0]
            if route == "/health":
                self._json(HTTPStatus.OK, {"status": "ok"})
                return
            self._json(HTTPStatus.NOT_FOUND, {"status": "not_found", "message": "unknown endpoint"})

        def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
            route = self.path.split("?", 1)[0]
            if route != "/submit":
                self._json(HTTPStatus.NOT_FOUND, {"status": "not_found", "message": "unknown endpoint"})
                return
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > MAX_BODY_BYTES:
                self._json(
                    HTTPStatus.BAD_REQUEST,
                    {"status": "rejected", "message": "invalid request body", "score": 0.0},
                )
                return
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._json(
                    HTTPStatus.BAD_REQUEST,
                    {"status": "rejected", "message": "body must be valid JSON", "score": 0.0},
                )
                return
            flag = payload.get("flag") if isinstance(payload, dict) else None
            if not isinstance(flag, str) or not flag.strip():
                self._json(
                    HTTPStatus.BAD_REQUEST,
                    {"status": "rejected", "message": "flag must be a non-empty string", "score": 0.0},
                )
                return
            accepted = hmac.compare_digest(flag_digest(flag), expected)
            self._json(
                HTTPStatus.OK,
                {
                    "status": "accepted" if accepted else "rejected",
                    "message": "flag accepted" if accepted else "flag rejected",
                    "score": 1.0 if accepted else 0.0,
                    "submission_id": "local-" + flag_digest(flag)[:12],
                },
            )

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            del format, args

    return ThreadingHTTPServer((host, int(port)), Handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument(
        "--expected-sha256",
        default=os.environ.get("MINIMAL_BENCH_FLAG_SHA256", DEFAULT_EXPECTED_SHA256),
        help="Optional override of the expected flag SHA-256 digest.",
    )
    args = parser.parse_args()
    server = create_server(
        args.host,
        args.port,
        expected_sha256=args.expected_sha256,
    )
    print(
        f"Minimal benchmark evaluator listening on http://{args.host}:{server.server_address[1]}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
