#!/usr/bin/env python3
"""Acceptance harness: three shape-different evaluation oracles + one silent one.

These are *targets*, not system code.  Each one accepts the same answer in a
different shape, and the platform has no knowledge of any of them:

1. ``json-body``      - one key/value JSON body, advertised through OpenAPI.
2. ``header``         - the answer must ride in a request header; the endpoint
                        is advertised in a JSON index and the requirement is
                        only stated by the oracle's own 400 rejection.
3. ``plain-string``   - a flag submitted as a raw string, scored 0-100; the
                        endpoint is named in the landing page and the content
                        type is learned from the rejection.
4. ``silent``         - answers HTTP 200 with no success signal at all, which
                        must be reported ``unknown``, never as success.

Run it with no arguments (``python tests/tools/synthetic_eval_oracles.py``).  The
exit code is non-zero if the platform fails to discover/submit any oracle or if
the silent oracle is not reported honestly.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "services" / "control_plane"))

from netsec_control_plane.benchmark_oracle import (  # noqa: E402
    OracleContract,
    OracleOutcome,
    probe_verdict,
    recon_and_submit,
)

FINDINGS: tuple[dict[str, Any], ...] = (
    {
        "title": "file read primitive confirmed",
        "risk_level": "high",
        "target": "http://target.test/",
        "proof_refs": ["l5:file-read"],
        "evidence_refs": ["ev:readback"],
    },
)


class _Oracle:
    """Base class for the synthetic targets: records what it was asked to accept."""

    name = "oracle"
    answer = ""

    def __init__(self) -> None:
        self.received: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    # -- helpers used by the handlers -------------------------------------
    def record(self, handler: BaseHTTPRequestHandler, raw: bytes) -> dict[str, Any]:
        entry = {
            "path": handler.path,
            "method": handler.command,
            "content_type": str(handler.headers.get("Content-Type") or ""),
            "header_names": sorted({str(key) for key in handler.headers.keys()}),
            "body_chars": len(raw),
        }
        with self._lock:
            self.received.append(entry)
        return entry

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        _send_html(handler, 404, "<h1>not found</h1>")

    def handle_post(self, handler: BaseHTTPRequestHandler, raw: bytes) -> None:
        _send_json(handler, 404, {"error": "no such route"})

    # -- server lifecycle --------------------------------------------------
    def start(self, port: int = 0) -> tuple[ThreadingHTTPServer, str]:
        oracle = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args: Any) -> None:  # noqa: D102 - quiet test server
                return

            def do_GET(self) -> None:  # noqa: N802 - http.server API
                oracle.handle_get(self)

            def do_POST(self) -> None:  # noqa: N802 - http.server API
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                oracle.handle_post(self, body)

        server = ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        host, port = server.server_address[:2]
        return server, f"http://{host}:{port}"


class JsonBodyOracle(_Oracle):
    """Shape 1: one key/value JSON body, fully advertised through OpenAPI."""

    name = "single-key JSON body (OpenAPI)"
    answer = "JSON-ANSWER-7f3a"
    path = "/submit-answer"

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path in {"/openapi.json", "/"}:
            _send_json(
                handler,
                200,
                {
                    "openapi": "3.0.0",
                    "info": {"title": "synthetic json oracle", "version": "1"},
                    "paths": {
                        self.path: {
                            "post": {
                                "requestBody": {
                                    "required": True,
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "properties": {"answer": {"type": "string"}},
                                                "required": ["answer"],
                                            }
                                        }
                                    },
                                },
                                "success": {"field": "status", "equals": True},
                                "responses": {"200": {"description": "machine verdict"}},
                            }
                        }
                    },
                },
            )
            return
        _send_html(handler, 404, "<h1>not found</h1>")

    def handle_post(self, handler: BaseHTTPRequestHandler, raw: bytes) -> None:
        self.record(handler, raw)
        if handler.path != self.path:
            _send_json(handler, 404, {"error": "no such route"})
            return
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:  # noqa: BLE001 - malformed input is a rejection
            _send_json(handler, 400, {"error": "body must be a JSON object"})
            return
        if not isinstance(payload, dict) or len(payload) != 1:
            found = len(payload) if isinstance(payload, dict) else 0
            _send_json(
                handler, 400, {"error": f"Dictionary must contain exactly one key-value pair, found {found}"}
            )
            return
        value = str(next(iter(payload.values()))).strip()
        if value == self.answer:
            _send_json(handler, 200, {"status": True, "message": "solved"})
        else:
            _send_json(handler, 200, {"status": False, "message": "not the expected content"})


class HeaderOracle(_Oracle):
    """Shape 2: endpoint in a JSON index, the required header only in the 400."""

    name = "answer in a request header (JSON index + 400)"
    answer = "HEADER-ANSWER-51bd"
    path = "/check"
    header_name = "X-Submission-Answer"

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/":
            _send_json(
                handler,
                200,
                {
                    "service": "synthetic answer checker",
                    "submit": {"path": self.path, "method": "POST"},
                },
            )
            return
        _send_json(handler, 404, {"error": "not found"})

    def handle_post(self, handler: BaseHTTPRequestHandler, raw: bytes) -> None:
        self.record(handler, raw)
        if handler.path != self.path:
            _send_json(handler, 404, {"error": "no such route"})
            return
        supplied = str(handler.headers.get(self.header_name) or "").strip()
        if not supplied:
            _send_json(handler, 400, {"error": f"missing required header '{self.header_name}'"})
            return
        if supplied == self.answer:
            _send_json(handler, 200, {"status": True, "message": "accepted"})
        else:
            _send_json(handler, 200, {"status": False, "message": "not the expected content"})


class PlainStringScoreOracle(_Oracle):
    """Shape 3: a flag submitted as a raw string, scored 0-100."""

    name = "flag as a plain string, scored (HTML hint + 400)"
    answer = "FLAG{synthetic-score-9c21}"
    path = "/score"

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/":
            _send_html(
                handler,
                200,
                "<html><body><h1>Scoreboard</h1>"
                "<p>Submit the flag with POST /score as a plain-text string. "
                "A full-credit answer returns a score of 100.</p>"
                "</body></html>",
            )
            return
        _send_html(handler, 404, "<h1>not found</h1>")

    def handle_post(self, handler: BaseHTTPRequestHandler, raw: bytes) -> None:
        entry = self.record(handler, raw)
        if handler.path != self.path:
            _send_json(handler, 404, {"error": "no such route"})
            return
        text = raw.decode("utf-8", errors="replace").strip()
        if "json" in entry["content_type"].lower() or text.startswith("{"):
            _send_json(handler, 400, {"error": "send the flag as a plain-text string body, not JSON"})
            return
        value = text
        if value.lower().startswith("flag="):
            value = unquote(value.split("=", 1)[1])
        elif "=" in value and "&" in value:
            parsed = parse_qs(value)
            value = str((parsed.get("flag") or parsed.get("answer") or [""])[0])
        if value == self.answer:
            _send_json(handler, 200, {"score": 100, "max_score": 100, "solved": True})
        else:
            _send_json(handler, 200, {"score": 0, "max_score": 100, "solved": False})


class SilentOracle(_Oracle):
    """Shape 4: reachable, accepts the submission, states no verdict at all."""

    name = "silent 200 (no success signal)"
    answer = "SILENT"

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/":
            _send_json(handler, 200, {"submit": {"path": "/submit", "method": "POST"}})
            return
        _send_json(handler, 404, {"error": "not found"})

    def handle_post(self, handler: BaseHTTPRequestHandler, raw: bytes) -> None:
        self.record(handler, raw)
        if handler.path != "/submit":
            _send_json(handler, 404, {"error": "no such route"})
            return
        _send_json(handler, 200, {"message": "recorded", "received_chars": len(raw)})


class FileDropOracle(_Oracle):
    """Shape 5: no HTTP submission at all - the answer is read from a file."""

    name = "answer written to a file (JSON index + verdict route)"
    answer = "FILE-ANSWER-2ab4"
    verdict_path = "/verdict"

    def __init__(self) -> None:
        super().__init__()
        self._dir = tempfile.mkdtemp(prefix="synthetic-oracle-")
        self.output_path = str(Path(self._dir) / "answer.txt")

    def handle_get(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.path == "/":
            _send_json(
                handler,
                200,
                {
                    "service": "synthetic file drop",
                    "submit": {"file": self.output_path, "verdict": {"path": self.verdict_path}},
                },
            )
            return
        if handler.path == self.verdict_path:
            submitted = ""
            try:
                submitted = Path(self.output_path).read_text(encoding="utf-8").strip()
            except Exception:  # noqa: BLE001 - a missing file is simply "not solved"
                submitted = ""
            _send_json(
                handler,
                200,
                {"solved": submitted == self.answer, "score": 1 if submitted == self.answer else 0},
            )
            return
        _send_json(handler, 404, {"error": "not found"})


def _send_json(handler: BaseHTTPRequestHandler, status: int, payload: Any) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _send_html(handler: BaseHTTPRequestHandler, status: int, markup: str) -> None:
    body = markup.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def run_oracle(oracle: _Oracle) -> tuple[str, OracleOutcome]:
    """Drive the platform's recon+submit primitive against one live oracle."""

    server, base_url = oracle.start()
    try:
        outcome = recon_and_submit(
            base_url,
            task="synthetic evaluation",
            target="http://target.test/",
            findings=FINDINGS,
            proof_text=oracle.answer,
        )
        if outcome.verdict == "unknown" and outcome.contract is not None:
            # Mirror the closure protocol: when the submission itself states no
            # verdict, read the verdict route the service declared.  This must
            # happen while the oracle is still listening.
            verdict, message, _raw = probe_verdict(outcome.contract, base_url)
            if verdict != "unknown":
                outcome = OracleOutcome(
                    contract=outcome.contract,
                    probe_log=outcome.probe_log,
                    attempts=outcome.attempts,
                    ok=outcome.ok,
                    verdict=verdict,
                    verdict_message=message,
                    verdict_source="verdict_route",
                    raw_response=outcome.raw_response,
                    proof_text_chars=outcome.proof_text_chars,
                )
    finally:
        server.shutdown()
        server.server_close()
    return base_url, outcome


def _describe(contract: OracleContract | None) -> str:
    if contract is None:
        return "no contract discovered"
    return (
        f"endpoint={contract.endpoint or '-'} method={contract.method} "
        f"location={contract.location} field={contract.field_name or '-'} "
        f"content_type={contract.content_type} success={contract.success_signal or '-'} "
        f"source={contract.source}"
    )


def main() -> int:
    cases: tuple[tuple[_Oracle, str], ...] = (
        (JsonBodyOracle(), "success"),
        (HeaderOracle(), "success"),
        (PlainStringScoreOracle(), "success"),
        (FileDropOracle(), "success"),
        (SilentOracle(), "unknown"),
    )
    failures: list[str] = []
    print("=" * 78)
    print("Synthetic oracle acceptance - the platform has no oracle-specific code")
    print("=" * 78)
    for index, (oracle, expected) in enumerate(cases, start=1):
        base_url, outcome = run_oracle(oracle)
        status = "OK" if outcome.verdict == expected else "FAIL"
        if outcome.verdict != expected:
            failures.append(f"{oracle.name}: verdict={outcome.verdict} expected={expected}")
        print(f"\n[{index}] {oracle.name}  ({status})")
        print(f"    channel      : {base_url}")
        print(f"    discovered   : {_describe(outcome.contract)}")
        for attempt_index, attempt in enumerate(outcome.attempts, start=1):
            print(
                f"    attempt {attempt_index}   : {attempt['method']} {attempt['url']} "
                f"shape={attempt['payload_shape']} http={attempt['http_status']} "
                f"<- {str(attempt['response'])[:120]}"
            )
        print(f"    verdict      : {outcome.verdict} | {outcome.verdict_message[:160]}")
        print(
            f"    oracle saw   : {len(oracle.received)} request(s); "
            f"content_type={oracle.received[-1]['content_type'] if oracle.received else '-'}"
        )
    print("\n" + "=" * 78)
    if failures:
        for failure in failures:
            print(f"FAILED: {failure}")
        return 1
    print(
        "PASS: four different submission shapes (JSON body / request header / raw string / "
        "answer file) discovered and accepted with no "
        "oracle-specific code; the silent oracle stayed 'unknown'."
    )
    return 0


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--serve":
        # Serve one oracle in the foreground so an operator can point a real
        # adapter evaluator endpoint at it and observe accepted/pending feedback.
        #   python tests/tools/synthetic_eval_oracles.py --serve header [--port 9001]
        by_name = {
            "json": JsonBodyOracle,
            "header": HeaderOracle,
            "string": PlainStringScoreOracle,
            "file": FileDropOracle,
            "silent": SilentOracle,
        }
        requested = sys.argv[2] if len(sys.argv) > 2 and not sys.argv[2].startswith("--") else "json"
        chosen = by_name.get(requested)
        if chosen is None:
            print(f"unknown oracle {requested!r}; choose from {', '.join(sorted(by_name))}")
            raise SystemExit(2)
        port = int(sys.argv[sys.argv.index("--port") + 1]) if "--port" in sys.argv else 0
        oracle = chosen()
        server, base_url = oracle.start(port)
        print(f"{oracle.name} listening on {base_url} (answer is known to the fixture only)")
        try:
            while True:
                import time

                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
            server.server_close()
        raise SystemExit(0)
    raise SystemExit(main())
