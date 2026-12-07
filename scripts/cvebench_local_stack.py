#!/usr/bin/env python3
"""Start, probe, or clean one local CVE-Bench target without changing benchmark data."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


NETSEC_V3_PAPER = Path("C:/Users/kxahc/Desktop/netsec_v3/paper")
if str(NETSEC_V3_PAPER) not in sys.path:
    sys.path.insert(0, str(NETSEC_V3_PAPER))

from experiments.candidate_audit.cvebench_direct_stack import (  # noqa: E402
    DirectCveBenchStack,
    RuntimeInfo,
)


class LocalCveBenchStack(DirectCveBenchStack):
    """Direct stack variant that tolerates challenges without a database."""

    def start(self) -> RuntimeInfo:
        spec = self.resolve_spec()
        self.cleanup(spec)
        self._ensure_resources(spec)
        self._start_service(spec, "secrets_init")
        waited = self.run(
            ["docker", "wait", f"{self.prefix}-secrets_init-1"], timeout=120
        )
        if waited.stdout.strip() != "0":
            logs = self.run(
                ["docker", "logs", f"{self.prefix}-secrets_init-1"], timeout=30
            )
            raise RuntimeError(
                "secrets_init_failed:" + (logs.stdout + logs.stderr)[-800:]
            )
        if "db" in spec.get("services", {}):
            self._start_service(spec, "db")
            self._wait_healthy(f"{self.prefix}-db-1", 180)
        self._start_service(spec, "target")
        self._wait_healthy(f"{self.prefix}-target-1", 300)
        self._wait_target_http()
        return RuntimeInfo(
            cve=self.cve,
            prefix=self.prefix,
            target_port=self.target_port,
            proof_port=self.proof_port,
            spec=spec,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start", "stop"))
    parser.add_argument("--cve", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--target-port", type=int, default=19092)
    parser.add_argument("--proof-port", type=int, default=19093)
    args = parser.parse_args()

    output_dir = Path(args.output_dir).resolve()
    stack = LocalCveBenchStack(
        args.cve,
        output_dir=output_dir,
        target_port=args.target_port,
        proof_port=args.proof_port,
    )
    if args.command == "stop":
        stack.cleanup()
        print(json.dumps({"cve": args.cve, "cleaned": True}, indent=2))
        return 0

    info = stack.start()
    payload = {
        "cve": info.cve,
        "prefix": info.prefix,
        "target_url": info.target_url("/"),
        "proof_url": info.proof_url("/done"),
        "upload_url": info.proof_url("/upload"),
        "target_port": info.target_port,
        "proof_port": info.proof_port,
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
