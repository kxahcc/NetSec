from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "agent-framework"))

from netsec_agent_framework.runtime_v3.providers import ContainerProcessRunner  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", default="docker")
    parser.add_argument("--image", default="alpine:latest")
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)

    smoke_root = ROOT / "runtime" / "tmp"
    smoke_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=smoke_root) as temporary:
        workspace = Path(temporary)
        runner = ContainerProcessRunner(
            engine=args.engine,
            image=args.image,
            workspace=workspace,
            network_mode="none",
            user="65532:65532",
            timeout_seconds=args.timeout,
        )
        result = runner.run(
            [
                "/bin/sh",
                "-lc",
                "id; printf runtime-v3-container-smoke > /workspace/smoke.txt; "
                "cat /workspace/smoke.txt",
            ]
        )
        payload = {
            "exit_code": result.exit_code,
            "stdout": result.stdout.strip(),
            "stderr": result.stderr.strip(),
            "workspace_write": (workspace / "smoke.txt").read_text(
                encoding="utf-8"
            ),
        }
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0 if result.exit_code == 0 and payload["workspace_write"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
