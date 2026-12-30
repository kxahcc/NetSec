from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [
    str(ROOT),
    str(ROOT / "packages" / "contracts"),
    str(ROOT / "services" / "cli"),
]

from netsec_runtime_v3_cli.headless_pack_policy import (  # noqa: E402
    headless_allowed_pack_ids,
)
from netsec_runtime_v3_contracts import ExecutionEnvironmentSpec  # noqa: E402


def test_headless_allowed_pack_ids_filters_only_known_optional_packs() -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="fixture-container",
        kind="container",
        limits={
            "allowed_packs": [
                "exec-whitebox",
                "assessment-planning",
                "mcp",
                "unknown-typo-pack",
            ]
        },
    )

    assert headless_allowed_pack_ids(environment) == (
        "exec-whitebox",
        "unknown-typo-pack",
    )


def test_headless_allowed_pack_ids_leaves_missing_allowlist_unrestricted() -> None:
    environment = ExecutionEnvironmentSpec(
        environment_id="fixture-local",
        kind="local_vm",
    )
    assert headless_allowed_pack_ids(environment) is None
