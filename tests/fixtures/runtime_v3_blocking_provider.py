from __future__ import annotations

import time
from collections.abc import Mapping

from netsec_agent_framework.runtime_v3 import EvidenceLedger
from netsec_runtime_v3_cli.headless import ConstantVerifier, NullTools, ProviderBundle
from netsec_runtime_v3_contracts import AgentAction, CapabilityDescriptor, ModelVisibleContext


class BlockingModel:
    def decide(
        self,
        context: ModelVisibleContext,
        capabilities: tuple[CapabilityDescriptor, ...],
    ) -> AgentAction:
        del context, capabilities
        time.sleep(30)
        raise RuntimeError("blocking fixture was not killed")


def build_provider(
    config: Mapping[str, object],
    *,
    task,
    secrets,
    mcp_tools,
) -> ProviderBundle:
    del config, task, secrets, mcp_tools
    return ProviderBundle(
        model=BlockingModel(),
        tools=NullTools(),
        verifier=ConstantVerifier("accepted"),
        evidence_ledger=EvidenceLedger(),
    )
