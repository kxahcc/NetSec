"""Compatibility exports for the shared Runtime V3 domain Agent registry."""

from netsec_agent_framework.runtime_v3.domain_agents import (
    CONFIG_RELATIVE_PATH,
    DOMAIN_AGENT_SCHEMA_VERSION,
    DomainAgentSurface,
    RoleAliasSpec,
    RuntimeV3DomainAgentRegistry,
    default_runtime_v3_domain_agents,
    load_runtime_v3_domain_agents,
)
from netsec_agent_framework.runtime_v3.domain_agents import (
    _default_config_path as _shared_default_config_path,
)


ROOT = _shared_default_config_path().parents[1]
DEFAULT_DOMAIN_AGENT_CONFIG = _shared_default_config_path()

__all__ = [
    "CONFIG_RELATIVE_PATH",
    "DEFAULT_DOMAIN_AGENT_CONFIG",
    "DOMAIN_AGENT_SCHEMA_VERSION",
    "DomainAgentSurface",
    "RoleAliasSpec",
    "ROOT",
    "RuntimeV3DomainAgentRegistry",
    "default_runtime_v3_domain_agents",
    "load_runtime_v3_domain_agents",
]
