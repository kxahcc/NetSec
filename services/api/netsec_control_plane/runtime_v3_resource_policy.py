"""Compatibility facade for Runtime V3 resource inventory and Run resolution."""

from __future__ import annotations

from .runtime_v3_resource_inventory import (
    ResourceInventory as ResourceInventory,
    _allowlist as _allowlist,
    _catalog_ids as _catalog_ids,
    default_project_resource_policy as default_project_resource_policy,
    validate_project_resource_policy as validate_project_resource_policy,
)
from .runtime_v3_run_resource_resolution import (
    ResolvedRunResources as ResolvedRunResources,
    _selected_set as _selected_set,
    resolve_run_resources as resolve_run_resources,
)
