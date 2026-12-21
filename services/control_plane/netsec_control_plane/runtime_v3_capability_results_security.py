"""Stable import facade for host/cloud and technical capability normalizers."""

from __future__ import annotations

from .runtime_v3_capability_results_host import _normalize_host_cloud
from .runtime_v3_capability_results_technical import _normalize_technical

__all__ = ["_normalize_host_cloud", "_normalize_technical"]
