"""Native control-plane domain errors."""

from __future__ import annotations


class ControlPlaneContractError(ValueError):
    """A client-visible product or authorization contract violation."""

