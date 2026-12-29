"""Pure validation and application of headless limit overrides."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Callable


def apply_limit_overrides(
    config: Any,
    overrides: Mapping[str, Any] | None,
    *,
    limit_model: Callable[[dict[str, Any]], Any],
) -> Any:
    if not overrides:
        return config
    values = {
        key: value
        for key, value in dict(overrides).items()
        if value is not None
    }
    if not values:
        return config
    return config.model_copy(
        update={
            "limits": limit_model(
                {
                    **config.limits.model_dump(),
                    **values,
                }
            )
        }
    )


__all__ = ["apply_limit_overrides"]
