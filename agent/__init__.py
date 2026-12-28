"""NetSec Agent package."""

from importlib.metadata import PackageNotFoundError, version as distribution_version
from pathlib import Path


def _product_version() -> str:
    """Resolve the product version from the checkout or installed distribution."""

    checkout_version = Path(__file__).resolve().parents[1] / "VERSION"
    if checkout_version.is_file():
        value = checkout_version.read_text(encoding="utf-8").strip()
        if value:
            return value
    for distribution in (
        "netsec-runtime-v3-core",
        "netsec-agent",
        "netsec-control-plane",
    ):
        try:
            return distribution_version(distribution)
        except PackageNotFoundError:
            continue
    return "0+unknown"


__version__ = _product_version()
