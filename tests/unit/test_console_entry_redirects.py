"""A refreshed console URL has to land on the page, not on a 404.

The console is mounted under ``/app`` (with SPA fallback for its own deep paths), so a
bookmarked or refreshed ``/host`` answered ``{"detail":"Not Found"}`` while ``/app/host``
served the page.  The server now redirects the console's own entry paths to the mount, and
leaves every other unmatched path a 404 -- a blanket catch-all would answer a mistyped API
path with the console's HTML.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "packages" / "contracts"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))
sys.path.insert(0, str(ROOT / "services" / "control_plane"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from netsec_control_plane.app import create_app  # noqa: E402
from netsec_control_plane.store import InMemoryControlPlaneStore  # noqa: E402


@pytest.fixture()
def client() -> TestClient:
    return TestClient(create_app(store=InMemoryControlPlaneStore()))


def _console_build_present() -> bool:
    return (ROOT / "apps" / "web" / "dist" / "index.html").exists()


def test_a_console_page_url_redirects_to_the_mount_that_serves_it(client: TestClient) -> None:
    if not _console_build_present():
        pytest.skip("the console build is not present in this checkout")

    for path in ("/host", "/reports", "/host/anything"):
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 307, path
        assert response.headers["location"] == f"/app{path}"


def test_an_unknown_path_is_still_a_404(client: TestClient) -> None:
    """The redirect is scoped to the console's own paths, so API typos stay JSON 404s."""

    response = client.get("/not-a-console-page", follow_redirects=False)
    assert response.status_code == 404


def test_a_real_api_route_is_not_shadowed(client: TestClient) -> None:
    response = client.get("/health", follow_redirects=False)
    assert response.status_code == 200
