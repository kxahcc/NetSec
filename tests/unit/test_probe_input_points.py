"""Stage 1 records input points from what the probe actually fetched.

Design review 03 §4.2 / ledger A6: the surface model described where pages are,
never where a value can be supplied, so hypotheses had to be guessed.
"""

from __future__ import annotations

from netsec_control_plane.app_helpers import (
    MAX_RECORDED_INPUT_POINTS,
    _derive_probe_input_points,
)


class _Command:
    def __init__(self, argv: tuple[str, ...]) -> None:
        self.argv = argv


class _Result:
    def __init__(self, argv: tuple[str, ...], stdout: str) -> None:
        self.command = _Command(argv)
        self.stdout = stdout


class _Surface:
    def __init__(self, urls: tuple[str, ...]) -> None:
        self.urls = urls


class _ProbeRun:
    def __init__(self, results: tuple[_Result, ...], urls: tuple[str, ...] = ()) -> None:
        self.command_results = results
        self.web_surface = _Surface(urls)


def test_forms_and_urls_both_contribute() -> None:
    probe_run = _ProbeRun(
        results=(
            _Result(
                ("curl", "-s", "http://h/form"),
                "<form action='/submit' method='post'><input name='title'>"
                "<input type='file' name='doc'></form>",
            ),
        ),
        urls=("http://h/search?q=abc",),
    )
    points = _derive_probe_input_points(probe_run)
    keys = {(item.endpoint, item.location, item.name) for item in points}
    assert ("http://h/submit", "body_form", "title") in keys
    assert ("http://h/submit", "upload", "doc") in keys
    assert ("http://h/search", "query", "q") in keys


def test_listing_pages_without_forms_only_yield_query_params() -> None:
    probe_run = _ProbeRun(
        results=(_Result(("curl", "http://h/index"), "<html>no forms here</html>"),),
        urls=("http://h/index?page=2",),
    )
    points = _derive_probe_input_points(probe_run)
    assert [(item.location, item.name) for item in points] == [("query", "page")]


def test_recorded_points_are_bounded_and_unique() -> None:
    html = "<form method='post'>" + "".join(
        f"<input name='f{index}'>" for index in range(MAX_RECORDED_INPUT_POINTS + 50)
    ) + "</form>"
    probe_run = _ProbeRun(results=(_Result(("curl", "http://h/form"), html),))
    points = _derive_probe_input_points(probe_run)
    assert len(points) == MAX_RECORDED_INPUT_POINTS
    assert len({item.unit_key for item in points}) == len(points)
