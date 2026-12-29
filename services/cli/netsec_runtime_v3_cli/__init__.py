"""Portable Runtime V3 headless CLI.

Exports are lazy so importing the CLI bootstrap does not require contracts or the
runtime package to be on ``sys.path`` before ``headless._ensure_runtime_paths``
has run. This is required by the extracted portable archive and by direct CLI
module loading.
"""

from importlib import import_module
from typing import Any


_LAZY_EXPORTS = {
    "ChallengeSessionManager": (".challenge_session", "ChallengeSessionManager"),
    "BenchmarkSuiteHarness": (".benchmark_campaign", "BenchmarkSuiteHarness"),
    "BenchmarkSuiteResult": (".benchmark_campaign", "BenchmarkSuiteResult"),
    "benchmark_suite_result_payload": (
        ".benchmark_campaign",
        "benchmark_suite_result_payload",
    ),
    "ChallengeSessionRecord": (".challenge_session", "ChallengeSessionRecord"),
    "SessionRetention": (".challenge_session", "SessionRetention"),
    "SessionStatus": (".challenge_session", "SessionStatus"),
    "SubprocessHeadlessRunner": (".challenge_session", "SubprocessHeadlessRunner"),
    "CompetitionHarness": (".competition", "CompetitionHarness"),
    "CompetitionRunResult": (".competition", "CompetitionRunResult"),
    "CompetitionTaskSpec": (".competition", "CompetitionTaskSpec"),
    "competition_result_payload": (".competition", "competition_result_payload"),
    "load_competition_task": (".competition", "load_competition_task"),
    "HeadlessChallenge": (".headless", "HeadlessChallenge"),
    "HeadlessInfrastructureError": (".headless", "HeadlessInfrastructureError"),
    "HeadlessPersistenceError": (".headless", "HeadlessPersistenceError"),
    "HeadlessResult": (".headless", "HeadlessResult"),
    "HeadlessRunner": (".headless", "HeadlessRunner"),
    "load_challenge": (".headless", "load_challenge"),
}

__all__ = [
    "ChallengeSessionManager",
    "BenchmarkSuiteHarness",
    "BenchmarkSuiteResult",
    "ChallengeSessionRecord",
    "CompetitionHarness",
    "CompetitionRunResult",
    "CompetitionTaskSpec",
    "HeadlessChallenge",
    "HeadlessInfrastructureError",
    "HeadlessPersistenceError",
    "HeadlessResult",
    "HeadlessRunner",
    "SessionRetention",
    "SessionStatus",
    "SubprocessHeadlessRunner",
    "competition_result_payload",
    "benchmark_suite_result_payload",
    "load_challenge",
    "load_competition_task",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attribute_name = target
    value = getattr(import_module(module_name, __name__), attribute_name)
    globals()[name] = value
    return value
