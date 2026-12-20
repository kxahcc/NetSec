import time

import pytest

from agent.providers.llm.stream_guard import bounded_stream


def test_bounded_stream_finishes_in_time():
    items = list(bounded_stream(iter([1, 2, 3]), timeout_seconds=2.0))
    assert items == [1, 2, 3]


def test_bounded_stream_raises_when_stalled():
    def stalled():
        yield 1
        time.sleep(2.0)
        yield 2

    with pytest.raises(TimeoutError):
        for _ in bounded_stream(stalled(), timeout_seconds=0.2):
            pass

def test_provider_modules_bind_bounded_stream() -> None:
    import agent.providers.llm.litellm_provider as lp
    import agent.providers.llm.openai_compatible as oc

    assert callable(getattr(oc, "bounded_stream", None))
    assert callable(getattr(lp, "bounded_stream", None))