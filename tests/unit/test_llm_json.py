from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, Field

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "knowledge-service"))

from langchain_core.messages import AIMessage
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import RunnableLambda

from netsec_knowledge_service.llm_json import (
    NetSecPydanticOutputParser,
    StructuredTextRunnable,
    invoke_structured_text,
    parse_json_model_content,
)


class _SampleProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    label: str = Field(min_length=1)
    score: float = Field(ge=0.0, le=1.0)


class _FakeChain:
    def __init__(self, content: Any) -> None:
        self.content = content

    def invoke(self, input: dict[str, Any]) -> Any:
        self.seen_input = input
        return type("Message", (), {"content": self.content})()


def test_parse_json_model_content_accepts_fenced_block() -> None:
    payload = parse_json_model_content('```json\n{"label": "nginx", "score": 0.9}\n```')
    assert payload == {"label": "nginx", "score": 0.9}


def test_parse_json_model_content_accepts_prose_wrapped_json() -> None:
    payload = parse_json_model_content(
        'Here is the result: {"label": "nginx", "score": 0.8}. End.'
    )
    assert payload == {"label": "nginx", "score": 0.8}


def test_parse_json_model_content_rejects_invalid_output() -> None:
    with pytest.raises(ValueError, match="parseable JSON"):
        parse_json_model_content("no json here")
    with pytest.raises(ValueError, match="empty content"):
        parse_json_model_content("")


def test_parse_json_model_content_unwraps_single_element_array() -> None:
    payload = parse_json_model_content('[{"label": "nginx", "score": 0.85}]')
    assert payload == {"label": "nginx", "score": 0.85}


def test_invoke_structured_text_validates_schema() -> None:
    chain = _FakeChain('{"label": "cve-2026-0001", "score": 0.95}')
    proposal = invoke_structured_text(chain, {"query": "q"}, _SampleProposal)
    assert proposal.label == "cve-2026-0001"
    assert proposal.score == 0.95
    assert chain.seen_input == {"query": "q"}


def test_invoke_structured_text_normalizes_content_blocks() -> None:
    chain = _FakeChain(
        [
            {"type": "text", "text": '{"label": "tls", "score": 0.6}'},
        ]
    )
    proposal = invoke_structured_text(chain, {}, _SampleProposal)
    assert proposal.label == "tls"


def test_invoke_structured_text_finds_json_after_thinking_block() -> None:
    chain = _FakeChain(
        [
            {"type": "thinking", "thinking": "We must answer in JSON only with keys label and score."},
            {"type": "text", "text": '{"label": "port-scan", "score": 0.73}'},
        ]
    )
    proposal = invoke_structured_text(chain, {}, _SampleProposal)
    assert proposal.label == "port-scan"
    assert proposal.score == 0.73


def test_invoke_structured_text_skips_invalid_first_candidate() -> None:
    chain = _FakeChain(
        "```json\n{\"score\": 0.5}\n```\n"
        'Later: {"label": "http-probe", "score": 0.88}'
    )
    proposal = invoke_structured_text(chain, {}, _SampleProposal)
    assert proposal.label == "http-probe"


def test_invoke_structured_text_prefers_richest_candidate_over_empty_placeholder() -> None:
    from pydantic import BaseModel, ConfigDict, Field

    class _BatchItem(BaseModel):
        model_config = ConfigDict(extra="forbid", frozen=True)

        chunk_id: str = Field(min_length=1)
        proposal: _SampleProposal

    class _BatchProposal(BaseModel):
        model_config = ConfigDict(extra="forbid", frozen=True)

        items: tuple[_BatchItem, ...] = Field(default_factory=tuple, max_length=8)

    chain = _FakeChain(
        '{"items": []}\n'
        '{"items": [{"chunk_id": "c1", "proposal": {"label": "xss", "score": 0.9}}]}'
    )
    proposal = invoke_structured_text(chain, {}, _BatchProposal)
    assert len(proposal.items) == 1
    assert proposal.items[0].chunk_id == "c1"


def test_invoke_structured_text_returns_empty_payload_when_only_placeholder_valid() -> None:
    from pydantic import BaseModel, ConfigDict, Field

    class _EmptyProposal(BaseModel):
        model_config = ConfigDict(extra="forbid", frozen=True)

        items: tuple[dict[str, str], ...] = Field(default_factory=tuple, max_length=8)

    chain = _FakeChain('{"items": []}')
    proposal = invoke_structured_text(chain, {}, _EmptyProposal)
    assert proposal.items == ()


def test_invoke_structured_text_rejects_missing_fields() -> None:
    chain = _FakeChain('{"label": "x"}')
    with pytest.raises(Exception):
        invoke_structured_text(chain, {}, _SampleProposal)


def test_structured_text_runnable_returns_schema_instance() -> None:
    runnable = StructuredTextRunnable(_FakeChain('{"label": "http", "score": 0.7}'), _SampleProposal)
    result = runnable.invoke({})
    assert isinstance(result, _SampleProposal)
    assert result.label == "http"


def test_netsec_pydantic_output_parser_composes_with_langchain() -> None:
    prompt = ChatPromptTemplate.from_messages([("human", "{query}")])
    model = RunnableLambda(lambda _payload: AIMessage(content='{"label": "http", "score": 0.7}'))
    chain = prompt | model | NetSecPydanticOutputParser(schema_model=_SampleProposal)

    result = chain.invoke({"query": "ignored"})

    assert isinstance(result, _SampleProposal)
    assert result.label == "http"
