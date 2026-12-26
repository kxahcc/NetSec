from __future__ import annotations

import re
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import KnowledgeQuery

QUERY_REWRITE_PROMPT_VERSION = "netsec-knowledge-query-rewrite/1"
_IP_OR_CIDR = re.compile(r"(?<![a-z0-9])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![a-z0-9])", re.IGNORECASE)
_URL_HOST = re.compile(r"https?://([^/\s:]+)", re.IGNORECASE)
_DOMAIN = re.compile(r"(?<![a-z0-9_-])(?:[a-z0-9-]+\.)+[a-z]{2,63}(?![a-z0-9_-])", re.IGNORECASE)


class KnowledgeQueryRewriteProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    variants: tuple[str, ...] = Field(default_factory=tuple, max_length=4)
    reason: str = Field(default="", max_length=500)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)

    @field_validator("variants", mode="before")
    @classmethod
    def normalize_variants(cls, value: object) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            value = (value,)
        if not isinstance(value, (list, tuple)):
            raise TypeError("rewrite variants must be a string or list")
        output: list[str] = []
        for item in value:
            normalized = " ".join(str(item or "").split())[:2000]
            if normalized and normalized not in output:
                output.append(normalized)
        return tuple(output[:4])


class QueryRewriteRunnable(Protocol):
    def invoke(self, input: dict[str, Any]) -> Any: ...


def build_langchain_query_rewriter(chat_model: Any) -> QueryRewriteRunnable:
    """Build a framework-managed structured query planner around a LangChain chat model."""

    from langchain_core.prompts import ChatPromptTemplate
    from .llm_json import NetSecPydanticOutputParser

    prompt = ChatPromptTemplate.from_messages(
        [
            (
                "system",
                "You rewrite cybersecurity knowledge-retrieval queries. Produce at most four concise variants that "
                "improve terminology, product/version, CVE, protocol, prerequisite, validation, or remediation recall. "
                "Preserve the user's authorized target identifiers exactly and never invent another domain, IP, CIDR, "
                "account, credential, or target. Return a single JSON object with three keys named variants, reason "
                "and confidence. variants is an array of strings, reason is a short string, confidence is a number "
                "between 0 and 1. Return no markdown fences and no prose outside the JSON object.",
            ),
            (
                "human",
                "Original query: {query}\nTechnologies: {technologies}\nServices: {services}\n"
                "Vulnerability families: {vulnerability_families}\nStages: {stages}\nTags: {tags}\n"
                "Authorized target terms: {authorized_target_terms}",
            ),
        ]
    )
    return prompt | chat_model | NetSecPydanticOutputParser(schema_model=KnowledgeQueryRewriteProposal)


def rewrite_knowledge_query(
    query: KnowledgeQuery,
    *,
    runnable: QueryRewriteRunnable,
    model_name: str,
    authorized_target_terms: tuple[str, ...] = (),
) -> KnowledgeQuery:
    raw = runnable.invoke(
        {
            "query": query.query,
            "technologies": ", ".join(query.technologies),
            "services": ", ".join(query.services),
            "vulnerability_families": ", ".join(query.vulnerability_families),
            "stages": ", ".join(query.stages),
            "tags": ", ".join(query.tags),
            "authorized_target_terms": ", ".join(authorized_target_terms),
        }
    )
    proposal = raw if isinstance(raw, KnowledgeQueryRewriteProposal) else KnowledgeQueryRewriteProposal.model_validate(raw)
    original = " ".join(query.query.split())
    allowed_targets = _target_terms(" ".join((original, *authorized_target_terms)))
    variants = tuple(
        variant
        for variant in proposal.variants
        if variant != original and _target_terms(variant).issubset(allowed_targets)
    )
    return query.model_copy(
        update={
            "query_variants": variants,
            "rewrite_reason": proposal.reason,
            "rewrite_model": model_name[:200],
            "rewrite_prompt_version": QUERY_REWRITE_PROMPT_VERSION,
            "rewrite_confidence": proposal.confidence,
        }
    )


def _target_terms(value: str) -> set[str]:
    normalized = str(value or "").lower()
    terms = {match.group(0).lower() for match in _IP_OR_CIDR.finditer(normalized)}
    terms.update(match.group(1).lower() for match in _URL_HOST.finditer(normalized))
    terms.update(match.group(0).lower() for match in _DOMAIN.finditer(normalized))
    return terms
