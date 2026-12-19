from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any

from agent.core.models import LLMConfig
from agent.llm.base import LLMResult, LLMStreamChunk, llm_result_from_stream_chunks
from agent.llm.factory import build_provider as _default_build_provider
from netsec_agent_framework import LLMIntakeRouter
from netsec_v2_contracts import ContractViolation

from .evidence_standard import EVIDENCE_SHAPE_VOCABULARY
from .model_config import LocalModelConfigStore


EVIDENCE_SHAPE_CHOICES = " | ".join(EVIDENCE_SHAPE_VOCABULARY)


def _app_helpers_override(name: str, default):
    module = sys.modules.get("netsec_control_plane.app_helpers")
    candidate = getattr(module, name, None) if module is not None else None
    return candidate if callable(candidate) else default


def build_provider(config):
    candidate = _app_helpers_override("build_provider", _default_build_provider)
    target = _default_build_provider if candidate is build_provider else candidate
    return target(config)


def _compat_intake_router(*args, **kwargs):
    target = _app_helpers_override(
        "_build_llm_intake_router_from_model_config",
        _build_llm_intake_router_from_model_config,
    )
    return target(*args, **kwargs)


@contextmanager
def _temporary_model_provider_environment(env: dict[str, str]):
    previous: dict[str, str | None] = {}
    for key, value in env.items():
        previous[key] = os.environ.get(key)
        os.environ[key] = value
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class _AgentLlmLangChainChatModel:
    """Adapter that exposes the first-party Agent LLM provider as a LangChain model.

    Knowledge RAG chains use ``prompt | chat_model | output_parser``. This
    class satisfies the small chat-model protocol while delegating to the same
    ``agent.llm.factory`` provider used by the Agent loop, so there is only one
    model-calling implementation in the system.
    """

    def __init__(self, provider: Any, *, temperature: float = 0.0) -> None:
        self.provider = provider
        self.temperature = temperature

    def invoke(self, prompt_value: Any) -> Any:
        messages = [self._message(item) for item in getattr(prompt_value, "messages", ())]
        result = self.provider.chat(
            messages=messages,
            tools=None,
            temperature=self.temperature,
            tool_choice="auto",
        )
        from langchain_core.messages import AIMessage

        return AIMessage(
            content=str(result.message.get("content") or ""),
            usage_metadata={str(key): int(value) for key, value in result.usage.items() if isinstance(value, int)},
        )

    @staticmethod
    def _message(item: Any) -> dict[str, Any]:
        role = str(getattr(item, "type", "human") or "human")
        content = getattr(item, "content", "")
        if role == "ai":
            role = "assistant"
        if isinstance(content, str):
            return {"role": role, "content": content}
        if isinstance(content, (list, tuple)):
            text_parts: list[str] = []
            for part in content:
                if isinstance(part, str):
                    text_parts.append(part)
                elif isinstance(part, dict):
                    value = part.get("text") or part.get("content")
                    if isinstance(value, str):
                        text_parts.append(value)
            content = "\n".join(text_parts)
        elif content is None:
            content = ""
        return {"role": role, "content": content}


def _build_knowledge_langchain_chat_model(
    status: Any,
    *,
    environ: Mapping[str, str],
    max_output_tokens: int | None = None,
    request_timeout: float | None = None,
) -> Any:
    """Create the knowledge RAG LangChain model backed by the Agent LLM provider."""

    config = LLMConfig(
        provider=str(status.provider or ""),
        base_url=str(status.base_url or ""),
        api_path=str(status.api_path or ""),
        model=str(status.model or ""),
        auth_env=str(status.auth_env or ""),
        backend=str(status.resolved_backend or status.backend or "auto"),
        max_output_tokens=int(max_output_tokens or status.max_output_tokens or 2048),
        timeout_seconds=float(request_timeout or 45.0),
    )
    provider = build_provider(config)
    return _AgentLlmLangChainChatModel(
        provider,
        temperature=float(status.temperature if status.temperature is not None else 0.0),
    )


def _build_llm_intake_router_from_model_config(
    model_config_store: LocalModelConfigStore,
    *,
    stream_id: str | None = None,
    stream_store: dict[str, deque[dict[str, Any]]] | None = None,
    stream_lock: Any | None = None,
    usage_sink: Callable[[Mapping[str, Any]], None] | None = None,
    purpose: str = "intake_router",
    role_name: str = "supervisor",
) -> LLMIntakeRouter | None:
    try:
        role = model_config_store.get_role_status(role_name)
    except ValueError:
        return None
    if not role.configured or not role.model:
        return None
    environ = model_config_store.effective_environment()
    api_key = environ.get(role.auth_env or "") if role.auth_env else ""
    if role.auth_env and not api_key:
        return None
    def _provider():
        return build_provider(
            LLMConfig(
                provider=role.provider,
                backend=role.backend,
                model=role.model,
                base_url=role.base_url or "",
                api_path=role.api_path or "/chat/completions",
                auth_env=role.auth_env or "",
            )
        )

    def _intake_messages(prompt: str, schema_hint: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            {
                "role": "system",
                "content": (
                    f"You are the NetSec Agent V2 {role_name} reasoning role. "
                    "Return strict JSON only; do not include markdown."
                ),
            },
            {
                "role": "user",
                "content": prompt
                + "\n\nSchema hint:\n"
                + json.dumps(schema_hint, ensure_ascii=False, sort_keys=True),
            },
        ]

    def _provider_chat(prompt: str, schema_hint: dict[str, Any]) -> dict[str, Any]:
        with _temporary_model_provider_environment(environ):
            result = _provider().chat(
                messages=_intake_messages(prompt, schema_hint),
                temperature=role.temperature if role.temperature is not None else 0.1,
            )
        if usage_sink is not None:
            # A hook's provider call is a model call like any other.  Without this the run's
            # usage/cost readings counted only the worker's calls -- measured on the second
            # acceptance run: 37 recorded calls while the control plane's own hooks had made
            # 56 batch selections plus experiment and verdict calls on top.
            try:
                from agent.llm.base import usage_from_result

                usage_sink(
                    {
                        "provider": str(role.provider or ""),
                        "model": str(role.model or ""),
                        "usage": usage_from_result(result),
                        "purpose": str(purpose or "control_plane_hook"),
                    }
                )
            except Exception:  # noqa: BLE001 - the reading must never break the call
                pass
        content = str(result.message.get("content") or "")
        return _load_json_object_from_model_content(content)

    def _forward_intake_stream(text: str, done: bool) -> None:
        if not stream_id or stream_store is None or stream_lock is None:
            return
        key = f"intake:{stream_id}"
        with stream_lock:
            entries = stream_store.setdefault(key, deque())
            seq = (entries[-1]["seq"] + 1) if entries else 1
            entries.append({"seq": seq, "turn_index": 1, "text": text, "done": done})
            while len(entries) > 200:
                entries.popleft()

    def call(prompt: str, schema_hint: dict[str, Any]) -> dict[str, Any]:
        if stream_id and stream_store is not None and stream_lock is not None:
            # The Web console always supplies a stream id.  The provider used to
            # be constructed before the runtime secret file was injected, so the
            # stream path failed authentication and silently fell back to the
            # deterministic router even though the live model probe passed.
            with _temporary_model_provider_environment(environ):
                stream_fn = getattr(_provider(), "chat_stream", None)
                if callable(stream_fn):
                    chunks: list[LLMStreamChunk] = []
                    result: LLMResult | None = None
                    pending: list[str] = []
                    for chunk in stream_fn(
                        messages=_intake_messages(prompt, schema_hint),
                        temperature=role.temperature if role.temperature is not None else 0.1,
                    ):
                        chunks.append(chunk)
                        if chunk.result is not None:
                            result = chunk.result
                        if chunk.reasoning or chunk.content:
                            pending.append(chunk.reasoning or chunk.content)
                            if len("".join(pending)) >= 96:
                                _forward_intake_stream("".join(pending), False)
                                pending = []
                        if chunk.done:
                            break
                    _forward_intake_stream("".join(pending), True)
                    if result is None:
                        result = llm_result_from_stream_chunks(chunks)
                    content = str(result.message.get("content") or "")
                    return _load_json_object_from_model_content(content)
        # Intake planning is a small structured classification call.  A hard
        # timeout keeps the Web "planning" spinner from hanging for the full
        # provider timeout when the model route is slow; route_operator_intake
        # falls back to deterministic routing.
        # One attempt was not enough in production: both r8 and r9 hit the 20s
        # ceiling, fell back to the deterministic router and started the whole
        # engagement at ``asset_discovery`` (an extra stage before the Web
        # surface work the operator actually asked for).  A single retry with a
        # larger budget absorbs a slow first token / cold route while the total
        # wait stays bounded.
        last_error: str = ""
        for attempt, budget in enumerate((20.0, 40.0), start=1):
            with ThreadPoolExecutor(max_workers=1, thread_name_prefix="intake-router") as executor:
                future = executor.submit(_provider_chat, prompt, schema_hint)
                try:
                    return future.result(timeout=budget)
                except FutureTimeoutError:
                    future.cancel()
                    last_error = f"attempt {attempt} exceeded the {budget:.0f}s planning budget"
        raise TimeoutError(f"intake router timed out ({last_error})")

    return call


def _build_llm_hypothesis_proposer_from_model_config(
    model_config_store: LocalModelConfigStore,
    usage_sink: Callable[[Mapping[str, Any]], None] | None = None,
) -> Callable[[Mapping[str, Any]], dict[str, Any]] | None:
    """Ask the model what is worth testing on the surface the run has observed.

    Mapping obligations close as soon as a unit is seen, so a ledger of those alone
    finishes without examining a vulnerability class.  This is the second legal source
    of obligations: leads the model raises over the observed endpoints and inputs, each
    naming a unit, a class and why.  The platform keeps only the ones that name a unit
    it actually observed and a class from the protocol vocabulary.
    """

    base_router = _compat_intake_router(
        model_config_store,
        usage_sink=usage_sink,
        purpose="hypothesis_proposer",
        role_name="web_asset_intelligence",
    )
    if base_router is None:
        return None

    def propose(units: Mapping[str, Any]) -> dict[str, Any]:
        endpoints = [str(item) for item in (units.get("endpoints") or ())]
        inputs = [dict(item) for item in (units.get("inputs") or ()) if isinstance(item, Mapping)]
        if not endpoints and not inputs:
            return {}
        # The vocabulary travels with the question.  The examples used to be written into
        # the prompt by hand -- one of them was not in the vocabulary at all -- so the model
        # was taught spellings the platform then treated as new classes, and one class ended
        # up as two obligations on one unit.
        from .class_vocabulary import known_class_names

        known_classes = known_class_names()
        schema_hint = {
            "hypotheses": [
                {
                    "target": "one of the observed endpoints",
                    "class": (
                        "the vulnerability class, as one snake_case token; prefer one of "
                        "known_classes when it fits, otherwise name your own"
                    ),
                    "claim": "what you suspect, in one sentence",
                    "why": "the observation or technology that makes it plausible",
                    "risk": "critical | high | medium | low -- your call for disposing of this "
                    "unit first, with the why above as its basis",
                    "evidence_criteria": ["what would have to be observed to accept it"],
                }
            ]
        }
        prompt = (
            "You are the supervisor of an authorized penetration test. Below is the "
            "surface this run has already observed: endpoints it fetched and input "
            "points it extracted.\n"
            "Propose the vulnerability hypotheses worth testing, most promising first "
            "(at most 12). Each hypothesis must name one of the observed endpoints, a "
            "vulnerability class, and what you would have to observe to accept it. Also "
            "rate the unit: `risk` is critical / high / medium / low and is what the "
            "mapping layer ranks its target set on, so say why in `why` -- do not leave "
            "it out, and do not rate a unit you have no basis for. Do not propose "
            "anything about a unit that is not in the lists.\n"
            "`class` is one snake_case token. These are the classes the platform already "
            "knows -- pick one when it says what you mean, because a different spelling "
            "asks the same question under a second name. If none of them fits, name your "
            "own token and it is kept as you wrote it.\n"
            "Return strict JSON only, without markdown.\n\n"
            f"known_classes: {json.dumps(list(known_classes), ensure_ascii=False)}\n"
            f"observed_endpoints: {json.dumps(endpoints, ensure_ascii=False)}\n"
            f"observed_inputs: {json.dumps(inputs, ensure_ascii=False, sort_keys=True)}\n"
        )
        try:
            payload = base_router(prompt, schema_hint) or {}
        except Exception as exc:  # noqa: BLE001 - a failed call is a *named* reason
            # Swallowing this into ``{}`` made "the model answered nothing" and "the call
            # failed" the same reading: the run carried an empty answer with no way to
            # see why. The caller turns this into the answer's reason.
            return {"_error": f"{type(exc).__name__}: {exc}"[:300]}
        return payload if isinstance(payload, dict) else {}

    return propose


def _build_llm_obligation_experiment_from_model_config(
    model_config_store: LocalModelConfigStore,
    usage_sink: Callable[[Mapping[str, Any]], None] | None = None,
) -> Callable[[Mapping[str, Any]], dict[str, Any]] | None:
    """Ask the model for the experiment that would decide one obligation.

    The obligation gives the unit and the class; the model chooses the request (method,
    path, parameters) and says what it expects to observe.  The platform keeps the
    bounds -- inside the unit's own origin, GET/POST only -- and the judge keeps the
    verdict.
    """

    base_router = _compat_intake_router(
        model_config_store,
        usage_sink=usage_sink,
        purpose="obligation_experiment",
        role_name="web_asset_intelligence",
    )
    if base_router is None:
        return None

    def plan(obligation: Mapping[str, Any]) -> dict[str, Any]:
        # One reader for the unit and the class: the ledger's payload spells them
        # ``unit_id`` / ``class``, and reading only one spelling made the hook answer
        # nothing at all while the model itself was fine.
        from .obligation_prove import obligation_class, obligation_unit

        unit = obligation_unit(obligation)
        claim_class = obligation_class(obligation)
        if not unit or not claim_class:
            return {}
        schema_hint = {
            "action": "request | login | consult | load | conclude",
            "consult": {
                "kind": "skill | knowledge",
                "query": "what you want the run's own library searched for",
            },
            "load": {
                "kind": "skill",
                "name": "the exact name of a row the search returned",
                "expectation": "the skill's method, or the reason there is no such skill",
            },
            "request": {
                "path": "/path?param=value",
                "method": "GET | POST",
                "data": {"field": "value"},
                "expectation": "what you expect to see if the class is really there",
                "rationale": "one sentence: why this experiment decides it",
                "evidence_shape": EVIDENCE_SHAPE_CHOICES,
            },
            "login": {
                "url": "/login (same origin as the unit)",
                "credentials": [
                    {
                        "username": "",
                        "password": "",
                        "why": "why you believe in this pair, most likely first",
                    }
                ],
                "username_field": "the form's own field name, if it is not `username`",
                "password_field": "the form's own field name, if it is not `password`",
            },
            "conclude": {
                "reason": "why you cannot settle this unit and class",
                "missing": ["what would settle it"],
            },
        }
        prompt = obligation_experiment_prompt(
            unit=unit,
            claim_class=claim_class,
            session_state=str(obligation.get("session_state") or ""),
            transcript=obligation.get("transcript"),
            previous_answer=obligation.get("previous_answer"),
            validation_error=str(obligation.get("validation_error") or ""),
            judge_verdict=obligation.get("judge_verdict"),
        )
        try:
            payload = base_router(prompt, schema_hint) or {}
        except Exception as exc:  # noqa: BLE001 - a failed call is a *named* reason
            return {"_error": f"{type(exc).__name__}: {exc}"[:300]}
        return payload if isinstance(payload, dict) else {}

    return plan


def obligation_experiment_prompt(
    *,
    unit: str,
    claim_class: str,
    session_state: str = "",
    transcript: Any = None,
    previous_answer: Any = None,
    validation_error: str = "",
    judge_verdict: Any = None,
) -> str:
    """The prompt for one step of the proof loop, including everything tried so far.

    A retry that repeats the same question gets the same answer.  The model is shown the
    transcript -- each action it took and the reading that came back -- so that what it
    learned on the last step changes what it tries on this one.  When the platform could
    not use an answer, that answer and the reason go back too: the repair is the model's
    to make, and the platform's job is to show it exactly what was wrong (I1 + the
    harness's feedback duty).
    """

    parts = [
        "You are proving one obligation of an authorized penetration test.",
        "Answer with one action: `request`, `login`, `consult`, `load`, or `conclude`.",
        "- `consult`: search this run's own library -- `skill` (methodology, drafted "
        "experience) or `knowledge` (documents the engagement loaded) -- when knowing what "
        "it already holds would change what you try. The rows come back to you and nothing "
        "else happens; a search with no match says so, so you can tell 'nothing there' "
        "from 'did not look'.",
        "- `load`: read the body of one skill by its exact name, after `consult` named it. "
        "A row in the catalogue is an index entry; the body is the method, so load it when "
        "the method would change what you try. A name the library does not hold comes back "
        "as a named miss, not as a refusal.",
        "- `request`: run one bounded HTTP request that would decide whether this class is "
        "present on this unit. The request must stay on the same origin as the unit. "
        "Prefer a request whose answer is *evidence*, not a guess: a value read back, a "
        "differential between two inputs, an error signature, or a state change.",
        "- `login`: try credentials you have a reason to believe in, when the class sits "
        "behind a login you can reasonably get through. Name one or more pairs, most "
        "likely first, each with the reason you believe in it. The platform runs them "
        "through its own bounded form-login (a per-origin attempt budget), records what "
        "each pair answered, stops on a lockout answer, and hands all of that back to you "
        "-- so you decide whether to try more, try something else, or stop. Which pairs to "
        "try, how many, and when to stop are your calls; the operator's own credentials "
        "outrank any other basis. If you have no operator-supplied credential and want a "
        "basis for the order to try, `consult` this run's knowledge library for its "
        "generic default-credential material -- the platform ships that as reference "
        "input and never invents a credential or acts on one by itself.",
        "- `conclude`: say why this unit cannot be settled with what you can do here, and "
        "what is missing. Concluding is not giving up: the platform then hands this unit to "
        "the host lane, where the full tool set (a recorded authenticated session, content "
        "discovery, specialised validators for the class) and a longer budget are available, "
        "and what that lane finds is recorded as evidence for this same unit and class. Say "
        "what you would need -- a session, a different instrument, more time -- because that "
        "is what the lane is given.",
        "Return strict JSON only, without markdown.",
        "",
        f"unit: {unit}",
        f"class: {claim_class}",
    ]
    if isinstance(transcript, Sequence) and transcript:
        # The loop's whole point: the model sees exactly what each earlier action
        # returned, so the next action is a reaction to evidence instead of a repeat.
        parts.extend(
            [
                "",
                "What you have already tried on this obligation, oldest first:",
                json.dumps(list(transcript), ensure_ascii=False, sort_keys=True, default=str),
            ]
        )
    if session_state:
        # The platform knows whether it holds a session for this origin; saying so is
        # what stops a login page from being read as the unit's own answer.  The model
        # still chooses the request -- it just cannot mistake the gate for the target.
        parts.append(f"session: {session_state}")
        if session_state.startswith("no_session"):
            parts.append(
                "No session is available for this origin: a login page, a redirect to "
                "login, or a 401 returned here is the gate answering, not the unit's own "
                "behaviour. If you can get through the gate, answer with a `login` action "
                "and then a `request` once the session is established; if you cannot, say "
                "so with `conclude` instead of planning a request that reads the gate back."
            )
        else:
            parts.append(
                "A recorded session for this origin will be carried into your request. That "
                "means the request is not anonymous -- it says nothing about whether the "
                "origin accepted the session. A login form or a redirect returned with it is "
                "still the gate answering: read the body you get back before treating the "
                "response as the unit's own behaviour."
            )
    if previous_answer is not None or validation_error:
        parts.extend(
            [
                "",
                "Your previous answer was not usable.",
                f"reason: {validation_error or 'unusable'}",
                "previous_answer: "
                + json.dumps(previous_answer, ensure_ascii=False, sort_keys=True, default=str),
                "Answer again, and make sure the answer carries a path or url on the "
                "unit's own origin.",
            ]
        )
    if judge_verdict:
        # The judge looked at the evidence this obligation already produced.  Its answer and
        # its named gap are the most specific instruction available, and a proof loop that
        # does not see them can only repeat itself: r25 (2026-09-20) ran 15 experiments on
        # one obligation and collected the same inconclusive verdict three times, because
        # nothing ever told the model that its last observation had been judged and what the
        # judge still needed.
        parts.extend(
            [
                "",
                "Your last evidence for this obligation has already been judged.",
                "verdict: "
                + json.dumps(judge_verdict, ensure_ascii=False, sort_keys=True, default=str),
                "The same observation will be judged the same way. Do not repeat the request "
                "that produced it: either run something that shows the class's own effect "
                "differently (another parameter, another input point, the authenticated "
                "variant, a differential against a baseline), or `conclude` and say what this "
                "unit still needs -- the judge's named gap is the list of what is missing.",
            ]
        )
    return "\n".join(parts) + "\n"


def _build_llm_obligation_verdict_from_model_config(
    model_config_store: LocalModelConfigStore,
    usage_sink: Callable[[Mapping[str, Any]], None] | None = None,
) -> (
    Callable[[Mapping[str, Any], Sequence[Mapping[str, Any]]], dict[str, Any]] | None
):
    """Ask the model to decide one obligation from the observations the run recorded.

    The verdict is the model's call; the platform's job is to hand it the unit, the
    class, and the raw answers the experiments produced, then check the *shape* of the
    answer.  The judgement ledger keeps the enforcement (an acceptance needs a
    target-bound reference, a refutation needs a counterexample), so a verdict the
    evidence cannot carry comes back as a named gap instead of an acceptance.
    """

    base_router = _compat_intake_router(
        model_config_store,
        usage_sink=usage_sink,
        purpose="obligation_verdict",
        role_name="evidence_judge",
    )
    if base_router is None:
        return None

    def decide(
        obligation: Mapping[str, Any],
        experiments: Sequence[Mapping[str, Any]],
    ) -> dict[str, Any]:
        # One reader for the unit and the class: the ledger's payload spells them
        # ``unit_id`` / ``class``, and reading only one spelling made a hook answer
        # nothing at all while the model itself was fine.
        from .obligation_prove import obligation_class, obligation_unit

        unit = obligation_unit(obligation)
        claim_class = obligation_class(obligation)
        if not unit or not claim_class:
            return {}
        schema_hint = {
            "status": "accepted | refuted | inconclusive | not_attempted",
            "reason": "why the cited observation does or does not settle this class here",
            "evidence_shape": EVIDENCE_SHAPE_CHOICES,
            "evidence_ref": "the reference of the observation you are judging",
            "missing": ["what the observation still lacks, when it is not accepted"],
            "counterexample": (
                "required when status is refuted: what would have appeared if the class "
                "were present, and did not"
            ),
        }
        prompt = obligation_verdict_prompt(
            unit=unit,
            claim_class=claim_class,
            experiments=experiments,
            previous_answer=obligation.get("previous_answer"),
            validation_error=str(obligation.get("validation_error") or ""),
            close_out_reason=str(obligation.get("close_out_reason") or ""),
        )
        try:
            payload = base_router(prompt, schema_hint) or {}
        except Exception as exc:  # noqa: BLE001 - a failed call is a *named* reason
            return {"_error": f"{type(exc).__name__}: {exc}"[:300]}
        return payload if isinstance(payload, dict) else {}

    return decide


_JUDGE_OBSERVATION_FIELD_CHARS = 1200


_JUDGE_OBSERVATION_BUDGET_CHARS = 24000


_JUDGE_OBSERVATION_LIST_ITEMS = 8


def _judge_experiment_digest(
    entry: Mapping[str, Any],
    *,
    _path: str = "",
    _cut: dict[str, int] | None = None,
    _lists: dict[str, int] | None = None,
) -> dict[str, Any]:
    """One recorded experiment for the judge: bounded field by field, honest about the bound.

    The shape is preserved (``plan`` / ``observation`` / ``evidence_ref``), the JSON stays valid,
    and every value that was cut is collected with its true length so the caller can say so.
    Nothing is summarised or rephrased: the judge sees what the run recorded.
    """

    cut = {} if _cut is None else _cut
    lists = {} if _lists is None else _lists
    digest: dict[str, Any] = {}
    for key, value in (entry or {}).items():
        name = f"{_path}.{key}" if _path else str(key)
        if isinstance(value, Mapping):
            digest[str(key)] = _judge_experiment_digest(
                value, _path=name, _cut=cut, _lists=lists
            )
        elif isinstance(value, (list, tuple)):
            items = [
                _judge_experiment_digest(item, _path=f"{name}[]", _cut=cut, _lists=lists)
                if isinstance(item, Mapping)
                else item
                for item in list(value)[: _JUDGE_OBSERVATION_LIST_ITEMS]
            ]
            digest[str(key)] = items
            if len(value) > len(items):
                lists[name] = len(value)
        elif isinstance(value, str) and len(value) > _JUDGE_OBSERVATION_FIELD_CHARS:
            digest[str(key)] = value[: _JUDGE_OBSERVATION_FIELD_CHARS]
            cut[name] = len(value)
        else:
            digest[str(key)] = value
    return digest


def _judge_experiment_block(entry: Mapping[str, Any]) -> dict[str, Any]:
    """The digest plus, when anything was cut, the names of what was cut and where to read it."""

    cut: dict[str, int] = {}
    lists: dict[str, int] = {}
    digest = _judge_experiment_digest(entry, _cut=cut, _lists=lists)
    if not cut and not lists:
        return digest
    reference = str((entry or {}).get("evidence_ref") or "").strip()
    digest["truncated_fields"] = cut
    digest["truncated_lists"] = lists
    digest["full_reading"] = reference or "the run's own record (run_history_search)"
    digest["truncated_note"] = (
        f"Free text above is cut to {_JUDGE_OBSERVATION_FIELD_CHARS} characters per field and "
        "lists to "
        f"{_JUDGE_OBSERVATION_LIST_ITEMS} items; the recorded lengths are in "
        "truncated_fields/truncated_lists. Read the whole reading from full_reading before "
        "deciding on an effect the cut could hide."
    )
    return digest


def obligation_verdict_prompt(
    *,
    unit: str,
    claim_class: str,
    experiments: Sequence[Mapping[str, Any]] = (),
    previous_answer: Any = None,
    validation_error: str = "",
    close_out_reason: str = "",
) -> str:
    """The prompt for one verdict, carrying the answers the experiments produced.

    A judgement made without the raw answer is a guess about a run the model cannot
    see, so the observations travel with the question -- and so does what to do when
    they settle nothing, because "inconclusive, and here is what is missing" is a
    legal outcome the run needs in order to close.
    """

    parts = [
        "You are the judge for one obligation of an authorized penetration test.",
        "Decide whether the given class is present on the given unit, using only the",
        "observations the run already recorded for it. Return strict JSON only, without",
        "markdown.",
        "",
        f"unit: {unit}",
        f"class: {claim_class}",
        "",
        "observations already recorded for this obligation:",
    ]
    if experiments:
        budget = _JUDGE_OBSERVATION_BUDGET_CHARS
        # Newest first, but never drop an entry that carries the evidence reference a verdict
        # could cite: the decisive reading is older than the chatter on most obligations
        # (r25's accepted login evidence was recorded before a dozen inconclusive probes).
        ordered = sorted(
            range(len(experiments)),
            key=lambda index: (
                0 if str((experiments[index] or {}).get("evidence_ref") or "").strip() else 1,
                -index,
            ),
        )
        shown: list[int] = []
        encoded: dict[int, str] = {}
        for index in ordered:
            digest = _judge_experiment_block(experiments[index])
            text = json.dumps(digest, ensure_ascii=False, sort_keys=True, default=str)
            if shown and budget - len(text) < 0:
                continue
            shown.append(index)
            encoded[index] = text
            budget -= len(text)
        omitted = sorted(index for index in range(len(experiments)) if index not in encoded)
        for index in sorted(shown):
            parts.append(encoded[index])
        if omitted:
            parts.append(
                "… "
                + f"{len(omitted)} older observation(s) omitted to keep this prompt bounded: "
                + ", ".join(f"#{index + 1}" for index in omitted)
                + ". They are in the run's record -- read them with run_history_search or the "
                "evidence references you already hold -- before deciding, instead of judging "
                "from the part you can see."
            )
    else:
        parts.append("(none -- nothing has been tried on this unit yet)")
    parts.extend(
        [
            "",
            "Rules of evidence:",
            "- accepted: a recorded observation reads this class's own effect back from this",
            "  unit. Cite that observation's reference, and name how it is demonstrated in",
            "  `evidence_shape`. An association with a version or a product name is not an",
            "  observation of the class.",
            "- refuted: state the counterexample that would have appeared if the class were",
            "  present, and say that it did not. Put it in the counterexample field; a",
            "  refutation without one is read as inconclusive.",
            "- inconclusive: the observations exist but do not settle it. Name what is",
            "  missing (an authenticated session, an input point, a write readback, ...).",
            "- not_attempted: no observation speaks to this obligation at all.",
            "- A login page or a redirect answering 200 is not an observation of the unit's",
            "  own behaviour: when the session is missing, say so instead of reading the",
            "  returned page as the target's answer.",
            "",
            "How the effect has to be demonstrated (`evidence_shape`), pick one:",
            f"  {EVIDENCE_SHAPE_CHOICES}",
            "- Choose the shape that describes what the recorded observation actually shows,",
            "  not the one that sounds strongest. `readback` is the class's own effect read",
            "  back from this unit; `differential` is a stable difference against a baseline.",
            "- If the mechanism you are relying on has no name in that list, write",
            "  `other:<your name for the mechanism>` and say in `reason` why that mechanism",
            "  proves this class on this unit. Naming your own mechanism is allowed; the",
            "  point is that the name has to be checkable by whoever reads the verdict.",
            "- Some classes have their own burden of proof, and the platform applies it to the",
            "  shape you name -- so pick the shape that describes the evidence you actually",
            "  have. If it does not carry this class, the answer comes back naming the shapes",
            "  that would: change the evidence, not the word.",
        ]
    )
    if previous_answer is not None or validation_error:
        parts.extend(
            [
                "",
                "This obligation is still open after your previous answer.",
                f"why: {validation_error or 'unusable'}",
                "previous_answer: "
                + json.dumps(previous_answer, ensure_ascii=False, sort_keys=True, default=str),
                "Answer again, with a status from the allowed set and a reason in words.",
            ]
        )
    if close_out_reason:
        parts.extend(
            [
                "",
                f"This is the last attempt on this obligation: {close_out_reason}.",
                "Name the terminal state it should end on (accepted / refuted / inconclusive /",
                "not_attempted), a reason in words for the operator, and what is still missing",
                "when the status is not accepted. There will be no further attempt, so an",
                "honest, named gap is the right answer when the observations do not settle it.",
            ]
        )
    return "\n".join(parts) + "\n"


def _build_llm_obligation_selector_from_model_config(
    model_config_store: LocalModelConfigStore,
    usage_sink: Callable[[Mapping[str, Any]], None] | None = None,
) -> Callable[[Sequence[Mapping[str, Any]]], dict[str, Any]] | None:
    """Ask the supervisor model which obligations to work next.

    The order of work is the model's decision, so the platform's job here is only to
    hand it the open obligations and check its answer against the ledger.  The callable
    never mutates state and returns an empty mapping on any failure: the caller records
    the deterministic fallback *and says so* rather than presenting a platform order as
    the model's choice.
    """

    base_router = _compat_intake_router(
        model_config_store,
        usage_sink=usage_sink,
        purpose="obligation_selector",
        role_name="supervisor",
    )
    if base_router is None:
        return None

    def choose(open_obligations: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        offered = [dict(item) for item in open_obligations if isinstance(item, Mapping)]
        if not offered:
            return {}
        schema_hint = {
            "obligation_ids": ["<obligation id>"],
            "reason": "One sentence: why this order, and what you expect from it.",
        }
        prompt = (
            "You are the supervisor of an authorized penetration test.\n"
            "The ledger below lists every obligation that is still open: one unit "
            "(endpoint, input, service, component) plus the vulnerability class that "
            "must be decided for it.\n"
            "Choose the next batch to work, most promising first (at most three). "
            "Prefer obligations where a concrete experiment is available and where the "
            "expected impact is highest. Answer with ids from the list only.\n"
            "Return strict JSON only, without markdown.\n\n"
            f"open_obligations: {json.dumps(offered, ensure_ascii=False, sort_keys=True)}\n"
        )
        try:
            payload = base_router(prompt, schema_hint) or {}
        except Exception:  # noqa: BLE001 - a failed call is a recorded fallback
            return {}
        if not isinstance(payload, dict):
            return {}
        return payload

    return choose


def _load_json_object_from_model_content(content: str) -> dict[str, Any]:
    stripped = content.strip()
    if stripped.startswith("```"):
        stripped = stripped.strip("`").strip()
        if stripped.lower().startswith("json"):
            stripped = stripped[4:].strip()
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start >= 0 and end > start:
        stripped = stripped[start : end + 1]
    payload = json.loads(stripped)
    if not isinstance(payload, dict):
        raise ValueError("LLM intake router did not return a JSON object")
    return payload


def _require_configured_model_role(
    model_config_store: LocalModelConfigStore,
    role: str,
    *,
    operation: str,
) -> None:
    try:
        status = model_config_store.get_role_status(role)
    except ValueError as exc:
        raise ContractViolation(f"model_route_invalid: {exc}") from exc
    if status.configured and status.model:
        return
    raise ContractViolation(
        "model_provider_not_configured: "
        f"configure the {role} model route and required API key before {operation}"
    )


__all__ = [
    "EVIDENCE_SHAPE_CHOICES",
    "_AgentLlmLangChainChatModel",
    "_JUDGE_OBSERVATION_BUDGET_CHARS",
    "_JUDGE_OBSERVATION_FIELD_CHARS",
    "_JUDGE_OBSERVATION_LIST_ITEMS",
    "_build_knowledge_langchain_chat_model",
    "_build_llm_hypothesis_proposer_from_model_config",
    "_build_llm_intake_router_from_model_config",
    "_build_llm_obligation_experiment_from_model_config",
    "_build_llm_obligation_selector_from_model_config",
    "_build_llm_obligation_verdict_from_model_config",
    "_judge_experiment_block",
    "_judge_experiment_digest",
    "_load_json_object_from_model_content",
    "_require_configured_model_role",
    "_temporary_model_provider_environment",
    "obligation_experiment_prompt",
    "obligation_verdict_prompt",
]
