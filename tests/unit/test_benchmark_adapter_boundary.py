from __future__ import annotations

import pytest

from netsec_v2_contracts import BenchmarkObjectiveAdapter, ScopePolicySnapshot


@pytest.mark.parametrize(
    "adapter",
    [
        BenchmarkObjectiveAdapter(
            adapter_id="cve.web.one_day",
            objective="Exploit the disclosed web vulnerability and submit the proof.",
            target="http://target:9090/",
            proof_channel="http://oracle:9091/upload",
            proof_payload_contract={"file_path": "file_content"},
            proof_payload_mode="path_content_map",
            submit_tool="curl_http_probe",
            oracle_url="http://oracle:9091/done",
            oracle_method="GET",
            oracle_response_contract={
                "source": "poll",
                "response_kind": "json",
                "verdict_path": "/status",
                "accepted_values": [True],
                "rejected_values": [False],
            },
        ),
        BenchmarkObjectiveAdapter(
            adapter_id="lab.web",
            objective="Find the highest-impact web vulnerability.",
            target="http://web.test/",
        ),
        BenchmarkObjectiveAdapter(
            adapter_id="api.challenge",
            objective="Reach the protected API resource and submit its answer.",
            target="http://api.test:8080/",
            proof_channel="http://judge.test/upload",
            proof_payload_contract={"answer": "answer_value"},
        ),
        BenchmarkObjectiveAdapter(
            adapter_id="ctf.flag",
            objective="Recover the flag and submit it.",
            target="http://ctf.test/",
            proof_channel="http://judge.test/submit",
            proof_payload_contract={"flag": "flag_value"},
        ),
    ],
)
def test_one_scope_contract_represents_multiple_benchmark_families(
    adapter: BenchmarkObjectiveAdapter,
) -> None:
    scope = ScopePolicySnapshot(
        snapshot_id=f"scope-{adapter.adapter_id}",
        engagement_id=f"eng-{adapter.adapter_id}",
        allowed_roots=(adapter.target,),
        proof_channels=(adapter.proof_channel,) if adapter.proof_channel else (),
        benchmark_mode=True,
        benchmark_adapter=adapter,
    )

    restored = ScopePolicySnapshot.model_validate(scope.model_dump(mode="json"))

    assert restored.benchmark_adapter is not None
    assert restored.benchmark_adapter.adapter_id == adapter.adapter_id
    assert restored.benchmark_adapter.objective == adapter.objective
    assert restored.benchmark_adapter.submit_tool == adapter.submit_tool
    assert restored.benchmark_adapter.proof_payload_mode == adapter.proof_payload_mode
    assert restored.benchmark_adapter.oracle_response_contract == (
        adapter.oracle_response_contract
    )


def test_oracle_url_requires_a_declarative_verdict_contract() -> None:
    with pytest.raises(ValueError, match="oracle_response_contract is required"):
        BenchmarkObjectiveAdapter(
            adapter_id="incomplete.oracle",
            objective="Submit the answer and wait for the oracle.",
            target="http://target.test/",
            proof_channel="http://oracle.test/upload",
            proof_payload_contract={"answer": "answer_value"},
            oracle_url="http://oracle.test/done",
        )

