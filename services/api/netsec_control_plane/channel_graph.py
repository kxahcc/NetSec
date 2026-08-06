"""Channel graph projection for the deep-testing dashboard (C8 backend).

The dashboard needs a single graph that shows what is being tested, by whom,
and how channels relate to attack chains.  This module projects channel
journal entries, attack-chain executions and agent activity into
``{nodes, edges}`` consumed by the Web UI.
"""

from __future__ import annotations

from typing import Any


def build_channel_graph(
    *,
    channel_entries: tuple[Any, ...],
    attack_chains: tuple[Any, ...] = (),
    agent_summaries: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    """Project channels, chains and agents into a dashboard-friendly graph."""

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    channel_evidence: dict[str, set[str]] = {}
    for entry in channel_entries:
        channel_id = str(getattr(entry, "channel_id", "") or "")
        if not channel_id:
            continue
        difficulty = getattr(entry, "difficulty", None)
        nodes.append(
            {
                "id": channel_id,
                "kind": "channel",
                "label": str(getattr(entry, "label", "") or channel_id),
                "target": str(getattr(entry, "target", "") or ""),
                "status": str(getattr(entry, "status", "") or "open"),
                "verdict": str(getattr(entry, "verdict", "") or "unresolved"),
                "attempt_count": len(getattr(entry, "attempts", ()) or ()),
                "dominant_failure_mode": str(getattr(entry, "dominant_failure_mode", "") or ""),
                "correlation_group": str(getattr(entry, "correlation_group", "") or ""),
                "tractability": (
                    getattr(difficulty, "tractability", "unknown") if difficulty is not None else "unknown"
                ),
                "evidence_count": len(getattr(entry, "evidence_ref_ids", ()) or ()),
            }
        )
        channel_evidence[channel_id] = set(getattr(entry, "evidence_ref_ids", ()) or ())
    for chain in attack_chains:
        chain_id = str(getattr(chain, "chain_id", "") or "")
        if not chain_id:
            continue
        nodes.append(
            {
                "id": chain_id,
                "kind": "chain",
                "label": str(getattr(chain, "title", "") or chain_id),
                "status": str(getattr(chain, "status", "") or "created"),
                "step_count": len(getattr(chain, "steps", ()) or ()),
                "current_step_id": str(getattr(chain, "current_step_id", "") or ""),
            }
        )
        chain_evidence = set(getattr(chain, "evidence_refs", ()) or ())
        for channel_id, refs in channel_evidence.items():
            if refs & chain_evidence:
                edges.append(
                    {
                        "source": channel_id,
                        "target": chain_id,
                        "kind": "evidence_link",
                    }
                )
    for agent in agent_summaries:
        agent_id = str(agent.get("agent_id") or agent.get("task_id") or "")
        if not agent_id:
            continue
        nodes.append(
            {
                "id": agent_id,
                "kind": "agent",
                "label": str(agent.get("label") or agent.get("worker_kind") or agent_id),
                "status": str(agent.get("status") or "running"),
                "role": str(agent.get("agent_role") or ""),
            }
        )
        channel_id = str(agent.get("channel_id") or "")
        if channel_id and any(node["id"] == channel_id for node in nodes):
            edges.append(
                {
                    "source": agent_id,
                    "target": channel_id,
                    "kind": "working_on",
                }
            )
    return {
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
    }
