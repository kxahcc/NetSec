import { Badge, Empty } from "../../components/ui";
import { ObservationFeedbackCard } from "../../components/agent-conversation-panels";
import { cleanText, toolCommand, toolName } from "../../components/agent-conversation-utils";
import { compact, runtimeTaskTone } from "../../ui-format";
import type {
  AgentRuntimeSessionCockpitResponse,
  AgentToolLoopHistoryResponse,
  AgentToolLoopTurnRecord,
} from "../../types";
import type { Localizer } from "./cockpitTypes";

function modeLabel(value: string | null | undefined, L: Localizer) {
  const normalized = value || "auto";
  const labels: Record<string, string> = {
    auto: "generated.auto.156a8d40",
    idle: "generated.idle",
  };
  const label = labels[normalized];
  return label ? L(label) : cleanText(normalized);
}

function judgementTone(judgement: Record<string, unknown>) {
  const status = String(judgement.status || "").toLowerCase();
  if (status.includes("accepted") || status.includes("passed") || status.includes("通过")) return "ok";
  if (status.includes("needs") || status.includes("insufficient") || status.includes("不足")) return "warn";
  return "neutral";
}

export function latestToolTurn(
  cockpit: AgentRuntimeSessionCockpitResponse | null,
  toolLoop: AgentToolLoopHistoryResponse | null,
): AgentToolLoopTurnRecord | null {
  return cockpit?.latest_tool_loop || toolLoop?.latest_turn || toolLoop?.turns?.at(-1) || null;
}

export function ToolObservationCard({
  L,
  cockpit,
  latestTurn,
}: {
  L: Localizer;
  cockpit: AgentRuntimeSessionCockpitResponse | null;
  latestTurn: AgentToolLoopTurnRecord | null;
}) {
  return (
    <section className="inspector-card">
      <div className="inspector-head">
        <div>
          <p className="eyebrow">{L("generated.toolObservations.34e3078d")}</p>
          <h3>{L("generated.latestExecutionFeedback")}</h3>
        </div>
        <Badge tone={latestTurn ? runtimeTaskTone(latestTurn.status) : "neutral"}>
          {latestTurn ? L("generated.turn", { value1: latestTurn.turn_index }) : modeLabel("idle", L)}
        </Badge>
      </div>
      {latestTurn ? (
        <div className="tool-mini-list">
          {latestTurn.tool_calls.slice(0, 4).map((call, index) => (
            <p key={`${latestTurn.turn_id}-${index}`}>
              <strong>{compact(toolName(call), 36)}</strong>
              <span>{compact(toolCommand(call) || String(call.status || call.call_id || "pending"), 90)}</span>
            </p>
          ))}
          {!latestTurn.tool_calls.length ? <Empty>{L("generated.noToolCallInThisTurn")}</Empty> : null}
          {latestTurn.evidence_ref_ids.length ? (
            <p className="muted">
              {L("generated.evidenceRefs.33a4ce15")}: {latestTurn.evidence_ref_ids.slice(0, 3).map((ref) => compact(ref, 24)).join(", ")}
            </p>
          ) : null}
          {latestTurn.observation_evidence_ref_ids?.length ? (
            <p className="muted">
              {L("generated.raw")} / {L("generated.pending")}: {latestTurn.observation_evidence_ref_ids.slice(0, 3).map((ref) => compact(ref, 24)).join(", ")}
            </p>
          ) : null}
          {latestTurn.tool_result_envelope_refs.length ? (
            <div className="tool-ref-strip" aria-label={L("generated.toolResultRefs")}>
              {latestTurn.tool_result_envelope_refs.slice(0, 4).map((ref) => (
                <code key={ref}>{compact(ref, 28)}</code>
              ))}
            </div>
          ) : null}
          {latestTurn.evidence_judgements.length ? (
            <div className="tool-judge-strip" aria-label={L("generated.evidenceJudgements")}>
              {latestTurn.evidence_judgements.slice(0, 3).map((judgement, index) => {
                const level = cleanText(String(judgement.level || judgement.evidence_level || L("generated.evidence")));
                const status = cleanText(String(judgement.status || L("generated.pending")));
                return (
                  <Badge key={`${latestTurn.turn_id}-judgement-${index}`} tone={judgementTone(judgement)}>
                    {compact(`${level} · ${status}`, 42)}
                  </Badge>
                );
              })}
            </div>
          ) : null}
          {latestTurn.repair_actions.length ? (
            <div className="tool-repair-list">
              <strong>{L("generated.repairActions")}</strong>
              {latestTurn.repair_actions.slice(0, 3).map((action) => (
                <span key={action}>{compact(cleanText(action), 56)}</span>
              ))}
            </div>
          ) : null}
          {latestTurn.reflection_required || latestTurn.judge_required ? (
            <div className="feedback-signal-strip">
              {latestTurn.reflection_required ? <Badge tone="warn">Reflection</Badge> : null}
              {latestTurn.judge_required ? <Badge tone="warn">Evidence Judge</Badge> : null}
            </div>
          ) : null}
        </div>
      ) : (
        <Empty>
          {L("generated.toolSummariesKeyFactsAndEvidenceRefsAppearHereAfterExecution")}
        </Empty>
      )}
      {cockpit?.latest_observation_feedback ? (
        <ObservationFeedbackCard feedback={cockpit.latest_observation_feedback} L={L} />
      ) : null}
    </section>
  );
}
