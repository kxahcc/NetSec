import { Empty, Tag, Typography } from "antd";
import type { ReactNode } from "react";

import { useI18n } from "../i18n";
import { providerLabel } from "../product/model-route";
import { formatCount } from "../product/number-format";
import { formatTimestamp } from "../product/time-format";
import type { ReportBlock } from "../types/product-v3";
import { DeliveryOutcomeCard } from "./delivery-outcome-card";
import { PagedItems } from "./paged-items";
import { ProofChainViewer } from "./proof-chain-viewer";
import {
  VerifiedResultPanel,
  verifiedResultFromDeliveryOutcome,
  type VerifiedResultModel,
} from "./verified-result-panel";
import { VerifiedFindingCard } from "./verified-finding-card";
import {
  runtimeV3DeliveryModeLabel,
  runtimeV3ContinuityModeLabel,
  runtimeV3CoverageSurfaceLabel,
  runtimeV3EnvironmentProfileLabel,
  runtimeV3EvaluatorStatusLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3OptionalPresetLabel,
  runtimeV3RoleLabel,
  runtimeV3StatusLabel,
  runtimeV3TaskTypeLabel,
  runtimeV3TerminalReasonLabel,
  runtimeV3TargetContextLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function existenceTagTone(value: ReportBlock["availability"]): string {
  if (value === "available") return "green";
  if (value === "missing") return "gold";
  return "default";
}

function limitationTone(severity: string): string {
  if (severity === "error") return "red";
  if (severity === "warning") return "gold";
  return "blue";
}

export function ReportBlockReader({
  blocks,
  onOpenRun,
  onOpenEvidence,
  acceptedResult = null,
}: {
  blocks: ReportBlock[];
  onOpenRun?: (runId: string) => void;
  onOpenEvidence?: (evidenceId: string) => void;
  acceptedResult?: VerifiedResultModel | null;
}) {
  const { L } = useI18n();
  const blockTitle = (block: ReportBlock) => {
    const localized = L(block.title_key);
    return localized === block.title_key ? block.title : localized;
  };
  const reasonLabel = (reason: string) => {
    if (!reason) return "";
    const key = `v43.reports.reason.${reason}`;
    const value = L(key);
    return value === key ? L("v43.reports.reason.unknown") : value;
  };
  const riskLabel = (value: string) => {
    const key = `riskMode.${value}`;
    const label = L(key);
    return label === key ? (value || L("v43.reports.scope.none")) : label;
  };
  const blockSummary = (block: ReportBlock) => {
    if (block.block_kind === "coverage") {
      return block.record_count > 0
        ? L("v43.reports.summary.coverage", { count: block.record_count })
        : reasonLabel(block.reason);
    }
    if (block.block_kind === "confirmed_findings") {
      return L("v43.reports.summary.findings", { count: block.findings.length });
    }
    if (block.block_kind === "proof") {
      return block.proof_chains.length > 0
        ? L("v43.reports.summary.proof", { count: block.proof_chains.length })
        : reasonLabel(block.reason);
    }
    if (block.block_kind === "limitations") {
      return block.items.length > 0
        ? L("v43.reports.summary.limitations", { count: block.items.length })
        : reasonLabel("none");
    }
    if (block.block_kind === "delivery") {
      if (!block.outcome) return reasonLabel(block.reason);
      const status = block.outcome.status;
      return block.authority === "official_evaluator"
        ? L(`v43.reports.delivery.status.${status}`)
        : ["accepted", "rejected", "pending", "unknown", "unreachable"].includes(status)
          ? runtimeV3EvaluatorStatusLabel(L, status)
          : L(`v43.reports.delivery.status.${status}`);
    }
    return block.summary;
  };

  const renderBlockBody = (block: ReportBlock): ReactNode => {
    switch (block.block_kind) {
      case "project_scope":
        return (
          <div className="v43-block-grid">
            <div>
              <span>{L("v43.reports.scope.allowedRoots")}</span>
              <div className="v43-tag-row">
                {block.allowed_roots.length
                  ? block.allowed_roots.map((root) => <Tag key={root}>{root}</Tag>)
                  : <Text type="secondary">{L("v43.reports.scope.none")}</Text>}
              </div>
            </div>
            <div>
              <span>{L("v43.reports.scope.riskMode")}</span>
              <strong>{riskLabel(block.risk_mode)}</strong>
              <Text type="secondary">{L("v43.reports.scope.riskModeHint")}</Text>
            </div>
            <div>
              <span>{L("v43.reports.scope.roe")}</span>
              <Text>{block.roe_notes || L("v43.reports.scope.none")}</Text>
            </div>
          </div>
        );
      case "coverage":
        return (
          <>
            <div className="v43-metric-grid">
              <Metric label={L("v43.reports.coverage.records")} value={formatCount(block.record_count)} />
              <Metric label={L("v43.reports.coverage.observed")} value={formatCount(block.observed)} />
              <Metric label={L("v43.reports.coverage.observedNegative")} value={formatCount(block.observed_negative)} />
              <Metric label={L("v43.reports.coverage.unknown")} value={formatCount(block.unknown)} />
              <Metric label={L("v43.reports.coverage.blocked")} value={formatCount(block.blocked)} />
              <Metric label={L("v43.reports.coverage.unavailable")} value={formatCount(block.unavailable)} />
              <Metric label={L("v43.reports.coverage.unclassified")} value={formatCount(block.unclassified_observations)} />
            </div>
            {block.surfaces.length ? (
              <div className="v43-tag-row">
                {block.surfaces.map((surface) => <Tag key={surface}>{runtimeV3CoverageSurfaceLabel(L, surface)}</Tag>)}
              </div>
            ) : null}
          </>
        );
      case "confirmed_findings":
        if (!block.findings.length) {
          return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("v43.reports.findings.empty")} />;
        }
        const acceptedByRun = new Map<string, VerifiedResultModel>();
        block.delivery_outcomes.forEach((outcome) => {
          const verified = verifiedResultFromDeliveryOutcome(outcome);
          if (verified) acceptedByRun.set(outcome.run_id, verified);
        });
        return (
          <div className="verified-findings-stack">
            {block.findings.length > 1
              ? Array.from(acceptedByRun.entries()).map(([runId, result]) => (
                <div className="verified-result-run-group" key={runId}>
                  <VerifiedResultPanel result={result} />
                </div>
              ))
              : null}
            <PagedItems
              items={block.findings}
              pageSize={4}
              className="v43-finding-list"
              pagerClassName="product-list-pager"
              resetKey={block.block_id}
              getKey={(finding) => finding.record_id}
              renderItem={(finding) => {
                const chain = block.proof_chains.find((item) => item.finding_id === finding.finding_id);
                const evidenceItems = (chain?.evidence || []).map((item) => ({
                  evidenceId: item.evidence_id,
                  kind: item.kind,
                  label: item.kind ? runtimeV3ObservationKindLabel(L, item.kind) : undefined,
                  summary: item.summary,
                  actionSummary: item.action_summary,
                  target: item.target,
                }));
                return (
                  <VerifiedFindingCard
                    finding={{
                      findingId: finding.finding_id,
                      title: finding.title,
                      summary: finding.summary,
                      evidenceIds: finding.evidence_ids,
                      verdictLabels: [],
                      verdictCount: finding.verdict_ids.length,
                      aliases: finding.aliases,
                      runId: finding.run_id,
                      proofComplete: chain ? chain.complete : null,
                      evidenceItems,
                      verifiedResult: finding.verified_result
                        ? {
                            value: finding.verified_result,
                            source: finding.verified_result_source || "official_evaluator",
                          }
                        : block.findings.length === 1
                          ? acceptedByRun.get(finding.run_id) || null
                          : null,
                    }}
                    onOpenEvidence={onOpenEvidence}
                    onOpenRun={onOpenRun}
                  />
                );
              }}
            />
          </div>
        );
      case "run_summary":
        return (
          <div className="v43-block-grid">
            <div>
              <span>{L("v43.reports.run.status")}</span>
              <strong>{runtimeV3StatusLabel(L, block.status)}</strong>
            </div>
            <div>
              <span>{L("v43.reports.run.terminalReason")}</span>
              <strong>{runtimeV3TerminalReasonLabel(L, block.terminal_reason)}</strong>
            </div>
            <div>
              <span>{L("v43.reports.run.role")}</span>
              <strong>
                {[
                  runtimeV3RoleLabel(L, block.agent_role),
                  runtimeV3OptionalPresetLabel(L, block.preset_id),
                ].filter(Boolean).join(" · ") || L("runtimeV3.run.notAvailable")}
              </strong>
            </div>
            <div>
              <span>{L("v43.reports.run.context")}</span>
              <strong>{runtimeV3TargetContextLabel(L, block.target_context)} · {runtimeV3ContinuityModeLabel(L, block.continuity_mode)}</strong>
            </div>
            <div>
              <span>{L("v43.reports.run.environment")}</span>
              <strong>{runtimeV3EnvironmentProfileLabel(L, block.environment_profile)} · {runtimeV3DeliveryModeLabel(L, block.delivery_mode)}</strong>
            </div>
            <div>
              <span>{L("v43.reports.run.model")}</span>
              <strong>
                {[
                  block.provider_identity ? providerLabel(block.provider_identity) : "",
                  block.model_identity,
                ].filter(Boolean).join(" / ") || L("runtimeV3.run.notAvailable")}
              </strong>
            </div>
            <div>
              <span>{L("v43.reports.generatedAt")}</span>
              <strong>{formatTimestamp(block.updated_at) || L("runtimeV3.run.notAvailable")}</strong>
            </div>
          </div>
        );
      case "proof":
        return (
          <>
            <div className="v43-tag-row">
              <Tag>{L("v43.reports.findings.evidence")} {formatCount(block.evidence_count)}</Tag>
              <Tag>{L("v43.reports.findings.verdicts")} {formatCount(block.verdict_count)}</Tag>
              <Tag>{L("v43.reports.proof.nodeClaim")} {formatCount(block.claim_count)}</Tag>
              <Tag>{L("v43.reports.proof.nodeArtifact")} {formatCount(block.artifact_count)}</Tag>
            </div>
            <ProofChainViewer chains={block.proof_chains} onOpenEvidence={onOpenEvidence} />
            {block.proof_chains.length ? null : (
              <Text type="secondary">{reasonLabel(block.reason)}</Text>
            )}
          </>
        );
      case "delivery":
        return (
          <DeliveryOutcomeCard
            contract={block.contract}
            outcome={block.outcome}
            evaluatorFeedback={block.evaluator_feedback}
            authority={block.authority}
          />
        );
      case "limitations":
        return block.items.length ? (
          <PagedItems
            items={block.items}
            pageSize={6}
            className="v43-limitation-list"
            pagerClassName="product-list-pager"
            resetKey={block.block_id}
            getKey={(item, index) => `${item.code}:${item.run_id}:${index}`}
            renderItem={(item) => (
              <div className="v43-limitation-item">
                <Tag color={limitationTone(item.severity)}>
                  {L(`v43.reports.limitation.severity.${item.severity}`)}
                </Tag>
                <div>
                  <strong>{reasonLabel(item.code)}</strong>
                </div>
              </div>
            )}
          />
        ) : <Text type="secondary">{L("v43.reports.reason.none")}</Text>;
    }
  };

  return (
    <div className="v43-report-blocks">
      {acceptedResult ? <VerifiedResultPanel result={acceptedResult} /> : null}
      {blocks.map((block) => (
        <section className={`v43-report-block ${block.availability}`} key={block.block_id}>
          <div className="v43-report-block-head">
            <div>
              <h3>{blockTitle(block)}</h3>
              {blockSummary(block) ? <Text type="secondary">{blockSummary(block)}</Text> : null}
            </div>
            <div className="v43-tag-row">
              <Tag color={existenceTagTone(block.availability)}>
                {L(`v43.reports.block.${block.availability}`)}
              </Tag>
              {block.truncated ? <Tag color="gold">{L("runtimeV3.run.notAvailable")}</Tag> : null}
            </div>
          </div>
          {block.availability !== "available"
            && block.reason
            && block.block_kind !== "proof"
            && block.block_kind !== "limitations" ? (
            <Text type="secondary">{reasonLabel(block.reason)}</Text>
          ) : null}
          {renderBlockBody(block)}
        </section>
      ))}
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="v43-metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
