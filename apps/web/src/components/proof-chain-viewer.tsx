import { Button, Empty, Tag, Typography } from "antd";

import { useI18n } from "../i18n";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3VerdictStatusLabel,
} from "./runtime-v3-format";
import type { ProofChainView } from "../types/product-v3";

const { Text } = Typography;

function verdictTone(status: string): string {
  if (status === "accepted") return "green";
  if (status === "rejected") return "red";
  if (status === "pending") return "blue";
  return "gold";
}

export function ProofChainViewer({
  chains,
  onOpenEvidence,
}: {
  chains: ProofChainView[];
  onOpenEvidence?: (evidenceId: string) => void;
}) {
  const { L } = useI18n();
  if (!chains.length) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={L("v43.reports.proof.noFindings")}
      />
    );
  }
  return (
    <div className="v43-proof-list">
      {chains.map((chain) => {
        const missingClaims = chain.missing_nodes.filter((node) => node.startsWith("claim:"));
        const missingEvidence = chain.missing_nodes.filter(
          (node) => node.startsWith("evidence:") || node.startsWith("observation:"),
        );
        const missingArtifacts = chain.missing_nodes.filter((node) => node.startsWith("artifact:"));
        const missingVerdicts = chain.missing_nodes.filter((node) => node.startsWith("verdict:"));
        return (
          <article className="v43-proof-chain" key={`${chain.run_id}:${chain.finding_id}`}>
            <div className="v43-proof-head">
              <div>
                <strong>{chain.finding_title || chain.finding_id}</strong>
                {chain.finding_summary && chain.finding_summary !== (chain.finding_title || chain.finding_id) ? (
                  <Text type="secondary">{chain.finding_summary}</Text>
                ) : null}
              </div>
              <div className="v43-proof-tags">
                <Tag color={chain.complete ? "green" : "red"}>
                  {L(chain.complete ? "v43.reports.proof.complete" : "v43.reports.proof.incomplete")}
                </Tag>
                <Tag>{L("v43.reports.proof.acceptedVerdicts")} {chain.accepted_verdict_count}</Tag>
              </div>
            </div>
            {chain.missing_nodes.length ? (
              <div className="v43-proof-missing">
                <strong>{L("v43.reports.proof.missingNodes")}</strong>
                <div className="v43-tag-row">
                  {chain.missing_nodes.map((node) => (
                    <Tag color="red" key={node}>{node}</Tag>
                  ))}
                </div>
              </div>
            ) : null}
            <div className="v43-proof-grid">
              <section className="v43-proof-node">
                <span>{L("v43.reports.proof.nodeClaim")}</span>
                {chain.claims.map((claim) => (
                  <div className="v43-proof-item" key={claim.claim_id}>
                    <strong>{claim.summary || claim.claim_id}</strong>
                    <Text code>{claim.claim_id}</Text>
                    {claim.evidence_ids.length ? (
                      <Text type="secondary">{claim.evidence_ids.join(" · ")}</Text>
                    ) : null}
                  </div>
                ))}
                {!chain.claims.length ? (
                  <Text type="secondary">{L("v43.reports.proof.emptyClaims")}</Text>
                ) : null}
                {missingClaims.map((node) => (
                  <div className="v43-proof-item missing" key={node}>
                    <Text type="danger">{L("v43.reports.proof.notLinked")}</Text>
                    <Text code>{node}</Text>
                  </div>
                ))}
              </section>
              <section className="v43-proof-node">
                <span>{L("v43.reports.proof.nodeEvidence")}</span>
                {chain.evidence.map((item) => (
                  <div className="v43-proof-item" key={item.evidence_id}>
                    <strong>{item.summary || (item.kind ? runtimeV3ObservationKindLabel(L, item.kind) : item.evidence_id)}</strong>
                    <Text type="secondary">{item.target || L("v43.reports.delivery.notAvailable")}</Text>
                    <Text code>{item.evidence_id}</Text>
                    {onOpenEvidence ? (
                      <Button
                        size="small"
                        type="link"
                        onClick={() => onOpenEvidence(item.evidence_id)}
                      >
                        {L("v43.reports.proof.openEvidence")}
                      </Button>
                    ) : null}
                  </div>
                ))}
                {!chain.evidence.length ? (
                  <Text type="secondary">{L("v43.reports.proof.emptyEvidence")}</Text>
                ) : null}
                {missingEvidence.map((node) => (
                  <div className="v43-proof-item missing" key={node}>
                    <Text type="danger">{L("v43.reports.proof.notLinked")}</Text>
                    <Text code>{node}</Text>
                  </div>
                ))}
              </section>
              <section className="v43-proof-node">
                <span>{L("v43.reports.proof.nodeArtifact")}</span>
                {chain.artifacts.map((item) => (
                  <div className="v43-proof-item" key={item.artifact_id}>
                    <strong>{item.summary || (item.media_type ? runtimeV3MediaTypeLabel(L, item.media_type) : item.artifact_id)}</strong>
                    <Text type="secondary">{formatRuntimeV3Bytes(item.size)}</Text>
                    <Text code title={item.sha256}>
                      {item.sha256 ? `${item.sha256.slice(0, 12)}…` : item.artifact_id}
                    </Text>
                  </div>
                ))}
                {!chain.artifacts.length ? (
                  <Text type="secondary">{L("v43.reports.proof.emptyArtifacts")}</Text>
                ) : null}
                {missingArtifacts.map((node) => (
                  <div className="v43-proof-item missing" key={node}>
                    <Text type="danger">{L("v43.reports.proof.notLinked")}</Text>
                    <Text code>{node}</Text>
                  </div>
                ))}
              </section>
              <section className="v43-proof-node">
                <span>{L("v43.reports.proof.nodeVerdict")}</span>
                {chain.verdicts.map((verdict) => (
                  <div className="v43-proof-item" key={verdict.verdict_id}>
                    <div className="v43-tag-row">
                      <Tag color={verdictTone(verdict.status)}>
                        {runtimeV3VerdictStatusLabel(L, verdict.status)}
                      </Tag>
                      {verdict.verifier_id ? <Text code>{verdict.verifier_id}</Text> : null}
                    </div>
                    <Text>{verdict.reason || verdict.verdict_id}</Text>
                    <Text type="secondary">{verdict.claim_id}</Text>
                  </div>
                ))}
                {!chain.verdicts.length ? (
                  <Text type="secondary">{L("v43.reports.proof.emptyVerdicts")}</Text>
                ) : null}
                {missingVerdicts.map((node) => (
                  <div className="v43-proof-item missing" key={node}>
                    <Text type="danger">{L("v43.reports.proof.notLinked")}</Text>
                    <Text code>{node}</Text>
                  </div>
                ))}
              </section>
            </div>
          </article>
        );
      })}
    </div>
  );
}
