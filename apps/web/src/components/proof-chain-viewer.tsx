import { EyeOutlined } from "@ant-design/icons";
import { Button, Drawer, Empty, Tag, Typography } from "antd";
import { useState } from "react";

import { useI18n } from "../i18n";
import type { ProofChainView } from "../types/product-v3";
import { MarkdownExcerpt } from "./markdown-view";
import { PagedItems } from "./paged-items";
import { ReadableExcerpt } from "./readable-excerpt";
import { VerifiedResultPanel } from "./verified-result-panel";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3UserTarget,
  runtimeV3VerdictStatusLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function normalizedAnalysis(value: string): string {
  return String(value || "").replace(/\s+/g, " ").trim();
}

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
  const [selected, setSelected] = useState<ProofChainView | null>(null);
  if (!chains.length) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("v43.reports.proof.noFindings")} />;
  }
  const titleOf = (chain: ProofChainView) => {
    const title = String(chain.finding_title || "").trim();
    const summary = String(chain.finding_summary || "").trim();
    if (!title || (summary && summary.startsWith(title))) {
      return L("runtimeV3.finding.verifiedFindingTitle");
    }
    return title;
  };
  const visibleSelectedClaims = selected
    ? (() => {
      const seen = new Set([normalizedAnalysis(selected.finding_summary)]);
      return selected.claims.filter((claim) => {
        const key = normalizedAnalysis(claim.summary);
        if (!key || seen.has(key)) return false;
        seen.add(key);
        return true;
      });
    })()
    : [];
  return (
    <>
      <PagedItems
        items={chains}
        pageSize={4}
        className="v43-proof-list"
        pagerClassName="product-list-pager"
        resetKey={chains.map((chain) => `${chain.run_id}:${chain.finding_id}`).join("|")}
        getKey={(chain) => `${chain.run_id}:${chain.finding_id}`}
        renderItem={(chain) => (
          <article className="proof-chain-summary-card">
            <div>
              <h4>{titleOf(chain)}</h4>
              {chain.verified_result ? (
                <VerifiedResultPanel
                  result={{
                    value: chain.verified_result,
                    source: chain.verified_result_source || "official_evaluator",
                  }}
                  compact
                />
              ) : null}
              {chain.finding_summary && chain.finding_summary !== titleOf(chain) ? (
                <MarkdownExcerpt
                  markdown={chain.finding_summary}
                  className="proof-chain-summary-markdown"
                  collapsible
                />
              ) : null}
            </div>
            <div className="proof-chain-summary-meta">
              <Tag color={chain.complete ? "green" : "red"}>
                {L(chain.complete ? "v43.reports.proof.complete" : "v43.reports.proof.incomplete")}
              </Tag>
              <Tag>{L("v43.reports.proof.nodeEvidence")} {chain.evidence.length}</Tag>
              <Tag>{L("v43.reports.proof.acceptedVerdicts")} {chain.accepted_verdict_count}</Tag>
              <Button size="small" icon={<EyeOutlined />} onClick={() => setSelected(chain)}>
                {L("v43.reports.proof.details")}
              </Button>
            </div>
          </article>
        )}
      />
      <Drawer
        open={Boolean(selected)}
        size={720}
        title={L("v43.reports.proof.drawerTitle")}
        onClose={() => setSelected(null)}
      >
        {selected ? (
          <div className="proof-chain-detail">
            <section>
              <h3>{titleOf(selected)}</h3>
              {selected.verified_result ? (
                <VerifiedResultPanel
                  result={{
                    value: selected.verified_result,
                    source: selected.verified_result_source || "official_evaluator",
                  }}
                />
              ) : null}
              {selected.finding_summary && selected.finding_summary !== titleOf(selected) ? (
                <MarkdownExcerpt
                  markdown={selected.finding_summary}
                  className="proof-chain-detail-markdown"
                  collapsible
                />
              ) : null}
              <div className="v43-tag-row">
                <Tag color={selected.complete ? "green" : "red"}>
                  {L(selected.complete ? "v43.reports.proof.complete" : "v43.reports.proof.incomplete")}
                </Tag>
                {selected.claims.length ? (
                  <Tag>{L("v43.reports.proof.nodeClaim")} {selected.claims.length}</Tag>
                ) : null}
                <Tag>{L("v43.reports.proof.acceptedVerdicts")} {selected.accepted_verdict_count}</Tag>
              </div>
            </section>
            {selected.missing_nodes.length ? (
              <section className="proof-chain-node-section">
                <strong>{L("v43.reports.proof.missingNodes")} · {selected.missing_nodes.length}</strong>
                <Text type="secondary">{L("v43.reports.proof.notLinked")}</Text>
              </section>
            ) : null}
            {visibleSelectedClaims.length ? (
              <section className="proof-chain-node-section">
                <strong>{L("v43.reports.proof.nodeClaim")} · {visibleSelectedClaims.length}</strong>
                <PagedItems
                  items={visibleSelectedClaims}
                  pageSize={5}
                  getKey={(claim) => claim.claim_id}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(claim) => (
                    <div className="v43-proof-item">
                      <MarkdownExcerpt
                        markdown={claim.summary}
                        className="v43-proof-markdown"
                        collapsible
                      />
                      {claim.evidence_ids.length ? (
                        <Text type="secondary">{claim.evidence_ids.length} {L("v43.reports.proof.nodeEvidence")}</Text>
                      ) : null}
                    </div>
                  )}
                />
              </section>
            ) : null}
            <section className="proof-chain-node-section">
              <strong>{L("v43.reports.proof.nodeEvidence")} · {selected.evidence.length}</strong>
              {selected.evidence.length ? (
                <PagedItems
                  items={selected.evidence}
                  pageSize={5}
                  getKey={(item) => item.evidence_id}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(item) => (
                    <div className="v43-proof-item">
                      <Text strong>
                        {item.kind
                          ? runtimeV3ObservationKindLabel(L, item.kind)
                          : L("v43.reports.proof.nodeEvidence")}
                      </Text>
                      {item.action_summary ? (
                        <code className="v43-action-summary">{item.action_summary}</code>
                      ) : null}
                      <ReadableExcerpt text={item.summary} limit={240} />
                      <Text type="secondary">{runtimeV3UserTarget(L, item.target)}</Text>
                      {onOpenEvidence ? (
                        <Button size="small" type="link" onClick={() => onOpenEvidence(item.evidence_id)}>
                          {L("v43.reports.proof.openEvidence")}
                        </Button>
                      ) : null}
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyEvidence")}</Text>}
            </section>
            <section className="proof-chain-node-section">
              <strong>{L("v43.reports.proof.nodeArtifact")} · {selected.artifacts.length}</strong>
              {selected.artifacts.length ? (
                <PagedItems
                  items={selected.artifacts}
                  pageSize={5}
                  getKey={(item) => item.artifact_id}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(item) => (
                    <div className="v43-proof-item">
                      <ReadableExcerpt
                        text={item.summary || (item.media_type ? runtimeV3MediaTypeLabel(L, item.media_type) : "")}
                        limit={220}
                      />
                      <Text type="secondary">{formatRuntimeV3Bytes(item.size)}</Text>
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyArtifacts")}</Text>}
            </section>
            <section className="proof-chain-node-section">
              <strong>{L("v43.reports.proof.nodeVerdict")} · {selected.verdicts.length}</strong>
              {selected.verdicts.length ? (
                <PagedItems
                  items={selected.verdicts}
                  pageSize={5}
                  getKey={(verdict) => verdict.verdict_id}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(verdict) => (
                    <div className="v43-proof-item">
                      <div className="v43-tag-row">
                        <Tag color={verdictTone(verdict.status)}>
                          {runtimeV3VerdictStatusLabel(L, verdict.status)}
                        </Tag>
                      </div>
                      <MarkdownExcerpt
                        markdown={verdict.reason || L("runtimeV3.run.noReason")}
                        className="v43-proof-markdown"
                        collapsible
                      />
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyVerdicts")}</Text>}
            </section>
          </div>
        ) : null}
      </Drawer>
    </>
  );
}
