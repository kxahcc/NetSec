import { EyeOutlined } from "@ant-design/icons";
import { Button, Drawer, Empty, Tag, Typography } from "antd";
import { useState } from "react";

import { useI18n } from "../i18n";
import type { ProofChainView } from "../types/product-v3";
import { PagedItems } from "./paged-items";
import { ReadableExcerpt } from "./readable-excerpt";
import {
  formatRuntimeV3Bytes,
  runtimeV3MediaTypeLabel,
  runtimeV3ObservationKindLabel,
  runtimeV3VerdictStatusLabel,
} from "./runtime-v3-format";

const { Text } = Typography;

function verdictTone(status: string): string {
  if (status === "accepted") return "green";
  if (status === "rejected") return "red";
  if (status === "pending") return "blue";
  return "gold";
}

function missingNodeGroups(chain: ProofChainView) {
  return {
    claims: chain.missing_nodes.filter((node) => node.startsWith("claim:")),
    evidence: chain.missing_nodes.filter((node) => node.startsWith("evidence:") || node.startsWith("observation:")),
    artifacts: chain.missing_nodes.filter((node) => node.startsWith("artifact:")),
    verdicts: chain.missing_nodes.filter((node) => node.startsWith("verdict:")),
  };
}

function MissingNodeRow({ node, L }: { node: string; L: (key: string) => string }) {
  return (
    <div className="v43-proof-item missing">
      <Text type="danger">{L("v43.reports.proof.notLinked")}</Text>
      <Text code>{node}</Text>
    </div>
  );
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
  const missing = selected ? missingNodeGroups(selected) : null;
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
              <h4>{chain.finding_title || chain.finding_id}</h4>
              {chain.finding_summary && chain.finding_summary !== chain.finding_title ? (
                <ReadableExcerpt text={chain.finding_summary} limit={280} />
              ) : null}
            </div>
            <div className="proof-chain-summary-meta">
              <Tag color={chain.complete ? "green" : "red"}>
                {L(chain.complete ? "v43.reports.proof.complete" : "v43.reports.proof.incomplete")}
              </Tag>
              <Tag>{L("v43.reports.proof.nodeClaim")} {chain.claims.length}</Tag>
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
        {selected && missing ? (
          <div className="proof-chain-detail">
            <section>
              <h3>{selected.finding_title || selected.finding_id}</h3>
              {selected.finding_summary && selected.finding_summary !== selected.finding_title ? (
                <ReadableExcerpt text={selected.finding_summary} limit={900} />
              ) : null}
              <div className="v43-tag-row">
                <Tag color={selected.complete ? "green" : "red"}>
                  {L(selected.complete ? "v43.reports.proof.complete" : "v43.reports.proof.incomplete")}
                </Tag>
                <Tag>{L("v43.reports.proof.acceptedVerdicts")} {selected.accepted_verdict_count}</Tag>
              </div>
            </section>
            {selected.missing_nodes.length ? (
              <section className="proof-chain-node-section">
                <strong>{L("v43.reports.proof.missingNodes")} · {selected.missing_nodes.length}</strong>
                <PagedItems
                  items={selected.missing_nodes}
                  pageSize={5}
                  getKey={(node) => node}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(node) => <MissingNodeRow node={node} L={L} />}
                />
              </section>
            ) : null}
            <section className="proof-chain-node-section">
              <strong>{L("v43.reports.proof.nodeClaim")} · {selected.claims.length}</strong>
              {selected.claims.length ? (
                <PagedItems
                  items={selected.claims}
                  pageSize={5}
                  getKey={(claim) => claim.claim_id}
                  className="v43-proof-list"
                  pagerClassName="product-list-pager"
                  renderItem={(claim) => (
                    <div className="v43-proof-item">
                      <ReadableExcerpt text={claim.summary || claim.claim_id} limit={420} />
                      <Text code>{claim.claim_id}</Text>
                      {claim.evidence_ids.length ? <Text type="secondary">{claim.evidence_ids.length} {L("v43.reports.proof.nodeEvidence")}</Text> : null}
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyClaims")}</Text>}
              {missing.claims.length ? <PagedItems items={missing.claims} pageSize={5} getKey={(node) => node} className="v43-proof-list" pagerClassName="product-list-pager" renderItem={(node) => <MissingNodeRow node={node} L={L} />} /> : null}
            </section>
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
                      <ReadableExcerpt
                        text={item.summary || (item.kind ? runtimeV3ObservationKindLabel(L, item.kind) : item.evidence_id)}
                        limit={240}
                      />
                      <Text type="secondary">{item.target || L("v43.reports.delivery.notAvailable")}</Text>
                      <Text code>{item.evidence_id}</Text>
                      {onOpenEvidence ? <Button size="small" type="link" onClick={() => onOpenEvidence(item.evidence_id)}>{L("v43.reports.proof.openEvidence")}</Button> : null}
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyEvidence")}</Text>}
              {missing.evidence.length ? <PagedItems items={missing.evidence} pageSize={5} getKey={(node) => node} className="v43-proof-list" pagerClassName="product-list-pager" renderItem={(node) => <MissingNodeRow node={node} L={L} />} /> : null}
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
                        text={item.summary || (item.media_type ? runtimeV3MediaTypeLabel(L, item.media_type) : item.artifact_id)}
                        limit={220}
                      />
                      <Text type="secondary">{formatRuntimeV3Bytes(item.size)}</Text>
                      <Text code title={item.sha256}>{item.sha256 ? `${item.sha256.slice(0, 12)}…` : item.artifact_id}</Text>
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyArtifacts")}</Text>}
              {missing.artifacts.length ? <PagedItems items={missing.artifacts} pageSize={5} getKey={(node) => node} className="v43-proof-list" pagerClassName="product-list-pager" renderItem={(node) => <MissingNodeRow node={node} L={L} />} /> : null}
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
                        <Tag color={verdictTone(verdict.status)}>{runtimeV3VerdictStatusLabel(L, verdict.status)}</Tag>
                        {verdict.verifier_id ? <Text code>{verdict.verifier_id}</Text> : null}
                      </div>
                      <ReadableExcerpt text={verdict.reason || verdict.verdict_id} limit={320} />
                      <Text type="secondary">{verdict.claim_id}</Text>
                    </div>
                  )}
                />
              ) : <Text type="secondary">{L("v43.reports.proof.emptyVerdicts")}</Text>}
              {missing.verdicts.length ? <PagedItems items={missing.verdicts} pageSize={5} getKey={(node) => node} className="v43-proof-list" pagerClassName="product-list-pager" renderItem={(node) => <MissingNodeRow node={node} L={L} />} /> : null}
            </section>
          </div>
        ) : null}
      </Drawer>
    </>
  );
}
