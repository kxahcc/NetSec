import { useMemo, useState } from "react";
import { Input, Pagination, Segmented, Tooltip } from "antd";

import { AdvancedSection } from "../../components/product-workspace";
import { Badge, Empty, Panel } from "../../components/ui";
import { maskInternalId } from "../../components/agent-conversation-labels";
import { replaceToolIds, toolLabelList } from "../../product/tool-labels";
import { ASM_CRITERIA_CODES, ASM_CRITERIA_FALLBACK } from "../../product/asm-criteria";
import { gateTone, ownershipTone, severityTone } from "../../badge-tones";
import type { AsmDepthViewResponse } from "../../types";

type Localizer = (keyOrZh: string, params?: Record<string, string | number | boolean>) => string;

const HYPOTHESIS_PAGE_SIZE = 5;
const EXPOSURE_PAGE_SIZE = 5;


/** Friendly progress wording for the internal state-machine node. */
const PHASE_KEYS: Record<string, string> = {
  asset_classification: "asmDepth.phase.classify",
  lane_routing: "asmDepth.phase.route",
  lane_execution: "asmDepth.phase.collect",
  ownership_boundary: "asmDepth.phase.ownership",
  exposure_modeling: "asmDepth.phase.version",
  hypothesis_authoring: "asmDepth.phase.conclude",
};

/**
 * Mapping depth: what was measured, how far it was taken, and which claims are
 * still open.
 *
 * Read-only view over `GET /engagements/{id}/asm-depth`: every number and gate
 * verdict comes from artefacts the run recorded, so a gate that could not be
 * satisfied shows its reason instead of looking green.  Sections stay collapsed
 * by default -- the header carries the counts an operator needs at a glance.
 */
export function AsmDepthPanel({
  L,
  view,
  loading,
  error,
}: {
  L: Localizer;
  view: AsmDepthViewResponse | null;
  loading: boolean;
  error: string;
}) {
  const [hypothesisQuery, setHypothesisQuery] = useState("");
  const [hypothesisPage, setHypothesisPage] = useState(1);
  const [ownershipFilter, setOwnershipFilter] = useState<"all" | "evidenced" | "unproven">("all");
  const [exposureFilter, setExposureFilter] = useState<"all" | "high" | "other">("all");
  const [exposurePage, setExposurePage] = useState(1);

  const gateCounts = useMemo(() => {
    const counts = { evidence: 0, skipped: 0, pending: 0 };
    for (const gate of view?.gates || []) {
      if (gate.status in counts) counts[gate.status] += 1;
    }
    return counts;
  }, [view]);

  // Discovered-but-never-requested endpoints.  Shown next to the gate counts
  // because "we assessed the asset" is not the same claim as "we looked at
  // every endpoint we found".
  const endpointCoverage = view?.endpoint_coverage;

  const filteredHypotheses = useMemo(() => {
    const query = hypothesisQuery.trim().toLowerCase();
    const all = view?.hypotheses || [];
    if (!query) return all;
    return all.filter((item) =>
      [item.claim, item.target_binding, (item.tools || []).join(" ")]
        .join(" ")
        .toLowerCase()
        .includes(query),
    );
  }, [view, hypothesisQuery]);
  const pagedHypotheses = useMemo(
    () =>
      filteredHypotheses.slice(
        (hypothesisPage - 1) * HYPOTHESIS_PAGE_SIZE,
        hypothesisPage * HYPOTHESIS_PAGE_SIZE,
      ),
    [filteredHypotheses, hypothesisPage],
  );

  const ownershipRows = useMemo(
    () =>
      (view?.ownership || []).filter((row) =>
        ownershipFilter === "all" ? true : row.status === ownershipFilter,
      ),
    [view, ownershipFilter],
  );
  const ownershipProven = (view?.ownership || []).filter(
    (row) => row.status === "evidenced",
  ).length;
  const ownershipUnproven = (view?.ownership || []).filter(
    (row) => row.status === "unproven",
  ).length;
  const ownershipNotApplicable = (view?.ownership || []).filter(
    (row) => row.status === "not_applicable",
  ).length;

  const exposureRows = useMemo(() => {
    const all = view?.exposure || [];
    if (exposureFilter === "all") return all;
    // The CVE store reports severities in upper case ("HIGH"); normalize once
    // so tone, label and filter all agree.
    const isHigh = (severity: string) => ["critical", "high"].includes(String(severity || "").toLowerCase());
    return all.filter((row) => (exposureFilter === "high" ? isHigh(row.severity) : !isHigh(row.severity)));
  }, [view, exposureFilter]);
  const exposurePageCount = Math.max(1, Math.ceil(exposureRows.length / EXPOSURE_PAGE_SIZE));
  const pagedExposure = useMemo(
    () =>
      exposureRows.slice((exposurePage - 1) * EXPOSURE_PAGE_SIZE, exposurePage * EXPOSURE_PAGE_SIZE),
    [exposureRows, exposurePage],
  );

  const intensityLabel = (value: string) => {
    const key = `asmDepth.intensityLevel.${value}`;
    const translated = L(key);
    return translated === key ? value || "-" : translated;
  };
  const localizedOr = (key: string, fallback: string) => {
    const translated = L(key);
    return translated === key ? fallback : translated;
  };
  // A criteria line is copy, not platform prose.  The backend used to ship a Chinese
  // sentence per class and this page printed it verbatim whenever no code had copy yet, so
  // an English screen could carry the platform's own note (C.62d).  A code without copy now
  // reads as the generic bounded-probe line, which is true for any class.
  const criteriaLabel = (criteriaCode: string) => {
    const code = String(criteriaCode || "").trim();
    // Only a code the vocabulary declares may borrow its own sentence; anything else reads as
    // the generic line, so an unlisted code cannot silently inherit copy written for another.
    if (ASM_CRITERIA_CODES.includes(code)) {
      return localizedOr(`asmDepth.criteria.${code}`, L(`asmDepth.criteria.${ASM_CRITERIA_FALLBACK}`));
    }
    return L(`asmDepth.criteria.${ASM_CRITERIA_FALLBACK}`);
  };
  // A reason the platform wrote for itself must never be printed to the operator: it arrives
  // in English, in the voice of the run's own bookkeeping ("the run ended before this rung: the
  // ASM run-agent was released completed...").  A code with no copy yet reads as the neutral
  // line below, and the guard `check:observed-values` fails the build until it has copy.
  const reasonLabel = (reasonCode: string, kind: "reason" | "channelReason") => {
    const code = String(reasonCode || "");
    const key = `asmDepth.${kind}.${code}`;
    const translated = L(key);
    if (translated !== key) return translated;
    return L(`asmDepth.${kind}.unknown`);
  };
  const phaseLabel = view?.node
    ? localizedOr(PHASE_KEYS[view.node] || "", view.node)
    : L("asmDepth.phase.unknown");
  const severityLabel = (value: string) => {
    const key = `asmDepth.severity.${String(value || "").toLowerCase() || "unknown"}`;
    const translated = L(key);
    return translated === key ? L("asmDepth.severity.unknown") : translated;
  };
  // Confidence arrives as a plain word ("low"/"medium"/"high"); it used to be printed as-is, so a
  // Chinese panel read "置信度: low".
  const confidenceLabel = (value: string) => {
    const key = `asmDepth.confidence.${String(value || "").toLowerCase() || "unknown"}`;
    const translated = L(key);
    return translated === key ? String(value || "-") : translated;
  };

  if (error) {
    return (
      <Panel title={L("asmDepth.title")} span="span-12">
        <Empty>{error}</Empty>
      </Panel>
    );
  }
  if (!view) {
    return (
      <Panel title={L("asmDepth.title")} span="span-12">
        <Empty>{loading ? L("asmDepth.loading") : L("asmDepth.empty")}</Empty>
      </Panel>
    );
  }

  return (
    <Panel title={L("asmDepth.title")} eyebrow={L("asmDepth.eyebrow")} span="span-12">
      {/* The block's question, visible: how far the mapping got, what each rung's
          criterion is, and which step has no evidence yet. */}
      <p className="muted">{L("assets.hint.asmDepth")}</p>
      <div className="asm-stat-grid">
        <div className="asm-stat">
          <span className="asm-stat-label">{L("asmDepth.intensity")}</span>
          <strong className="asm-stat-value">{intensityLabel(view.intensity)}</strong>
          <span className="asm-stat-hint">
            {L("asmDepth.intensityFloor")}: {intensityLabel(view.floor_intensity)}
          </span>
        </div>
        <div className="asm-stat">
          <span className="asm-stat-label">{L("asmDepth.progress")}</span>
          <strong className="asm-stat-value">{phaseLabel}</strong>
          <span className="asm-stat-hint">
            {view.complete
              ? L("generated.completed")
              : view.depth_status === "partial"
                ? L("asmDepth.partial")
                : L("asmDepth.inProgress")}
          </span>
        </div>
        <div className="asm-stat">
          <span className="asm-stat-label">{L("asmDepth.gates")}</span>
          <strong className="asm-stat-value">
            {gateCounts.evidence}/{view.gates.length}
          </strong>
          <span className="asm-stat-hint">
            {L("asmDepth.gateSummaryShort", {
              skipped: gateCounts.skipped,
              pending: gateCounts.pending,
            })}
          </span>
        </div>
        <div className="asm-stat">
          <span className="asm-stat-label">{L("asmDepth.openClaims")}</span>
          <strong className="asm-stat-value">{view.hypotheses.length}</strong>
          <span className="asm-stat-hint">
            {L("asmDepth.exposureStatHint", { cves: view.exposure.length })}
          </span>
        </div>
      </div>
      <p className="muted">{L("asmDepth.userNote")}</p>

      <div className="asm-depth-sections">
        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.gates")}
          meta={L("asmDepth.gateSummary", {
            evidence: gateCounts.evidence,
            skipped: gateCounts.skipped,
            pending: gateCounts.pending,
          })}
          description={L("asmDepth.gatesHint")}
        >
          <ul className="asm-depth-list">
            {view.gates.map((gate) => (
              <li key={gate.gate}>
                <Badge tone={gateTone(gate.status)}>
                  {L(`asmDepth.gateStatus.${gate.status}`)}
                </Badge>{" "}
                <span>{L(`asmDepth.gate.${gate.gate}`)}</span>
                {gate.evidence_refs.length ? (
                  <span className="muted">
                    {" "}
                    · {L("asmDepth.evidenceRefs", { count: gate.evidence_refs.length })}
                  </span>
                ) : null}
                {gate.status !== "evidence" && gate.reason_code ? (
                  <div className="muted">{reasonLabel(gate.reason_code, "reason")}</div>
                ) : null}
              </li>
            ))}
          </ul>
        </AdvancedSection>

        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.lanes")}
          meta={L("asmDepth.laneSummary", {
            lanes: view.lanes.length,
            // Distinct assets: summing per-lane references read "覆盖 3 个资产" on a project with
            // two, because one asset sat in two lanes.
            assets: new Set(view.lanes.flatMap((lane) => lane.asset_ids)).size,
            noResponse: view.no_response_asset_ids.length,
          })}
          description={L("asmDepth.lanesHint")}
        >
          <ul className="asm-depth-list">
            {view.lanes.map((lane) => (
              <li key={lane.lane}>
                <span>{L(`asmDepth.lane.${lane.lane}`)}</span>
                <span className="muted">
                  {" "}
                  · {L("asmDepth.assetCount", { count: lane.asset_ids.length })}
                </span>
              </li>
            ))}
          </ul>
          {view.channels_required.length ? (
            <p className="muted">
              {L("asmDepth.channelsExecuted")}:{" "}
              {L("asmDepth.channelCount", { count: view.channels_required.length })}
            </p>
          ) : null}
          {view.channels_skipped.length ? (
            <ul className="asm-depth-list">
              {view.channels_skipped.slice(0, 8).map((row) => (
                <li key={row.channel}>
                  <span>{localizedOr(`asmDepth.channel.${row.channel}`, row.channel)}</span>
                  <div className="muted">{reasonLabel(row.reason_code || "", "channelReason")}</div>
                </li>
              ))}
            </ul>
          ) : null}
        </AdvancedSection>

        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.endpointCoverage")}
          meta={L("asmDepth.endpointCoverageSummary", {
            probed: endpointCoverage?.probed_count ?? 0,
            discovered: endpointCoverage?.discovered_count ?? 0,
            unprobed: endpointCoverage?.unprobed_count ?? 0,
          })}
          description={L("asmDepth.endpointCoverageHint")}
        >
          {endpointCoverage && endpointCoverage.discovered_count ? (
            <>
              <ul className="asm-depth-list">
                <li>
                  <Badge tone="ok">{L("asmDepth.endpointProbed")}</Badge>{" "}
                  <span>
                    {endpointCoverage.probed_count}/{endpointCoverage.discovered_count}
                  </span>
                  {endpointCoverage.probe_tools?.length ? (
                    <Tooltip title={toolLabelList(endpointCoverage.probe_tools, L)}>
                      <span className="muted">
                        {" "}
                        · {L("asmDepth.endpointToolsUsed", { count: endpointCoverage.probe_tools.length })}
                      </span>
                    </Tooltip>
                  ) : null}
                </li>
                <li>
                  <Badge tone={endpointCoverage.unprobed_count ? "warn" : "ok"}>
                    {L("asmDepth.endpointUnprobed")}
                  </Badge>{" "}
                  <span>{endpointCoverage.unprobed_count}</span>
                  {endpointCoverage.probed_off_target_count ? (
                    <span className="muted">
                      {" "}
                      · {L("asmDepth.endpointOffTarget", { count: endpointCoverage.probed_off_target_count })}
                    </span>
                  ) : null}
                </li>
              </ul>
              {endpointCoverage.unprobed_limited?.length ? (
                <>
                  <p className="muted">{L("asmDepth.endpointUnprobedList")}</p>
                  <ul className="asm-depth-list">
                    {endpointCoverage.unprobed_limited.map((url) => (
                      <li key={url}>
                        <span>{url}</span>
                      </li>
                    ))}
                  </ul>
                </>
              ) : (
                <p className="muted">{L("asmDepth.endpointFullCoverage")}</p>
              )}
              {endpointCoverage.unprobed_truncated ? (
                <p className="muted">
                  {L("asmDepth.truncated", {
                    shown: endpointCoverage.unprobed_limited?.length ?? 0,
                    total: endpointCoverage.unprobed_count,
                  })}
                </p>
              ) : null}
            </>
          ) : (
            <p className="muted">{L("asmDepth.endpointCoverageEmpty")}</p>
          )}
        </AdvancedSection>

        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.ownership")}
          meta={L("asmDepth.ownershipSummary", {
            proven: ownershipProven,
            unproven: ownershipUnproven,
            notApplicable: ownershipNotApplicable,
          })}
          description={L("asmDepth.ownershipHint")}
        >
          <Segmented
            size="small"
            value={ownershipFilter}
            onChange={(value) => setOwnershipFilter(value as "all" | "evidenced" | "unproven")}
            options={[
              { label: L("asmDepth.filter.all"), value: "all" },
              { label: L("asmDepth.filter.proven"), value: "evidenced" },
              { label: L("asmDepth.filter.unproven"), value: "unproven" },
            ]}
          />
          <ul className="asm-depth-list">
            {ownershipRows.slice(0, 12).map((row) => (
              <li key={row.asset_id}>
                <Badge tone={ownershipTone(row.status)}>
                  {row.status === "evidenced"
                    ? L("asmDepth.ownershipEvidenced")
                    : row.status === "not_applicable"
                      ? L("asmDepth.ownershipNotApplicable")
                      : L("asmDepth.ownershipUnproven")}
                </Badge>{" "}
                <span>{row.value || row.asset_type}</span>
                <div className="muted">
                  {criteriaLabel(row.criteria_code || "")}
                </div>
              </li>
            ))}
          </ul>
          {ownershipRows.length > 12 ? (
            <p className="muted">{L("asmDepth.truncated", { shown: 12, total: ownershipRows.length })}</p>
          ) : null}
        </AdvancedSection>

        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.exposure")}
          meta={L("asmDepth.exposureSummary", {
            versions: view.exposure_versions.length,
            cves: view.exposure.length,
          })}
          description={L("asmDepth.exposureHint")}
        >
          {view.exposure.length ? (
            <>
              <p className="muted">{L("asmDepth.exposureSeeInventory")}</p>
              {view.unversioned_technologies?.length ? (
                <p className="muted">
                  {L("asmDepth.exposureUnversioned", {
                    components: view.unversioned_technologies.join(", "),
                  })}
                </p>
              ) : null}
              <Segmented
                size="small"
                value={exposureFilter}
                onChange={(value) => {
                  setExposureFilter(value as "all" | "high" | "other");
                  setExposurePage(1);
                }}
                options={[
                  { label: L("asmDepth.exposureSeverityAll"), value: "all" },
                  { label: L("asmDepth.exposureSeverityHigh"), value: "high" },
                  { label: L("asmDepth.exposureSeverityOther"), value: "other" },
                ]}
              />
              <ul className="asm-cve-list">
                {pagedExposure.map((row, index) => (
                  <li className="asm-cve-row" key={`${row.cve_id}-${index}`}>
                    <span className={`asm-cve-severity ${String(row.severity || "unknown").toLowerCase()}`}>
                      {severityLabel(row.severity)}
                    </span>
                    <span className="asm-cve-id">{row.cve_id}</span>
                    <span className="asm-cve-component">
                      {row.component}
                      {row.version ? ` ${row.version}` : ""}
                    </span>
                    <Badge tone={severityTone(row.severity)}>
                      {L("asmDepth.cveConfidence")}: {confidenceLabel(row.confidence)}
                    </Badge>
                  </li>
                ))}
              </ul>
              {exposureRows.length > EXPOSURE_PAGE_SIZE ? (
                <div className="asm-cve-footer">
                  <span className="muted">
                    {L("asmDepth.exposurePage", {
                      page: exposurePage,
                      pages: exposurePageCount,
                      total: exposureRows.length,
                    })}
                  </span>
                  <Pagination
                    size="small"
                    current={exposurePage}
                    pageSize={EXPOSURE_PAGE_SIZE}
                    total={exposureRows.length}
                    showSizeChanger={false}
                    onChange={setExposurePage}
                  />
                </div>
              ) : (
                <span className="muted">
                  {L("asmDepth.exposurePage", {
                    page: 1,
                    pages: 1,
                    total: exposureRows.length,
                  })}
                </span>
              )}
              {!exposureRows.length ? (
                <Empty>
                  {view.exposure_versions.length
                    ? L("asmDepth.exposureNoMatches")
                    : L("asmDepth.exposureEmpty")}
                </Empty>
              ) : null}
            </>
          ) : (
            <Empty>
              {view.exposure_versions.length
                ? L("asmDepth.exposureNoMatches")
                : L("asmDepth.exposureEmpty")}
            </Empty>
          )}
        </AdvancedSection>

        <AdvancedSection
          className="asm-depth-subsection"
          defaultOpen
          title={L("asmDepth.hypotheses")}
          meta={L("asmDepth.hypothesisSummary", { count: view.hypotheses.length })}
          description={L("asmDepth.hypothesesHint")}
        >
          {view.hypotheses.length ? (
            <>
              <Input.Search
                allowClear
                size="small"
                placeholder={L("asmDepth.hypothesisSearch")}
                onChange={(event) => {
                  setHypothesisQuery(event.target.value);
                  setHypothesisPage(1);
                }}
              />
              <ul className="asm-depth-list">
                {pagedHypotheses.map((hypothesis) => {
                  const binding = maskInternalId(hypothesis.target_binding);
                  // Localized claim/сriteria when the run provided codes; the
                  // verbatim backend text stays as the fallback and in the
                  // tooltip so audit wording is never lost.
                  const claimKind = hypothesis.claim_code
                    ? localizedOr(`asmDepth.claim.${hypothesis.claim_code}`, "")
                    : "";
                  const claimText = claimKind
                    ? L("asmDepth.claimTemplate", {
                        kind: claimKind,
                        detail: hypothesis.claim_detail || "",
                      })
                    : hypothesis.claim;
                  const criteriaCode = hypothesis.criteria_code || "";
                  const criteriaText = hypothesis.evidence_criteria?.length
                    ? criteriaLabel(criteriaCode)
                    : "";
                  return (
                    <li key={hypothesis.hypothesis_id}>
                      <span title={hypothesis.claim}>{claimText}</span>
                      <div className="muted">
                        {binding
                          ? `${L("asmDepth.hypothesisTarget")}: ${binding}`
                          : L("asmDepth.hypothesisUnbound")}
                        {hypothesis.suggested_probes?.length
                          ? ` · ${L("asmDepth.hypothesisProbes")}: ${toolLabelList(hypothesis.suggested_probes, L)}`
                          : ""}
                      </div>
                      {criteriaText ? (
                        <div className="muted">
                          {L("asmDepth.hypothesisCriteria")}: {criteriaText}
                        </div>
                      ) : null}
                    </li>
                  );
                })}
              </ul>
              {filteredHypotheses.length > HYPOTHESIS_PAGE_SIZE ? (
                <Pagination
                  size="small"
                  current={hypothesisPage}
                  pageSize={HYPOTHESIS_PAGE_SIZE}
                  total={filteredHypotheses.length}
                  showSizeChanger={false}
                  onChange={setHypothesisPage}
                />
              ) : null}
              {!filteredHypotheses.length ? <Empty>{L("asmDepth.hypothesisNoMatch")}</Empty> : null}
            </>
          ) : (
            <Empty>{L("asmDepth.hypothesesEmpty")}</Empty>
          )}
        </AdvancedSection>
      </div>
    </Panel>
  );
}
