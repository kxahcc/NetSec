import { CheckCircleOutlined, NodeIndexOutlined } from "@ant-design/icons";
import { Progress, Tag, Typography } from "antd";
import { useMemo } from "react";

import { useI18n } from "../i18n";
import { formatCount, formatPercent } from "../product/number-format";
import type {
  AssessmentCoverageDimensionSummary,
  ProductAsset,
} from "../types/product-v3";

const { Text } = Typography;

const TYPE_COLORS = ["#2563eb", "#0ea5a4", "#7c3aed", "#f59e0b", "#ef4444", "#64748b"];

function localizedAssetType(L: (key: string) => string, value: string): string {
  const key = `r4.asset.type.${value}`;
  const label = L(key);
  return label === key ? value : label;
}

export function AssetsSurfaceSummary({
  assets,
  dimensions,
  findingCount,
  relationCount,
  unclassifiedCount,
}: {
  assets: ProductAsset[];
  dimensions: AssessmentCoverageDimensionSummary[];
  findingCount: number;
  relationCount: number;
  unclassifiedCount: number;
}) {
  const { L } = useI18n();
  const typeCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const asset of assets) {
      counts.set(asset.asset_type, (counts.get(asset.asset_type) || 0) + 1);
    }
    return [...counts.entries()]
      .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
      .slice(0, 8);
  }, [assets]);
  const covered = dimensions.filter((item) => ["observed", "observed_negative"].includes(item.state)).length;
  const missing = dimensions.filter((item) => item.state === "missing").length;
  const blocked = dimensions.filter((item) => ["blocked", "unavailable"].includes(item.state)).length;
  const coveragePercent = dimensions.length ? (covered / dimensions.length) * 100 : 0;

  return (
    <section className="r4-surface-summary">
      <article className="r4-surface-summary-card r4-asset-composition-card">
        <div className="r4-card-top">
          <div>
            <strong>{L("r4.assets.overviewComposition")}</strong>
            <Text type="secondary">{L("r4.assets.overviewCompositionHint")}</Text>
          </div>
          <Tag>{formatCount(assets.length)}</Tag>
        </div>
        {typeCounts.length ? (
          <>
            <div className="r4-asset-stack" aria-hidden>
              {typeCounts.map(([type, count], index) => (
                <span
                  key={type}
                  style={{
                    width: `${(count / Math.max(1, assets.length)) * 100}%`,
                    background: TYPE_COLORS[index % TYPE_COLORS.length],
                  }}
                />
              ))}
            </div>
            <div className="r4-asset-legend">
              {typeCounts.map(([type, count], index) => (
                <div className="r4-asset-legend-item" key={type}>
                  <span className="r4-asset-type-dot" style={{ background: TYPE_COLORS[index % TYPE_COLORS.length] }} />
                  <span>{localizedAssetType(L, type)}</span>
                  <strong>{formatCount(count)}</strong>
                </div>
              ))}
            </div>
          </>
        ) : <Text type="secondary">{L("r4.assets.noAssets")}</Text>}
      </article>

      <article className="r4-surface-summary-card">
        <div className="r4-card-top">
          <div>
            <strong>{L("r4.assets.overviewCoverage")}</strong>
            <Text type="secondary">{L("r4.assets.overviewCoverageHint")}</Text>
          </div>
          <Tag color={covered === dimensions.length && dimensions.length ? "green" : "blue"}>
            {formatPercent(coveragePercent / 100, 0)}
          </Tag>
        </div>
        <Progress percent={Math.round(coveragePercent)} showInfo={false} strokeColor="#2563eb" trailColor="#e8eef6" />
        <div className="r4-surface-summary-numbers">
          <div><span>{L("r4.assets.overviewCoveredDimensions")}</span><strong>{formatCount(covered)} / {formatCount(dimensions.length)}</strong></div>
          <div><span>{L("r4.assets.overviewMissingDimensions")}</span><strong>{formatCount(missing)}</strong></div>
          <div><span>{L("r4.assets.overviewBlockedDimensions")}</span><strong>{formatCount(blocked)}</strong></div>
        </div>
      </article>

      <article className="r4-surface-summary-card">
        <div className="r4-card-top">
          <div>
            <strong>{L("r4.assets.overviewOutcome")}</strong>
            <Text type="secondary">{L("r4.assets.overviewOutcomeHint")}</Text>
          </div>
          <CheckCircleOutlined className="r4-summary-icon" />
        </div>
        <div className="r4-surface-summary-numbers">
          <div><span>{L("r4.assets.metricFindings")}</span><strong>{formatCount(findingCount)}</strong></div>
          <div><span>{L("r4.assets.metricRelations")}</span><strong>{formatCount(relationCount)}</strong></div>
          <div><span>{L("r4.assets.metricUnclassified")}</span><strong>{formatCount(unclassifiedCount)}</strong></div>
        </div>
        <Text type="secondary" className="r4-summary-footnote">
          <NodeIndexOutlined /> {L("r4.assets.overviewOutcomeFootnote")}
        </Text>
      </article>
    </section>
  );
}
