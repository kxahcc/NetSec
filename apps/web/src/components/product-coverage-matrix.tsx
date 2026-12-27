import { Pagination, Progress, Table, Tag, Typography } from "antd";
import { useEffect } from "react";

import { runtimeV3CoverageSurfaceLabel } from "./runtime-v3-format";
import { useI18n } from "../i18n";
import { formatCount } from "../product/number-format";
import { usePaging } from "../product/table-paging";
import type { AssessmentCoverageDimensionSummary } from "../types/product-v3";

const { Text } = Typography;

const STATE_TONE: Record<AssessmentCoverageDimensionSummary["state"], string> = {
  observed: "green",
  observed_negative: "cyan",
  unknown: "gold",
  blocked: "red",
  unavailable: "default",
  missing: "default",
};

export function ProductCoverageMatrix({
  dimensions,
  compact = false,
}: {
  dimensions: AssessmentCoverageDimensionSummary[];
  compact?: boolean;
}) {
  const { L } = useI18n();
  const paging = usePaging(
    compact ? 6 : 20,
    (total) => L("r4.coverage.pagerTotal", { total }),
    { showSizeChanger: !compact },
  );
  const { clampTo, page, pageSize } = paging;
  useEffect(() => {
    clampTo(dimensions.length);
  }, [clampTo, dimensions.length]);
  if (!dimensions.length) {
    return <Text type="secondary">{L("r4.assets.noCoverage")}</Text>;
  }
  if (compact) {
    const covered = dimensions.filter((item) => ["observed", "observed_negative"].includes(item.state)).length;
    const visibleDimensions = dimensions.slice((page - 1) * pageSize, page * pageSize);
    return (
      <div className="r4-coverage-compact">
        <Progress
          percent={Math.round((covered / dimensions.length) * 100)}
          showInfo={false}
          size="small"
          strokeColor="#2563eb"
        />
        <div className="r4-coverage-chip-row">
          {visibleDimensions.map((item) => (
            <Tag key={item.dimension_id} color={STATE_TONE[item.state]}>
              {L(item.label_key)} · {L(`r4.coverage.state.${item.state}`)}
            </Tag>
          ))}
        </div>
        {dimensions.length > pageSize ? (
          <Pagination
            {...paging.pagination}
            className="r4-coverage-compact-pager"
            size="small"
            hideOnSinglePage
            total={dimensions.length}
          />
        ) : null}
      </div>
    );
  }
  return (
    <Table<AssessmentCoverageDimensionSummary>
      rowKey="dimension_id"
      size="small"
      pagination={paging.pagination}
      dataSource={dimensions}
      scroll={{ x: 720 }}
      columns={[
        {
          title: L("r4.assets.columnSurface"),
          dataIndex: "dimension_id",
          render: (_value, record) => (
            <div className="r4-coverage-dimension-cell">
              <strong>{L(record.label_key)}</strong>
              <Text type="secondary">{record.coverage_surfaces.map((surface) => runtimeV3CoverageSurfaceLabel(L, surface)).join(" · ")}</Text>
            </div>
          ),
        },
        {
          title: L("r4.assets.columnState"),
          dataIndex: "state",
          width: 180,
          render: (value: AssessmentCoverageDimensionSummary["state"], record) => (
            <Tag color={STATE_TONE[value]}>
              {L(`r4.coverage.state.${value}`)}
              {record.required ? "" : ` · ${L("r4.coverage.optional")}`}
            </Tag>
          ),
        },
        {
          title: L("r4.assets.columnObservations"),
          dataIndex: "observation_count",
          width: 120,
          render: (value: number) => formatCount(value),
        },
      ]}
    />
  );
}
