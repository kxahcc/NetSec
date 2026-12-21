import {
  CheckCircleOutlined,
  EditOutlined,
  ReloadOutlined,
  WarningOutlined,
} from "@ant-design/icons";
import { Alert, Button, Space, Tag, Tooltip, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { ProductLoadingPanel } from "../../components/product-state-panel";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import {
  projectResourceLabel,
  type ProjectResourceCategory,
} from "../../product/resource-labels";
import { formatTimestamp } from "../../product/time-format";
import type {
  ProjectResourceMatrixCategory,
  ProjectResourceMatrixView,
} from "../../types/product-v3";

const { Paragraph, Text } = Typography;

function shortHash(value: string): string {
  const raw = String(value || "").trim();
  return raw.length > 16 ? `${raw.slice(0, 16)}…` : raw || "—";
}

export function ProjectResourceMatrixPanel({
  projectId,
  onEditPolicy,
}: {
  projectId: string;
  onEditPolicy?: () => void;
}) {
  const { L } = useI18n();
  const matrixQuery = useQuery({
    queryKey: productQueryKeys.projectResourceMatrix(projectId),
    queryFn: () => productApi.getProjectResourceMatrix(projectId),
    enabled: Boolean(projectId),
    refetchInterval: 15_000,
  });
  const matrix = matrixQuery.data || null;

  return (
    <section className="panel v44-matrix-panel">
      <div className="v44-matrix-head">
        <div>
          <p className="eyebrow">{L("v44.matrix.eyebrow")}</p>
          <h2>{L("v44.matrix.title")}</h2>
          <Paragraph type="secondary">{L("v44.matrix.hint")}</Paragraph>
        </div>
        <Space wrap>
          <Tag icon={<CheckCircleOutlined />} color="blue">{L("v44.matrix.readOnly")}</Tag>
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={matrixQuery.isFetching}
            onClick={() => void matrixQuery.refetch()}
          >
            {L("r3.common.refresh")}
          </Button>
          {onEditPolicy ? (
            <Button
              size="small"
              type="primary"
              icon={<EditOutlined />}
              title={L("v44.matrix.open")}
              onClick={onEditPolicy}
            >
              {L("v44.matrix.edit")}
            </Button>
          ) : null}
        </Space>
      </div>

      {matrixQuery.isLoading && !matrix ? <ProductLoadingPanel label={L("r3.state.loadingTitle")} /> : null}
      {matrixQuery.isError && !matrix ? (
        <Alert
          type="warning"
          showIcon
          message={L("v44.matrix.loadFailed")}
          description={userFacingErrorMessage(matrixQuery.error, L)}
          action={<Button size="small" onClick={() => void matrixQuery.refetch()}>{L("r3.common.retry")}</Button>}
        />
      ) : null}

      {matrix ? <ProjectResourceMatrix matrix={matrix} /> : null}
    </section>
  );
}

function ProjectResourceMatrix({ matrix }: { matrix: ProjectResourceMatrixView }) {
  const { L } = useI18n();
  return (
    <div className="v44-matrix-body">
      <div className="v44-matrix-meta">
        <Tag>{L("v44.matrix.configVersion", { version: matrix.config_version })}</Tag>
        <span>
          {L("v44.matrix.policyHash")}: <Text code title={matrix.policy_sha256}>{shortHash(matrix.policy_sha256)}</Text>
        </span>
        <span>
          {L("v44.matrix.projectionHash")}: <Text code title={matrix.projection_sha256}>{shortHash(matrix.projection_sha256)}</Text>
        </span>
        <span>{formatTimestamp(matrix.generated_at)}</span>
      </div>
      <div className="v44-matrix-grid">
        {matrix.categories.map((category) => (
          <MatrixCategoryCard key={category.category} category={category} />
        ))}
      </div>
    </div>
  );
}

function MatrixCategoryCard({ category }: { category: ProjectResourceMatrixCategory }) {
  const { L } = useI18n();
  const resourceCategory = category.category as ProjectResourceCategory;
  const missing = category.missing_ids.length > 0;
  return (
    <article className={`v44-matrix-category${missing ? " has-missing" : ""}`}>
      <div className="v44-matrix-category-head">
        <strong>{L(`r3.projects.resource.category.${category.category}`)}</strong>
        <Tag color={category.mode === "none" ? "default" : category.mode === "allowlist" ? "blue" : "green"}>
          {L(`v44.matrix.mode.${category.mode}`)}
        </Tag>
      </div>
      <div className="v44-matrix-counts">
        <div><span>{L("v44.matrix.effective")}</span><strong>{category.effective_ids.length}</strong></div>
        <div><span>{L("v44.matrix.disabled")}</span><strong>{category.disabled_ids.length}</strong></div>
        <div className={missing ? "has-missing" : ""}><span>{L("v44.matrix.missing")}</span><strong>{category.missing_ids.length}</strong></div>
      </div>
      <MatrixIdGroup
        label={L("v44.matrix.effective")}
        empty={L("v44.matrix.noneEffective")}
        ids={category.effective_ids}
        category={resourceCategory}
        color="blue"
      />
      {category.disabled_ids.length ? (
        <MatrixIdGroup
          label={L("v44.matrix.disabled")}
          empty={L("v44.matrix.noneDisabled")}
          ids={category.disabled_ids}
          category={resourceCategory}
          color="default"
        />
      ) : null}
      {category.missing_ids.length ? (
        <div className="v44-matrix-id-group missing">
          <span><WarningOutlined /> {L("v44.matrix.missing")}</span>
          <div className="v44-matrix-id-list">
            {category.missing_ids.slice(0, 5).map((id) => (
              <Tooltip key={id} title={id}>
                <Tag color="red">{projectResourceLabel(L, resourceCategory, id)}</Tag>
              </Tooltip>
            ))}
            {category.missing_ids.length > 5 ? <Tag color="red">+{category.missing_ids.length - 5}</Tag> : null}
          </div>
        </div>
      ) : (
        <div className="v44-matrix-id-group">
          <span>{L("v44.matrix.missing")}</span>
          <Text type="secondary">{L("v44.matrix.noneMissing")}</Text>
        </div>
      )}
    </article>
  );
}

function MatrixIdGroup({
  label,
  empty,
  ids,
  category,
  color,
}: {
  label: string;
  empty: string;
  ids: string[];
  category: ProjectResourceCategory;
  color: string;
}) {
  const { L } = useI18n();
  if (!ids.length) {
    return (
      <div className="v44-matrix-id-group">
        <span>{label}</span>
        <Text type="secondary">{empty}</Text>
      </div>
    );
  }
  return (
    <div className="v44-matrix-id-group">
      <span>{label}</span>
      <div className="v44-matrix-id-list">
        {ids.slice(0, 6).map((id) => (
          <Tooltip key={id} title={id}>
            <Tag color={color}>{projectResourceLabel(L, category, id)}</Tag>
          </Tooltip>
        ))}
        {ids.length > 6 ? <Tag color={color}>+{ids.length - 6}</Tag> : null}
      </div>
    </div>
  );
}
