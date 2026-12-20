import { RocketOutlined } from "@ant-design/icons";
import { Alert, Button, Empty, Tag, Typography } from "antd";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";

import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type { AssessmentTemplateView, ProductView } from "../../types/product-v3";
import { AssessmentQuickStartDrawer } from "./AssessmentQuickStartDrawer";

const { Text } = Typography;

export function AgentQuickStartLauncher({
  project,
  onLaunched,
}: {
  project: ProductView | null;
  onLaunched: (runId: string) => void;
}) {
  const { L } = useI18n();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [selected, setSelected] = useState<AssessmentTemplateView | null>(null);
  const projectId = project?.project_id || "";
  const templatesQuery = useQuery({
    queryKey: productQueryKeys.assessmentTemplates(projectId),
    queryFn: () => productApi.getAssessmentTemplates(projectId),
    enabled: Boolean(projectId),
  });
  const overviewQuery = useQuery({
    queryKey: productQueryKeys.overview(projectId),
    queryFn: () => productApi.getProjectOverview(projectId),
    enabled: Boolean(projectId),
  });
  const templates = templatesQuery.data || [];
  if (!projectId || templatesQuery.isLoading) return null;
  if (templatesQuery.isError) {
    return (
      <Alert
        type="warning"
        showIcon
        message={L("r4.agentQuickStart.unavailable")}
        description={userFacingErrorMessage(templatesQuery.error, L)}
      />
    );
  }
  const openTemplate = (template: AssessmentTemplateView) => {
    if (template.availability !== "ready") return;
    setSelected(template);
    setOpen(true);
  };
  const refreshAfterSave = async () => {
    await queryClient.invalidateQueries({ queryKey: ["product-v3"] });
  };
  return (
    <section className="r4-agent-quickstart">
      <div className="r4-block-head">
        <div>
          <strong>{L("r4.agentQuickStart.title")}</strong>
          <Text type="secondary">{L("r4.agentQuickStart.description")}</Text>
        </div>
      </div>
      {templates.length ? (
        <div className="r4-quickstart-card-grid">
          {templates.map((template) => {
            const ready = template.availability === "ready";
            return (
              <article className={`r4-quickstart-card${ready ? "" : " blocked"}`} key={template.template_id}>
                <div className="r4-card-top">
                  <strong>{L(template.title_key)}</strong>
                  <Tag color={ready ? "blue" : "default"}>
                    {ready ? L("r4.perspective.status.available") : L("r4.perspective.status.blocked")}
                  </Tag>
                </div>
                <Text type="secondary">{L(template.description_key)}</Text>
                {!ready && template.blocked_reason_key ? (
                  <Text type="secondary">{L(template.blocked_reason_key)}</Text>
                ) : null}
                <Button
                  size="small"
                  icon={<RocketOutlined />}
                  disabled={!ready}
                  onClick={() => openTemplate(template)}
                >
                  {L("r4.agentQuickStart.use")}
                </Button>
              </article>
            );
          })}
        </div>
      ) : (
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={L("r4.agentQuickStart.empty")} />
      )}
      <AssessmentQuickStartDrawer
        open={open}
        project={project}
        template={selected}
        plans={overviewQuery.data?.active_plans || []}
        onClose={() => setOpen(false)}
        onSaved={refreshAfterSave}
        onLaunched={(runId) => {
          onLaunched(runId);
          setOpen(false);
        }}
      />
    </section>
  );
}
