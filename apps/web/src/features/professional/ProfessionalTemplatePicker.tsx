import { App as AntApp, Select, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";

import { useI18n } from "../../i18n";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import { draftFromAssessmentTemplate } from "./professional-draft";

const { Text } = Typography;

export function ProfessionalTemplatePicker({
  projectId,
  roots,
  onApply,
}: {
  projectId: string;
  roots: string[];
  onApply: (draft: ReturnType<typeof draftFromAssessmentTemplate>) => void;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const query = useQuery({
    queryKey: productQueryKeys.assessmentTemplates(projectId),
    queryFn: () => productApi.getAssessmentTemplates(projectId),
  });
  const templates = query.data || [];
  const options = templates.map((template) => ({
    value: template.template_id,
    label: `${L(template.title_key)} · ${template.availability === "ready" ? L("r4.perspective.status.available") : L("r4.perspective.status.blocked")}`,
  }));
  return (
    <div className="r4-professional-template-picker">
      <div>
        <strong>{L("r4.professional.templatePicker")}</strong>
        <Text type="secondary">{L("r4.professional.templatePickerHint")}</Text>
      </div>
      <Select
        allowClear
        showSearch
        optionFilterProp="label"
        loading={query.isFetching}
        placeholder={L("r4.professional.templatePlaceholder")}
        options={options}
        onChange={(templateId) => {
          const template = templates.find((item) => item.template_id === templateId);
          if (!template) return;
          if (template.availability !== "ready") {
            message.warning(L(template.blocked_reason_key || "r4.quickStart.blocked"));
            return;
          }
          onApply(draftFromAssessmentTemplate(projectId, template, {
            title: L(template.title_key),
            description: L(template.description_key),
          }, roots));
        }}
      />
    </div>
  );
}
