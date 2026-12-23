import { Alert, Button, Collapse, Drawer, Form, Input, InputNumber, Select, Space, Switch, Typography } from "antd";
import { useEffect } from "react";

const DEFAULT_PROJECT_QUOTAS = {
  passive_candidates: 10000,
  dns_verification: 5000,
  http_probe: 500,
  port_scan: 100,
  deep_test_targets: 5,
  auto_approve_candidates: true,
};
import { useI18n } from "../../i18n";
import type { ScopeQuotas } from "../../types/system";
import type { ProductView } from "../../types/product-v3";
import { ProjectRunContextDefaults } from "./ProjectRunContextDefaults";

const { TextArea } = Input;
const { Text } = Typography;

export type ProjectFormSubmission = {
  title: string;
  targets: string[];
  newTargets: string[];
  projectId: string;
  riskMode: string;
  defaultTargetContext: "lab" | "live" | "competition";
  defaultContinuityMode: "single_run" | "sustained";
  objectives: string;
  roeNotes: string;
  quotas: ScopeQuotas;
};

function lines(value: string | string[] | undefined): string[] {
  const rows = Array.isArray(value) ? value : String(value || "").split(/\r?\n|,|\s{2,}/);
  return rows.map((item) => item.trim()).filter(Boolean);
}

export function ProjectFormDrawer({
  open,
  mode,
  project,
  submitting,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  mode: "create" | "edit";
  project?: ProductView | null;
  submitting?: boolean;
  error?: string;
  onClose: () => void;
  onSubmit: (values: ProjectFormSubmission) => void | Promise<void>;
}) {
  const { L } = useI18n();
  const [form] = Form.useForm();
  const projectId = project?.project_id || "";
  const projectVersion = project?.config_snapshot.version || 0;

  useEffect(() => {
    if (!open) return;
    if (mode === "edit" && project) {
      form.setFieldsValue({
        title: project.title,
        risk_mode: project.config_snapshot.scope_snapshot.risk_mode || "manual_review",
        default_target_context: project.config_snapshot.scope_snapshot.default_target_context || "lab",
        default_continuity_mode: project.config_snapshot.scope_snapshot.default_continuity_mode || "single_run",
        objectives: project.config_snapshot.scope_snapshot.objectives || "",
        roe_notes: project.config_snapshot.scope_snapshot.roe_notes || "",
        new_targets: "",
        quotas: project.config_snapshot.scope_snapshot.quotas || DEFAULT_PROJECT_QUOTAS,
      });
    } else {
      form.resetFields();
      form.setFieldsValue({
        risk_mode: "manual_review",
        default_target_context: "lab",
        default_continuity_mode: "single_run",
        quotas: DEFAULT_PROJECT_QUOTAS,
      });
    }
  }, [form, mode, open, projectId, projectVersion]);

  const roots = project?.config_snapshot.scope_snapshot.allowed_roots || [];
  const riskOptions = ["safe_mode", "manual_review", "open_mode"].map((value) => ({
    value,
    label: L(`r3.risk.${value}`),
  }));

  return (
    <Drawer
      open={open}
      width={620}
      title={L(mode === "create" ? "r3.projects.createTitle" : "r3.projects.editTitle")}
      onClose={onClose}
      extra={(
        <Space>
          <Button onClick={onClose}>{L("r3.common.cancel")}</Button>
          <Button type="primary" loading={submitting} onClick={() => form.submit()}>
            {L(mode === "create" ? "r3.projects.saveCreate" : "r3.projects.saveEdit")}
          </Button>
        </Space>
      )}
    >
      <Form
        form={form}
        layout="vertical"
        className="r3-project-form"
        onFinish={() => {
          const values = form.getFieldsValue(true);
          const quotas = values.quotas || DEFAULT_PROJECT_QUOTAS;
          onSubmit({
            title: String(values.title || "").trim(),
            targets: mode === "create" ? lines(values.targets) : [],
            newTargets: mode === "edit" ? lines(values.new_targets) : [],
            projectId: String(values.project_id || "").trim(),
            riskMode: String(values.risk_mode || "manual_review"),
            defaultTargetContext: (values.default_target_context || "lab") as ProjectFormSubmission["defaultTargetContext"],
            defaultContinuityMode: (values.default_continuity_mode || "single_run") as ProjectFormSubmission["defaultContinuityMode"],
            objectives: String(values.objectives || "").trim(),
            roeNotes: String(values.roe_notes || "").trim(),
            quotas: {
              passive_candidates: Number(quotas.passive_candidates ?? DEFAULT_PROJECT_QUOTAS.passive_candidates),
              dns_verification: Number(quotas.dns_verification ?? DEFAULT_PROJECT_QUOTAS.dns_verification),
              http_probe: Number(quotas.http_probe ?? DEFAULT_PROJECT_QUOTAS.http_probe),
              port_scan: Number(quotas.port_scan ?? DEFAULT_PROJECT_QUOTAS.port_scan),
              deep_test_targets: Number(quotas.deep_test_targets ?? DEFAULT_PROJECT_QUOTAS.deep_test_targets),
              auto_approve_candidates: Boolean(quotas.auto_approve_candidates ?? DEFAULT_PROJECT_QUOTAS.auto_approve_candidates),
            },
          });
        }}
      >
        {error ? <Alert type="error" showIcon message={error} className="r3-form-alert" /> : null}
        <Form.Item
          name="title"
          label={L("r3.projects.fieldTitle")}
          rules={[{ required: true, whitespace: true, message: L("r3.projects.fieldTitle") }]}
        >
          <Input placeholder={L("r3.projects.fieldTitlePlaceholder")} maxLength={200} />
        </Form.Item>

        {mode === "create" ? (
          <>
            <Form.Item
              name="targets"
              label={L("r3.projects.fieldTargets")}
              extra={L("r3.projects.fieldTargetsHint")}
              rules={[{ required: true, message: L("r3.projects.fieldTargets") }]}
            >
              <TextArea
                rows={4}
                placeholder={L("r3.projects.fieldTargetsPlaceholder")}
                aria-label={L("r3.projects.fieldTargets")}
              />
            </Form.Item>
            <Collapse
              ghost
              items={[{
                key: "advanced",
                forceRender: true,
                label: (
                  <span>
                    <strong>{L("r3.projects.advancedTitle")}</strong>
                    <Text type="secondary"> · {L("r3.projects.advancedHint")}</Text>
                  </span>
                ),
                children: (
                  <>
                    <Form.Item name="project_id" label={L("r3.projects.fieldProjectId")}>
                      <Input placeholder={L("r3.projects.fieldProjectIdPlaceholder")} maxLength={200} />
                    </Form.Item>
                    <ProjectAuthorizationFields L={L} riskOptions={riskOptions} />
                  </>
                ),
              }]}
            />
          </>
        ) : (
          <>
            <div className="r3-current-roots">
              <Text type="secondary">{L("r3.projects.scopeRoots")}</Text>
              <div>{roots.length ? roots.join(" · ") : L("r3.common.notAvailable")}</div>
            </div>
            <Form.Item
              name="new_targets"
              label={L("r3.projects.expandScopeTitle")}
              extra={L("r3.projects.fieldTargetsHint")}
            >
              <TextArea rows={3} placeholder={L("r3.projects.expandScopePlaceholder")} />
            </Form.Item>
            <ProjectAuthorizationFields L={L} riskOptions={riskOptions} />
          </>
        )}
      </Form>
    </Drawer>
  );
}

function ProjectAuthorizationFields({
  L,
  riskOptions,
}: {
  L: (key: string, params?: Record<string, string | number | boolean>) => string;
  riskOptions: Array<{ value: string; label: string }>;
}) {
  return (
    <>
      <Form.Item name="risk_mode" label={L("r3.projects.fieldRiskMode")}>
        <Select options={riskOptions} />
      </Form.Item>
      <ProjectRunContextDefaults />
      <Form.Item name="objectives" label={L("r3.projects.fieldObjectives")}>
        <TextArea rows={2} placeholder={L("r3.projects.fieldObjectivesPlaceholder")} maxLength={4000} />
      </Form.Item>
      <Form.Item name="roe_notes" label={L("r3.projects.fieldRoe")}>
        <TextArea rows={3} placeholder={L("r3.projects.fieldRoePlaceholder")} maxLength={4000} />
      </Form.Item>
      <div className="r3-quota-grid">
        {(["passive_candidates", "dns_verification", "http_probe", "port_scan", "deep_test_targets"] as const).map((key) => (
          <Form.Item key={key} name={["quotas", key]} label={L(`r3.projects.quota.${key}`)}>
            <InputNumber min={0} precision={0} style={{ width: "100%" }} />
          </Form.Item>
        ))}
      </div>
      <Form.Item
        name={["quotas", "auto_approve_candidates"]}
        label={L("r3.projects.quotaAutoApprove")}
        extra={L("r3.projects.quotaAutoApproveHint")}
        valuePropName="checked"
      >
        <Switch aria-label={L("r3.projects.quotaAutoApprove")} />
      </Form.Item>
    </>
  );
}
