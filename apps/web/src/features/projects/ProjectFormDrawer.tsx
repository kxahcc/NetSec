import { Alert, Button, Drawer, Form, Space, Typography } from "antd";
import { useEffect, useState } from "react";

import { useI18n } from "../../i18n";
import type { ProductView } from "../../types/product-v3";
import { ProjectAuthorizationFields } from "./ProjectAuthorizationFields";
import { ProjectDefaultEnvironmentField } from "./ProjectDefaultEnvironmentField";
import { ProjectIdentityFields } from "./ProjectIdentityFields";
import { ProjectMaterialIntake } from "./ProjectMaterialIntake";
import {
  DEFAULT_PROJECT_MEMORY_POLICY,
  ProjectMemoryPolicyFields,
} from "./ProjectMemoryPolicyFields";
import { ProjectModelPolicyFields } from "./ProjectModelPolicyFields";
import { ProjectQuotaFields } from "./ProjectQuotaFields";
import { ProjectRunContextDefaults } from "./ProjectRunContextDefaults";
import type {
  PendingProjectFile,
  PendingProjectGitRepository,
  ProjectFormSubmission,
} from "./project-form-types";

export type { ProjectFormSubmission } from "./project-form-types";

const { Text } = Typography;

const DEFAULT_PROJECT_QUOTAS = {
  passive_candidates: 10000,
  dns_verification: 5000,
  http_probe: 500,
  port_scan: 100,
  deep_test_targets: 5,
  auto_approve_candidates: true,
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
  materialProgress,
  error,
  onClose,
  onSubmit,
}: {
  open: boolean;
  mode: "create" | "edit";
  project?: ProductView | null;
  submitting?: boolean;
  materialProgress?: { current: number; total: number; label: string };
  error?: string;
  onClose: () => void;
  onSubmit: (values: ProjectFormSubmission) => void | Promise<void>;
}) {
  const { L } = useI18n();
  const [form] = Form.useForm();
  const [pendingFiles, setPendingFiles] = useState<PendingProjectFile[]>([]);
  const [pendingRepositories, setPendingRepositories] = useState<PendingProjectGitRepository[]>([]);
  const projectId = project?.project_id || "";
  const projectVersion = project?.config_snapshot.version || 0;

  useEffect(() => {
    if (!open) return;
    setPendingFiles([]);
    setPendingRepositories([]);
    if (mode === "edit" && project) {
      form.setFieldsValue({
        title: project.title,
        risk_mode: project.config_snapshot.scope_snapshot.risk_mode || "manual_review",
        default_target_context: project.config_snapshot.scope_snapshot.default_target_context || "lab",
        default_continuity_mode: project.config_snapshot.scope_snapshot.default_continuity_mode || "single_run",
        default_environment_profile: project.config_snapshot.default_environment_profile || "",
        memory_policy: project.config_snapshot.memory_policy || DEFAULT_PROJECT_MEMORY_POLICY,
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
        default_environment_profile: "",
        memory_policy: DEFAULT_PROJECT_MEMORY_POLICY,
        quotas: DEFAULT_PROJECT_QUOTAS,
      });
    }
  }, [form, mode, open, project, projectId, projectVersion]);

  const roots = project?.config_snapshot.scope_snapshot.allowed_roots || [];

  return (
    <Drawer
      open={open}
      size={760}
      className="r3-project-drawer"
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
            defaultEnvironmentProfile: String(values.default_environment_profile || ""),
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
            modelPolicy: values.model_policy || {
              allowed_model_routes: [],
              default_model_route: null,
              default_reasoning_effort: "",
              max_cost_usd: null,
              max_uncached_tokens: null,
              max_tool_calls: null,
            },
            memoryPolicy: values.memory_policy || DEFAULT_PROJECT_MEMORY_POLICY,
            pendingFiles: mode === "create" ? pendingFiles : [],
            pendingGitRepositories: mode === "create" ? pendingRepositories : [],
          });
        }}
      >
        {error ? <Alert type="error" showIcon title={error} className="r3-form-alert" /> : null}
        {materialProgress && materialProgress.total > 0 ? (
          <Alert
            type="info"
            showIcon
            title={L("r3.projects.materialProgress", {
              current: materialProgress.current,
              total: materialProgress.total,
            })}
            description={materialProgress.label}
            className="r3-form-alert"
          />
        ) : null}
        <div className="r3-project-form-sections">
          <FormSection index="01" title={L("r3.projects.sectionIdentity")} hint={L("r3.projects.sectionIdentityHint")}>
            <ProjectIdentityFields mode={mode} roots={roots} />
          </FormSection>
          <FormSection index="02" title={L("r3.projects.sectionAuthorization")} hint={L("r3.projects.sectionAuthorizationHint")}>
            <ProjectAuthorizationFields />
          </FormSection>
          <FormSection index="03" title={L("r3.projects.sectionRuntimeDefaults")} hint={L("r3.projects.sectionRuntimeDefaultsHint")}>
            <div className="r3-project-form-grid">
              <ProjectRunContextDefaults />
              <ProjectDefaultEnvironmentField resourcePolicy={mode === "edit" ? project?.config_snapshot.resource_policy : undefined} />
            </div>
          </FormSection>
          <FormSection index="04" title={L("r3.projects.sectionModels")} hint={L("r3.projects.sectionModelsHint")}>
            <ProjectModelPolicyFields initialPolicy={mode === "edit" ? project?.config_snapshot.model_policy : undefined} />
          </FormSection>
          <FormSection index="05" title={L("r3.projects.sectionMemory")} hint={L("r3.projects.sectionMemoryHint")}>
            <ProjectMemoryPolicyFields />
          </FormSection>
          <FormSection index="06" title={L("r3.projects.sectionQuota")} hint={L("r3.projects.sectionQuotaHint")}>
            <ProjectQuotaFields />
          </FormSection>
          {mode === "create" ? (
            <FormSection index="07" title={L("r3.projects.sectionMaterials")} hint={L("r3.projects.sectionMaterialsHint")}>
              <ProjectMaterialIntake
                files={pendingFiles}
                repositories={pendingRepositories}
                onFilesChange={setPendingFiles}
                onRepositoriesChange={setPendingRepositories}
              />
            </FormSection>
          ) : null}
          <Alert
            type="info"
            showIcon
            title={L("r3.projects.createBoundaryHint")}
            className="r3-project-create-boundary"
          />
        </div>
      </Form>
    </Drawer>
  );
}

function FormSection({
  index,
  title,
  hint,
  children,
}: {
  index: string;
  title: string;
  hint: string;
  children: React.ReactNode;
}) {
  return (
    <section className="r3-project-form-section">
      <header>
        <span className="r3-project-form-index">{index}</span>
        <div>
          <strong>{title}</strong>
          <Text type="secondary">{hint}</Text>
        </div>
      </header>
      <div className="r3-project-form-section-body">{children}</div>
    </section>
  );
}
