import { Col, Collapse, Form, Input, Row, Select, Space, Tag, Typography } from "antd";

import { useI18n } from "../../i18n";
import {
  runtimeV3EnvironmentKindLabel,
  runtimeV3EnvironmentProfileLabel,
  runtimeV3PackLabel,
} from "../../components/runtime-v3-format";
import type { RuntimeV3CatalogEnvironment, RuntimeV3CatalogResponse } from "../../types/runtime-v3";
import type { ModelProviderChoicesResponse } from "../../types/system";
import type { ProductMemoryPolicy } from "../../types/product-v3";
import { ProfessionalAdapterPreflight } from "./ProfessionalAdapterPreflight";
import { ProfessionalBenchmarkBriefLauncher } from "./ProfessionalBenchmarkBriefLauncher";
import { ProfessionalExecutionTargetFields, type ProfessionalTargetAdapter } from "./ProfessionalExecutionTargetFields";
import { ProfessionalPackageUpload } from "./ProfessionalPackageUpload";
import { ProfessionalTaskRunConfiguration } from "./ProfessionalTaskRunConfiguration";

const { Text } = Typography;
const { TextArea } = Input;

export function ProfessionalAdvancedTaskFields({
  projectId,
  catalog,
  adapterId,
  adapterOptions,
  selectedAdapter,
  environmentOptions,
  packOptions,
  selectedPacks,
  modelCatalog,
  modelLoading,
  modelError,
  projectMemoryPolicy,
}: {
  projectId: string;
  catalog: RuntimeV3CatalogResponse;
  adapterId: string;
  adapterOptions: Array<{ value: string; label: string }>;
  selectedAdapter: ProfessionalTargetAdapter | null;
  environmentOptions: RuntimeV3CatalogEnvironment[];
  packOptions: Array<{ value: string; label: string }>;
  selectedPacks: string[];
  modelCatalog?: ModelProviderChoicesResponse;
  modelLoading?: boolean;
  modelError?: Error | null;
  projectMemoryPolicy?: ProductMemoryPolicy | null;
}) {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const taskPackageName = Form.useWatch("task_package", form) || "";

  return (
    <Collapse
      ghost
      items={[{
        key: "advanced",
        forceRender: true,
        label: (
          <span>
            <strong>{L("r3.professional.advancedTitle")}</strong>
            <Text type="secondary"> · {L("r3.professional.advancedHint")}</Text>
          </span>
        ),
        children: (
          <>
            <ProfessionalTaskRunConfiguration
              environments={environmentOptions}
              environmentOptions={environmentOptions.map((item) => ({
                value: item.profile_id,
                label: `${runtimeV3EnvironmentProfileLabel(L, item.profile_id)} · ${runtimeV3EnvironmentKindLabel(L, item.kind)}`,
              }))}
              packOptions={packOptions}
              modelCatalog={modelCatalog}
              modelLoading={modelLoading}
              modelError={modelError}
              memoryPolicyCeiling={projectMemoryPolicy?.mode || "read_write"}
            />
            <Row gutter={16}>
              <Col xs={24} lg={12}>
                <Form.Item name="adapter_id" label={L("r3.professional.fieldAdapter")}>
                  <Select allowClear options={adapterOptions} placeholder={L("r3.professional.fieldAdapter")} />
                </Form.Item>
              </Col>
              <Col xs={24} lg={12}>
                <Form.Item name="task_package" label={L("r3.professional.fieldPackage")}>
                  <Input placeholder={L("r3.professional.fieldPackage")} />
                </Form.Item>
              </Col>
            </Row>
            {catalog.task_package_enabled ? (
              <ProfessionalPackageUpload
                projectId={projectId}
                packageName={taskPackageName}
                onInstalled={(packageName, installedAdapterId) => {
                  form.setFieldValue("task_package", packageName);
                  if (installedAdapterId) form.setFieldValue("adapter_id", installedAdapterId);
                }}
              />
            ) : null}
            <ProfessionalBenchmarkBriefLauncher />
            <ProfessionalAdapterPreflight projectId={projectId} adapterId={adapterId} />
            <ProfessionalExecutionTargetFields
              adapter={selectedAdapter}
              maxStepsLabel={L("r3.professional.fieldMaxSteps")}
              maxStepsLimit={catalog.max_steps_limit || 10000}
              targetLabel={L("r3.professional.fieldTarget")}
              workspaceOnlyMessage={L("r3.professional.workspaceOnlyAdapter")}
              ephemeralMessage={L("r3.professional.ephemeralAdapter")}
            />
            <Form.Item name="resource_scope_targets" label={L("r3.professional.fieldResourceScope")}>
              <TextArea rows={2} placeholder="aws:account:123456789012" />
            </Form.Item>
            <Space size={6} wrap>
              {selectedPacks.slice(0, 6).map((pack) => <Tag key={pack}>{runtimeV3PackLabel(L, pack)}</Tag>)}
            </Space>
          </>
        ),
      }]}
    />
  );
}
