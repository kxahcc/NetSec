import { App as AntApp, Form, Modal, Select, Typography } from "antd";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import { productApi } from "../../product/product-api";
import { productQueryKeys } from "../../product/product-query-keys";
import type {
  OperatorEnvironmentProfile,
  ProductResourcePolicy,
  ProductResourceSelection,
} from "../../types";
import { withAllowedPack } from "./operator-environment-payload";


const { Text } = Typography;


function includeSelectionId(
  selection: ProductResourceSelection,
  id: string,
): ProductResourceSelection {
  if (selection.mode === "all_installed") return selection;
  if (selection.mode === "none") return { mode: "allowlist", ids: [id] };
  return { mode: "allowlist", ids: [...new Set([...(selection.ids || []), id])] };
}


export function OperatorExternalCliActivationModal({
  open,
  packId,
  profiles,
  onClose,
  onActivated,
}: {
  open: boolean;
  packId: string;
  profiles: OperatorEnvironmentProfile[];
  onClose: () => void;
  onActivated: () => void | Promise<void>;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const [form] = Form.useForm<{ environment_profile: string; project_id: string }>();
  const projectsQuery = useQuery({
    queryKey: productQueryKeys.projects,
    queryFn: () => productApi.listProjects(),
  });
  const selectedProfileId = Form.useWatch("environment_profile", form);
  const selectedProjectId = Form.useWatch("project_id", form);

  useEffect(() => {
    if (!open) form.resetFields();
  }, [form, open]);
  useEffect(() => {
    if (!open) return;
    const current = form.getFieldsValue();
    const nextProfile = current.environment_profile || profiles[0]?.profile_id;
    const nextProject = current.project_id || projectsQuery.data?.[0]?.project_id;
    if (nextProfile || nextProject) {
      form.setFieldsValue({ environment_profile: nextProfile, project_id: nextProject });
    }
  }, [form, open, profiles, projectsQuery.data]);
  const activate = useMutation({
    mutationFn: async (values: { environment_profile: string; project_id: string }) => {
      const profile = profiles.find((item) => item.profile_id === values.environment_profile);
      if (!profile) throw new Error(L("operatorTools.cli.activation.profileMissing"));
      const options = await productApi.resourceOptions(values.project_id);
      const profileNeedsUpdate = !profile.allowed_packs.includes(packId);
      const projectNeedsUpdate = !(
        (options.policy.capability_packs.mode === "all_installed"
          || options.policy.capability_packs.ids.includes(packId))
        && (options.policy.environment_profiles.mode === "all_installed"
          || options.policy.environment_profiles.ids.includes(profile.profile_id))
      );
      if (!profileNeedsUpdate && !projectNeedsUpdate) return;
      const nextPolicy: ProductResourcePolicy = {
        ...options.policy,
        capability_packs: includeSelectionId(options.policy.capability_packs, packId),
        environment_profiles: includeSelectionId(
          options.policy.environment_profiles,
          profile.profile_id,
        ),
      };
      if (projectNeedsUpdate) {
        await productApi.updateResourcePolicy(
          values.project_id,
          nextPolicy,
          `enable external tool pack ${packId}`,
        );
      }
      if (profileNeedsUpdate) {
        try {
          await api.upsertOperatorEnvironmentProfile(profile.profile_id, {
            profile: withAllowedPack(profile, packId),
            actor_id: "operator",
            reason: `enable external tool pack ${packId}`,
          });
        } catch (error) {
          if (projectNeedsUpdate) {
            await productApi.updateResourcePolicy(
              values.project_id,
              options.policy,
              `rollback project resource policy after environment update failed for ${packId}`,
            );
          }
          throw error;
        }
      }
    },
    onSuccess: async () => {
      message.success(L("operatorTools.cli.activation.success", { pack: packId }));
      onClose();
      await onActivated();
    },
    onError: (error) => {
      message.error(`${L("operatorTools.cli.activation.failed")}: ${userFacingErrorMessage(error, L)}`);
    },
  });

  return (
    <Modal
      open={open}
      title={L("operatorTools.cli.activation.title", { pack: packId })}
      okText={L("operatorTools.cli.activation.confirm")}
      cancelText={L("operatorTools.common.cancel")}
      confirmLoading={activate.isPending}
      destroyOnHidden
      onCancel={onClose}
      onOk={() => form.submit()}
    >
      <Text type="secondary">{L("operatorTools.cli.activation.hint", { pack: packId })}</Text>
      <Form
        form={form}
        layout="vertical"
        style={{ marginTop: 16 }}
        onFinish={(values) => activate.mutate(values)}
      >
        <Form.Item
          name="environment_profile"
          label={L("operatorTools.cli.activation.environment")}
          rules={[{ required: true }]}
        >
          <Select
            options={profiles.map((profile) => ({
              value: profile.profile_id,
              label: profile.title || profile.profile_id,
            }))}
            placeholder={L("operatorTools.cli.activation.environment")}
          />
        </Form.Item>
        <Form.Item
          name="project_id"
          label={L("operatorTools.cli.activation.project")}
          rules={[{ required: true }]}
        >
          <Select
            loading={projectsQuery.isLoading}
            options={(projectsQuery.data || []).map((project) => ({
              value: project.project_id,
              label: project.title || project.project_id,
            }))}
            placeholder={L("operatorTools.cli.activation.project")}
          />
        </Form.Item>
        {selectedProfileId || selectedProjectId ? (
          <Text type="secondary">
            {L("operatorTools.cli.activation.preview", {
              environment: selectedProfileId || "-",
              project: selectedProjectId || "-",
            })}
          </Text>
        ) : null}
      </Form>
    </Modal>
  );
}
