import { Alert, Form, Select, Space, Tag, Typography } from "antd";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import type { ProductResourcePolicy } from "../../types/product-v3";
import type { OperatorEnvironmentProfilesResponse } from "../../types/operator-tools";
import { resourcePolicyAllows } from "../task-config/task-run-policy";

const { Text } = Typography;

export function ProjectDefaultEnvironmentField({
  resourcePolicy,
}: {
  resourcePolicy?: ProductResourcePolicy;
}) {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const selectedProfile = Form.useWatch("default_environment_profile", form) || "";
  const query = useQuery({
    queryKey: ["operator-environment-profiles"],
    queryFn: () => api.operatorEnvironmentProfiles() as Promise<OperatorEnvironmentProfilesResponse>,
    staleTime: 30_000,
  });
  const profiles = useMemo(
    () => (query.data?.profiles || []).filter((profile) => (
      !resourcePolicy?.environment_profiles
      || resourcePolicyAllows(resourcePolicy.environment_profiles, profile.profile_id)
    )),
    [query.data?.profiles, resourcePolicy],
  );
  useEffect(() => {
    if (selectedProfile || !profiles.length) return;
    const preferred = profiles.find((item) => item.profile_id === "kali-full") || profiles[0];
    form.setFieldValue("default_environment_profile", preferred.profile_id);
  }, [form, profiles, selectedProfile]);

  const profile = profiles.find((item) => item.profile_id === selectedProfile);
  return (
    <>
      <Form.Item
        name="default_environment_profile"
        label={L("r3.projects.fieldDefaultEnvironment")}
        extra={L("r3.projects.fieldDefaultEnvironmentHint")}
        rules={profiles.length ? [{ required: true, message: L("r3.projects.fieldDefaultEnvironment") }] : []}
      >
        <Select
          loading={query.isLoading}
          options={profiles.map((item) => ({
            value: item.profile_id,
            label: `${item.title || item.profile_id} · ${item.profile_id}`,
          }))}
          placeholder={L("r3.projects.fieldDefaultEnvironmentPlaceholder")}
          notFoundContent={query.isLoading ? L("r3.state.loadingTitle") : L("r3.projects.noEnvironmentProfiles")}
        />
      </Form.Item>
      {query.isError ? (
        <Alert
          type="warning"
          showIcon
          title={L("r3.projects.environmentProfilesUnavailable")}
          description={L("r3.projects.environmentProfilesUnavailableHint")}
        />
      ) : null}
      {profile ? (
        <div className="r3-project-environment-preview">
          <Space size={[6, 6]} wrap>
            <Tag>{profile.kind}</Tag>
            <Tag>{profile.remote_access}</Tag>
            {profile.supports_shell ? <Tag>Shell</Tag> : null}
            {profile.supports_browser ? <Tag>{L("r3.taskConfig.supportsBrowser")}</Tag> : null}
            {profile.supports_persistent_workspace ? <Tag>{L("r3.taskConfig.persistentWorkspace")}</Tag> : null}
          </Space>
          <Text type="secondary">{profile.description || L("r3.projects.fieldDefaultEnvironmentHint")}</Text>
        </div>
      ) : null}
    </>
  );
}
