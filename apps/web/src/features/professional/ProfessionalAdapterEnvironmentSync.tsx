import { Form } from "antd";
import { useEffect } from "react";

import type { RuntimeV3CatalogEnvironment } from "../../types/runtime-v3";

export function ProfessionalAdapterEnvironmentSync({
  environmentId,
  environments,
}: {
  environmentId?: string;
  environments: RuntimeV3CatalogEnvironment[];
}) {
  const form = Form.useFormInstance();
  const current = Form.useWatch("environment_profile", form);

  useEffect(() => {
    if (!environmentId) return;
    const required = environments.find((item) => item.environment_id === environmentId);
    if (required && current !== required.profile_id) {
      form.setFieldValue("environment_profile", required.profile_id);
    }
  }, [current, environmentId, environments, form]);
  return null;
}
