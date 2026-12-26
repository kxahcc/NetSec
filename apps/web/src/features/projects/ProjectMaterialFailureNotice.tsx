import { Alert, Button, Space, Typography } from "antd";
import { useEffect, useState } from "react";

import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { MaterialInstallFailure } from "./project-material-install";

const { Text } = Typography;

export function ProjectMaterialFailureNotice({
  failures,
  onResolved,
  onDismiss,
}: {
  failures: MaterialInstallFailure[];
  onResolved: (failure: MaterialInstallFailure) => void | Promise<void>;
  onDismiss: () => void;
}) {
  const { L } = useI18n();
  const [items, setItems] = useState(failures);
  const [retrying, setRetrying] = useState<string>("");
  useEffect(() => setItems(failures), [failures]);
  if (!items.length) return null;
  return (
    <Alert
      type="warning"
      showIcon
      title={L("r3.projects.materialFailureTitle", { count: items.length })}
      description={(
        <div className="r3-material-failure-list">
          {items.map((failure, index) => (
            <div className="r3-material-failure-row" key={`${failure.name}-${index}`}>
              <div>
                <strong>{failure.name}</strong>
                <Text type="secondary">{userFacingErrorMessage(failure.error, L)}</Text>
              </div>
              <Button
                size="small"
                loading={retrying === `${failure.name}-${index}`}
                onClick={async () => {
                  const key = `${failure.name}-${index}`;
                  setRetrying(key);
                  try {
                    await failure.retry();
                    setItems((current) => current.filter((_, itemIndex) => itemIndex !== index));
                    await onResolved(failure);
                  } catch (error) {
                    setItems((current) => current.map((item, itemIndex) => (
                      itemIndex === index ? { ...item, error } : item
                    )));
                  } finally {
                    setRetrying("");
                  }
                }}
              >
                {L("r3.projects.materials.retry")}
              </Button>
            </div>
          ))}
        </div>
      )}
      action={<Space><Button size="small" onClick={onDismiss}>{L("r3.common.close")}</Button></Space>}
    />
  );
}
