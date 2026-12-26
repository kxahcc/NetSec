import { ReloadOutlined } from "@ant-design/icons";
import { Button, Space, Tag, Typography } from "antd";
import { useEffect } from "react";

import { Badge } from "../../components/ui";
import { useI18n } from "../../i18n";
import { formatCount } from "../../product/number-format";
import { providerLabel } from "../../product/model-route";
import { providerFamilyLabel } from "./settings-support";
import { useTaskModelCatalog } from "../task-config/use-task-model-catalog";

const { Text } = Typography;

export function ConfiguredModelCatalogPanel({ signature }: { signature: string }) {
  const { L } = useI18n();
  const catalog = useTaskModelCatalog();
  useEffect(() => {
    if (signature) catalog.retry();
    // The signature changes only after the provider settings were saved.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);
  const configured = catalog.choices.filter((choice) => choice.configured);
  return (
    <section className="settings-card model-catalog-panel">
      <div className="settings-section-head">
        <div>
          <p className="eyebrow">{L("settings.model.catalogEyebrow")}</p>
          <h3>{L("settings.model.catalogTitle")}</h3>
        </div>
        <Space size={8} wrap>
          {configured.length ? (
            <Badge tone="neutral">
              {L("settings.model.catalogCount", { count: configured.length })}
            </Badge>
          ) : null}
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={catalog.fetching}
            onClick={catalog.retry}
          >
            {L("common.refresh")}
          </Button>
        </Space>
      </div>
      <p className="settings-field-hint model-catalog-hint">
        {L("settings.model.catalogPanelHint")}
      </p>
      <div className="model-configured-catalog">
        {configured.map((choice) => (
          <article className="model-configured-row" key={choice.choice_id}>
            <div className="model-configured-row-main">
              <div className="model-configured-row-head">
                <strong>{choice.route.model}</strong>
                {choice.is_default ? (
                  <Tag color="blue">{L("settings.model.catalogGlobalDefault")}</Tag>
                ) : null}
              </div>
              <span className="model-configured-row-meta">
                {providerLabel(choice.route.provider)}
                <span aria-hidden="true">·</span>
                {providerFamilyLabel(choice.route.backend, L)}
              </span>
            </div>
            <Space size={[5, 5]} wrap>
              {choice.supports_reasoning ? <Tag>{L("r3.taskConfig.reasoningCapable")}</Tag> : null}
              {choice.context_window_tokens ? (
                <Tag>{formatCount(choice.context_window_tokens)} {L("settings.model.catalogContextUnit")}</Tag>
              ) : null}
            </Space>
          </article>
        ))}
        {!configured.length ? (
          <div className="model-configured-empty">
            <Text type="secondary">{L("settings.model.catalogEmpty")}</Text>
          </div>
        ) : null}
      </div>
    </section>
  );
}
