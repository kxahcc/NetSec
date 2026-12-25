import { Col, Form, Input, Row, Switch, Tabs, Typography } from "antd";
import { useEffect } from "react";

import { useI18n } from "../../i18n";


const { Text } = Typography;


function PathField({
  name,
  label,
  placeholder,
}: {
  name: (string | number)[];
  label: string;
  placeholder: string;
}) {
  return (
    <Col xs={24} md={8}>
      <Form.Item name={name} label={label}>
        <Input placeholder={placeholder} />
      </Form.Item>
    </Col>
  );
}


export function OperatorExternalCliProjectionFields() {
  const { L } = useI18n();
  const form = Form.useFormInstance();
  const enabled = Form.useWatch("result_projection_enabled", form);
  const outputMode = Form.useWatch("output_mode", form);

  useEffect(() => {
    if (outputMode !== "json" && enabled) {
      form.setFieldValue("result_projection_enabled", false);
    }
  }, [enabled, form, outputMode]);

  return (
    <div className="operator-projection-box">
      <Form.Item
        name="result_projection_enabled"
        label={L("operatorTools.cli.projection.enabled")}
        valuePropName="checked"
        extra={L("operatorTools.cli.projection.hint")}
      >
        <Switch disabled={outputMode !== "json"} />
      </Form.Item>
      {enabled ? (
        <>
          <Row gutter={12}>
            <PathField
              name={["result_projection", "root_path"]}
              label={L("operatorTools.cli.projection.rootPath")}
              placeholder="data"
            />
          </Row>
          <Tabs
            size="small"
            items={[
              {
                key: "assets",
                label: L("operatorTools.cli.projection.assets"),
                forceRender: true,
                children: (
                  <Row gutter={12}>
                    <PathField name={["result_projection", "assets", "items_path"]} label={L("operatorTools.cli.projection.itemsPath")} placeholder="assets" />
                    <PathField name={["result_projection", "assets", "asset_type"]} label={L("operatorTools.cli.projection.type")} placeholder="host" />
                    <PathField name={["result_projection", "assets", "asset_type_path"]} label={L("operatorTools.cli.projection.typePath")} placeholder="asset_type" />
                    <PathField name={["result_projection", "assets", "value_path"]} label={L("operatorTools.cli.projection.valuePath")} placeholder="value" />
                    <PathField name={["result_projection", "assets", "attributes_path"]} label={L("operatorTools.cli.projection.attributesPath")} placeholder="attributes" />
                    <PathField name={["result_projection", "assets", "confidence_path"]} label={L("operatorTools.cli.projection.confidencePath")} placeholder="confidence" />
                  </Row>
                ),
              },
              {
                key: "coverage",
                label: L("operatorTools.cli.projection.coverage"),
                forceRender: true,
                children: (
                  <Row gutter={12}>
                    <PathField name={["result_projection", "coverage", "items_path"]} label={L("operatorTools.cli.projection.itemsPath")} placeholder="coverage" />
                    <PathField name={["result_projection", "coverage", "surface"]} label={L("operatorTools.cli.projection.surface")} placeholder="endpoint" />
                    <PathField name={["result_projection", "coverage", "surface_path"]} label={L("operatorTools.cli.projection.surfacePath")} placeholder="surface" />
                    <PathField name={["result_projection", "coverage", "subject_path"]} label={L("operatorTools.cli.projection.subjectPath")} placeholder="subject" />
                    <PathField name={["result_projection", "coverage", "state"]} label={L("operatorTools.cli.projection.state")} placeholder="observed" />
                    <PathField name={["result_projection", "coverage", "state_path"]} label={L("operatorTools.cli.projection.statePath")} placeholder="state" />
                    <PathField name={["result_projection", "coverage", "summary_path"]} label={L("operatorTools.cli.projection.summaryPath")} placeholder="summary" />
                    <PathField name={["result_projection", "coverage", "details_path"]} label={L("operatorTools.cli.projection.detailsPath")} placeholder="details" />
                  </Row>
                ),
              },
              {
                key: "signals",
                label: L("operatorTools.cli.projection.signals"),
                forceRender: true,
                children: (
                  <Row gutter={12}>
                    <PathField name={["result_projection", "signals", "items_path"]} label={L("operatorTools.cli.projection.itemsPath")} placeholder="signals" />
                    <PathField name={["result_projection", "signals", "signal_type"]} label={L("operatorTools.cli.projection.type")} placeholder="observation" />
                    <PathField name={["result_projection", "signals", "signal_type_path"]} label={L("operatorTools.cli.projection.typePath")} placeholder="signal_type" />
                    <PathField name={["result_projection", "signals", "summary_path"]} label={L("operatorTools.cli.projection.summaryPath")} placeholder="summary" />
                    <PathField name={["result_projection", "signals", "details_path"]} label={L("operatorTools.cli.projection.detailsPath")} placeholder="details" />
                    <PathField name={["result_projection", "signals", "confidence_path"]} label={L("operatorTools.cli.projection.confidencePath")} placeholder="confidence" />
                  </Row>
                ),
              },
              {
                key: "relations",
                label: L("operatorTools.cli.projection.relations"),
                forceRender: true,
                children: (
                  <Row gutter={12}>
                    <PathField name={["result_projection", "relations", "items_path"]} label={L("operatorTools.cli.projection.itemsPath")} placeholder="relations" />
                    <PathField name={["result_projection", "relations", "relation_type"]} label={L("operatorTools.cli.projection.relationType")} placeholder="connects_to" />
                    <PathField name={["result_projection", "relations", "relation_type_path"]} label={L("operatorTools.cli.projection.relationTypePath")} placeholder="relation_type" />
                    <PathField name={["result_projection", "relations", "source_type"]} label={L("operatorTools.cli.projection.sourceType")} placeholder="host" />
                    <PathField name={["result_projection", "relations", "source_type_path"]} label={L("operatorTools.cli.projection.sourceTypePath")} placeholder="source_type" />
                    <PathField name={["result_projection", "relations", "source_value_path"]} label={L("operatorTools.cli.projection.sourceValuePath")} placeholder="source_value" />
                    <PathField name={["result_projection", "relations", "target_type"]} label={L("operatorTools.cli.projection.targetType")} placeholder="service" />
                    <PathField name={["result_projection", "relations", "target_type_path"]} label={L("operatorTools.cli.projection.targetTypePath")} placeholder="target_type" />
                    <PathField name={["result_projection", "relations", "target_value_path"]} label={L("operatorTools.cli.projection.targetValuePath")} placeholder="target_value" />
                    <PathField name={["result_projection", "relations", "attributes_path"]} label={L("operatorTools.cli.projection.attributesPath")} placeholder="attributes" />
                    <PathField name={["result_projection", "relations", "confidence_path"]} label={L("operatorTools.cli.projection.confidencePath")} placeholder="confidence" />
                  </Row>
                ),
              },
            ]}
          />
          <Text type="secondary">{L("operatorTools.cli.projection.hint")}</Text>
        </>
      ) : null}
    </div>
  );
}
