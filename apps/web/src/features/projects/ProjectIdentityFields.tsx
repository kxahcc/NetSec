import { Col, Form, Input, Row } from "antd";

import { useI18n } from "../../i18n";

const { TextArea } = Input;

export function ProjectIdentityFields({
  mode,
  roots,
}: {
  mode: "create" | "edit";
  roots: string[];
}) {
  const { L } = useI18n();
  return (
    <>
      <Row gutter={14}>
        <Col xs={24} lg={15}>
          <Form.Item
            name="title"
            label={L("r3.projects.fieldTitle")}
            rules={[{ required: true, whitespace: true, message: L("r3.projects.fieldTitle") }]}
          >
            <Input placeholder={L("r3.projects.fieldTitlePlaceholder")} maxLength={200} />
          </Form.Item>
        </Col>
        {mode === "create" ? (
          <Col xs={24} lg={9}>
            <Form.Item name="project_id" label={L("r3.projects.fieldProjectId")}>
              <Input placeholder={L("r3.projects.fieldProjectIdPlaceholder")} maxLength={200} />
            </Form.Item>
          </Col>
        ) : null}
      </Row>
      {mode === "create" ? (
        <Form.Item
          name="targets"
          label={L("r3.projects.fieldTargets")}
          extra={L("r3.projects.fieldTargetsHint")}
          rules={[{ required: true, message: L("r3.projects.fieldTargets") }]}
        >
          <TextArea rows={4} placeholder={L("r3.projects.fieldTargetsPlaceholder")} />
        </Form.Item>
      ) : (
        <>
          <div className="r3-current-roots">
            <span>{L("r3.projects.scopeRoots")}</span>
            <strong>{roots.length ? roots.join(" · ") : L("r3.common.notAvailable")}</strong>
          </div>
          <Form.Item
            name="new_targets"
            label={L("r3.projects.expandScopeTitle")}
            extra={L("r3.projects.fieldTargetsHint")}
          >
            <TextArea rows={3} placeholder={L("r3.projects.expandScopePlaceholder")} />
          </Form.Item>
        </>
      )}
    </>
  );
}
