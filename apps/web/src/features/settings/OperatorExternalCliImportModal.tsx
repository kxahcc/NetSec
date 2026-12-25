import { UploadOutlined } from "@ant-design/icons";
import { App as AntApp, Button, Form, Input, Modal, Space, Switch, Typography, Upload } from "antd";
import { useMutation } from "@tanstack/react-query";
import { useEffect } from "react";

import { api } from "../../api";
import { useI18n } from "../../i18n";
import { userFacingErrorMessage } from "../../product/error-message";
import type { OperatorExternalCliToolsResponse } from "../../types";


const { Text } = Typography;


export function OperatorExternalCliImportModal({
  open,
  onClose,
  onImported,
}: {
  open: boolean;
  onClose: () => void;
  onImported: () => void | Promise<void>;
}) {
  const { L } = useI18n();
  const { message } = AntApp.useApp();
  const [form] = Form.useForm<{ content: string; replace: boolean }>();
  const importTools = useMutation({
    mutationFn: (values: { content: string; replace: boolean }) =>
      api.importOperatorExternalCliTools({
        content: values.content,
        replace: values.replace,
        actor_id: "operator",
        reason: "operator imported external CLI tool manifest",
      }) as Promise<OperatorExternalCliToolsResponse>,
    onSuccess: async (response) => {
      message.success(
        L("operatorTools.cli.importSuccessDetail", {
          imported: response.imported_count || 0,
          created: response.created_count || 0,
          replaced: response.replaced_count || 0,
          removed: response.removed_count || 0,
        }),
      );
      onClose();
      await onImported();
    },
    onError: (error) => {
      message.error(`${L("operatorTools.cli.importFailed")}: ${userFacingErrorMessage(error, L)}`);
    },
  });

  useEffect(() => {
    if (!open) form.resetFields();
  }, [form, open]);

  return (
    <Modal
      open={open}
      width={680}
      title={L("operatorTools.cli.importTitle")}
      okText={L("operatorTools.cli.importConfirm")}
      cancelText={L("operatorTools.common.cancel")}
      confirmLoading={importTools.isPending}
      destroyOnHidden
      onCancel={onClose}
      onOk={() => form.submit()}
    >
      <Space orientation="vertical" size={8} style={{ width: "100%" }}>
        <Text type="secondary">{L("operatorTools.cli.importHint")}</Text>
        <Upload
          accept=".yaml,.yml,.json"
          showUploadList={false}
          beforeUpload={(file) => {
            void file.text().then((content) => {
              form.setFieldValue("content", content);
              message.success(L("operatorTools.cli.importFileLoaded", { name: file.name }));
            });
            return false;
          }}
        >
          <Button icon={<UploadOutlined />}>{L("operatorTools.cli.importFromFile")}</Button>
        </Upload>
      </Space>
      <Form
        form={form}
        layout="vertical"
        style={{ marginTop: 16 }}
        initialValues={{ content: "", replace: false }}
        onFinish={(values) => importTools.mutate(values)}
      >
        <Form.Item
          name="content"
          label={L("operatorTools.cli.importContent")}
          rules={[{ required: true, whitespace: true }]}
        >
          <Input.TextArea rows={14} className="operator-import-content" spellCheck={false} />
        </Form.Item>
        <Form.Item name="replace" label={L("operatorTools.cli.importReplace")} valuePropName="checked">
          <Switch />
        </Form.Item>
      </Form>
    </Modal>
  );
}
