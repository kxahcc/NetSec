import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { DeleteOutlined, FileMarkdownOutlined, FileTextOutlined, PlusOutlined, SaveOutlined } from "@ant-design/icons";
import { App as AntdApp, Button, Card, Empty, Input, Space, Tabs, Typography } from "antd";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { api } from "../../api";
import { useI18n } from "../../i18n";

type ProjectMemorySection = { id: string; title: string; content: string };
type ProjectMemoryDocument = {
  schema_version: string;
  updated_at: string;
  updated_by: string;
  sections: ProjectMemorySection[];
};

function ProjectMemorySectionEditor({
  section,
  index,
  onChange,
  onRemove,
  L,
}: {
  section: ProjectMemorySection;
  index: number;
  onChange: (index: number, patch: Partial<ProjectMemorySection>) => void;
  onRemove: (index: number) => void;
  L: (key: string) => string;
}) {
  const [tab, setTab] = useState("edit");
  return (
    <div className="project-memory-section">
      <Space.Compact block>
        <Input
          placeholder={L("generated.projectMemoryId")}
          value={section.id}
          onChange={(event) => onChange(index, { id: event.target.value })}
        />
        <Input
          placeholder={L("generated.projectMemoryTitlePlaceholder")}
          value={section.title}
          onChange={(event) => onChange(index, { title: event.target.value })}
        />
        <Button icon={<DeleteOutlined />} onClick={() => onRemove(index)} />
      </Space.Compact>
      <Tabs
        size="small"
        activeKey={tab}
        onChange={setTab}
        items={[
          {
            key: "edit",
            label: L("skills.create.markdownEdit"),
            icon: <FileTextOutlined />,
            children: (
              <Input.TextArea
                className="skill-markdown-editor"
                autoSize={{ minRows: 6, maxRows: 16 }}
                value={section.content}
                placeholder={L("generated.projectMemoryContent")}
                onChange={(event) => onChange(index, { content: event.target.value })}
              />
            ),
          },
          {
            key: "preview",
            label: L("skills.create.markdownPreview"),
            icon: <FileMarkdownOutlined />,
            children: section.content.trim() ? (
              <div className="report-markdown skill-markdown-preview">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>{section.content}</ReactMarkdown>
              </div>
            ) : (
              <Empty description={L("skills.create.previewEmpty")} />
            ),
          },
        ]}
      />
    </div>
  );
}

export function ProjectMemoryCard() {
  const { L } = useI18n();
  const { message } = AntdApp.useApp();
  const [sections, setSections] = useState<ProjectMemorySection[] | null>(null);
  const [saving, setSaving] = useState(false);
  const memoryQuery = useQuery({
    queryKey: ["netsec", "settings", "project-memory"],
    queryFn: () => api.projectMemory() as Promise<ProjectMemoryDocument>,
  });
  useEffect(() => {
    if (memoryQuery.data) {
      setSections(memoryQuery.data.sections.map((section) => ({ ...section })));
    }
  }, [memoryQuery.data]);

  const updateSection = (index: number, patch: Partial<ProjectMemorySection>) => {
    setSections((current) =>
      current ? current.map((section, idx) => (idx === index ? { ...section, ...patch } : section)) : current,
    );
  };

  const addSection = () => {
    setSections((current) => [...(current || []), { id: `section-${Date.now()}`, title: "", content: "" }]);
  };

  const removeSection = (index: number) => {
    setSections((current) => (current ? current.filter((_, idx) => idx !== index) : current));
  };

  const save = async () => {
    if (!sections) {
      return;
    }
    setSaving(true);
    try {
      await api.updateProjectMemory({
        actor_id: "operator",
        reason: "update project memory from settings",
        sections: sections
          .map((section) => ({ ...section, id: section.id.trim() || `section-${Date.now()}` }))
          .filter((section) => section.id && (section.title.trim() || section.content.trim())),
      });
      message.success(L("generated.projectMemorySaved"));
      void memoryQuery.refetch();
    } catch {
      message.error(L("generated.projectMemorySaveFailed"));
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card
      size="small"
      title={L("generated.projectMemoryTitle")}
      extra={
        <Space wrap>
          <Button size="small" icon={<PlusOutlined />} onClick={addSection}>
            {L("generated.projectMemoryAddSection")}
          </Button>
          <Button size="small" type="primary" icon={<SaveOutlined />} loading={saving} disabled={!sections} onClick={() => void save()}>
            {L("generated.projectMemorySave")}
          </Button>
        </Space>
      }
    >
      <Typography.Paragraph type="secondary" className="project-memory-hint">
        {L("generated.projectMemoryHint")}
      </Typography.Paragraph>
      {sections && sections.length === 0 ? (
        <Typography.Paragraph type="secondary">{L("generated.projectMemoryEmpty")}</Typography.Paragraph>
      ) : null}
      <Space orientation="vertical" size={16} style={{ width: "100%" }}>
        {(sections || []).map((section, index) => (
          <ProjectMemorySectionEditor
            key={`${section.id}-${index}`}
            section={section}
            index={index}
            onChange={updateSection}
            onRemove={removeSection}
            L={L}
          />
        ))}
      </Space>
    </Card>
  );
}
