import { useEffect, useMemo, useState } from "react";
import {
  ArrowLeftOutlined,
  BulbOutlined,
  CheckCircleOutlined,
  CloseCircleOutlined,
  EyeOutlined,
  FileMarkdownOutlined,
  FileTextOutlined,
  PlusOutlined,
  ReloadOutlined,
} from "@ant-design/icons";
import {
  Alert,
  Button,
  Descriptions,
  Drawer,
  Empty,
  Flex,
  Form,
  Input,
  Modal,
  Popconfirm,
  Segmented,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
} from "antd";
import type { ColumnsType } from "antd/es/table";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import { useI18n } from "../i18n";
import type {
  SkillDetailResponse,
  SkillDraftSummary,
  SkillRecommendationEntry,
  SkillResourceContentResponse,
  SkillResourceSummary,
  SkillSummary,
} from "../types";
import { Panel } from "./ui";

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

type SkillCreateValues = {
  name: string;
  description: string;
  body: string;
};

export type SkillBoardPanelProps = {
  runAction: RunAction;
  skillNotice: string;
  skills: SkillSummary[];
  drafts: SkillDraftSummary[];
  selectedSkillRefs: string[];
  selectionMode: "new_task" | "current_mission";
  toggleSkill: (skillName: string) => Promise<unknown> | unknown;
  createSkillPlugin: (input: {
    name: string;
    description: string;
    body: string;
  }) => Promise<unknown>;
  setSkillEnabled: (skillName: string, enabled: boolean) => Promise<unknown>;
  loadSkillDetail: (skillName: string) => Promise<unknown>;
  loadSkillResource: (skillName: string, resourcePath: string) => Promise<unknown>;
  reviewSkillDraft: (skillName: string, decision: "approve" | "reject") => Promise<unknown>;
  refresh: () => Promise<unknown> | unknown;
  recommendSkills: (query: string) => Promise<unknown> | unknown;
  skillRecommendations: SkillRecommendationEntry[];
  searchSkills: (query: string, limit?: number) => Promise<unknown>;
  skillLibraryTotal: number;
  onOpenAgentChat: () => void;
};

export function SkillBoardPanel({
  runAction,
  skillNotice,
  skills,
  drafts,
  selectedSkillRefs,
  selectionMode,
  toggleSkill,
  createSkillPlugin,
  setSkillEnabled,
  loadSkillDetail,
  loadSkillResource,
  reviewSkillDraft,
  refresh,
  recommendSkills,
  skillRecommendations,
  searchSkills,
  skillLibraryTotal,
  onOpenAgentChat,
}: SkillBoardPanelProps) {
  const { L } = useI18n();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<"all" | "plugin" | "experience">("all");
  const [createOpen, setCreateOpen] = useState(false);
  const [createTab, setCreateTab] = useState("edit");
  const [detail, setDetail] = useState<SkillDetailResponse | null>(null);
  const [detailTab, setDetailTab] = useState("instructions");
  const [resourceContent, setResourceContent] = useState<SkillResourceContentResponse | null>(null);
  const [searchedSkills, setSearchedSkills] = useState<SkillSummary[] | null>(null);
  const [form] = Form.useForm<SkillCreateValues>();
  const draftBody = Form.useWatch("body", form) || "";

  const counts = useMemo(
    () => ({
      all: skills.length,
      plugin: skills.filter((skill) => skill.kind === "plugin").length,
      experience: skills.filter((skill) => skill.kind === "experience").length,
    }),
    [skills],
  );
  useEffect(() => {
    const normalized = query.trim();
    if (normalized.length < 2) {
      setSearchedSkills(null);
      return;
    }
    const timer = window.setTimeout(async () => {
      try {
        const rows = (await searchSkills(normalized, 50)) as SkillSummary[];
        setSearchedSkills(rows);
      } catch {
        setSearchedSkills([]);
      }
    }, 300);
    return () => window.clearTimeout(timer);
  }, [query, searchSkills]);

  const displaySkills = useMemo(() => {
    const base = searchedSkills ?? skills;
    return base.filter((skill) => kind === "all" || skill.kind === kind);
  }, [kind, searchedSkills, skills]);

  const openDetail = (skillName: string) => {
    runAction(async () => {
      const payload = (await loadSkillDetail(skillName)) as SkillDetailResponse;
      setResourceContent(null);
      setDetailTab("instructions");
      setDetail(payload);
    }, L("skills.error.loadDetail"));
  };

  const openResource = (resource: SkillResourceSummary) => {
    if (!detail || !resource.loadable) return;
    runAction(async () => {
      const payload = (await loadSkillResource(detail.skill.name, resource.path)) as SkillResourceContentResponse;
      setResourceContent(payload);
    }, L("skills.error.loadResource"));
  };

  const selectionColumnTitle = L(
    selectionMode === "new_task" ? "skills.column.newTask" : "skills.column.currentMission",
  );
  const columns: ColumnsType<SkillSummary> = [
    {
      title: L("skills.column.skill"),
      key: "skill",
      width: 520,
      render: (_, skill) => (
        <Flex vertical gap={3} className="skill-name-cell">
          <Space size={6} wrap>
            <Typography.Text strong>{skill.title || skill.name}</Typography.Text>
            <Tag color={skill.kind === "experience" ? "gold" : "blue"}>
              {L(skill.kind === "experience" ? "skills.kind.experience" : "skills.kind.plugin")}
            </Tag>
          </Space>
          <Typography.Text type="secondary" ellipsis={{ tooltip: skill.description }}>
            {skill.description}
          </Typography.Text>
        </Flex>
      ),
    },
    {
      title: L("skills.column.source"),
      dataIndex: "source",
      width: 116,
      ellipsis: true,
      responsive: ["md"],
      render: (source: SkillSummary["source"]) =>
        L(source === "distilled_experience" ? "skills.source.experience" : "skills.source.local"),
    },
    {
      title: L("skills.column.available"),
      dataIndex: "enabled",
      width: 108,
      align: "center",
      fixed: "right",
      className: "skill-action-column",
      render: (enabled: boolean, skill) => (
        <Tooltip title={L(enabled ? "skills.availability.enabledHint" : "skills.availability.disabledHint")}>
          <Switch
            checked={enabled}
            aria-label={L("skills.column.available")}
            onChange={(next) =>
              runAction(() => setSkillEnabled(skill.name, next), L("skills.error.availability"))
            }
          />
        </Tooltip>
      ),
    },
    {
      title: selectionColumnTitle,
      key: "mission",
      width: 148,
      align: "center",
      fixed: "right",
      className: "skill-action-column",
      render: (_, skill) => {
        const selected = selectedSkillRefs.includes(skill.name);
        return (
          <Button
            size="small"
            type={selected ? "default" : "primary"}
            disabled={!skill.enabled}
            onClick={() => runAction(() => toggleSkill(skill.name), L("skills.error.missionSelection"))}
          >
            {L(
              selected
                ? selectionMode === "new_task"
                  ? "skills.action.removeFromNewTask"
                  : "skills.action.removeFromMission"
                : selectionMode === "new_task"
                  ? "skills.action.stageForNewTask"
                  : "skills.action.loadForMission",
            )}
          </Button>
        );
      },
    },
    {
      title: L("skills.column.actions"),
      key: "actions",
      width: 68,
      align: "center",
      fixed: "right",
      className: "skill-action-column",
      render: (_, skill) => (
        <Tooltip title={L("skills.action.view")}>
          <Button
            type="text"
            icon={<EyeOutlined />}
            aria-label={L("skills.action.view")}
            onClick={() => openDetail(skill.name)}
          />
        </Tooltip>
      ),
    },
  ];

  const library = (
    <Flex vertical gap={16}>
      <Alert
        type={selectionMode === "new_task" ? "info" : "success"}
        showIcon
        className="skill-selection-alert"
        title={L(
          selectionMode === "new_task" ? "skills.selection.newTaskTitle" : "skills.selection.currentMissionTitle",
          { count: selectedSkillRefs.length },
        )}
        description={L(
          selectionMode === "new_task" ? "skills.selection.newTaskDescription" : "skills.selection.currentMissionDescription",
        )}
        action={
          <Button icon={<ArrowLeftOutlined />} onClick={onOpenAgentChat}>
            {L(selectionMode === "new_task" ? "skills.action.backToNewTask" : "skills.action.backToMission")}
          </Button>
        }
      />
      {skillRecommendations.length ? (
        <Flex vertical gap={8} className="skill-recommendation-panel">
          <Typography.Text strong>{L("generated.recommendations")}</Typography.Text>
          {skillRecommendations.map((item) => (
            <Flex key={item.name} justify="space-between" align="center" gap={12} wrap>
              <Flex vertical gap={2} style={{ minWidth: 0, flex: 1 }}>
                <Typography.Text strong>{item.name}</Typography.Text>
                <Typography.Text type="secondary" ellipsis={{ tooltip: item.description }}>
                  {item.description}
                </Typography.Text>
                {item.reason ? (
                  <Typography.Text type="secondary" ellipsis={{ tooltip: item.reason }}>
                    {item.reason}
                  </Typography.Text>
                ) : null}
              </Flex>
              <Button
                size="small"
                type="primary"
                onClick={() => runAction(() => toggleSkill(item.name), L("skills.error.missionSelection"))}
              >
                {L("skills.action.loadForMission")}
              </Button>
            </Flex>
          ))}
        </Flex>
      ) : null}
      <Flex justify="space-between" align="center" gap={12} wrap className="skill-library-toolbar">
        <Space wrap className="skill-library-filters">
          <Input.Search
            allowClear
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder={L("skills.search.placeholder")}
            style={{ width: 280, maxWidth: "100%" }}
          />
          <Segmented
            value={kind}
            onChange={(value) => setKind(value as typeof kind)}
            options={[
              { value: "all", label: `${L("skills.filter.all")} ${counts.all}` },
              { value: "plugin", label: `${L("skills.kind.plugin")} ${counts.plugin}` },
              { value: "experience", label: `${L("skills.kind.experience")} ${counts.experience}` },
            ]}
          />
        </Space>
        <Space wrap className="skill-library-actions">
          <Button icon={<BulbOutlined />} onClick={() => runAction(() => recommendSkills(query), L("skills.error.refresh"))}>
            {L("generated.recommendSkills")}
          </Button>
          <Button icon={<ReloadOutlined />} onClick={() => runAction(refresh, L("skills.error.refresh"))}>
            {L("common.refresh")}
          </Button>
          <Button type="primary" icon={<PlusOutlined />} onClick={() => setCreateOpen(true)}>
            {L("skills.action.create")}
          </Button>
        </Space>
      </Flex>
      <Typography.Text type="secondary">
        {L("skills.search.libraryHint", { count: skillLibraryTotal })}
      </Typography.Text>
      <Table
        className="skill-library-table"
        rowKey={(skill) => `${skill.name}@${skill.version}`}
        columns={columns}
        dataSource={displaySkills}
        tableLayout="fixed"
        pagination={{ pageSize: 10, hideOnSinglePage: true, showSizeChanger: false }}
        scroll={{ x: 960 }}
        locale={{ emptyText: <Empty description={L("skills.empty.library")} /> }}
      />
    </Flex>
  );

  const draftColumns: ColumnsType<SkillDraftSummary> = [
    {
      title: L("skills.column.experienceDraft"),
      key: "draft",
      render: (_, draft) => (
        <Flex vertical gap={4} className="skill-name-cell">
          <Typography.Text strong>{draft.title || draft.name}</Typography.Text>
          <Typography.Text type="secondary" ellipsis={{ tooltip: draft.description }}>
            {draft.description}
          </Typography.Text>
        </Flex>
      ),
    },
    {
      title: L("skills.column.qualification"),
      key: "qualification",
      width: 260,
      render: (_, draft) => {
        const eligible = draft.qualification_status === "eligible";
        const reasons = draft.qualification_reasons || [];
        return (
          <Flex vertical gap={4}>
            <Space size={4} wrap>
              <Tag color={eligible ? "green" : "gold"}>
                {eligible
                  ? L("skills.qualification.complete")
                  : L("skills.qualification.stage")}
              </Tag>
              <Tag color={eligible ? "green" : "default"}>
                {eligible
                  ? L("skills.qualification.eligible")
                  : L("skills.qualification.blocked")}
              </Tag>
            </Space>
            <Typography.Text type="secondary">
              {L("skills.qualification.coverage", {
                value1: draft.covered_asset_count,
                value2: draft.target_asset_count,
              })}
              {" · "}
              {L("skills.qualification.lineage", {
                value1: draft.evidence_lineage_count,
                value2: draft.report_lineage_count,
              })}
            </Typography.Text>
            {eligible ? null : (
              <Tooltip
                title={
                  <div className="skill-tooltip">
                    <strong>{L("skills.qualification.reasons")}</strong>
                    {reasons.length ? (
                      reasons.map((reason) => <span key={reason}>{reason}</span>)
                    ) : (
                      <span>{L("skills.qualification.stageHint")}</span>
                    )}
                  </div>
                }
              >
                <Typography.Text type="warning" ellipsis>
                  {reasons[0] || L("skills.qualification.stageHint")}
                </Typography.Text>
              </Tooltip>
            )}
          </Flex>
        );
      },
    },
    {
      title: L("skills.column.checks"),
      key: "checks",
      width: 210,
      render: (_, draft) => {
        const blockers = draft.checks.filter((check) => !check.passed && check.severity === "blocker");
        const publishable = draft.ready_for_review && draft.qualification_status === "eligible";
        if (blockers.length) {
          return <Tag color="red">{L("skills.check.blocked", { count: blockers.length })}</Tag>;
        }
        if (!publishable) {
          return <Tag color="gold">{L("skills.check.qualificationBlocked")}</Tag>;
        }
        return (
          <Tag color="green" icon={<CheckCircleOutlined />}>
            {L("skills.check.ready")}
          </Tag>
        );
      },
    },
    {
      title: L("skills.column.actions"),
      key: "actions",
      width: 270,
      align: "right",
      fixed: "right",
      className: "skill-action-column",
      render: (_, draft) => (
        <Space wrap>
          <Button type="text" icon={<EyeOutlined />} onClick={() => openDetail(draft.name)}>
            {L("skills.action.view")}
          </Button>
          <Popconfirm
            title={L("skills.review.rejectTitle")}
            description={L("skills.review.rejectDescription")}
            okText={L("skills.action.reject")}
            cancelText={L("common.cancel")}
            okButtonProps={{ danger: true }}
            onConfirm={() =>
              runAction(() => reviewSkillDraft(draft.name, "reject"), L("skills.error.review"))
            }
          >
            <Button danger icon={<CloseCircleOutlined />}>
              {L("skills.action.reject")}
            </Button>
          </Popconfirm>
          <Popconfirm
            title={L("skills.review.approveTitle")}
            description={L("skills.review.approveDescription")}
            okText={L("skills.action.approve")}
            cancelText={L("common.cancel")}
            onConfirm={() =>
              runAction(() => reviewSkillDraft(draft.name, "approve"), L("skills.error.review"))
            }
          >
            <Button
              type="primary"
              icon={<CheckCircleOutlined />}
              disabled={!draft.ready_for_review || draft.qualification_status !== "eligible"}
              title={
                draft.qualification_status === "eligible"
                  ? undefined
                  : L("skills.qualification.stageHint")
              }
            >
              {L("skills.action.approve")}
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ];

  const resourceColumns: ColumnsType<SkillResourceSummary> = [
    {
      title: L("skills.column.resource"),
      dataIndex: "path",
      ellipsis: { showTitle: false },
      render: (path: string) => <Typography.Text ellipsis={{ tooltip: path }}>{path}</Typography.Text>,
    },
    {
      title: L("skills.column.type"),
      dataIndex: "kind",
      width: 128,
      render: (resourceKind: SkillResourceSummary["kind"]) => L(`skills.resource.kind.${resourceKind}`),
    },
    {
      title: L("skills.column.size"),
      dataIndex: "byte_count",
      width: 96,
      align: "right",
      render: (byteCount: number) => formatBytes(byteCount),
    },
    {
      title: L("skills.column.actions"),
      key: "actions",
      width: 88,
      align: "right",
      render: (_, resource) => (
        <Button type="link" disabled={!resource.loadable} onClick={() => openResource(resource)}>
          {L(resource.loadable ? "skills.action.previewResource" : "skills.value.binaryResource")}
        </Button>
      ),
    },
  ];

  return (
    <Panel title={L("skills.title")} eyebrow={L("skills.eyebrow")} span="span-12">
      {skillNotice ? <Alert type="info" showIcon title={skillNotice} className="skill-notice" /> : null}
      <Tabs
        items={[
          { key: "library", label: L("skills.tab.library"), children: library },
          {
            key: "drafts",
            label: `${L("skills.tab.drafts")} (${drafts.length})`,
            children: (
              <Table
                className="skill-library-table"
                rowKey={(draft) => `${draft.name}@${draft.version}`}
                columns={draftColumns}
                dataSource={drafts}
                tableLayout="fixed"
                pagination={false}
                scroll={{ x: 760 }}
                locale={{ emptyText: <Empty description={L("skills.empty.drafts")} /> }}
              />
            ),
          },
        ]}
      />

      <Modal
        open={createOpen}
        width={760}
        title={L("skills.create.title")}
        okText={L("skills.action.create")}
        cancelText={L("common.cancel")}
        onCancel={() => setCreateOpen(false)}
        onOk={() => form.submit()}
        destroyOnHidden
      >
        <Form<SkillCreateValues>
          form={form}
          layout="vertical"
          initialValues={{ body: "# Instructions\n\n" }}
          onFinish={(values) =>
            runAction(async () => {
              await createSkillPlugin(values);
              form.resetFields();
              setCreateTab("edit");
              setCreateOpen(false);
            }, L("skills.error.create"))
          }
        >
          <Form.Item
            name="name"
            label={L("skills.create.name")}
            extra={L("skills.create.packageHint")}
            rules={[
              { required: true },
              {
                pattern: /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/,
                message: L("skills.create.nameRule"),
              },
            ]}
          >
            <Input placeholder="web-api-validation" />
          </Form.Item>
          <Form.Item name="description" label={L("skills.create.description")} rules={[{ required: true, min: 4 }]}>
            <Input.TextArea autoSize={{ minRows: 2, maxRows: 5 }} showCount maxLength={1200} />
          </Form.Item>
          <Tabs
            activeKey={createTab}
            onChange={setCreateTab}
            items={[
              {
                key: "edit",
                label: L("skills.create.markdownEdit"),
                icon: <FileTextOutlined />,
                children: (
                  <Form.Item
                    name="body"
                    label={L("skills.create.instructions")}
                    rules={[{ required: true, min: 8 }]}
                  >
                    <Input.TextArea className="skill-markdown-editor" autoSize={{ minRows: 12, maxRows: 22 }} />
                  </Form.Item>
                ),
              },
              {
                key: "preview",
                label: L("skills.create.markdownPreview"),
                icon: <FileMarkdownOutlined />,
                children: draftBody.trim() ? (
                  <div className="report-markdown skill-markdown-preview">
                    <ReactMarkdown remarkPlugins={[remarkGfm]}>{draftBody}</ReactMarkdown>
                  </div>
                ) : (
                  <Empty description={L("skills.create.previewEmpty")} />
                ),
              },
            ]}
          />
        </Form>
      </Modal>

      <Drawer
        open={Boolean(detail)}
        size={720}
        title={detail?.skill.title || detail?.skill.name}
        onClose={() => {
          setDetail(null);
          setResourceContent(null);
        }}
      >
        {detail ? (
          <Flex vertical gap={18}>
            <Descriptions
              size="small"
              column={1}
              items={[
                { key: "kind", label: L("skills.column.type"), children: L(`skills.kind.${detail.skill.kind}`) },
                {
                  key: "source",
                  label: L("skills.column.source"),
                  children: <Typography.Text copyable>{detail.skill.path || detail.skill.source}</Typography.Text>,
                },
                { key: "version", label: L("skills.column.version"), children: detail.skill.version },
                { key: "description", label: L("skills.create.description"), children: detail.skill.description },
              ]}
            />
            <Tabs
              activeKey={detailTab}
              onChange={(value) => {
                setDetailTab(value);
                if (value !== "resources") setResourceContent(null);
              }}
              items={[
                {
                  key: "instructions",
                  label: L("skills.detail.instructions"),
                  children: (
                    <div className="report-markdown skill-markdown-preview">
                      <ReactMarkdown remarkPlugins={[remarkGfm]}>{detail.body}</ReactMarkdown>
                    </div>
                  ),
                },
                {
                  key: "resources",
                  label: `${L("skills.detail.resources")} (${detail.resources.length})`,
                  children: resourceContent ? (
                    <Flex vertical gap={12}>
                      <Button type="link" icon={<ArrowLeftOutlined />} onClick={() => setResourceContent(null)}>
                        {L("skills.action.backToResources")}
                      </Button>
                      <Typography.Text strong>{resourceContent.resource.path}</Typography.Text>
                      {resourceContent.resource.mime_type.includes("markdown") ||
                      resourceContent.resource.path.toLowerCase().endsWith(".md") ? (
                        <div className="report-markdown skill-markdown-preview">
                          <ReactMarkdown remarkPlugins={[remarkGfm]}>{resourceContent.content}</ReactMarkdown>
                        </div>
                      ) : (
                        <pre className="skill-resource-code">{resourceContent.content}</pre>
                      )}
                      {resourceContent.truncated ? (
                        <Alert type="warning" showIcon title={L("skills.detail.resourceTruncated")} />
                      ) : null}
                    </Flex>
                  ) : detail.resources.length ? (
                    <Table
                      size="small"
                      rowKey="path"
                      dataSource={detail.resources}
                      columns={resourceColumns}
                      pagination={false}
                      tableLayout="fixed"
                      scroll={{ x: 560 }}
                    />
                  ) : (
                    <Empty description={L("skills.empty.resources")} />
                  ),
                },
              ]}
            />
          </Flex>
        ) : null}
      </Drawer>
    </Panel>
  );
}

function formatBytes(value: number) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}
