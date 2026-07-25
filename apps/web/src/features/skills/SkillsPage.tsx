import type { ComponentProps } from "react";
import { ArrowLeftOutlined, CheckCircleOutlined } from "@ant-design/icons";
import { Button, Space } from "antd";

import { WorkspaceOverview } from "../../components/product-workspace";
import { SkillBoardPanel } from "../../components/skill-board";

type SkillBoardPanelProps = ComponentProps<typeof SkillBoardPanel>;

export function SkillsPage({
  L,
  approvedCount,
  draftCount,
  recommendationCount,
  selectedCount,
  onOpenWorkspace,
  skillBoardProps,
}: {
  L: (zh: string, en: string) => string;
  approvedCount: number;
  draftCount: number;
  recommendationCount: number;
  selectedCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
  skillBoardProps: SkillBoardPanelProps;
}) {
  return (
    <>
      <WorkspaceOverview
        eyebrow="Skills"
        title={L("经验沉淀与复用", "Experience distillation and reuse")}
        description={L(
          "成功路径沉淀为 Skill 草稿，审核发布后可在新任务中由 Agent 检索或由用户手动加载。",
          "Successful paths become Skill drafts. Approved Skills can be retrieved by Agents or manually attached to new tasks.",
        )}
        metrics={[
          { label: L("已发布", "Approved"), value: String(approvedCount) },
          { label: L("草稿", "Drafts"), value: String(draftCount) },
          { label: L("推荐", "Recommendations"), value: String(recommendationCount) },
          { label: L("已选择", "Selected"), value: String(selectedCount) },
        ]}
      />
      <SkillsNextStepCard
        L={L}
        approvedCount={approvedCount}
        draftCount={draftCount}
        recommendationCount={recommendationCount}
        selectedCount={selectedCount}
        onOpenWorkspace={onOpenWorkspace}
      />
      <SkillBoardPanel {...skillBoardProps} />
    </>
  );
}

function SkillsNextStepCard({
  L,
  approvedCount,
  draftCount,
  recommendationCount,
  selectedCount,
  onOpenWorkspace,
}: {
  L: (zh: string, en: string) => string;
  approvedCount: number;
  draftCount: number;
  recommendationCount: number;
  selectedCount: number;
  onOpenWorkspace?: (workspace: "cockpit" | "settings" | "runtime" | "assets" | "host" | "reports" | "knowledge" | "skills") => void;
}) {
  if (draftCount > 0) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">Skill Distiller</p>
          <h3>{L("有成功路径等待审核", "Successful paths are waiting for review")}</h3>
          <p>{L("草稿发布后才会进入新任务检索；审核前不会自动影响 Agent 决策。", "Drafts only become retrievable for new tasks after approval; they do not affect Agent decisions before review.")}</p>
        </div>
        <Button type="primary" icon={<CheckCircleOutlined />} onClick={() => onOpenWorkspace?.("skills")}>{L("审核草稿", "Review drafts")}</Button>
      </section>
    );
  }

  if (selectedCount > 0) {
    return (
      <section className="panel span-12 task-next-step-card active">
        <div>
          <p className="eyebrow">{L("当前任务 Skills", "Current task Skills")}</p>
          <h3>{L("已加载可复用经验", "Reusable experience is loaded")}</h3>
          <p>{L("已选择的 Skills 会作为结构化经验进入 Agent 上下文，辅助规划、工具选择、失败修复和证据标准判断。", "Selected Skills enter Agent context as structured experience for planning, tool choice, failure repair and evidence criteria.")}</p>
        </div>
        <Space className="button-row" wrap>
          <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent 继续", "Continue in Agent")}</Button>
          <Button onClick={() => onOpenWorkspace?.("knowledge")}>Knowledge</Button>
        </Space>
      </section>
    );
  }

  if (recommendationCount > 0) {
    return (
      <section className="panel span-12 task-next-step-card">
        <div>
          <p className="eyebrow">{L("推荐可用", "Recommendations ready")}</p>
          <h3>{L("选择本次任务要加载的 Skills", "Choose Skills for this task")}</h3>
          <p>{L("推荐只提供候选经验，是否加载由用户决定；Agent 执行时会引用已加载项。", "Recommendations are candidate experience; the operator chooses what to load, and the Agent cites loaded items during execution.")}</p>
        </div>
        <Button type="primary" onClick={() => onOpenWorkspace?.("skills")}>{L("选择推荐 Skill", "Select recommended Skills")}</Button>
      </section>
    );
  }

  if (!approvedCount) {
    return (
      <section className="panel span-12 task-next-step-card warn">
        <div>
          <p className="eyebrow">Skills</p>
          <h3>{L("还没有可复用的已发布 Skill", "No approved reusable Skill yet")}</h3>
          <p>{L("先完成一次带证据的成功路径，或导入经过审核的 Markdown Skill。", "Complete an evidence-backed success path first, or import a reviewed Markdown Skill.")}</p>
        </div>
        <Button type="primary" onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent 执行任务", "Run a task in Agent")}</Button>
      </section>
    );
  }

  return (
    <section className="panel span-12 task-next-step-card">
      <div>
        <p className="eyebrow">{L("等待任务上下文", "Waiting for task context")}</p>
        <h3>{L("刷新推荐以匹配当前目标", "Refresh recommendations for the current target")}</h3>
        <p>{L("系统会基于目标、技术栈、证据缺口和历史成功经验推荐 Skills。", "The system recommends Skills from target context, technologies, evidence gaps and previous successes.")}</p>
      </div>
      <Button icon={<ArrowLeftOutlined />} onClick={() => onOpenWorkspace?.("cockpit")}>{L("回到 Agent", "Back to Agent")}</Button>
    </section>
  );
}
