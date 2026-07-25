import type { Dispatch, SetStateAction } from "react";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
import { Button, Checkbox, Form, Input, Select, Space } from "antd";
import type {
  SkillDiffResponse,
  SkillDraftSummary,
  SkillEvaluationRecord,
  SkillExportResponse,
  SkillRecommendation,
  SkillSummary,
  SkillVersionRecord,
} from "../types";

export interface SkillDraftFormState {
  draftName: string;
  draftTitle: string;
  successLevel: string;
}

export interface SkillLifecycleFormState {
  selectedSkill: string;
  status: string;
  importMarkdown: string;
  evalTechnologies: string;
  evalServices: string;
  evalFamilies: string;
  evalEvidenceRefs: string;
}

export interface SkillVersionState {
  skillName: string;
  versions: SkillVersionRecord[];
  diff?: SkillDiffResponse | null;
}

type RunAction = (action: () => Promise<unknown> | unknown, label?: string) => void;

export function SkillBoardPanel({
  runAction,
  recommendSkills,
  refreshSkillDrafts,
  skillNotice,
  skillRecommendations,
  selectedSkillRefs,
  toggleSkill,
  skillForm,
  setSkillForm,
  skillSuccessLevels,
  generateSkillDraft,
  canGenerateSkillDraft,
  skillDrafts,
  approveSkillDraft,
  approvedSkills,
  setSkillLifecycleForm,
  exportSelectedSkill,
  evaluateSelectedSkill,
  skillLifecycleForm,
  skillStatuses,
  updateSelectedSkillStatus,
  loadSkillVersions,
  refreshSkillEvaluations,
  importSkillMarkdown,
  lastSkillExport,
  skillEvaluations,
  skillVersionState,
  diffSkillAgainstCurrent,
  rollbackSelectedSkill,
}: {
  runAction: RunAction;
  recommendSkills: () => Promise<unknown> | unknown;
  refreshSkillDrafts: () => Promise<unknown> | unknown;
  skillNotice: string;
  skillRecommendations: SkillRecommendation[];
  selectedSkillRefs: string[];
  toggleSkill: (skillName: string) => Promise<unknown> | unknown;
  skillForm: SkillDraftFormState;
  setSkillForm: Dispatch<SetStateAction<SkillDraftFormState>>;
  skillSuccessLevels: string[];
  generateSkillDraft: () => Promise<unknown> | unknown;
  canGenerateSkillDraft: boolean;
  skillDrafts: SkillDraftSummary[];
  approveSkillDraft: (draftName: string) => Promise<unknown> | unknown;
  approvedSkills: SkillSummary[];
  setSkillLifecycleForm: Dispatch<SetStateAction<SkillLifecycleFormState>>;
  exportSelectedSkill: (skillName?: string) => Promise<unknown> | unknown;
  evaluateSelectedSkill: (skillName?: string) => Promise<unknown> | unknown;
  skillLifecycleForm: SkillLifecycleFormState;
  skillStatuses: string[];
  updateSelectedSkillStatus: (skillName?: string, status?: string) => Promise<unknown> | unknown;
  loadSkillVersions: (skillName?: string) => Promise<unknown> | unknown;
  refreshSkillEvaluations: (skillName?: string) => Promise<unknown> | unknown;
  importSkillMarkdown: () => Promise<unknown> | unknown;
  lastSkillExport: SkillExportResponse | null;
  skillEvaluations: SkillEvaluationRecord[];
  skillVersionState: SkillVersionState;
  diffSkillAgainstCurrent: (skillName: string, versionId: string) => Promise<unknown> | unknown;
  rollbackSelectedSkill: (skillName: string, versionId: string) => Promise<unknown> | unknown;
}) {
  const { locale } = useI18n();
  const L = (zh: string, en: string) => (locale === "zh-CN" ? zh : en);
  const statusLabel = (status: string) =>
    locale === "zh-CN"
      ? ({
          approved: "已发布",
          draft: "草稿",
          deprecated: "已废弃",
          rejected: "已拒绝",
          passed: "通过",
          failed: "失败",
          pending: "等待",
          current: "当前版本",
        }[status] || status)
      : status;

  return (
    <Panel title={L("Skills 经验库", "Skills Workspace")} eyebrow={L("经验复用", "Reusable experience")} span="span-12">
      <div className="product-toolbar">
        <div>
          <h3>{L("当前任务可加载的 Skills", "Skills available to the current task")}</h3>
          <p className="muted">{compact(skillNotice, 150)}</p>
        </div>
        <Space className="button-row" wrap>
          <Button type="primary" onClick={() => runAction(recommendSkills, L("Skill 推荐失败", "Skill recommendation failed"))}>
            {L("智能推荐", "Recommend")}
          </Button>
          <Button onClick={() => runAction(refreshSkillDrafts, L("刷新草稿失败", "Draft refresh failed"))}>
            {L("刷新草稿", "Refresh drafts")}
          </Button>
        </Space>
      </div>

      <div className="product-card-grid">
        <section className="product-feature-card">
          <div className="worker-report-head">
            <h3>{L("推荐", "Recommendations")}</h3>
            <Badge tone={skillRecommendations.length ? "ok" : "neutral"}>{skillRecommendations.length}</Badge>
          </div>
          <div className="card-list">
            {skillRecommendations.length ? (
              skillRecommendations.slice(0, 5).map((item) => (
                <div className="skill-pick" key={item.skill.name}>
                  <Checkbox
                    checked={selectedSkillRefs.includes(item.skill.name)}
                    onChange={() =>
                      runAction(
                        () => toggleSkill(item.skill.name),
                        L("更新当前任务 Skill 失败", "Failed to update the current task Skill"),
                      )
                    }
                  />
                  <span className="skill-pick-content">
                    <strong>{skillDisplayTitle(item.skill, L)}</strong>
                    <small>{compact(skillDisplaySummary(item.skill.summary, L), 110)}</small>
                    <em>{compact(skillRecommendationReasons(item.reasons, L), 120)}</em>
                  </span>
                  <div className="skill-pick-action">
                    <Badge tone={selectedSkillRefs.includes(item.skill.name) ? "ok" : "neutral"}>
                      {selectedSkillRefs.includes(item.skill.name) ? L("已加载", "Loaded") : L("加载到当前任务", "Load")}
                    </Badge>
                    <small>{item.score}</small>
                  </div>
                </div>
              ))
            ) : (
              <Empty>{L("暂无推荐。可先运行任务或手动刷新推荐。", "No recommendations yet. Run a task or refresh recommendations.")}</Empty>
            )}
          </div>
        </section>

        <section className="product-feature-card">
          <div className="worker-report-head">
            <h3>{L("草稿审核", "Draft review")}</h3>
            <Badge tone={skillDrafts.length ? "warn" : "neutral"}>{skillDrafts.length}</Badge>
          </div>
          <div className="card-list">
            {skillDrafts.length ? (
              skillDrafts.slice(0, 5).map((draft) => (
                <div className="skill-card" key={draft.name}>
                  <div>
                    <strong>{skillDisplayTitle(draft, L)}</strong>
                    <small>{compact(skillDisplaySummary(draft.summary, L), 120)}</small>
                    <em>{formatSkillChecks(draft.checks, L)}</em>
                  </div>
                  <Button
                    type={draft.ready_for_review ? "primary" : "default"}
                    disabled={!draft.ready_for_review}
                    onClick={() => runAction(() => approveSkillDraft(draft.name), L("批准 Skill 草稿失败", "Approve Skill draft failed"))}
                  >
                    {L("发布", "Approve")}
                  </Button>
                </div>
              ))
            ) : (
              <Empty>{L("暂无草稿。成功路径可自动沉淀为草稿。", "No draft yet. Successful paths can be distilled into drafts.")}</Empty>
            )}
          </div>
        </section>

        <section className="product-feature-card">
          <div className="worker-report-head">
            <h3>{L("已发布", "Approved")}</h3>
            <Badge tone={approvedSkills.length ? "ok" : "neutral"}>{approvedSkills.length}</Badge>
          </div>
          <div className="card-list">
            {approvedSkills.length ? (
              approvedSkills.slice(0, 5).map((skill) => (
                <div className="skill-card" key={skill.name}>
                  <div>
                    <strong>{skillDisplayTitle(skill, L)}</strong>
                    <small>{compact(skillDisplaySummary(skill.summary, L), 120)}</small>
                    <em>
                      {L("版本", "Version")} {skill.version} · {statusLabel(skill.status)}
                    </em>
                  </div>
                  <Space className="button-row" wrap>
                    <Button
                      size="small"
                      type={selectedSkillRefs.includes(skill.name) ? "default" : "primary"}
                      onClick={() =>
                        runAction(
                          () => toggleSkill(skill.name),
                          L("更新当前任务 Skill 失败", "Failed to update the current task Skill"),
                        )
                      }
                    >
                      {selectedSkillRefs.includes(skill.name) ? L("从当前任务移除", "Remove") : L("加载到当前任务", "Load")}
                    </Button>
                    <Button
                      size="small"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => exportSelectedSkill(skill.name), L("导出 Skill 失败", "Export Skill failed"));
                      }}
                    >
                      {L("导出", "Export")}
                    </Button>
                    <Button
                      size="small"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => evaluateSelectedSkill(skill.name), L("评测 Skill 失败", "Evaluate Skill failed"));
                      }}
                    >
                      {L("评测", "Evaluate")}
                    </Button>
                  </Space>
                </div>
              ))
            ) : (
              <Empty>{L("暂无已发布 Skill。", "No approved Skill yet.")}</Empty>
            )}
          </div>
        </section>
      </div>

      <AdvancedSection
        title={L("生成 Skill 草稿", "Distill a Skill draft")}
        description={L(
          "从已通过证据裁判的成功路径生成可复用经验；这里保留为高级操作，避免占据主工作台。",
          "Generate reusable experience from evidence-judged successful paths; kept as an advanced operation.",
        )}
        className=""
      >
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid two-col antd-form-grid">
            <Form.Item label={L("草稿名称", "Draft name")}>
              <Input value={skillForm.draftName} onChange={(event) => setSkillForm({ ...skillForm, draftName: event.target.value })} />
            </Form.Item>
            <Form.Item label={L("成功层级", "Success level")}>
              <Select
                value={skillForm.successLevel}
                onChange={(value) => setSkillForm({ ...skillForm, successLevel: value })}
                options={skillSuccessLevels.map((level) => ({ value: level, label: successLevelLabel(level, L) }))}
              />
            </Form.Item>
          </div>
        </Form>
        <Button type="primary" disabled={!canGenerateSkillDraft} onClick={() => runAction(generateSkillDraft, L("生成 Skill 草稿失败", "Generate Skill draft failed"))}>
          {L("生成草稿", "Generate draft")}
        </Button>
        {!canGenerateSkillDraft ? (
          <p className="muted">{L("当前任务还没有通过基础校验的目标绑定证据，不能生成可审核 Skill 草稿。", "This task has no validated target-bound evidence, so a reviewable Skill draft cannot be generated yet.")}</p>
        ) : null}
      </AdvancedSection>

      <AdvancedSection
        title={L("生命周期、导入与离线评测", "Lifecycle, import and offline evaluation")}
        description={L(
          "用于维护 Skill 状态、版本、回滚、Markdown 导入导出和离线适配性评测。",
          "Maintain Skill status, versions, rollback, Markdown import/export and offline fit evaluation.",
        )}
        className=""
      >
        <Form layout="vertical" component="div" className="settings-antd-form">
          <div className="form-grid two-col antd-form-grid">
          <Form.Item label={L("Skill 名称", "Skill name")}>
            <Input
              value={skillLifecycleForm.selectedSkill}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, selectedSkill: event.target.value })}
            />
          </Form.Item>
          <Form.Item label={L("目标状态", "New status")}>
            <Select
              value={skillLifecycleForm.status}
              onChange={(value) => setSkillLifecycleForm({ ...skillLifecycleForm, status: value })}
              options={skillStatuses.map((status) => ({ value: status, label: statusLabel(status) }))}
            />
          </Form.Item>
          <Form.Item label={L("评测技术栈", "Evaluation technologies")}>
            <Input
              value={skillLifecycleForm.evalTechnologies}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalTechnologies: event.target.value })}
            />
          </Form.Item>
          <Form.Item label={L("评测服务", "Evaluation services")}>
            <Input
              value={skillLifecycleForm.evalServices}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalServices: event.target.value })}
            />
          </Form.Item>
          <Form.Item label={L("漏洞族", "Finding families")}>
            <Input
              value={skillLifecycleForm.evalFamilies}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalFamilies: event.target.value })}
            />
          </Form.Item>
          <Form.Item label={L("证据引用", "Evidence refs")}>
            <Input
              value={skillLifecycleForm.evalEvidenceRefs}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalEvidenceRefs: event.target.value })}
            />
          </Form.Item>
          </div>
          <Form.Item label={L("Skill Markdown 内容", "Skill Markdown")}>
            <Input.TextArea
              autoSize={{ minRows: 8, maxRows: 18 }}
              value={skillLifecycleForm.importMarkdown}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, importMarkdown: event.target.value })}
            />
          </Form.Item>
        </Form>
        <Space className="button-row" wrap>
          <Button onClick={() => runAction(() => updateSelectedSkillStatus(), L("更新 Skill 状态失败", "Update Skill status failed"))}>
            {L("更新状态", "Update status")}
          </Button>
          <Button onClick={() => runAction(() => exportSelectedSkill(), L("导出 Skill 失败", "Export Skill failed"))}>
            {L("导出", "Export")}
          </Button>
          <Button onClick={() => runAction(() => evaluateSelectedSkill(), L("评测 Skill 失败", "Evaluate Skill failed"))}>
            {L("评测", "Evaluate")}
          </Button>
          <Button onClick={() => runAction(() => loadSkillVersions(), L("加载 Skill 版本失败", "Load Skill versions failed"))}>
            {L("版本", "Versions")}
          </Button>
          <Button onClick={() => runAction(() => refreshSkillEvaluations(), L("刷新 Skill 评测失败", "Refresh Skill evals failed"))}>
            {L("刷新评测", "Refresh evals")}
          </Button>
        </Space>
        <Button onClick={() => runAction(importSkillMarkdown, L("导入 Skill 失败", "Import Skill failed"))}>
          {L("导入 Markdown", "Import Markdown")}
        </Button>
        {lastSkillExport ? (
          <p className="muted">
            {L("最近导出", "Last export")}: {lastSkillExport.skill.name}@{lastSkillExport.skill.version} ·{" "}
            {L("内容指纹", "Fingerprint")} {lastSkillExport.markdown_sha256.slice(0, 16)}
          </p>
        ) : null}

        <div className="table-shell compact-table">
          <table>
            <thead>
              <tr>
                <th>{L("评测", "Eval")}</th>
                <th>Skill</th>
                <th>{L("状态", "Status")}</th>
                <th>{L("检查", "Checks")}</th>
              </tr>
            </thead>
            <tbody>
              {skillEvaluations.length ? (
                skillEvaluations.slice(0, 8).map((record) => (
                  <tr key={record.eval_id}>
                    <td>
                      {compact(record.created_at, 24)}
                      <br />
                      <small>{L("离线评测", "Offline evaluation")}</small>
                    </td>
                    <td>
                      {record.skill_name}@{record.skill_version}
                    </td>
                    <td>
                      <Badge tone={record.status === "passed" ? "ok" : record.status === "failed" ? "danger" : "warn"}>
                        {statusLabel(record.status)} {record.score}
                      </Badge>
                    </td>
                    <td>{formatSkillChecks(record.checks, L)}</td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={4}>{L("暂无 Skill 评测记录。", "No Skill evaluation record yet.")}</td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {skillVersionState.skillName ? (
          <div className="callout subtle">
            <h3>
              {L("版本历史：", "Version history: ")}
              {skillVersionState.skillName}
            </h3>
            <div className="table-shell compact-table">
              <table>
                <thead>
                  <tr>
                    <th>{L("版本", "Version")}</th>
                    <th>{L("状态", "Status")}</th>
                    <th>{L("更新时间", "Updated")}</th>
                    <th>{L("动作", "Actions")}</th>
                  </tr>
                </thead>
                <tbody>
                  {skillVersionState.versions.length ? (
                    skillVersionState.versions.map((version) => (
                      <tr key={version.version_id}>
                        <td>
                          {version.skill_version}
                          {version.is_current ? <Badge tone="ok">{statusLabel("current")}</Badge> : null}
                          <br />
                          <small>{L("内容指纹在高级审计中保留", "Fingerprint kept in audit details")}</small>
                        </td>
                        <td>{statusLabel(version.status)}</td>
                        <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                        <td>
                          {!version.is_current ? (
                            <>
                              <Button
                                size="small"
                                onClick={() =>
                                  runAction(
                                    () => diffSkillAgainstCurrent(skillVersionState.skillName, version.version_id),
                                    L("Skill diff 失败", "Skill diff failed"),
                                  )
                                }
                              >
                                {L("对比", "Diff")}
                              </Button>
                              <Button
                                size="small"
                                onClick={() =>
                                  runAction(
                                    () => rollbackSelectedSkill(skillVersionState.skillName, version.version_id),
                                    L("Skill 回滚失败", "Skill rollback failed"),
                                  )
                                }
                              >
                                {L("回滚", "Rollback")}
                              </Button>
                            </>
                          ) : (
                            <span className="muted">{L("当前文件", "active file")}</span>
                          )}
                        </td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan={4}>{L("暂无版本历史。导入或更新运行时 Skill 后会创建历史。", "No Skill version history yet.")}</td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            {skillVersionState.diff ? <pre className="code-block">{skillVersionState.diff.unified_diff || "No changes."}</pre> : null}
          </div>
        ) : null}
      </AdvancedSection>
    </Panel>
  );
}

function skillDisplayTitle(
  skill: Pick<SkillSummary, "name" | "title">,
  L: (zh: string, en: string) => string,
): string {
  const raw = skill.title || skill.name;
  const normalized = `${skill.name} ${raw}`.toLowerCase();
  if (normalized.includes("distilled-generic-web") || /distilled generic-web exposure pattern/i.test(raw)) {
    return L("通用 Web 暴露面测试模式", raw);
  }
  if (normalized.includes("web-safe-recon") || /web safe recon/i.test(raw)) {
    return L("Web 安全侦察", raw);
  }
  return raw;
}

function skillDisplaySummary(summary: string, L: (zh: string, en: string) => string): string {
  if (/^auto-distilled draft for authorized web asset intelligence/i.test(summary)) {
    const detail = summary.split(":").slice(1).join(":").trim();
    return L(`从授权 Web Asset Intelligence 成功路径自动沉淀的草稿${detail ? `：${detail}` : ""}`, summary);
  }
  if (/safe web asset discovery pattern for authorized root-domain engagements/i.test(summary)) {
    return L("适用于已授权根域名任务的非破坏性 Web 资产发现模式。", summary);
  }
  return summary;
}

function skillRecommendationReasons(reasons: string[], L: (zh: string, en: string) => string): string {
  const raw = reasons.join(" / ");
  if (!raw) return "";
  const localized = raw
    .replace(/technology match/gi, L("技术栈匹配", "technology match"))
    .replace(/service match/gi, L("服务匹配", "service match"))
    .replace(/vulnerability family match/gi, L("漏洞族匹配", "vulnerability family match"))
    .replace(/risk mode match/gi, L("风险模式匹配", "risk mode match"));
  return localized;
}

function formatSkillChecks(
  checks: Array<{ passed: boolean; check_id: string; message?: string | null }>,
  L: (zh: string, en: string) => string,
): string {
  if (!checks.length) return L("暂无检查", "No checks");
  const passed = checks.filter((check) => check.passed).length;
  const failed = checks.length - passed;
  if (!failed) return L(`检查通过 ${passed}/${checks.length}`, `Passed ${passed}/${checks.length}`);
  const failedNames = checks
    .filter((check) => !check.passed)
    .map((check) => checkLabel(check.check_id, L) || check.message || check.check_id)
    .slice(0, 3)
    .join(" / ");
  return L(`需处理 ${failed}/${checks.length}：${failedNames}`, `Needs work ${failed}/${checks.length}: ${failedNames}`);
}

function checkLabel(checkId: string, L: (zh: string, en: string) => string): string {
  const labels: Record<string, [string, string]> = {
    sanitized: ["已脱敏", "sanitized"],
    no_secrets: ["无密钥", "no secrets"],
    evidence_bound: ["证据已绑定", "evidence bound"],
    schema_valid: ["结构有效", "schema valid"],
    duplicate_check: ["重复检查", "duplicate check"],
  };
  const label = labels[checkId];
  return label ? L(label[0], label[1]) : checkId.replace(/_/g, " ");
}

function successLevelLabel(value: string, L: (zh: string, en: string) => string): string {
  const normalized = String(value || "").toLowerCase();
  const labels: Record<string, [string, string]> = {
    stage1_candidate: ["Stage 1 候选路径", "Stage 1 candidate path"],
    l3_candidate: ["L3 安全验证候选", "L3 validation candidate"],
    command_primitive: ["Command Primitive 成功路径", "Command Primitive success path"],
    l4_control: ["L4 控制证明路径", "L4 control proof path"],
    l5_impact: ["L5 影响证明路径", "L5 impact proof path"],
  };
  const label = labels[normalized];
  return label ? L(label[0], label[1]) : value.replace(/_/g, " ");
}
