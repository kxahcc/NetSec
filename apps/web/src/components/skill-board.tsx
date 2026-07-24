import type { Dispatch, SetStateAction } from "react";

import { Badge, Empty, Panel } from "./ui";
import { AdvancedSection } from "./product-workspace";
import { useI18n } from "../i18n";
import { compact } from "../ui-format";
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
  toggleSkill: (skillName: string) => void;
  skillForm: SkillDraftFormState;
  setSkillForm: Dispatch<SetStateAction<SkillDraftFormState>>;
  skillSuccessLevels: string[];
  generateSkillDraft: () => Promise<unknown> | unknown;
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
        <div className="button-row">
          <button className="primary" onClick={() => runAction(recommendSkills, L("Skill 推荐失败", "Skill recommendation failed"))}>
            {L("智能推荐", "Recommend")}
          </button>
          <button onClick={() => runAction(refreshSkillDrafts, L("刷新草稿失败", "Draft refresh failed"))}>
            {L("刷新草稿", "Refresh drafts")}
          </button>
        </div>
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
                <label className="skill-pick" key={item.skill.name}>
                  <input type="checkbox" checked={selectedSkillRefs.includes(item.skill.name)} onChange={() => toggleSkill(item.skill.name)} />
                  <span>
                    <strong>{item.skill.title || item.skill.name}</strong>
                    <small>{compact(item.skill.summary, 110)}</small>
                    <em>{compact(item.reasons.join(" / "), 120)}</em>
                  </span>
                  <Badge tone="ok">{item.score}</Badge>
                </label>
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
                    <strong>{draft.title || draft.name}</strong>
                    <small>{compact(draft.summary, 120)}</small>
                    <em>{draft.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</em>
                  </div>
                  <button
                    className={draft.ready_for_review ? "primary" : ""}
                    disabled={!draft.ready_for_review}
                    onClick={() => runAction(() => approveSkillDraft(draft.name), L("批准 Skill 草稿失败", "Approve Skill draft failed"))}
                  >
                    {L("发布", "Approve")}
                  </button>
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
                    <strong>{skill.title || skill.name}</strong>
                    <small>{compact(skill.summary, 120)}</small>
                    <em>
                      {skill.name}@{skill.version} · {statusLabel(skill.status)}
                    </em>
                  </div>
                  <div className="button-row">
                    <button
                      className="mini"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => exportSelectedSkill(skill.name), L("导出 Skill 失败", "Export Skill failed"));
                      }}
                    >
                      {L("导出", "Export")}
                    </button>
                    <button
                      className="mini"
                      onClick={() => {
                        setSkillLifecycleForm((current) => ({ ...current, selectedSkill: skill.name }));
                        runAction(() => evaluateSelectedSkill(skill.name), L("评测 Skill 失败", "Evaluate Skill failed"));
                      }}
                    >
                      {L("评测", "Evaluate")}
                    </button>
                  </div>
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
        <div className="form-grid two-col">
          <label>
            {L("草稿名称", "Draft name")}
            <input value={skillForm.draftName} onChange={(event) => setSkillForm({ ...skillForm, draftName: event.target.value })} />
          </label>
          <label>
            {L("成功层级", "Success level")}
            <select value={skillForm.successLevel} onChange={(event) => setSkillForm({ ...skillForm, successLevel: event.target.value })}>
              {skillSuccessLevels.map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </label>
        </div>
        <button className="primary" onClick={() => runAction(generateSkillDraft, L("生成 Skill 草稿失败", "Generate Skill draft failed"))}>
          {L("生成草稿", "Generate draft")}
        </button>
      </AdvancedSection>

      <AdvancedSection
        title={L("生命周期、导入与离线评测", "Lifecycle, import and offline evaluation")}
        description={L(
          "用于维护 Skill 状态、版本、回滚、Markdown 导入导出和离线适配性评测。",
          "Maintain Skill status, versions, rollback, Markdown import/export and offline fit evaluation.",
        )}
        className=""
      >
        <div className="form-grid two-col">
          <label>
            Skill name
            <input
              value={skillLifecycleForm.selectedSkill}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, selectedSkill: event.target.value })}
            />
          </label>
          <label>
            {L("目标状态", "New status")}
            <select value={skillLifecycleForm.status} onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, status: event.target.value })}>
              {skillStatuses.map((status) => (
                <option key={status} value={status}>
                  {statusLabel(status)}
                </option>
              ))}
            </select>
          </label>
          <label>
            {L("评测技术栈", "Evaluation technologies")}
            <input
              value={skillLifecycleForm.evalTechnologies}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalTechnologies: event.target.value })}
            />
          </label>
          <label>
            {L("评测服务", "Evaluation services")}
            <input
              value={skillLifecycleForm.evalServices}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalServices: event.target.value })}
            />
          </label>
          <label>
            {L("漏洞族", "Finding families")}
            <input
              value={skillLifecycleForm.evalFamilies}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalFamilies: event.target.value })}
            />
          </label>
          <label>
            {L("证据引用", "Evidence refs")}
            <input
              value={skillLifecycleForm.evalEvidenceRefs}
              onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, evalEvidenceRefs: event.target.value })}
            />
          </label>
        </div>
        <div className="button-row">
          <button onClick={() => runAction(() => updateSelectedSkillStatus(), L("更新 Skill 状态失败", "Update Skill status failed"))}>
            {L("更新状态", "Update status")}
          </button>
          <button onClick={() => runAction(() => exportSelectedSkill(), L("导出 Skill 失败", "Export Skill failed"))}>
            {L("导出", "Export")}
          </button>
          <button onClick={() => runAction(() => evaluateSelectedSkill(), L("评测 Skill 失败", "Evaluate Skill failed"))}>
            {L("评测", "Evaluate")}
          </button>
          <button onClick={() => runAction(() => loadSkillVersions(), L("加载 Skill 版本失败", "Load Skill versions failed"))}>
            {L("版本", "Versions")}
          </button>
          <button onClick={() => runAction(() => refreshSkillEvaluations(), L("刷新 Skill 评测失败", "Refresh Skill evals failed"))}>
            {L("刷新评测", "Refresh evals")}
          </button>
        </div>
        <label>
          Skill Markdown
          <textarea
            value={skillLifecycleForm.importMarkdown}
            onChange={(event) => setSkillLifecycleForm({ ...skillLifecycleForm, importMarkdown: event.target.value })}
          />
        </label>
        <button onClick={() => runAction(importSkillMarkdown, L("导入 Skill 失败", "Import Skill failed"))}>
          {L("导入 Markdown", "Import Markdown")}
        </button>
        {lastSkillExport ? (
          <p className="muted">
            {L("最近导出", "Last export")}: {lastSkillExport.skill.name}@{lastSkillExport.skill.version} ·{" "}
            {lastSkillExport.markdown_sha256.slice(0, 16)}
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
                      {compact(record.eval_id, 24)}
                      <br />
                      <small>{compact(record.created_at, 24)}</small>
                    </td>
                    <td>
                      {record.skill_name}@{record.skill_version}
                    </td>
                    <td>
                      <Badge tone={record.status === "passed" ? "ok" : record.status === "failed" ? "danger" : "warn"}>
                        {statusLabel(record.status)} {record.score}
                      </Badge>
                    </td>
                    <td>{record.checks.map((check) => `${check.passed ? "OK" : "FAIL"} ${check.check_id}`).join(" / ")}</td>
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
                          {version.version_id}
                          {version.is_current ? <Badge tone="ok">{statusLabel("current")}</Badge> : null}
                          <br />
                          <small>
                            {version.skill_version} · {version.markdown_sha256.slice(0, 12)}
                          </small>
                        </td>
                        <td>{statusLabel(version.status)}</td>
                        <td>{compact(version.archived_at || version.updated_at || "-", 24)}</td>
                        <td>
                          {!version.is_current ? (
                            <>
                              <button
                                className="mini"
                                onClick={() =>
                                  runAction(
                                    () => diffSkillAgainstCurrent(skillVersionState.skillName, version.version_id),
                                    L("Skill diff 失败", "Skill diff failed"),
                                  )
                                }
                              >
                                diff
                              </button>
                              <button
                                className="mini"
                                onClick={() =>
                                  runAction(
                                    () => rollbackSelectedSkill(skillVersionState.skillName, version.version_id),
                                    L("Skill 回滚失败", "Skill rollback failed"),
                                  )
                                }
                              >
                                {L("回滚", "Rollback")}
                              </button>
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
